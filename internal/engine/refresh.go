package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	dbPageSize = 200
	dbMaxRows  = 100_000
)

var errNotConnected = errors.New("not connected to msfrpcd")

func (e *Engine) refreshLoop(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.pollState(ctx)
		case <-e.refreshKick:
			e.pollState(ctx)
		}
	}
}

func (e *Engine) requestRefresh() {
	select {
	case e.refreshKick <- struct{}{}:
	default:
	}
}

func (e *Engine) pollState(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = e.refreshDB(ctx) }()
	go func() { defer wg.Done(); e.reconcileSessions(ctx) }()
	wg.Wait()
}

func (e *Engine) runContext() context.Context {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runCtx
}

func (e *Engine) refreshDB(ctx context.Context) error {
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	return e.refreshDBLocked(ctx, false)
}

func fetchAllPages[T any](ctx context.Context, workspace string, fetch func(context.Context, map[string]interface{}) ([]*T, error)) ([]*T, error) {
	var out []*T
	for page := 0; ; page++ {
		rows, err := fetch(ctx, map[string]interface{}{
			"workspace": workspace,
			"limit":     dbPageSize,
			"offset":    page * dbPageSize,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(rows) < dbPageSize {
			return out, nil
		}
		if len(out) > dbMaxRows {
			return nil, fmt.Errorf("db collection exceeds %d rows", dbMaxRows)
		}
	}
}

func firstParallelErr(parentCtx context.Context, errs <-chan error) error {
	var first, canceled error
	for e := range errs {
		if e == nil {
			continue
		}
		if parentCtx.Err() == nil && errors.Is(e, context.Canceled) {
			if canceled == nil {
				canceled = e
			}
			continue
		}
		if first == nil {
			first = e
		}
	}
	if first != nil {
		return first
	}
	return canceled
}

func fetchWorkspaceCollections(
	ctx context.Context, db *msfrpc.DB, workspace string,
) (hosts []*msfrpc.Host, services []*msfrpc.Service, creds []*msfrpc.Credential, loots []*msfrpc.Loot, err error) {
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	run := func(name string, fn func() error) {
		defer wg.Done()
		if e := fn(); e != nil {
			errs <- fmt.Errorf("%s: %w", name, e)
			cancel()
		}
	}
	wg.Add(4)
	go run("hosts", func() (e error) { hosts, e = fetchAllPages(subCtx, workspace, db.Hosts); return })
	go run("services", func() (e error) { services, e = fetchAllPages(subCtx, workspace, db.Services); return })
	go run("creds", func() (e error) { creds, e = fetchAllPages(subCtx, workspace, db.Creds); return })
	go run("loots", func() (e error) { loots, e = fetchAllPages(subCtx, workspace, db.Loots); return })
	wg.Wait()
	close(errs)
	err = firstParallelErr(ctx, errs)
	return
}

func (e *Engine) refreshDBLocked(ctx context.Context, suppressDiscovery bool) error {
	e.mu.Lock()
	rpc, gen, pinned := e.rpc, e.gen, e.conn.Workspace
	e.mu.Unlock()
	if rpc == nil {
		return errNotConnected
	}

	db := msfrpc.NewDB(rpc)
	if current, _ := db.CurrentWorkspace(ctx); current != "" {
		pinned = current
	}
	hosts, services, creds, loots, err := fetchWorkspaceCollections(ctx, db, pinned)
	if err != nil {
		e.mu.Lock()
		stale := ctx.Err() != nil || e.gen != gen
		e.mu.Unlock()
		if !stale {
			e.eventfOpIn(pinned, "", protocol.LevelWarn, "db refresh failed: %v", err)
		}
		return err
	}

	newHosts := hostStates(hosts)
	newServices := serviceStates(services)
	newCreds := credStates(creds)
	newLoot := lootStates(loots)

	e.mu.Lock()
	if e.gen != gen || e.rpc == nil {
		e.mu.Unlock()
		return errSuperseded
	}
	oldHosts, oldServices, oldCreds, oldLoot, oldWorkspace := e.hosts, e.services, e.creds, e.loot, e.conn.Workspace
	e.mu.Unlock()

	hostsChanged := !sameComparableSlice(oldHosts, newHosts)
	servicesChanged := !sameComparableSlice(oldServices, newServices)
	credsChanged := !sameComparableSlice(oldCreds, newCreds)
	lootChanged := !sameComparableSlice(oldLoot, newLoot)
	wsChanged := pinned != "" && pinned != oldWorkspace

	var discovered []*protocol.HostState
	if hostsChanged && !suppressDiscovery && !wsChanged {
		known := make(map[string]struct{}, len(oldHosts))
		for _, h := range oldHosts {
			known[h.Address] = struct{}{}
		}
		for _, h := range newHosts {
			if _, ok := known[h.Address]; !ok {
				discovered = append(discovered, h)
			}
		}
	}
	credDelta := len(newCreds) - len(oldCreds)

	e.mu.Lock()
	if e.gen != gen || e.rpc == nil {
		e.mu.Unlock()
		return errSuperseded
	}
	e.errStreak = 0
	if !hostsChanged && !servicesChanged && !credsChanged && !lootChanged && !wsChanged {
		e.mu.Unlock()
		return nil
	}
	if hostsChanged {
		e.hosts = newHosts
		e.bus.send(protocol.HostsUpdate(newHosts))
	}
	if servicesChanged {
		e.services = newServices
		e.bus.send(protocol.ServicesUpdate(newServices))
	}
	if credsChanged {
		e.creds = newCreds
		e.bus.send(protocol.CredsUpdate(newCreds))
	}
	if lootChanged {
		e.loot = newLoot
		e.bus.send(protocol.LootUpdate(newLoot))
	}
	if wsChanged {
		e.conn.Workspace = pinned
		e.logf(protocol.LevelInfo, "workspace changed to %s", pinned)
		e.bus.send(protocol.ConnectionUpdate(e.conn))
	}
	if !suppressDiscovery && !wsChanged {
		for _, h := range discovered {
			e.logfIn(pinned, "", protocol.LevelInfo, "discovered host %s (%s)", h.Address, hostLabel(h.Name))
		}
		if credDelta > 0 {
			e.logfIn(pinned, "", protocol.LevelSuccess, "%d new credentials", credDelta)
		}
	}
	e.mu.Unlock()
	return nil
}

// sameComparableSlice ignores order: fast zero-alloc pass via slices.EqualFunc,
// falling back to a frequency map only when order differs.
func sameComparableSlice[T comparable](a, b []*T) bool {
	if slices.EqualFunc(a, b, func(x, y *T) bool {
		return (x == nil) == (y == nil) && (x == nil || *x == *y)
	}) {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	counts := make(map[T]int, len(a))
	nils := 0
	for _, v := range a {
		if v == nil {
			nils++
			continue
		}
		counts[*v]++
	}
	for _, v := range b {
		if v == nil {
			nils--
			if nils < 0 {
				return false
			}
			continue
		}
		c := counts[*v]
		if c == 0 {
			return false
		}
		if c == 1 {
			delete(counts, *v)
		} else {
			counts[*v] = c - 1
		}
	}
	return nils == 0 && len(counts) == 0
}
