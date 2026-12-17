package engine

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	rankWorkers    = 4
	rankPace       = 20 * time.Millisecond
	rankFlushSize  = 250
	rankRPCTimeout = 10 * time.Second
)

type rankTarget struct {
	name    string
	modType msfrpc.ModuleType
}

// rankKey namespaces entries by type because exploit and auxiliary catalogs can share refnames.
func rankKey(modType msfrpc.ModuleType, name string) string {
	return string(modType) + "/" + name
}

func rankTypeOrder(modType msfrpc.ModuleType) int {
	switch modType {
	case msfrpc.ExploitModuleType:
		return 0
	case msfrpc.AuxiliaryModuleType:
		return 1
	default:
		return 2
	}
}

func (e *Engine) rankTargets() []rankTarget {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.modules == nil {
		return nil
	}
	targets := make([]rankTarget, 0, len(e.modules.Exploits)+len(e.modules.Auxiliary)+len(e.modules.Post))
	add := func(list []string, typ msfrpc.ModuleType) {
		for _, n := range list {
			targets = append(targets, rankTarget{name: n, modType: typ})
		}
	}
	add(e.modules.Exploits, msfrpc.ExploitModuleType)
	add(e.modules.Auxiliary, msfrpc.AuxiliaryModuleType)
	add(e.modules.Post, msfrpc.PostModuleType)
	slices.SortFunc(targets, func(a, b rankTarget) int {
		return cmp.Or(cmp.Compare(rankTypeOrder(a.modType), rankTypeOrder(b.modType)), cmp.Compare(a.name, b.name))
	})
	return targets
}

func (e *Engine) rankPrefetch(ctx context.Context, rpc msfrpc.RPCCaller) {
	e.mu.Lock()
	gen := e.gen
	cached := maps.Clone(e.moduleRanks)
	e.mu.Unlock()

	var (
		mu, saveMu sync.Mutex
		batch      = map[string]string{}
	)
	flush := func() {
		mu.Lock()
		if len(batch) == 0 {
			mu.Unlock()
			return
		}
		out := batch
		batch = map[string]string{}
		mu.Unlock()

		saveMu.Lock()
		defer saveMu.Unlock()

		e.mu.Lock()
		if e.gen != gen || e.rpc == nil {
			e.mu.Unlock()
			return
		}
		if e.moduleRanks == nil {
			e.moduleRanks = make(map[string]string, len(cached)+len(out))
		}
		maps.Copy(e.moduleRanks, out)
		e.bus.send(protocol.ModuleRanksUpdate(out))
		var snapshot map[string]string
		if e.cfg.Store != nil {
			snapshot = maps.Clone(e.moduleRanks)
		}
		e.mu.Unlock()
		if snapshot != nil {
			_ = e.cfg.Store.SaveRanks(snapshot)
		}
	}

	work := make(chan rankTarget)
	var wg sync.WaitGroup
	for range rankWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range work {
				if ctx.Err() != nil {
					return
				}
				infoCtx, cancel := context.WithTimeout(ctx, rankRPCTimeout)
				info, err := msfrpc.GetModuleInfo(infoCtx, rpc, t.modType, t.name)
				cancel()
				if err != nil {
					continue
				}
				mu.Lock()
				batch[rankKey(t.modType, t.name)] = info.Rank
				full := len(batch) >= rankFlushSize
				mu.Unlock()
				if full {
					flush()
				}
				if !sleepCtx(ctx, rankPace) {
					return
				}
			}
		}()
	}

dispatch:
	for _, t := range e.rankTargets() {
		if _, ok := cached[rankKey(t.modType, t.name)]; ok {
			continue
		}
		select {
		case <-ctx.Done():
			break dispatch
		case work <- t:
		}
	}
	close(work)
	wg.Wait()
	flush()
}
