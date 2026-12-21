package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

var errSuperseded = errors.New("connection attempt superseded")

func release(rpc msfrpc.RPCCaller, consoleIDs []string, routeCID string) {
	if rpc == nil {
		return
	}
	releaseConsoles(rpc, append(consoleIDs, routeCID))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, ok := rpc.(*msfrpc.Client); ok {
		_ = c.Logout(ctx)
	}
}

func (e *Engine) teardownLinkLocked(cancelConsoles bool) (context.CancelFunc, msfrpc.RPCCaller, []string, string) {
	cancel := e.runCancel
	rpc := e.rpc
	cids := make([]string, 0, len(e.consoles))
	for _, oc := range e.consoles {
		cids = append(cids, oc.console.CID)
		if cancelConsoles {
			oc.cancel()
		}
	}
	for _, t := range e.consoleTimers {
		t.Stop()
	}
	e.consoleTimers = nil
	routeCID := ""
	if e.routeConsole != nil {
		routeCID = e.routeConsole.CID
	}
	e.runCtx, e.runCancel, e.rpc, e.monitor = nil, nil, nil, nil
	e.consoles, e.routeConsole = nil, nil
	e.exploitRuns, e.earlySessions = nil, nil
	e.toolBusy, e.sidLocks = nil, nil
	e.lastErrText, e.lastErrAt = "", time.Time{}
	e.modInfoCache, e.modOptionsCache, e.modPayloadsCache, e.modMetaInflight = nil, nil, nil, nil
	return cancel, rpc, cids, routeCID
}

func (e *Engine) clearInteractLocked() {
	for op := range e.interactActive {
		e.bus.send(protocol.InteractUpdate(op, &protocol.InteractState{}))
	}
	e.interactActive, e.attached, e.interactBufs = nil, nil, nil
}

func (e *Engine) Connect(ctx context.Context, p protocol.ConnectParams) *protocol.ErrorBody {
	return e.ConnectAs(ctx, p, "")
}

func (e *Engine) ConnectAs(ctx context.Context, p protocol.ConnectParams, operator string) *protocol.ErrorBody {
	e.mu.Lock()
	if e.connecting || e.rpc != nil {
		e.mu.Unlock()
		return &protocol.ErrorBody{Code: protocol.CodeBusy, Message: "already connecting or connected"}
	}
	e.connecting = true
	if e.reconnectCancel != nil {
		e.reconnectCancel()
		e.reconnectCancel = nil
	}
	e.gen++
	e.connectSeq++
	attempt, gen := e.connectSeq, e.gen
	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	e.connectCancel = cancelAttempt
	e.conn = protocol.ConnectionState{
		Status: "connecting", Host: p.Host, Port: p.Port, SSL: p.SSL, Username: p.Username,
	}
	e.bus.send(protocol.ConnectionUpdate(e.conn))
	e.mu.Unlock()
	defer cancelAttempt()

	err := e.bootstrap(attemptCtx, p, gen)

	e.mu.Lock()
	if e.connectSeq == attempt {
		e.connecting = false
		e.connectCancel = nil
	}
	if err != nil {
		if e.gen == gen {
			e.conn.Status, e.conn.Error = "disconnected", err.Error()
			e.bus.send(protocol.ConnectionUpdate(e.conn))
		}
		e.mu.Unlock()
		return &protocol.ErrorBody{Code: protocol.CodeConnectFailed, Message: err.Error()}
	}
	if e.gen != gen+1 {
		e.mu.Unlock()
		return &protocol.ErrorBody{Code: protocol.CodeConnectFailed, Message: "connection attempt superseded"}
	}
	e.conn.Status, e.lastPassword, e.errStreak = "connected", p.Password, 0
	e.logfOp(operator, protocol.LevelSuccess, "connected to %s:%d (metasploit %s)", p.Host, p.Port, e.conn.MSFVersion)
	e.bus.send(protocol.ConnectionUpdate(e.conn))
	e.broadcastSnapshotsLocked()
	e.mu.Unlock()
	if e.cfg.Store != nil {
		_, _ = e.cfg.Store.SaveProfile(protocol.ProfilePayload{
			Host: p.Host, Port: p.Port, SSL: p.SSL, Username: p.Username,
		})
	}
	return nil
}

func (e *Engine) snapshotConn() protocol.ConnectionState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.conn
}

func (e *Engine) dial(ctx context.Context, p protocol.ConnectParams) (msfrpc.RPCCaller, error) {
	if e.cfg.RPC != nil {
		return e.cfg.RPC, nil
	}
	return msfrpc.NewClient(ctx, p.Password,
		msfrpc.WithHost(p.Host), msfrpc.WithPort(p.Port),
		msfrpc.WithSSL(p.SSL), msfrpc.WithUsername(p.Username))
}

func fetchModuleIndex(ctx context.Context, rpc msfrpc.RPCCaller) (*protocol.ModuleIndex, error) {
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	modules := &protocol.ModuleIndex{}
	targets := []struct {
		dst *[]string
		typ msfrpc.ModuleType
	}{
		{&modules.Exploits, msfrpc.ExploitModuleType},
		{&modules.Auxiliary, msfrpc.AuxiliaryModuleType},
		{&modules.Post, msfrpc.PostModuleType},
		{&modules.Payloads, msfrpc.PayloadModuleType},
		{&modules.Encoders, msfrpc.EncoderModuleType},
		{&modules.Nops, msfrpc.NopModuleType},
		{&modules.Evasion, msfrpc.EvasionModuleType},
	}
	errs := make(chan error, len(targets))
	var wg sync.WaitGroup
	wg.Add(len(targets))
	for _, t := range targets {
		go func() {
			defer wg.Done()
			names, err := msfrpc.ListModules(subCtx, rpc, t.typ)
			if err != nil {
				errs <- err
				cancel()
				return
			}
			*t.dst = names
		}()
	}
	wg.Wait()
	close(errs)
	if err := firstParallelErr(ctx, errs); err != nil {
		return nil, err
	}
	return modules, nil
}

func (e *Engine) bootstrap(ctx context.Context, p protocol.ConnectParams, gen uint64) error {
	e.eventf(protocol.LevelInfo, "authenticating against %s:%d", p.Host, p.Port)
	rpc, err := e.dial(ctx, p)
	if err != nil {
		return err
	}
	var conIDs []string
	var routeID string
	committed := false
	defer func() {
		if !committed {
			release(rpc, conIDs, routeID)
		}
	}()

	version, err := msfrpc.Version(ctx, rpc)
	if err != nil {
		return err
	}
	e.eventf(protocol.LevelInfo, "metasploit %s, loading module list", version.Version)

	db := msfrpc.NewDB(rpc)
	var (
		modules   *protocol.ModuleIndex
		moduleErr error
		workspace string
		loadWg    sync.WaitGroup
	)
	loadWg.Add(2)
	go func() { defer loadWg.Done(); modules, moduleErr = fetchModuleIndex(ctx, rpc) }()
	go func() { defer loadWg.Done(); workspace, _ = db.CurrentWorkspace(ctx) }()
	loadWg.Wait()
	if moduleErr != nil {
		return moduleErr
	}

	hosts, services, creds, loots, err := fetchWorkspaceCollections(ctx, db, workspace)
	if err != nil {
		return err
	}
	totalMods := len(modules.Exploits) + len(modules.Auxiliary) + len(modules.Post) +
		len(modules.Payloads) + len(modules.Encoders) + len(modules.Nops) + len(modules.Evasion)
	e.eventf(protocol.LevelInfo, "loaded %d modules, reading database", totalMods)

	e.mu.Lock()
	names := slices.Sorted(maps.Keys(e.operators))
	e.mu.Unlock()
	if len(names) == 0 {
		names = []string{""}
	}
	consoles := make(map[string]*operatorConsole, len(names))
	for _, name := range names {
		con, err := msfrpc.CreateConsole(ctx, rpc)
		if err != nil {
			return fmt.Errorf("create console: %w", err)
		}
		conIDs = append(conIDs, con.ID)
		consoles[name] = &operatorConsole{name: name, console: msfrpc.NewConsole(rpc, con.ID), wake: make(chan struct{}, 1)}
	}
	var routeCon *msfrpc.ConsoleClient
	if con2, err := msfrpc.CreateConsole(ctx, rpc); err == nil {
		routeCon, routeID = msfrpc.NewConsole(rpc, con2.ID), con2.ID
	} else {
		e.eventf(protocol.LevelWarn, "route console unavailable; pivot routes will not be tracked")
	}
	e.eventf(protocol.LevelInfo, "console ready, %d hosts and %d services in workspace", len(hosts), len(services))

	liveSessions, sessErr := msfrpc.ListSessions(ctx, rpc)
	liveJobs, jobsErr := msfrpc.ListJobs(ctx, rpc)
	e.mu.Lock()
	prevTags := maps.Clone(e.sessionTags)
	e.mu.Unlock()
	seedSessions := make(map[string]*protocol.SessionState, len(liveSessions))
	for sid, s := range liveSessions {
		tag := restoreTag(prevTags[sid], s.UUID)
		st := sessionState(sid, s, tag.workspace)
		st.OpenedBy = tag.operator
		seedSessions[sid] = st
	}

	preparedAttacks := prepareAttacks(modules.Exploits)
	var loadedListeners []*protocol.ListenerState
	if e.cfg.Store != nil {
		loadedListeners = e.cfg.Store.LoadListeners()
	}

	runCtx, cancel := context.WithCancel(context.Background())
	monOpts := []msfrpc.EventOption{
		msfrpc.WithEventSessionInterval(e.cfg.SessionInterval),
		msfrpc.WithEventJobInterval(e.cfg.JobInterval),
		msfrpc.WithEventOutputInterval(e.cfg.OutputInterval),
	}
	if jobsErr == nil {
		monOpts = append(monOpts, msfrpc.WithEventInitialJobs(liveJobs))
	}
	monitor := msfrpc.NewEventMonitor(runCtx, rpc, monOpts...)
	e.mu.Lock()
	if e.gen != gen {
		e.mu.Unlock()
		cancel()
		return errSuperseded
	}
	oldCancel, oldRPC, oldConsoleIDs, oldRouteCID := e.teardownLinkLocked(true)
	e.rpc, e.runCtx, e.runCancel, e.monitor = rpc, runCtx, cancel, monitor
	for _, oc := range consoles {
		oc.loopCtx, oc.cancel = context.WithCancel(runCtx)
	}
	e.consoles, e.routeConsole, e.routes = consoles, routeCon, nil
	e.conn.Host, e.conn.Port, e.conn.SSL, e.conn.Username = p.Host, p.Port, p.SSL, p.Username
	e.conn.MSFVersion, e.conn.Workspace, e.conn.Error = version.Version, workspace, ""
	e.modules, e.preparedAttacks = modules, preparedAttacks
	e.hosts, e.services, e.creds, e.loot = hostStates(hosts), serviceStates(services), credStates(creds), lootStates(loots)
	e.sessions = seedSessions
	if sessErr == nil {
		maps.DeleteFunc(e.sessionTags, func(sid string, _ sessionTag) bool { _, live := seedSessions[sid]; return !live })
	}
	for sid, st := range seedSessions {
		if st.Workspace == "" && st.UUID == "" {
			continue
		}
		if e.sessionTags == nil {
			e.sessionTags = make(map[string]sessionTag)
		}
		e.sessionTags[sid] = sessionTag{workspace: st.Workspace, uuid: st.UUID, operator: st.OpenedBy}
	}
	e.jobs = make(map[string]*protocol.JobState, len(liveJobs))
	if jobsErr == nil {
		now := time.Now().UTC()
		for id, name := range liveJobs {
			e.jobs[id] = &protocol.JobState{ID: id, Name: name, StartedAt: now}
		}
	}
	listenerPersist := e.seedListenersLocked(loadedListeners, liveJobs, jobsErr == nil)
	e.errStreak, e.gen = 0, gen+1
	var missing []string
	for name := range e.operators {
		if e.consoles[name] == nil {
			missing = append(missing, name)
		}
	}
	e.mu.Unlock()
	committed = true
	e.saveListeners(listenerPersist)
	if oldCancel != nil {
		oldCancel()
	}
	go release(oldRPC, oldConsoleIDs, oldRouteCID)
	if workspace == "" {
		e.eventf(protocol.LevelWarn, "msf database not connected; hosts and credentials views will stay empty")
	}

	go e.ingest(monitor, monitor.C())
	for _, oc := range consoles {
		go e.consoleLoop(oc.loopCtx, monitor, oc)
	}
	if routeCon != nil {
		go e.routeLoop(runCtx, monitor, routeCon)
	}
	go e.refreshLoop(runCtx)
	go e.rankPrefetch(runCtx, rpc)
	for _, name := range missing {
		go e.ensureConsole(runCtx, name)
	}
	return nil
}

func (e *Engine) Disconnect() { e.DisconnectAs("") }

func (e *Engine) DisconnectAs(operator string) {
	e.mu.Lock()
	e.gen++
	if e.reconnectCancel != nil {
		e.reconnectCancel()
		e.reconnectCancel = nil
	}
	if e.connecting {
		if e.connectCancel != nil {
			e.connectCancel()
		}
		e.connecting = false
	}
	opCancels := e.cancelOperationsLocked()
	cancel, dropRPC, dropConsoleIDs, dropRouteCID := e.teardownLinkLocked(false)
	hadRoutes, hadSessions, hadJobs := len(e.routes) > 0, len(e.sessions) > 0, len(e.jobs) > 0
	e.routes, e.preparedAttacks = nil, nil
	hadListeners := e.clearListenersLocked()
	e.sessions = make(map[string]*protocol.SessionState)
	e.jobs = make(map[string]*protocol.JobState)
	e.clearInteractLocked()
	if e.conn.Status != "disconnected" {
		e.conn.Status, e.conn.Error = "disconnected", ""
		if operator != "" {
			e.logfOp(operator, protocol.LevelWarn, "disconnected the team from %s:%d", e.conn.Host, e.conn.Port)
		} else {
			e.logf(protocol.LevelInfo, "disconnected from %s:%d", e.conn.Host, e.conn.Port)
		}
	}
	e.lastPassword = ""
	e.bus.send(protocol.ConnectionUpdate(e.conn))
	if hadRoutes {
		e.bus.send(protocol.RoutesUpdate([]*protocol.RouteState{}))
	}
	if hadSessions {
		e.bus.send(protocol.SessionsUpdate(map[string]*protocol.SessionState{}))
	}
	if hadJobs {
		e.bus.send(protocol.JobsUpdate(map[string]*protocol.JobState{}))
	}
	if hadListeners {
		e.bus.send(protocol.ListenersUpdate([]*protocol.ListenerState{}))
	}
	e.mu.Unlock()
	for _, opCancel := range opCancels {
		opCancel()
	}
	if cancel != nil {
		cancel()
	}
	release(dropRPC, dropConsoleIDs, dropRouteCID)
}

func mapRows[A, B any](in []*A, fn func(*A) *B) []*B {
	out := make([]*B, len(in))
	for i, v := range in {
		out[i] = fn(v)
	}
	return out
}

func hostStates(in []*msfrpc.Host) []*protocol.HostState {
	return mapRows(in, func(h *msfrpc.Host) *protocol.HostState {
		return &protocol.HostState{
			Address: h.Address, Name: h.Name, Mac: h.Mac,
			OSName: h.OSName, OSFlavor: h.OSFlavor, OSVersion: h.OSVersion,
			Purpose: h.Purpose, Info: h.Info, Comments: h.Comments,
		}
	})
}

func serviceStates(in []*msfrpc.Service) []*protocol.ServiceState {
	return mapRows(in, func(s *msfrpc.Service) *protocol.ServiceState {
		return &protocol.ServiceState{
			Host: s.Host, Port: s.Port, Proto: s.Proto, Name: s.Name, State: s.State, Info: s.Info,
		}
	})
}

func credStates(in []*msfrpc.Credential) []*protocol.CredState {
	return mapRows(in, func(c *msfrpc.Credential) *protocol.CredState {
		return &protocol.CredState{
			Host: c.Host, Port: c.Port, Proto: c.Proto, Service: c.Service,
			User: c.User, Pass: c.Pass, Type: c.Type,
		}
	})
}

func lootStates(in []*msfrpc.Loot) []*protocol.LootState {
	return mapRows(in, func(l *msfrpc.Loot) *protocol.LootState {
		return &protocol.LootState{Host: l.Host, Type: l.Type, Name: l.Name, Info: l.Info}
	})
}
