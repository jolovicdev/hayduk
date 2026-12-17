// Package engine owns campaign state mirrored from msfrpcd.
// Only engine reads watched console and session streams.
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
	"github.com/jolovicdev/hayduk/internal/store"
)

const (
	eventRingCap   = 2000
	streamCap      = 64 << 10
	errStreakLimit = 3
	consoleLinger  = 30 * time.Second
	chatMaxLen     = 2000
)

type Config struct {
	SessionInterval time.Duration
	JobInterval     time.Duration
	OutputInterval  time.Duration
	RefreshInterval time.Duration
	RouteInterval   time.Duration
	ConsoleLinger   time.Duration
	RPC             msfrpc.RPCCaller
	Store           *store.Store
}

func (c Config) withDefaults() Config {
	set := func(d *time.Duration, def time.Duration) {
		if *d <= 0 {
			*d = def
		}
	}
	set(&c.SessionInterval, time.Second)
	set(&c.JobInterval, time.Second)
	set(&c.OutputInterval, 500*time.Millisecond)
	set(&c.RefreshInterval, 5*time.Second)
	set(&c.RouteInterval, 10*time.Second)
	set(&c.ConsoleLinger, consoleLinger)
	return c
}

type Engine struct {
	cfg Config

	mu              sync.Mutex
	rpc             msfrpc.RPCCaller
	lastPassword    string
	runCtx          context.Context
	runCancel       context.CancelFunc
	reconnectCancel context.CancelFunc
	monitor         *msfrpc.EventMonitor
	routeConsole    *msfrpc.ConsoleClient
	consoles        map[string]*operatorConsole
	consoleTimers   map[string]*time.Timer
	consoleTimerGen map[string]uint64

	conn             protocol.ConnectionState
	hosts            []*protocol.HostState
	services         []*protocol.ServiceState
	sessions         map[string]*protocol.SessionState
	jobs             map[string]*protocol.JobState
	routes           []*protocol.RouteState
	creds            []*protocol.CredState
	loot             []*protocol.LootState
	modules          *protocol.ModuleIndex
	moduleRanks      map[string]string
	preparedAttacks  []attackEntry
	modInfoCache     map[string]json.RawMessage
	modOptionsCache  map[string]json.RawMessage
	modPayloadsCache map[string]json.RawMessage
	modMetaInflight  map[string]*moduleMetaFlight
	interactActive   map[string]string
	attached         map[string]map[string]bool
	interactBufs     map[string][]byte
	sessionTags      map[string]sessionTag
	exploitRuns      map[string]*exploitRun
	earlySessions    []earlySession
	events           []*protocol.EventEntry
	operators        map[string]int
	seq              int64
	errStreak        int
	lastErrText      string
	lastErrAt        time.Time
	operations       map[string]*operation
	opSeq            uint64
	listeners        []*protocol.ListenerState

	connecting         bool
	connectSeq         uint64
	connectCancel      context.CancelFunc
	refreshMu          sync.Mutex
	listenerPersistMu  sync.Mutex
	listenerPersistSeq uint64
	listenerWrittenSeq uint64
	sidLocks           map[string]*sidLock
	toolBusy           map[string]bool
	utilityPoll        time.Duration
	consoleMu          sync.Mutex
	gen                uint64

	routeKick   chan struct{}
	refreshKick chan struct{}

	bus *bus
	wg  sync.WaitGroup
}

func New(cfg Config) *Engine {
	e := &Engine{
		cfg:         cfg.withDefaults(),
		sessions:    make(map[string]*protocol.SessionState),
		jobs:        make(map[string]*protocol.JobState),
		bus:         newBus(),
		conn:        protocol.ConnectionState{Status: "disconnected"},
		routeKick:   make(chan struct{}, 1),
		refreshKick: make(chan struct{}, 1),
	}
	if e.cfg.Store != nil {
		e.moduleRanks = e.cfg.Store.LoadRanks()
		if events, err := e.cfg.Store.LoadEvents(eventRingCap); err == nil && len(events) > 0 {
			e.events = events
			e.seq = events[len(events)-1].Seq
		}
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.bus.run()
	}()
	return e
}

func (e *Engine) Shutdown() {
	e.Disconnect()
	e.bus.shutdown()
	e.wg.Wait()
}

type Subscription struct {
	ch   chan protocol.ServerMessage
	id   int
	bus  *bus
	once sync.Once
}

func (s *Subscription) C() <-chan protocol.ServerMessage { return s.ch }
func (s *Subscription) Stop()                            { s.once.Do(func() { s.bus.unsubscribe(s.id) }) }
func (s *Subscription) SetOperator(operator string)      { s.bus.setOperator(s.id, operator) }

func (e *Engine) Subscribe() *Subscription {
	id, ch := e.bus.subscribe()
	return &Subscription{ch: ch, id: id, bus: e.bus}
}

func (e *Engine) SubscribeSnapshot() (*Subscription, protocol.CampaignState) {
	return e.SubscribeSnapshotFor("")
}

// SubscribeSnapshotFor subscribes and snapshots under e.mu so broadcasts
// already in the snapshot are skipped and later ones are delivered.
func (e *Engine) SubscribeSnapshotFor(operator string) (*Subscription, protocol.CampaignState) {
	e.mu.Lock()
	id, ch := e.bus.subscribeFor(operator)
	s := e.stateForLocked(operator)
	e.mu.Unlock()
	return &Subscription{ch: ch, id: id, bus: e.bus}, s
}

func (e *Engine) ConsoleFor(operator string) *protocol.ConsoleState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.consoleStateForLocked(operator)
}

func (e *Engine) InteractFor(operator string) *protocol.InteractState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.interactStateForLocked(operator)
}

func (e *Engine) consoleStateForLocked(operator string) *protocol.ConsoleState {
	if oc := e.consoles[operator]; oc != nil {
		return &protocol.ConsoleState{Output: string(oc.out)}
	}
	return nil
}

func (e *Engine) interactStateForLocked(operator string) *protocol.InteractState {
	if sid := e.interactActive[operator]; sid != "" {
		return &protocol.InteractState{SID: sid, Output: string(e.interactBufs[sid])}
	}
	return nil
}

func (e *Engine) State() protocol.CampaignState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stateForLocked("")
}

func (e *Engine) stateLocked() protocol.CampaignState { return e.stateForLocked("") }

func (e *Engine) stateForLocked(operator string) protocol.CampaignState {
	ranks := maps.Clone(e.moduleRanks)
	if ranks == nil {
		ranks = map[string]string{}
	}
	return protocol.CampaignState{
		Connection:  e.conn,
		Modules:     e.modules,
		ModuleRanks: ranks,
		Hosts:       emptyIfNil(deepSlice(e.hosts)),
		Services:    emptyIfNil(deepSlice(e.services)),
		Creds:       emptyIfNil(deepSlice(e.creds)),
		Loot:        emptyIfNil(deepSlice(e.loot)),
		Events:      emptyIfNil(deepSlice(e.events)),
		Routes:      emptyIfNil(deepSlice(e.routes)),
		Sessions:    deepMap(e.sessions),
		Jobs:        deepMap(e.jobs),
		Console:     e.consoleStateForLocked(operator),
		Interact:    e.interactStateForLocked(operator),
		Operators:   e.operatorListLocked(),
		Operations:  e.operationListLocked(),
		Listeners:   emptyIfNil(deepSlice(e.listeners)),
	}
}

func (e *Engine) broadcastSnapshotsLocked() {
	e.bus.send(protocol.NewSnapshot(e.stateForLocked("")))
	for name := range e.operators {
		e.bus.send(protocol.NewSnapshotFor(name, e.stateForLocked(name)))
	}
}

func emptyIfNil[T any](in []*T) []*T {
	if in == nil {
		return []*T{}
	}
	return in
}

func deepSlice[T any](in []*T) []*T {
	if in == nil {
		return nil
	}
	out := make([]*T, len(in))
	for i, v := range in {
		c := *v
		out[i] = &c
	}
	return out
}

func deepMap[K comparable, V any](in map[K]*V) map[K]*V {
	out := make(map[K]*V, len(in))
	for k, v := range in {
		c := *v
		out[k] = &c
	}
	return out
}

func copyMap[K comparable, V any](in map[K]V) map[K]V { return maps.Clone(in) }

func (e *Engine) logf(level, format string, args ...any) {
	e.logfIn(e.conn.Workspace, "", level, format, args...)
}

func (e *Engine) logfOp(operator, level, format string, args ...any) {
	e.logfIn(e.conn.Workspace, operator, level, format, args...)
}

func (e *Engine) logfIn(ws, operator, level, format string, args ...any) {
	e.seq++
	entry := &protocol.EventEntry{
		Seq: e.seq, Time: time.Now().UTC(), Level: level,
		Operator: operator, Workspace: ws, Text: fmt.Sprintf(format, args...),
	}
	e.events = append(e.events, entry)
	if len(e.events) > eventRingCap {
		e.events = e.events[len(e.events)-eventRingCap:]
	}
	if e.cfg.Store != nil {
		e.cfg.Store.AppendEvent(entry)
	}
	e.bus.send(protocol.ServerMessageFromEvent(entry))
}

func (e *Engine) eventf(level, format string, args ...any) { e.eventfOp("", level, format, args...) }

func (e *Engine) eventfOp(operator, level, format string, args ...any) {
	e.mu.Lock()
	e.logfIn(e.conn.Workspace, operator, level, format, args...)
	e.mu.Unlock()
}

func (e *Engine) eventfOpIn(ws, operator, level, format string, args ...any) {
	e.mu.Lock()
	e.logfIn(ws, operator, level, format, args...)
	e.mu.Unlock()
}

func parseParams(params json.RawMessage, dst any) *protocol.ErrorBody {
	if len(params) == 0 {
		return nil
	}
	if err := json.Unmarshal(params, dst); err != nil {
		return badParam(err.Error())
	}
	return nil
}

func badParam(msg string) *protocol.ErrorBody {
	return &protocol.ErrorBody{Code: protocol.CodeBadParams, Message: msg}
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func requireModuleRef(typ, name string) *protocol.ErrorBody {
	if typ == "" || name == "" {
		return badParam("type and name are required")
	}
	return nil
}

func mustJSON(v any) json.RawMessage {
	if b, err := json.Marshal(v); err == nil {
		return b
	}
	return json.RawMessage("null")
}

func (e *Engine) connectedRPC() msfrpc.RPCCaller {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rpc
}

func (e *Engine) dispatchScope() (msfrpc.RPCCaller, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rpc, e.conn.Workspace
}

type sessionTag struct {
	workspace string
	uuid      string
	operator  string
}

func restoreTag(tag sessionTag, uuid string) sessionTag {
	if tag.uuid == "" || uuid == "" || tag.uuid != uuid {
		return sessionTag{}
	}
	return tag
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func cleanOutput(s string) string {
	return strings.ReplaceAll(ansiRe.ReplaceAllString(s, ""), "\r", "")
}
