package msfrpc

import (
	"context"
	"maps"
	"sync"
	"time"
)

type EventType string

const (
	EventSessionOpened EventType = "session_opened"
	EventSessionClosed EventType = "session_closed"
	EventSessionOutput EventType = "session_output"
	EventConsoleOutput EventType = "console_output"
	EventJobStarted    EventType = "job_started"
	EventJobStopped    EventType = "job_stopped"
	EventError         EventType = "error"
)

type Event struct {
	Type      EventType
	Timestamp time.Time
	Session   *Session
	SessionID string
	ConsoleID string
	Job       *Job
	Data      string
	Err       error
}

const (
	defaultEventBuffer         = 256
	defaultEventJobInterval    = time.Second
	defaultEventOutputInterval = 500 * time.Millisecond
	defaultEventPollTimeout    = 30 * time.Second
	eventOutputConcurrency     = 8
)

type EventMonitor struct {
	rpc             RPCCaller
	sessionInterval time.Duration
	jobInterval     time.Duration
	outputInterval  time.Duration
	pollTimeout     time.Duration
	buffer          int
	initialJobs     map[string]string

	mu               sync.Mutex
	watchedSessions  map[string]bool
	watchedConsoles  map[string]bool
	inFlightSessions map[string]chan struct{}
	sessions         map[string]*Session

	ch chan Event
}

type EventOption func(*EventMonitor)

func WithEventSessionInterval(d time.Duration) EventOption {
	return func(m *EventMonitor) { m.sessionInterval = d }
}
func WithEventJobInterval(d time.Duration) EventOption {
	return func(m *EventMonitor) { m.jobInterval = d }
}
func WithEventOutputInterval(d time.Duration) EventOption {
	return func(m *EventMonitor) { m.outputInterval = d }
}
func WithEventPollTimeout(d time.Duration) EventOption {
	return func(m *EventMonitor) { m.pollTimeout = d }
}
func WithEventBuffer(size int) EventOption {
	return func(m *EventMonitor) { m.buffer = size }
}
func WithEventInitialJobs(jobs map[string]string) EventOption {
	return func(m *EventMonitor) { m.initialJobs = maps.Clone(jobs) }
}

func NewEventMonitor(ctx context.Context, rpc RPCCaller, opts ...EventOption) *EventMonitor {
	m := &EventMonitor{
		rpc:              rpc,
		sessionInterval:  defaultSessionPollInterval,
		jobInterval:      defaultEventJobInterval,
		outputInterval:   defaultEventOutputInterval,
		pollTimeout:      defaultEventPollTimeout,
		buffer:           defaultEventBuffer,
		watchedSessions:  make(map[string]bool),
		watchedConsoles:  make(map[string]bool),
		inFlightSessions: make(map[string]chan struct{}),
	}
	for _, opt := range opts {
		opt(m)
	}
	if m.sessionInterval <= 0 {
		m.sessionInterval = defaultSessionPollInterval
	}
	if m.jobInterval <= 0 {
		m.jobInterval = defaultEventJobInterval
	}
	if m.outputInterval <= 0 {
		m.outputInterval = defaultEventOutputInterval
	}
	if m.pollTimeout <= 0 {
		m.pollTimeout = defaultEventPollTimeout
	}
	if m.buffer <= 0 {
		m.buffer = defaultEventBuffer
	}
	m.ch = make(chan Event, m.buffer)
	go m.run(ctx)
	return m
}

func (m *EventMonitor) C() <-chan Event { return m.ch }

func (m *EventMonitor) WatchSession(sid string) {
	m.mu.Lock()
	m.watchedSessions[sid] = true
	m.mu.Unlock()
}

func (m *EventMonitor) UnwatchSession(sid string) {
	m.mu.Lock()
	delete(m.watchedSessions, sid)
	m.mu.Unlock()
}

// WaitSessionIdle waits until any in-flight output poll RPC for sid has returned.
// Call after UnwatchSession(sid) and outside caller locks that ingest may acquire.
func (m *EventMonitor) WaitSessionIdle(ctx context.Context, sid string) error {
	for {
		m.mu.Lock()
		done := m.inFlightSessions[sid]
		m.mu.Unlock()
		if done == nil {
			return nil
		}
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (m *EventMonitor) WatchConsole(cid string) {
	m.mu.Lock()
	m.watchedConsoles[cid] = true
	m.mu.Unlock()
}

func (m *EventMonitor) UnwatchConsole(cid string) {
	m.mu.Lock()
	delete(m.watchedConsoles, cid)
	m.mu.Unlock()
}

func (m *EventMonitor) run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); m.pollSessions(ctx) }()
	go func() { defer wg.Done(); m.pollJobs(ctx) }()
	go func() { defer wg.Done(); m.pollOutputStreams(ctx) }()
	wg.Wait()
	close(m.ch)
}

func (m *EventMonitor) pollContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, m.pollTimeout)
}

func (m *EventMonitor) emit(ctx context.Context, ev Event) {
	select {
	case m.ch <- ev:
	case <-ctx.Done():
	}
}

func (m *EventMonitor) pollSessions(ctx context.Context) {
	ticker := time.NewTicker(m.sessionInterval)
	defer ticker.Stop()
	last := make(map[string]*Session)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		pctx, cancel := m.pollContext(ctx)
		cur, err := ListSessions(pctx, m.rpc)
		cancel()
		if err != nil {
			m.emit(ctx, Event{Type: EventError, Timestamp: time.Now(), Err: err})
			continue
		}
		m.mu.Lock()
		m.sessions = cur
		m.mu.Unlock()
		for id, s := range cur {
			if _, ok := last[id]; !ok {
				m.emit(ctx, Event{Type: EventSessionOpened, Timestamp: time.Now(), SessionID: id, Session: s})
			}
		}
		for id, s := range last {
			if _, ok := cur[id]; !ok {
				m.UnwatchSession(id)
				m.emit(ctx, Event{Type: EventSessionClosed, Timestamp: time.Now(), SessionID: id, Session: s})
			}
		}
		last = cur
	}
}

func (m *EventMonitor) pollJobs(ctx context.Context) {
	ticker := time.NewTicker(m.jobInterval)
	defer ticker.Stop()
	last := maps.Clone(m.initialJobs)
	if last == nil {
		last = make(map[string]string)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		pctx, cancel := m.pollContext(ctx)
		cur, err := ListJobs(pctx, m.rpc)
		cancel()
		if err != nil {
			m.emit(ctx, Event{Type: EventError, Timestamp: time.Now(), Err: err})
			continue
		}
		for id, name := range cur {
			prev, ok := last[id]
			if !ok {
				m.emit(ctx, Event{Type: EventJobStarted, Timestamp: time.Now(), Job: &Job{ID: id, Name: name}})
			} else if prev != name {
				m.emit(ctx, Event{Type: EventJobStopped, Timestamp: time.Now(), Job: &Job{ID: id, Name: prev}})
				m.emit(ctx, Event{Type: EventJobStarted, Timestamp: time.Now(), Job: &Job{ID: id, Name: name}})
			}
		}
		for id, name := range last {
			if _, ok := cur[id]; !ok {
				m.emit(ctx, Event{Type: EventJobStopped, Timestamp: time.Now(), Job: &Job{ID: id, Name: name}})
			}
		}
		last = cur
	}
}

func (m *EventMonitor) pollOutputStreams(ctx context.Context) {
	ticker := time.NewTicker(m.outputInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.pollOutputs(ctx)
		}
	}
}

func (m *EventMonitor) pollOutputs(ctx context.Context) {
	m.mu.Lock()
	sessions := m.sessions
	sids := make([]string, 0, len(m.watchedSessions))
	for sid := range m.watchedSessions {
		sids = append(sids, sid)
	}
	cids := make([]string, 0, len(m.watchedConsoles))
	for cid := range m.watchedConsoles {
		cids = append(cids, cid)
	}
	m.mu.Unlock()
	if len(sids)+len(cids) == 0 {
		return
	}

	sem := make(chan struct{}, eventOutputConcurrency)
	var wg sync.WaitGroup
	acquire := func() bool {
		select {
		case sem <- struct{}{}:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for _, sid := range sids {
		s := sessions[sid]
		if s == nil {
			continue
		}
		wg.Add(1)
		go func(sid, typ string) {
			defer wg.Done()
			if !acquire() {
				return
			}
			defer func() { <-sem }()

			m.mu.Lock()
			if !m.watchedSessions[sid] {
				m.mu.Unlock()
				return
			}
			done := make(chan struct{})
			m.inFlightSessions[sid] = done
			m.mu.Unlock()

			sctx, cancel := m.pollContext(ctx)
			var data string
			var err error
			if typ == "meterpreter" {
				data, err = NewMeterpreter(m.rpc, sid).Read(sctx)
			} else {
				data, err = NewShell(m.rpc, sid).Read(sctx)
			}
			cancel()

			// Release the in-flight marker before emitting to m.ch so WaitSessionIdle
			// cannot deadlock if m.ch is full.
			m.mu.Lock()
			if m.inFlightSessions[sid] == done {
				delete(m.inFlightSessions, sid)
			}
			m.mu.Unlock()
			close(done)

			if err != nil {
				m.emit(ctx, Event{Type: EventError, Timestamp: time.Now(), SessionID: sid, Err: err})
				return
			}
			if data != "" {
				m.emit(ctx, Event{Type: EventSessionOutput, Timestamp: time.Now(), SessionID: sid, Data: data})
			}
		}(sid, s.Type)
	}
	for _, cid := range cids {
		wg.Add(1)
		go func(cid string) {
			defer wg.Done()
			if !acquire() {
				return
			}
			defer func() { <-sem }()
			cctx, cancel := m.pollContext(ctx)
			defer cancel()
			res, err := NewConsole(m.rpc, cid).Read(cctx)
			if err != nil {
				m.emit(ctx, Event{Type: EventError, Timestamp: time.Now(), ConsoleID: cid, Err: err})
				return
			}
			if res.Data != "" {
				m.emit(ctx, Event{Type: EventConsoleOutput, Timestamp: time.Now(), ConsoleID: cid, Data: res.Data})
			}
		}(cid)
	}
	wg.Wait()
}
