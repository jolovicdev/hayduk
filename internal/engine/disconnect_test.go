package engine

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

// A link's sessions and jobs die with it.
func TestDisconnectClearsSessionsAndJobs(t *testing.T) {
	fake := stdFake()
	var listCalls int32
	fake.set(msfrpc.SessionList, func(args ...interface{}) (interface{}, error) {
		atomic.AddInt32(&listCalls, 1)
		return map[string]interface{}{}, nil
	})
	e := connectedEngine(t, fake)
	e.requestRefresh()
	// the connect-time sweep must take its snapshot before the synthetic
	// open: a later snapshot would prune the session the daemon never lists
	waitFor(t, func() bool { return atomic.LoadInt32(&listCalls) >= 2 })
	sub := e.Subscribe()
	t.Cleanup(sub.Stop)

	e.mu.Lock()
	mon := e.monitor
	e.mu.Unlock()
	e.sessionOpened(mon, msfrpc.Event{SessionID: "1", Session: &msfrpc.Session{
		Type: "shell", TargetHost: "10.0.0.5", ViaExploit: "windows/smb/a",
	}})
	e.jobChanged(mon, "7", "aux/scanner/smb/smb_version", true)
	waitFor(t, func() bool {
		st := e.State()
		return len(st.Sessions) == 1 && len(st.Jobs) == 1
	})

	e.Disconnect()

	st := e.State()
	if len(st.Sessions) != 0 {
		t.Fatalf("sessions survived the disconnect: %+v", st.Sessions)
	}
	if len(st.Jobs) != 0 {
		t.Fatalf("jobs survived the disconnect: %+v", st.Jobs)
	}
	// browsers that saw them must hear them go
	deadline := time.After(5 * time.Second)
	sessionsEmpty, jobsEmpty := false, false
	for !(sessionsEmpty && jobsEmpty) {
		select {
		case m := <-sub.C():
			upd, ok := m.(protocol.ResourceUpdate)
			if !ok {
				continue
			}
			if upd.Resource == protocol.ResSessions && len(upd.Sessions) == 0 {
				sessionsEmpty = true
			}
			if upd.Resource == protocol.ResJobs && len(upd.Jobs) == 0 {
				jobsEmpty = true
			}
		case <-deadline:
			t.Fatalf("disconnect never broadcast the emptied state: sessions=%v jobs=%v", sessionsEmpty, jobsEmpty)
		}
	}
}

// The monitor's channel is buffered: events polled just before a disconnect
// can still be drained after the state was cleared, and would resurrect
// ghosts. They belong to a dead monitor and must be dropped, like the
// monitor's errors already are.
// Session IDs are per-link counters, so a reconnect reuses them. A close or
// output event buffered on the dead link's monitor must not delete or splice
// into the replacement link's session of the same ID.
func TestStaleMonitorCloseDoesNotTouchReusedSessionID(t *testing.T) {
	fake := stdFake()
	var listCalls int32
	fake.set(msfrpc.SessionList, func(args ...interface{}) (interface{}, error) {
		atomic.AddInt32(&listCalls, 1)
		return map[string]interface{}{}, nil
	})
	e := connectedEngine(t, fake)
	e.requestRefresh()
	// the connect-time sweep must take its snapshot before the synthetic
	// open: a later snapshot would prune the session the daemon never lists
	waitFor(t, func() bool { return atomic.LoadInt32(&listCalls) >= 2 })
	e.mu.Lock()
	oldMon := e.monitor
	e.mu.Unlock()

	e.sessionOpened(oldMon, msfrpc.Event{SessionID: "1", Session: &msfrpc.Session{Type: "shell"}})
	waitFor(t, func() bool { return len(e.State().Sessions) == 1 })

	// the link died and the engine reconnected: bootstrap reset live state and
	// the new link opened its own session 1
	e.mu.Lock()
	newMon := &msfrpc.EventMonitor{}
	e.monitor = newMon
	e.sessions = make(map[string]*protocol.SessionState)
	e.interactActive = map[string]string{"": "1"}
	e.mu.Unlock()
	e.sessionOpened(newMon, msfrpc.Event{SessionID: "1", Session: &msfrpc.Session{Type: "meterpreter"}})
	waitFor(t, func() bool {
		s := e.State().Sessions["1"]
		return s != nil && s.Type == "meterpreter"
	})

	e.sessionClosed(oldMon, msfrpc.Event{SessionID: "1"})
	if s := e.State().Sessions["1"]; s == nil {
		t.Fatal("stale monitor close deleted the reused session ID")
	}

	e.sessionOutput(oldMon, msfrpc.Event{SessionID: "1", Data: "stale output\r\n"})
	e.mu.Lock()
	stale := len(e.interactBufs["1"])
	e.mu.Unlock()
	if stale != 0 {
		t.Fatalf("stale monitor output reached the interact buffer: %d bytes", stale)
	}
}

func TestStaleMonitorEventsDoNotResurrectClearedState(t *testing.T) {
	e := connectedEngine(t, stdFake())
	e.mu.Lock()
	mon := e.monitor
	e.mu.Unlock()
	e.Disconnect()

	e.sessionOpened(mon, msfrpc.Event{SessionID: "9", Session: &msfrpc.Session{Type: "shell"}})
	e.jobChanged(mon, "9", "aux/scanner/http/title", true)

	st := e.State()
	if len(st.Sessions) != 0 {
		t.Fatalf("stale monitor event resurrected session: %+v", st.Sessions)
	}
	if len(st.Jobs) != 0 {
		t.Fatalf("stale monitor event resurrected job: %+v", st.Jobs)
	}
}

// Disconnect frees the connection slot while the old bootstrap unwinds.
func TestDisconnectAllowsFreshConnect(t *testing.T) {
	f := stdFake()
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls int32
	f.set(msfrpc.CoreVersion, func(...interface{}) (interface{}, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(entered)
			<-release
			return nil, errors.New("old connection failed")
		}
		return map[string]interface{}{"version": "6.5.2"}, nil
	})
	e := New(Config{RPC: f})
	t.Cleanup(e.Shutdown)
	done := make(chan struct{})
	go func() { e.Connect(context.Background(), protocol.ConnectParams{Host: "old"}); close(done) }()
	<-entered
	e.Disconnect()
	err := e.Connect(context.Background(), protocol.ConnectParams{Host: "new"})
	close(release)
	<-done
	if err != nil {
		t.Fatalf("fresh connect after disconnect rejected: %+v", err)
	}
}

func TestReconnectStopsOnPermanentAuthError(t *testing.T) {
	f := stdFake()
	var versionCalls int32
	f.set(msfrpc.CoreVersion, func(...interface{}) (interface{}, error) {
		if atomic.AddInt32(&versionCalls, 1) > 1 {
			return nil, msfrpc.ErrNotAuthenticated
		}
		return map[string]interface{}{"version": "6.5.2"}, nil
	})
	e := New(Config{RPC: f, SessionInterval: time.Hour, JobInterval: time.Hour, OutputInterval: time.Hour, RefreshInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	if eb := e.Connect(context.Background(), protocol.ConnectParams{Host: "10.0.0.1", Port: 55553}); eb != nil {
		t.Fatal(eb)
	}
	e.mu.Lock()
	e.exploitRuns = map[string]*exploitRun{"1": {via: "x"}}
	e.earlySessions = []earlySession{{uuid: "u"}}
	e.mu.Unlock()

	e.reconnect()
	st := e.State()
	if st.Connection.Status != "disconnected" || st.Connection.Error == "" {
		t.Fatalf("expected disconnected after auth failure, got %+v", st.Connection)
	}
	e.mu.Lock()
	runs := len(e.exploitRuns)
	early := len(e.earlySessions)
	runCtx := e.runCtx
	e.mu.Unlock()
	if runs != 0 || early != 0 || runCtx != nil {
		t.Fatalf("stale state survived reconnect: runs=%d early=%d runCtx=%v", runs, early, runCtx)
	}
}

func TestBusOverflowClearsQueueAndFiltersOperators(t *testing.T) {
	b := newBus()
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.run()
	}()
	defer func() {
		b.shutdown()
		<-done
	}()

	_, chAlice := b.subscribeFor("alice")
	_, chBob := b.subscribeFor("bob")
	b.send(protocol.ConsoleOutputMsg{Type: protocol.KindConsoleOutput, Operator: "alice", Data: "for-alice"})
	b.send(protocol.NewSnapshotFor("bob", protocol.CampaignState{}))

	select {
	case m := <-chAlice:
		if co, ok := m.(protocol.ConsoleOutputMsg); !ok || co.Data != "for-alice" {
			t.Fatalf("alice got unexpected %#v", m)
		}
	case <-time.After(time.Second):
		t.Fatal("alice missing console output")
	}
	select {
	case m := <-chBob:
		if sn, ok := m.(protocol.Snapshot); !ok || sn.Operator != "bob" {
			t.Fatalf("bob got unexpected %#v", m)
		}
	case <-time.After(time.Second):
		t.Fatal("bob missing snapshot")
	}

	// Overflow closes pre-overflow subscribers and preserves post-overflow subscribers.
	b.mu.Lock()
	b.queue = make([]busMsg, busQueueCap)
	b.seq = busQueueCap
	b.mu.Unlock()
	b.send(protocol.EventMsg{Type: protocol.KindEvent, Seq: 1, Text: "overflow"})
	_, chNew := b.subscribeFor("carol")
	b.send(protocol.EventMsg{Type: protocol.KindEvent, Seq: 2, Text: "after"})

	select {
	case m, ok := <-chNew:
		if !ok {
			t.Fatal("post-overflow subscriber was closed")
		}
		if ev, ok := m.(protocol.EventMsg); !ok || ev.Text != "after" {
			t.Fatalf("carol got %#v", m)
		}
	case <-time.After(time.Second):
		t.Fatal("carol did not receive post-overflow event")
	}
}
