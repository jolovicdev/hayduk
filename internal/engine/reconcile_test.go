package engine

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

// A session seeded at connect can die without the monitor ever reporting a
// close (it never observed the open). reconcileSessions is the path that
// notices, so it must also release the attachment the way sessionClosed
// does, or every browser keeps a live Interact tab bound to a dead session.
func TestReconcileSessionsClearsStaleInteract(t *testing.T) {
	var live atomic.Value
	live.Store(map[string]interface{}{
		"4": map[string]interface{}{"type": "meterpreter", "target_host": "10.0.0.5"},
	})
	fake := stdFake()
	fake.set(msfrpc.SessionList, func(args ...interface{}) (interface{}, error) {
		return live.Load().(map[string]interface{}), nil
	})
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })
	if _, eb := e.Exec(context.Background(), "", "session.attach", json.RawMessage(`{"sid":"4"}`)); eb != nil {
		t.Fatalf("attach: %+v", eb)
	}
	if got := e.State().Interact; got == nil || got.SID != "4" {
		t.Fatalf("precondition: interact %+v", got)
	}

	live.Store(map[string]interface{}{})
	e.reconcileSessions(context.Background())

	if got := e.State().Sessions["4"]; got != nil {
		t.Fatalf("session 4 should be reconciled away, got %+v", got)
	}
	if got := e.State().Interact; got != nil && got.SID != "" {
		t.Fatalf("interact still bound to dead session: %+v", got)
	}
}

func TestMonitorErrorIgnoresCancelAndSessionNotFoundAndResetsOnHealthyRead(t *testing.T) {
	e := connectedEngine(t, stdFake())
	e.mu.Lock()
	mon := e.monitor
	oc := e.consoles[""]
	e.mu.Unlock()

	e.monitorError(mon, context.Canceled)
	e.monitorError(mon, msfrpc.ErrSessionNotFound)
	e.mu.Lock()
	if e.errStreak != 0 {
		e.mu.Unlock()
		t.Fatalf("ignored errors bumped errStreak to %d", e.errStreak)
	}
	e.errStreak = 2
	e.mu.Unlock()

	e.consoleRead(oc, &msfrpc.ConsoleReadResult{Prompt: "msf > "}, 0)
	e.mu.Lock()
	streak := e.errStreak
	e.mu.Unlock()
	if streak != 0 {
		t.Fatalf("healthy consoleRead did not reset errStreak, got %d", streak)
	}

	// Repeated identical errors interleaved with healthy console reads must not spam the event log.
	before := len(e.State().Events)
	e.monitorError(mon, errors.New("repeated rpc blip"))
	e.consoleRead(oc, &msfrpc.ConsoleReadResult{Prompt: "msf > "}, 0)
	e.monitorError(mon, errors.New("repeated rpc blip"))
	e.consoleRead(oc, &msfrpc.ConsoleReadResult{Prompt: "msf > "}, 0)
	e.monitorError(mon, errors.New("different rpc blip"))
	if got := len(e.State().Events) - before; got != 2 {
		t.Fatalf("expected 2 logged rpc warnings (1 deduped + 1 distinct), got %d", got)
	}

	if eb := mapErr(context.DeadlineExceeded); eb == nil || eb.Code != protocol.CodeTimeout {
		t.Fatalf("mapErr(DeadlineExceeded) = %+v", eb)
	}
	if eb := mapErr(errSuperseded); eb == nil || eb.Code != protocol.CodeNotConnected {
		t.Fatalf("mapErr(errSuperseded) = %+v", eb)
	}
}

func TestReconcileSessionsBackfillsTagUUID(t *testing.T) {
	fake := stdFake()
	fake.set(msfrpc.SessionList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{
			"4": map[string]interface{}{"type": "meterpreter", "target_host": "10.0.0.5", "uuid": "late-uuid"},
		}, nil
	})
	e := connectedEngine(t, fake)
	e.mu.Lock()
	e.sessions["4"] = &protocol.SessionState{ID: "4", Type: "meterpreter", TargetHost: "10.0.0.5", Workspace: "default"}
	e.sessionTags = map[string]sessionTag{"4": {workspace: "default"}}
	e.mu.Unlock()

	e.reconcileSessions(context.Background())
	e.mu.Lock()
	got := e.sessionTags["4"].uuid
	e.mu.Unlock()
	if got != "late-uuid" {
		t.Fatalf("expected sessionTags[4].uuid=late-uuid, got %q", got)
	}
}

func TestJobChangedDeduplicatesBootstrappedJobs(t *testing.T) {
	fake := stdFake()
	fake.set(msfrpc.JobList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"3": "Exploit: multi/handler"}, nil
	})
	e := connectedEngine(t, fake)
	if e.State().Jobs["3"] == nil {
		t.Fatal("precondition: job 3 must be seeded at connect")
	}
	before := len(e.State().Events)
	e.jobChanged(e.monitor, "3", "Exploit: multi/handler", true)
	if len(e.State().Events) != before {
		t.Fatalf("jobChanged logged duplicate start event for already-seeded job 3")
	}
}

func TestPermanentAuthErrorInReconnectClearsState(t *testing.T) {
	fake := stdFake()
	fake.set(msfrpc.SessionList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{
			"1": map[string]interface{}{"type": "meterpreter", "target_host": "10.0.0.5"},
		}, nil
	})
	fake.set(msfrpc.JobList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"7": "Exploit: multi/handler"}, nil
	})
	e := connectedEngine(t, fake)
	e.mu.Lock()
	e.routes = []*protocol.RouteState{{Subnet: "10.9.0.0/24", SessionID: "1"}}
	e.mu.Unlock()

	fake.set(msfrpc.CoreVersion, func(args ...interface{}) (interface{}, error) {
		return nil, msfrpc.ErrNotAuthenticated
	})
	e.reconnect()

	st := e.State()
	if st.Connection.Status != "disconnected" {
		t.Fatalf("status = %q, want disconnected", st.Connection.Status)
	}
	if len(st.Sessions) != 0 || len(st.Jobs) != 0 || len(st.Routes) != 0 {
		t.Fatalf("stale state survived permanent auth failure: sessions=%d jobs=%d routes=%d",
			len(st.Sessions), len(st.Jobs), len(st.Routes))
	}
}

func TestBootstrapJobDisappearingBeforeFirstPollIsReconciled(t *testing.T) {
	var calls atomic.Int32
	fake := stdFake()
	fake.set(msfrpc.JobList, func(args ...interface{}) (interface{}, error) {
		switch calls.Add(1) {
		case 1:
			return map[string]interface{}{"5": "Exploit: multi/handler"}, nil
		case 2:
			return map[string]interface{}{}, nil
		default:
			return map[string]interface{}{"5": "Exploit: multi/script/web_delivery"}, nil
		}
	})
	e := New(Config{
		RPC:             fake,
		SessionInterval: time.Hour,
		JobInterval:     10 * time.Millisecond,
		OutputInterval:  time.Hour,
		RefreshInterval: time.Hour,
		RouteInterval:   time.Hour,
	})
	t.Cleanup(e.Shutdown)
	if eb := e.Connect(context.Background(), protocol.ConnectParams{}); eb != nil {
		t.Fatalf("connect: %+v", eb)
	}

	waitFor(t, func() bool {
		j := e.State().Jobs["5"]
		return j != nil && j.Name == "Exploit: multi/script/web_delivery"
	})
}
