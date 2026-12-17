package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

// hailLaunch records one module.execute the hail mary fired.
type hailLaunch struct {
	name    string
	options map[string]interface{}
}

func hailFake(t *testing.T) (*fakeRPC, func() []hailLaunch) {
	t.Helper()
	fake := stdFake()
	fake.setList(msfrpc.ModuleExploits, "modules",
		"windows/smb/a", "windows/smb/b", "multi/http/c", "linux/ssh/d")
	fake.set(msfrpc.DbHosts, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"hosts": []interface{}{
			map[string]interface{}{"host": "10.0.0.5", "address": "10.0.0.5", "os_name": "Windows"},
			map[string]interface{}{"host": "10.0.0.6", "address": "10.0.0.6", "os_name": "Linux"},
		}}, nil
	})
	fake.set(msfrpc.DbServices, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"services": []interface{}{
			map[string]interface{}{"host": "10.0.0.5", "port": 445, "proto": "tcp", "name": "smb"},
			map[string]interface{}{"host": "10.0.0.6", "port": 22, "proto": "tcp", "name": "ssh"},
		}}, nil
	})
	fake.set(msfrpc.ModuleInfo, okModuleInfo())
	fake.set(msfrpc.ModuleOptions, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{
			"RHOSTS": map[string]interface{}{
				"type": "string", "required": true, "desc": "The target address range",
			},
			"RPORT": map[string]interface{}{
				"type": "integer", "required": false, "desc": "The target port",
			},
		}, nil
	})
	var mu sync.Mutex
	var executed []hailLaunch
	fake.set(msfrpc.ModuleExecute, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		executed = append(executed, hailLaunch{name: args[1].(string), options: args[2].(map[string]interface{})})
		mu.Unlock()
		return map[string]interface{}{"job_id": 1, "uuid": "u"}, nil
	})
	launches := func() []hailLaunch {
		mu.Lock()
		defer mu.Unlock()
		return append([]hailLaunch(nil), executed...)
	}
	return fake, launches
}

func TestHailMaryLaunchesMatchesPaced(t *testing.T) {
	fake, _ := hailFake(t)
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	sub := e.Subscribe()
	defer sub.Stop()
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}

	raw, errBody := e.Exec(context.Background(), "dana", "campaign.hail_mary",
		json.RawMessage(`{"hosts":["10.0.0.5","10.0.0.6"],"maxPerHost":1}`))
	if errBody != nil {
		t.Fatalf("hail mary: %+v", errBody)
	}
	var payload protocol.HailMaryPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Planned != 2 { // one capped match per host
		t.Fatalf("planned %d, want 2", payload.Planned)
	}

	waitEvent(t, sub, "hail mary on 10.0.0.5: launching 1 exploits")
	deadline := time.After(10 * time.Second)
	for {
		events := e.State().Events
		done, attributed := false, false
		for _, ev := range events {
			if ev == nil {
				continue
			}
			if contains(ev.Text, "hail mary finished: 2 of 2 planned launches") {
				done = true
			}
			if ev.Operator == "dana" {
				attributed = true
			}
		}
		if done {
			if !attributed {
				t.Fatal("hail mary events must carry the operator's name")
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("hail mary never finished")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func TestHailMaryTargetsItsHosts(t *testing.T) {
	fake, launches := hailFake(t)
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	sub := e.Subscribe()
	defer sub.Stop()
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}

	if _, errBody := e.Exec(context.Background(), "", "campaign.hail_mary",
		json.RawMessage(`{"hosts":["10.0.0.5","10.0.0.6"],"maxPerHost":1}`)); errBody != nil {
		t.Fatalf("hail mary: %+v", errBody)
	}
	waitEvent(t, sub, "hail mary finished: 2 of 2 planned launches")

	got := launches()
	if len(got) != 2 {
		t.Fatalf("executed %d launches, want 2: %+v", len(got), got)
	}
	// each exploit must fire at the host it was matched for; without RHOSTS
	// msf launches against nothing and every launch is a guaranteed dud
	targets := map[string]string{}
	for _, l := range got {
		rhosts, ok := l.options["RHOSTS"].(string)
		if !ok || rhosts == "" {
			t.Fatalf("launch of %s carried no RHOSTS: %+v", l.name, l.options)
		}
		if rhosts != "10.0.0.5" && rhosts != "10.0.0.6" {
			t.Fatalf("launch of %s targeted %q", l.name, rhosts)
		}
		targets[rhosts] = l.name
	}
	if len(targets) != 2 {
		t.Fatalf("both hosts must be targeted, got %+v", targets)
	}
}

func TestHailMaryPacesFailedLaunchesToo(t *testing.T) {
	fake, _ := hailFake(t)
	var mu sync.Mutex
	var attempts []time.Time
	fake.set(msfrpc.ModuleExecute, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		attempts = append(attempts, time.Now())
		mu.Unlock()
		return nil, fmt.Errorf("%w: target immune", msfrpc.ErrRPC)
	})
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	sub := e.Subscribe()
	defer sub.Stop()
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}

	if _, errBody := e.Exec(context.Background(), "dana", "campaign.hail_mary",
		json.RawMessage(`{"hosts":["10.0.0.5","10.0.0.6"],"maxPerHost":1}`)); errBody != nil {
		t.Fatalf("hail mary: %+v", errBody)
	}
	waitEvent(t, sub, "hail mary finished: 0 of 2 planned launches")

	mu.Lock()
	got := append([]time.Time(nil), attempts...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("executed %d launches, want 2", len(got))
	}
	if gap := got[1].Sub(got[0]); gap < hailMaryPace {
		t.Fatalf("failed launches ran back-to-back (%v apart, want >= %v)", gap, hailMaryPace)
	}
}

func TestHailMarySendsTheDiscoveredPort(t *testing.T) {
	fake, _ := hailFake(t)
	// SMB living on a non-standard port: the matcher must strike on 1445 and
	// the launch must attack 1445, not the module's 445 default
	fake.set(msfrpc.DbServices, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"services": []interface{}{
			map[string]interface{}{"host": "10.0.0.5", "port": 1445, "proto": "tcp", "name": "smb"},
			map[string]interface{}{"host": "10.0.0.6", "port": 2222, "proto": "tcp", "name": "ssh"},
		}}, nil
	})
	var mu sync.Mutex
	var executed []hailLaunch
	fake.set(msfrpc.ModuleExecute, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		executed = append(executed, hailLaunch{name: args[1].(string), options: args[2].(map[string]interface{})})
		mu.Unlock()
		return map[string]interface{}{"job_id": 1, "uuid": "u"}, nil
	})
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	sub := e.Subscribe()
	defer sub.Stop()
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}

	if _, errBody := e.Exec(context.Background(), "", "campaign.hail_mary",
		json.RawMessage(`{"hosts":["10.0.0.5","10.0.0.6"],"maxPerHost":1}`)); errBody != nil {
		t.Fatalf("hail mary: %+v", errBody)
	}
	waitEvent(t, sub, "hail mary finished: 2 of 2 planned launches")

	mu.Lock()
	defer mu.Unlock()
	if len(executed) != 2 {
		t.Fatalf("executed %d launches, want 2: %+v", len(executed), executed)
	}
	for _, l := range executed {
		want := 1445
		if strings.Contains(l.name, "ssh") {
			want = 2222
		}
		got, ok := l.options["RPORT"].(int)
		if !ok || got != want {
			t.Fatalf("launch of %s carried RPORT %v (%T), want %d: %+v", l.name, l.options["RPORT"], l.options["RPORT"], want, l.options)
		}
	}
}

func TestHailMaryRejectsUnknownHosts(t *testing.T) {
	fake, _ := hailFake(t)
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	if _, errBody := e.Exec(context.Background(), "", "campaign.hail_mary",
		json.RawMessage(`{"hosts":["10.9.9.9"]}`)); errBody == nil || errBody.Code != protocol.CodeBadParams {
		t.Fatalf("unknown host should be bad_params, got %+v", errBody)
	}
	if _, errBody := e.Exec(context.Background(), "", "campaign.hail_mary", json.RawMessage(`{}`)); errBody == nil {
		t.Fatal("empty host list should be bad_params")
	}
}

func TestHailMaryRejectsConcurrentAndHandlesZeroPlannedAndAllFailed(t *testing.T) {
	fake, _ := hailFake(t)
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	// Occupy OpHailMary slot -> fail fast with CodeBusy.
	id, _, eb := e.beginOperation(protocol.OpHailMary, "alice", "default", "10.0.0.5", 0, 1)
	if eb != nil {
		t.Fatal(eb)
	}
	if _, errBody := e.Exec(context.Background(), "bob", "campaign.hail_mary",
		json.RawMessage(`{"hosts":["10.0.0.5"]}`)); errBody == nil || errBody.Code != protocol.CodeBusy {
		t.Fatalf("concurrent hail mary: got %+v, want busy", errBody)
	}
	e.finishOperation(id, protocol.OpDone, "done")

	// Add host with no services -> planned == 0 completes with OpDone.
	e.mu.Lock()
	e.hosts = append(e.hosts, &protocol.HostState{Address: "10.0.0.99"})
	e.mu.Unlock()
	raw, errBody := e.Exec(context.Background(), "alice", "campaign.hail_mary",
		json.RawMessage(`{"hosts":["10.0.0.99","10.9.9.9"]}`))
	if errBody != nil {
		t.Fatalf("zero-planned hail mary: %+v", errBody)
	}
	var p protocol.HailMaryPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p.Planned != 0 {
		t.Fatalf("planned = %d, want 0", p.Planned)
	}
	waitFor(t, func() bool {
		for _, op := range e.State().Operations {
			if op != nil && op.ID == p.OperationID {
				return op.Status == protocol.OpDone && op.Target == "10.0.0.99"
			}
		}
		return false
	})

	// All launches fail -> OpFailed + LevelWarn + attempted == planned.
	fake.set(msfrpc.ModuleExecute, func(args ...interface{}) (interface{}, error) {
		return nil, fmt.Errorf("%w: failed", msfrpc.ErrRPC)
	})
	raw, errBody = e.Exec(context.Background(), "alice", "campaign.hail_mary",
		json.RawMessage(`{"hosts":["10.0.0.5"],"maxPerHost":1}`))
	if errBody != nil {
		t.Fatalf("failed hail mary: %+v", errBody)
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		for _, op := range e.State().Operations {
			if op != nil && op.ID == p.OperationID {
				return op.Status == protocol.OpFailed && op.Done == 1
			}
		}
		return false
	})
	sawWarn := false
	for _, ev := range e.State().Events {
		if ev != nil && ev.Level == protocol.LevelWarn && strings.Contains(ev.Text, "0 of 1 planned launches") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatal("all-failed hail mary must emit LevelWarn")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
