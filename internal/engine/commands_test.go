package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

// msfrpc calls through a nil RPCCaller and panics, so a command that loses its
// connection mid-flight must answer not_connected instead.
func TestModuleExecuteAfterDisconnectIsAnErrorNotACrash(t *testing.T) {
	e := connectedEngine(t, stdFake())
	e.Disconnect()

	_, eb := e.moduleExecute(context.Background(), e.connectedRPC(), "dana", "",
		protocol.ModuleExecuteParams{Type: "exploit", Name: "windows/smb/a"})
	if eb == nil || eb.Code != protocol.CodeNotConnected {
		t.Fatalf("want not_connected after disconnect, got %+v", eb)
	}
}

func TestCommandAfterDisconnectAnswersNotConnected(t *testing.T) {
	e := connectedEngine(t, stdFake())
	e.Disconnect()

	for _, method := range []string{
		protocol.MethodModuleInfo, protocol.MethodModuleOptions, protocol.MethodPayloads,
		protocol.MethodWorkspaceList,
	} {
		_, eb := e.Exec(context.Background(), "dana", method,
			json.RawMessage(`{"type":"exploit","name":"windows/smb/a"}`))
		if eb == nil || eb.Code != protocol.CodeNotConnected {
			t.Fatalf("%s after disconnect: want not_connected, got %+v", method, eb)
		}
	}
}

// workspace.set must not serve the old workspace's data when the refresh
// after the switch fails: msf has already moved, so the engine updates the
// connection resource, clears the old workspace's db resources, broadcasts
// the clear, and answers with the refresh error instead of swallowing it.
func TestWorkspaceSetReportsRefreshFailureAndClearsState(t *testing.T) {
	fake := stdFake()
	fake.set(msfrpc.DbSetWorkspace, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"result": "success"}, nil
	})
	fake.set(msfrpc.DbHosts, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"hosts": []interface{}{
			map[string]interface{}{"host": "10.0.0.5", "address": "10.0.0.5", "os_name": "Linux"},
		}}, nil
	})
	fake.set(msfrpc.DbServices, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"services": []interface{}{
			map[string]interface{}{"host": "10.0.0.5", "port": 22, "proto": "tcp", "name": "ssh"},
		}}, nil
	})
	e := connectedEngine(t, fake)
	if st := e.State(); len(st.Hosts) != 1 || len(st.Services) != 1 {
		t.Fatalf("setup: want 1 host and 1 service before the switch, got %d/%d", len(st.Hosts), len(st.Services))
	}
	sub := e.Subscribe()
	defer sub.Stop()

	// the switch lands on msf, then the refresh that should repopulate
	// state dies on its first read
	fake.set(msfrpc.DbHosts, func(args ...interface{}) (interface{}, error) {
		return nil, fmt.Errorf("%w: workspace table unreadable", msfrpc.ErrRPC)
	})

	_, eb := e.Exec(context.Background(), "dana", protocol.MethodWorkspaceSet, json.RawMessage(`{"name":"customer-a"}`))
	if eb == nil || eb.Code != protocol.CodeRPC {
		t.Fatalf("want rpc error from the failed refresh, got %+v", eb)
	}

	st := e.State()
	if st.Connection.Workspace != "customer-a" {
		t.Fatalf("workspace %q, want customer-a", st.Connection.Workspace)
	}
	if len(st.Hosts) != 0 || len(st.Services) != 0 || len(st.Creds) != 0 || len(st.Loot) != 0 {
		t.Fatalf("old workspace data survived a failed refresh: %d hosts, %d services, %d creds, %d loot",
			len(st.Hosts), len(st.Services), len(st.Creds), len(st.Loot))
	}

	// the clear must reach already-connected browsers, not just snapshots
	workspace := ""
	cleared := map[string]bool{}
	deadline := time.After(5 * time.Second)
	for len(cleared) < 5 {
		select {
		case m := <-sub.C():
			r, ok := m.(protocol.ResourceUpdate)
			if !ok {
				continue
			}
			switch r.Resource {
			case protocol.ResConnection:
				cleared[r.Resource] = true
				workspace = r.Connection.Workspace
			case protocol.ResHosts:
				cleared[r.Resource] = true
				if len(r.Hosts) != 0 {
					t.Fatalf("hosts broadcast carried %d rows, want the clear", len(r.Hosts))
				}
			case protocol.ResServices, protocol.ResCreds, protocol.ResLoot:
				cleared[r.Resource] = true
			}
		case <-deadline:
			t.Fatalf("clear broadcasts incomplete: %v", cleared)
		}
	}
	if workspace != "customer-a" {
		t.Fatalf("connection broadcast carried workspace %q", workspace)
	}
}

// A periodic refresh that already read the old workspace must not be able
// to commit its stale rows after workspace.set cleared them. The switch
// transition holds refreshMu end to end, so even when the command's own
// reload then fails, the old workspace's data stays cleared instead of
// surviving through the interleaved stale commit.
func TestWorkspaceSetSerializesWithInFlightRefresh(t *testing.T) {
	fake := stdFake()
	var wsMu sync.Mutex
	current := "default"
	fake.set(msfrpc.DbSetWorkspace, func(args ...interface{}) (interface{}, error) {
		wsMu.Lock()
		current = args[0].(string)
		wsMu.Unlock()
		return map[string]interface{}{"result": "success"}, nil
	})
	fake.set(msfrpc.DbCurrentWorkspace, func(args ...interface{}) (interface{}, error) {
		wsMu.Lock()
		defer wsMu.Unlock()
		return map[string]interface{}{"workspace": current}, nil
	})
	// every DbHosts read after the bootstrap one captures its rows, then
	// parks until released: the read that started before the switch models
	// exactly the stale commit the clear must survive
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var mu sync.Mutex
	reads := 0
	fake.set(msfrpc.DbHosts, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		reads++
		first := reads == 1
		wsMu.Lock()
		ws := current
		wsMu.Unlock()
		mu.Unlock()
		if !first {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
		}
		if ws == "default" {
			return map[string]interface{}{"hosts": []interface{}{
				map[string]interface{}{"host": "10.0.0.5", "address": "10.0.0.5", "os_name": "Linux"},
			}}, nil
		}
		return nil, fmt.Errorf("%w: reload failed", msfrpc.ErrRPC)
	})

	e := connectedEngine(t, fake)
	if st := e.State(); len(st.Hosts) != 1 {
		t.Fatalf("setup: want 1 host before the switch, got %d", len(st.Hosts))
	}
	e.requestRefresh()
	<-entered // the refresh sweep is parked inside its read

	done := make(chan *protocol.ErrorBody, 1)
	go func() {
		_, eb := e.Exec(context.Background(), "dana", protocol.MethodWorkspaceSet,
			json.RawMessage(`{"name":"customer-b"}`))
		done <- eb
	}()
	// the switch must queue behind the parked refresh instead of clearing
	// state the old read will then overwrite
	time.Sleep(50 * time.Millisecond)
	close(release)

	select {
	case eb := <-done:
		if eb == nil || eb.Code != protocol.CodeRPC {
			t.Fatalf("want the failed reload surfaced, got %+v", eb)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("workspace.set never finished")
	}
	st := e.State()
	if st.Connection.Workspace != "customer-b" {
		t.Fatalf("workspace %q, want customer-b", st.Connection.Workspace)
	}
	if len(st.Hosts) != 0 {
		t.Fatalf("stale rows from the old workspace survived the switch: %d hosts", len(st.Hosts))
	}
}

// Reattaching the open session keeps the transcript, and the broadcast
// carries it so browsers keep their copy too.
func TestReattachPreservesTranscript(t *testing.T) {
	e := testEngine(t)
	e.sessions["1"] = &protocol.SessionState{ID: "1", Type: "shell"}
	if err := e.attach("", "1"); err != nil {
		t.Fatal(err)
	}
	e.sessionOutput(nil, msfrpc.Event{SessionID: "1", Data: "shared transcript\n"})
	sub := e.Subscribe()
	defer sub.Stop()
	if err := e.attach("", "1"); err != nil {
		t.Fatal(err)
	}
	if got := e.State().Interact.Output; got != "shared transcript\n" {
		t.Fatalf("transcript after reattach: %q", got)
	}
	select {
	case m := <-sub.C():
		up, ok := m.(protocol.ResourceUpdate)
		if !ok || up.Resource != protocol.ResInteract || up.Interact == nil {
			t.Fatalf("reattach broadcast %+v", m)
		}
		if up.Interact.Output != "shared transcript\n" {
			t.Fatalf("reattach broadcast carried %q", up.Interact.Output)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reattach never broadcast")
	}
}

// workspace.set must not touch the remote workspace while a refresh is
// mid-fetch, and the state after the switch must be the new workspace's.
func TestWorkspaceSwitchWaitsForInFlightRefresh(t *testing.T) {
	e := testEngine(t)
	f := stdFake()
	e.rpc = f
	e.conn.Workspace = "alpha"

	var ws atomic.Value
	ws.Store("alpha")
	setWorkspaceEntered := make(chan struct{})
	var setOnce sync.Once
	f.set(msfrpc.DbSetWorkspace, func(args ...interface{}) (interface{}, error) {
		ws.Store(args[0].(string))
		setOnce.Do(func() { close(setWorkspaceEntered) })
		return map[string]interface{}{"result": "success"}, nil
	})
	f.set(msfrpc.DbCurrentWorkspace, func(...interface{}) (interface{}, error) {
		return map[string]interface{}{"workspace": ws.Load().(string)}, nil
	})
	hostRead := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	f.set(msfrpc.DbHosts, func(args ...interface{}) (interface{}, error) {
		once.Do(func() { hostRead <- struct{}{} })
		<-release
		return map[string]interface{}{"hosts": []interface{}{
			map[string]interface{}{"address": args[0].(map[string]interface{})["workspace"].(string) + "-host"},
		}}, nil
	})
	f.set(msfrpc.DbServices, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"services": []interface{}{
			map[string]interface{}{"host": args[0].(map[string]interface{})["workspace"].(string) + "-host", "port": 80},
		}}, nil
	})

	refreshDone := make(chan error, 1)
	go func() { refreshDone <- e.refreshDB(context.Background()) }()
	<-hostRead

	switchDone := make(chan struct{})
	go func() {
		_, _ = e.Exec(context.Background(), "", protocol.MethodWorkspaceSet, json.RawMessage(`{"name":"beta"}`))
		close(switchDone)
	}()

	select {
	case <-setWorkspaceEntered:
		t.Fatal("workspace.set ran during an in-flight refresh")
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	if err := <-refreshDone; err != nil {
		t.Fatal(err)
	}
	select {
	case <-switchDone:
	case <-time.After(5 * time.Second):
		t.Fatal("workspace.set never finished")
	}
	st := e.State()
	if st.Connection.Workspace != "beta" {
		t.Fatalf("workspace %q", st.Connection.Workspace)
	}
	if len(st.Hosts) != 1 || st.Hosts[0].Address != "beta-host" {
		t.Fatalf("hosts after switch: %+v", st.Hosts)
	}
}

func TestWorkspaceAddAndDelete(t *testing.T) {
	fake := stdFake()
	var added, removed []string
	fake.set(msfrpc.DbAddWorkspace, func(args ...interface{}) (interface{}, error) {
		added = append(added, args[0].(string))
		return map[string]interface{}{"result": "success"}, nil
	})
	fake.set(msfrpc.DbDelWorkspace, func(args ...interface{}) (interface{}, error) {
		removed = append(removed, args[0].(string))
		return map[string]interface{}{"result": "success"}, nil
	})
	e := connectedEngine(t, fake)

	if _, eb := e.Exec(context.Background(), "alice", protocol.MethodWorkspaceAdd, json.RawMessage(`{"name":"corp"}`)); eb != nil {
		t.Fatalf("workspace.add: %+v", eb)
	}
	if len(added) != 1 || added[0] != "corp" {
		t.Fatalf("added %v", added)
	}
	if _, eb := e.Exec(context.Background(), "alice", protocol.MethodWorkspaceAdd, json.RawMessage(`{"name":"bad\nname"}`)); eb == nil {
		t.Fatal("control char workspace name accepted")
	}
	if _, eb := e.Exec(context.Background(), "alice", protocol.MethodWorkspaceDelete, json.RawMessage(`{"name":"default"}`)); eb == nil {
		t.Fatal("default workspace delete must be rejected")
	}
	if _, eb := e.Exec(context.Background(), "alice", protocol.MethodWorkspaceDelete, json.RawMessage(`{"name":"corp"}`)); eb != nil {
		t.Fatalf("workspace.delete: %+v", eb)
	}
	if len(removed) != 1 || removed[0] != "corp" {
		t.Fatalf("removed %v", removed)
	}
}

func TestModuleCheckCommandAndParser(t *testing.T) {
	cases := []struct {
		out    string
		status string
	}{
		{"[+] 10.0.0.5:445 - The target is vulnerable.\n", "vulnerable"},
		{"[*] 10.0.0.5:80 - The target appears to be vulnerable.\n", "appears"},
		{"[*] 10.0.0.5:22 - The target is not exploitable.\n", "safe"},
		{"[-] This module does not support check.\n", "unsupported"},
		{"[*] 10.0.0.5:80 - The service is running, but could not be validated.\n", "detected"},
	}
	for _, tc := range cases {
		got, msg := parseCheckOutput(tc.out)
		if got != tc.status || msg == "" {
			t.Errorf("parseCheckOutput(%q) = (%q, %q), want %q", tc.out, got, msg, tc.status)
		}
	}

	fake := stdFake()
	var (
		cMu     sync.Mutex
		nextID  int
		utilIDs = map[string]bool{}
		checked bool
		writes  = &consoleWrites{}
	)
	fake.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		cMu.Lock()
		defer cMu.Unlock()
		nextID++
		id := fmt.Sprintf("%d", nextID)
		if nextID > 2 {
			utilIDs[id] = true
		}
		return map[string]interface{}{"id": id}, nil
	})
	fake.set(msfrpc.ConsoleWrite, func(args ...interface{}) (interface{}, error) {
		line := args[1].(string)
		writes.add(line)
		if strings.TrimSpace(line) == "check" {
			cMu.Lock()
			checked = true
			cMu.Unlock()
		}
		return map[string]interface{}{"wrote": true}, nil
	})
	fake.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		cMu.Lock()
		defer cMu.Unlock()
		if len(args) > 0 && utilIDs[args[0].(string)] && checked {
			checked = false
			return map[string]interface{}{
				"data":   "[+] 10.0.0.5:445 - The target is vulnerable.\n",
				"prompt": "msf > ",
				"busy":   false,
			}, nil
		}
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})
	e := toolsEngine(t, fake)
	raw, eb := e.Exec(context.Background(), "alice", protocol.MethodModuleCheck, json.RawMessage(
		`{"type":"exploit","name":"windows/smb/ms17_010_eternalblue","options":{"RHOSTS":"10.0.0.5","RPORT":445}}`))
	if eb != nil {
		t.Fatalf("module.check: %+v", eb)
	}
	var payload protocol.ModuleCheckPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Status != "vulnerable" {
		t.Fatalf("status %q, want vulnerable (payload %+v)", payload.Status, payload)
	}
	if !strings.Contains(writes.joined(), "use exploit/windows/smb/ms17_010_eternalblue") ||
		!strings.Contains(writes.joined(), "check\n") {
		t.Fatalf("console writes %v", writes.all())
	}
	if _, eb := e.Exec(context.Background(), "", protocol.MethodModuleCheck, json.RawMessage(
		`{"type":"post","name":"multi/gather/env"}`)); eb == nil {
		t.Fatal("post module check must be rejected")
	}
}

func TestModuleMetadataCacheAvoidsDuplicateRPCsAndClearsOnDisconnect(t *testing.T) {
	fake := stdFake()
	var infoCalls, optCalls, payCalls int32
	fake.set(msfrpc.ModuleInfo, func(args ...interface{}) (interface{}, error) {
		atomic.AddInt32(&infoCalls, 1)
		return map[string]interface{}{"name": "Test", "rank": "excellent"}, nil
	})
	fake.set(msfrpc.ModuleOptions, func(args ...interface{}) (interface{}, error) {
		atomic.AddInt32(&optCalls, 1)
		return map[string]interface{}{
			"RHOSTS": map[string]interface{}{"type": "addressrange", "required": true, "desc": "targets"},
		}, nil
	})
	fake.set(msfrpc.ModuleCompatiblePayloads, func(args ...interface{}) (interface{}, error) {
		atomic.AddInt32(&payCalls, 1)
		return map[string]interface{}{"payloads": []interface{}{"generic/shell_reverse_tcp"}}, nil
	})
	e := connectedEngine(t, fake)
	params := json.RawMessage(`{"type":"exploit","name":"windows/smb/ms17_010_eternalblue"}`)
	for i := 0; i < 3; i++ {
		if _, eb := e.Exec(context.Background(), "", protocol.MethodModuleInfo, params); eb != nil {
			t.Fatalf("info %d: %+v", i, eb)
		}
		if _, eb := e.Exec(context.Background(), "", protocol.MethodModuleOptions, params); eb != nil {
			t.Fatalf("options %d: %+v", i, eb)
		}
		if _, eb := e.Exec(context.Background(), "", protocol.MethodPayloads, params); eb != nil {
			t.Fatalf("payloads %d: %+v", i, eb)
		}
	}
	if atomic.LoadInt32(&infoCalls) != 1 || atomic.LoadInt32(&optCalls) != 1 || atomic.LoadInt32(&payCalls) != 1 {
		t.Fatalf("expected 1 RPC each, got info=%d opt=%d pay=%d", infoCalls, optCalls, payCalls)
	}
	e.Disconnect()
	e.mu.Lock()
	cleared := len(e.modInfoCache) == 0 && len(e.modOptionsCache) == 0 && len(e.modPayloadsCache) == 0 && len(e.modMetaInflight) == 0
	e.mu.Unlock()
	if !cleared {
		t.Fatal("module metadata caches were not cleared on disconnect")
	}
}

func TestModuleMetadataInflightClearedOnReconnect(t *testing.T) {
	fake := stdFake()
	started := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	var calls int32
	fake.set(msfrpc.ModuleInfo, func(args ...interface{}) (interface{}, error) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			started <- struct{}{}
			<-releaseFirst
			return nil, context.Canceled
		}
		return map[string]interface{}{"name": "Fresh", "rank": "excellent"}, nil
	})
	fake.set(msfrpc.ModuleOptions, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{}, nil
	})

	e := connectedEngine(t, fake)
	params := json.RawMessage(`{"type":"exploit","name":"unix/ftp/vsftpd_234_backdoor"}`)

	firstDone := make(chan *protocol.ErrorBody, 1)
	go func() {
		_, eb := e.Exec(context.Background(), "", protocol.MethodModuleInfo, params)
		firstDone <- eb
	}()
	<-started

	// Disconnect and immediately reconnect while the first RPC is still blocked.
	// Without clearing modMetaInflight, the second call joins the canceled first flight.
	e.Disconnect()
	if err := e.Connect(context.Background(), protocol.ConnectParams{Host: "127.0.0.1"}); err != nil {
		t.Fatalf("reconnect: %+v", err)
	}
	raw, eb := e.Exec(context.Background(), "", protocol.MethodModuleInfo, params)
	close(releaseFirst)
	<-firstDone
	if eb != nil {
		t.Fatalf("reconnected module.info joined stale flight: %+v", eb)
	}
	var info protocol.ModuleInfoPayload
	if err := json.Unmarshal(raw, &info); err != nil || info.Name != "Fresh" {
		t.Fatalf("unexpected info after reconnect: %s (%v)", raw, err)
	}
}
