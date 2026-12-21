package msfrpc

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vmihailenco/msgpack/v5"
)

type stubRPC struct {
	mu      sync.Mutex
	handler func(ctx context.Context, method Method, args ...any) (any, error)
	calls   []Method
}

func (s *stubRPC) Call(ctx context.Context, method Method, args ...any) (any, error) {
	s.mu.Lock()
	s.calls = append(s.calls, method)
	h := s.handler
	s.mu.Unlock()
	if h == nil {
		return map[string]any{}, nil
	}
	return h(ctx, method, args...)
}

func newHTTPTestClient(t *testing.T, handler func(req []any, w http.ResponseWriter)) *Client {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req []any
		if err := msgpack.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad msgpack", http.StatusBadRequest)
			return
		}
		handler(req, w)
	}))
	t.Cleanup(ts.Close)
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(context.Background(), "secret",
		WithHost(u.Hostname()), WithPort(port), WithSSL(false), WithUsername("msf"),
		WithConsolePollInterval(2*time.Millisecond), WithSessionPollInterval(2*time.Millisecond))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func writeMsgpack(w http.ResponseWriter, status int, v any) {
	b, _ := msgpack.Marshal(v)
	w.Header().Set("Content-Type", "binary/message-pack")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func TestClientTransportAuthErrorsAndLimits(t *testing.T) {
	var mode atomic.Int32
	c := newHTTPTestClient(t, func(req []any, w http.ResponseWriter) {
		method := req[0].(string)
		switch method {
		case "auth.login":
			if req[1].(string) != "msf" || req[2].(string) != "secret" {
				writeMsgpack(w, http.StatusUnauthorized, map[string]any{"error": true, "error_class": "Msf::RPC::Exception", "error_message": "Login Failed"})
				return
			}
			writeMsgpack(w, http.StatusOK, map[string]any{"result": "success", "token": "tok-1"})
		case "auth.logout":
			if mode.Load() == 4 {
				writeMsgpack(w, http.StatusUnauthorized, map[string]any{"error": true, "error_message": "Invalid Authentication Token"})
				return
			}
			writeMsgpack(w, http.StatusOK, map[string]any{"result": "success"})
		case "core.version":
			switch mode.Load() {
			case 0:
				// Binary keys/values and integer map keys normalize cleanly.
				var buf bytes.Buffer
				enc := msgpack.NewEncoder(&buf)
				_ = enc.EncodeMapLen(3)
				_ = enc.EncodeBytes([]byte("version"))
				_ = enc.EncodeBytes([]byte("6.5.0"))
				_ = enc.EncodeString("ruby")
				_ = enc.EncodeString("3.2")
				_ = enc.EncodeInt(1)
				_ = enc.EncodeString("extra")
				w.Header().Set("Content-Type", "binary/message-pack")
				_, _ = w.Write(buf.Bytes())
			case 1:
				// Non-200 structured RPC error surfaces as *RPCError wrapping ErrRPC.
				writeMsgpack(w, http.StatusInternalServerError, map[string]any{
					"error": true, "error_class": "RuntimeError", "error_message": "boom",
				})
			case 2:
				// Non-200 plain text error surfaces HTTP status.
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("bad gateway"))
			case 3:
				// Duplicate key after byte/string normalization is rejected.
				var buf bytes.Buffer
				enc := msgpack.NewEncoder(&buf)
				_ = enc.EncodeMapLen(2)
				_ = enc.EncodeString("dup")
				_ = enc.EncodeString("a")
				_ = enc.EncodeBytes([]byte("dup"))
				_ = enc.EncodeString("b")
				w.Header().Set("Content-Type", "binary/message-pack")
				_, _ = w.Write(buf.Bytes())
			case 5:
				// Oversized map length prefix is rejected without allocating huge map.
				var buf bytes.Buffer
				enc := msgpack.NewEncoder(&buf)
				_ = enc.EncodeMapLen(maxDecodedMapSize + 1)
				w.Header().Set("Content-Type", "binary/message-pack")
				_, _ = w.Write(buf.Bytes())
			}
		}
	})

	info, err := Version(context.Background(), c)
	if err != nil || info.Version != "6.5.0" || info.RubyVersion != "3.2" {
		t.Fatalf("Version = %+v, err = %v", info, err)
	}

	mode.Store(1)
	if _, err := Version(context.Background(), c); !errors.Is(err, ErrRPC) || !strings.Contains(err.Error(), "RuntimeError: boom") {
		t.Fatalf("expected structured ErrRPC, got %v", err)
	}

	mode.Store(2)
	if _, err := Version(context.Background(), c); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected HTTP 502 error, got %v", err)
	}

	mode.Store(3)
	if _, err := Version(context.Background(), c); err == nil || !strings.Contains(err.Error(), "duplicate map key") {
		t.Fatalf("expected duplicate key error, got %v", err)
	}

	mode.Store(5)
	if _, err := Version(context.Background(), c); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("expected map limit error, got %v", err)
	}

	// Logout tolerates invalid-token error and clears credentials.
	mode.Store(4)
	if err := c.Logout(context.Background()); err != nil {
		t.Fatalf("Logout with invalid token failed: %v", err)
	}
	if c.Token() != "" || c.hasPassword() {
		t.Fatal("Logout did not clear token and password")
	}
	if _, err := Version(context.Background(), c); !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("expected ErrNotAuthenticated after logout, got %v", err)
	}

	// IPv6 brackets are stripped before net.JoinHostPort.
	v6 := NewClientWithToken("t", WithHost("[::1]"), WithPort(55553), WithSSL(true))
	if got := v6.url(); got != "https://[::1]:55553/api/" {
		t.Fatalf("ipv6 url = %q", got)
	}

	// NewClient honors canceled caller context.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewClient(canceled, "secret", WithHost("127.0.0.1"), WithPort(1), WithSSL(false)); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestSingleFlightReauthAndLogoutRace(t *testing.T) {
	var logins atomic.Int32
	var tokSeq atomic.Int32
	tokSeq.Store(1)
	var activeTok atomic.Value
	activeTok.Store("tok-1")
	var blockLogin chan struct{}
	var loginEntered chan struct{}
	var mu sync.Mutex

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req []any
		_ = msgpack.NewDecoder(r.Body).Decode(&req)
		switch req[0].(string) {
		case "auth.login":
			n := logins.Add(1)
			mu.Lock()
			ch, entered := blockLogin, loginEntered
			mu.Unlock()
			if entered != nil {
				select {
				case entered <- struct{}{}:
				default:
				}
			}
			if ch != nil {
				<-ch
			}
			tok := "tok-" + strconv.Itoa(int(tokSeq.Add(1)))
			if n >= 1 {
				activeTok.Store(tok)
			}
			writeMsgpack(w, http.StatusOK, map[string]any{"result": "success", "token": tok})
		case "auth.logout":
			writeMsgpack(w, http.StatusOK, map[string]any{"result": "success"})
		case "core.version":
			if req[1].(string) != activeTok.Load().(string) {
				writeMsgpack(w, http.StatusUnauthorized, map[string]any{"error": true, "error_message": "Invalid Authentication Token"})
				return
			}
			writeMsgpack(w, http.StatusOK, map[string]any{"version": "ok"})
		}
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	c, err := NewClient(context.Background(), "pw", WithHost(u.Hostname()), WithPort(port), WithSSL(false))
	if err != nil {
		t.Fatal(err)
	}
	// Expire current token; 8 concurrent callers must trigger exactly 1 re-login.
	logins.Store(0)
	activeTok.Store("expired")
	mu.Lock()
	blockLogin = make(chan struct{})
	loginEntered = make(chan struct{}, 1)
	mu.Unlock()

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := Version(context.Background(), c)
			errs <- err
		}()
	}
	<-loginEntered
	close(blockLogin)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent call failed: %v", err)
		}
	}
	if got := logins.Load(); got != 1 {
		t.Fatalf("single-flight reauth performed %d logins, want 1", got)
	}

	// Logout during an in-flight re-login must not restore the token.
	activeTok.Store("expired-again")
	mu.Lock()
	blockLogin = make(chan struct{})
	loginEntered = make(chan struct{}, 1)
	mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := Version(context.Background(), c)
		done <- err
	}()
	<-loginEntered
	if err := c.Logout(context.Background()); err != nil {
		t.Fatalf("Logout during reauth: %v", err)
	}
	close(blockLogin)
	if err := <-done; err != nil {
		t.Fatalf("in-flight retry failed: %v", err)
	}
	if c.Token() != "" {
		t.Fatalf("Logout was overwritten by in-flight reauth: token=%q", c.Token())
	}
}

func TestDBJobsConsolesSessionsAndModules(t *testing.T) {
	var loadedDB bool
	rpc := &stubRPC{handler: func(ctx context.Context, method Method, args ...any) (any, error) {
		switch method {
		case JobList:
			return map[string]any{"1": "Exploit: multi/handler"}, nil
		case JobStop:
			return nil, &RPCError{Message: "Invalid Job"}
		case DbCurrentWorkspace:
			if !loadedDB {
				return nil, &RPCError{Message: "Database Not Loaded"}
			}
			return map[string]any{"workspace": "lab"}, nil
		case DbHosts:
			if !loadedDB {
				return nil, &RPCError{Message: "Database Not Loaded"}
			}
			return map[string]any{"hosts": []any{map[string]any{"address": "10.0.0.1", "os_name": "Linux"}}}, nil
		case DbServices:
			return map[string]any{"services": []any{map[string]any{"host": "10.0.0.1", "port": int64(22), "proto": "tcp", "name": "ssh"}}}, nil
		case DbCreds:
			return map[string]any{"creds": []any{map[string]any{"host": "10.0.0.1", "port": uint16(22), "sname": "ssh", "user": "root", "pass": "pw", "type": "password"}}}, nil
		case DbLoots:
			return map[string]any{"loots": []any{map[string]any{"host": "10.0.0.1", "ltype": "file", "name": "id", "data": "abc"}}}, nil
		case DbWorkspaces:
			return map[string]any{"workspaces": []any{map[string]any{"name": "default"}, map[string]any{"name": "lab"}}}, nil
		case DbAddWorkspace, DbDelWorkspace, DbSetWorkspace:
			if args[0] == "bad" {
				return map[string]any{"result": "failed"}, nil
			}
			return map[string]any{"result": "success"}, nil
		case ConsoleCreate:
			return map[string]any{"id": 7, "prompt": "msf > ", "busy": false}, nil
		case ConsoleDestroy, ConsoleWrite, ConsoleRead, ConsoleTabs:
			if args[0] == "missing" {
				return map[string]any{"result": "failure"}, nil
			}
			if method == ConsoleRead {
				return map[string]any{"data": "ok\n", "prompt": "msf > ", "busy": false}, nil
			}
			if method == ConsoleTabs {
				return map[string]any{"tabs": []any{"use ", "show "}}, nil
			}
			return map[string]any{"result": "success"}, nil
		case SessionList:
			return map[string]any{"4": map[string]any{"type": "meterpreter", "session_port": 445, "target_host": "10.0.0.2"}}, nil
		case SessionStop:
			return nil, &RPCError{Message: "Unknown Session ID"}
		case SessionCompatibleModules:
			if _, ok := args[0].(int); !ok {
				return nil, errors.New("expected int sid")
			}
			return map[string]any{"modules": []any{"post/linux/gather/checkvm"}}, nil
		case SessionMeterpreterRunSingle:
			return map[string]any{"result": "success"}, nil
		case SessionMeterpreterWrite, SessionShellWrite:
			return map[string]any{"result": "success"}, nil
		case SessionMeterpreterRead:
			return map[string]any{"data": "hello END\n"}, nil
		case SessionShellRead:
			return map[string]any{"data": "sh-out"}, nil
		case SessionMeterpreterDirectorySeparator:
			return map[string]any{"separator": "/"}, nil
		case ModuleExploits:
			return map[string]any{"modules": []any{"windows/smb/ms17_010_eternalblue"}}, nil
		case ModuleInfo:
			modType := args[0].(string)
			info := map[string]any{
				"name":       "Test Mod",
				"rank":       "excellent",
				"authors":    []any{"alice"},
				"targets":    map[string]any{"1": "Second", "0": "First"},
				"references": []any{[]any{"CVE", "2020-0001"}},
			}
			if modType != "evasion" {
				info["options"] = map[string]any{
					"RHOSTS": map[string]any{"type": "address", "required": true, "default": "10.0.0.1"},
					"MODE":   map[string]any{"type": "enum", "enums": []any{"fast", "slow"}, "default": "fast"},
					"LIST":   map[string]any{"type": "raw", "default": []any{"drop-me"}},
				}
			}
			return info, nil
		case ModuleOptions:
			return map[string]any{
				"EVASION_OPT": map[string]any{"type": "bool", "evasion": true, "default": true},
			}, nil
		case ModuleCompatiblePayloads:
			return map[string]any{"payloads": []any{"linux/x64/shell_reverse_tcp"}}, nil
		case ModuleExecute:
			opts := args[2].(map[string]any)
			if _, hasSlice := opts["LIST"]; hasSlice {
				return nil, errors.New("non-scalar LIST leaked into module.execute")
			}
			return map[string]any{"job_id": int64(3), "uuid": "u-1"}, nil
		}
		return map[string]any{}, nil
	}}

	jobs, err := ListJobs(context.Background(), rpc)
	if err != nil || jobs["1"] != "Exploit: multi/handler" {
		t.Fatalf("ListJobs = %+v, err = %v", jobs, err)
	}
	if err := StopJob(context.Background(), rpc, "9"); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("StopJob err = %v, want ErrJobNotFound", err)
	}

	db := NewDB(rpc)
	if ws, err := db.CurrentWorkspace(context.Background()); err != nil || ws != "" {
		t.Fatalf("unloaded ws = %q, %v", ws, err)
	}
	if hosts, err := db.Hosts(context.Background(), nil); err != nil || hosts != nil {
		t.Fatalf("unloaded hosts = %+v, %v", hosts, err)
	}
	loadedDB = true
	if hosts, err := db.Hosts(context.Background(), nil); err != nil || len(hosts) != 1 || hosts[0].Address != "10.0.0.1" {
		t.Fatalf("Hosts = %+v, %v", hosts, err)
	}
	if svcs, err := db.Services(context.Background(), nil); err != nil || svcs[0].Port != 22 {
		t.Fatalf("Services = %+v, %v", svcs, err)
	}
	if creds, err := db.Creds(context.Background(), nil); err != nil || creds[0].Service != "ssh" || creds[0].User != "root" {
		t.Fatalf("Creds = %+v, %v", creds, err)
	}
	if loots, err := db.Loots(context.Background(), nil); err != nil || loots[0].Type != "file" || loots[0].Data != "abc" {
		t.Fatalf("Loots = %+v, %v", loots, err)
	}
	if ws, err := db.Workspaces(context.Background()); err != nil || !slices.Equal(ws, []string{"default", "lab"}) {
		t.Fatalf("Workspaces = %+v, %v", ws, err)
	}
	if err := db.AddWorkspace(context.Background(), "bad"); err == nil {
		t.Fatal("expected failure status error")
	}

	con, err := CreateConsole(context.Background(), rpc)
	if err != nil || con.ID != "7" {
		t.Fatalf("CreateConsole = %+v, %v", con, err)
	}
	if err := DestroyConsole(context.Background(), rpc, "missing"); !errors.Is(err, ErrConsoleNotFound) {
		t.Fatalf("DestroyConsole err = %v", err)
	}
	cc := NewConsole(rpc, "7")
	if res, err := cc.Read(context.Background()); err != nil || res.Data != "ok\n" {
		t.Fatalf("Console.Read = %+v, %v", res, err)
	}
	if tabs, err := cc.Tabs(context.Background(), "u"); err != nil || len(tabs) != 2 {
		t.Fatalf("Console.Tabs = %+v, %v", tabs, err)
	}
	if err := NewConsole(rpc, "missing").Write(context.Background(), "id"); !errors.Is(err, ErrConsoleNotFound) {
		t.Fatalf("Console.Write err = %v", err)
	}

	sessions, err := ListSessions(context.Background(), rpc)
	if err != nil || sessions["4"].SessionPort != 445 {
		t.Fatalf("ListSessions = %+v, %v", sessions, err)
	}
	if err := StopSession(context.Background(), rpc, "4"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("StopSession err = %v", err)
	}
	if mods, err := CompatibleModules(context.Background(), rpc, "4"); err != nil || len(mods) != 1 {
		t.Fatalf("CompatibleModules = %+v, %v", mods, err)
	}
	ms := NewMeterpreter(rpc, "4")
	ms.pollInterval = time.Millisecond
	if out, err := ms.RunSingle(context.Background(), "sysinfo"); err != nil || !strings.Contains(out, "hello") {
		t.Fatalf("RunSingle = %q, %v", out, err)
	}
	if sep, err := ms.DirectorySeparator(context.Background()); err != nil || sep != "/" {
		t.Fatalf("DirectorySeparator = %q, %v", sep, err)
	}
	if out, err := ms.RunWithOutput(context.Background(), "cmd", []string{"END"}, time.Second); err != nil || !strings.Contains(out, "END") {
		t.Fatalf("RunWithOutput = %q, %v", out, err)
	}
	if _, err := ms.RunWithOutput(context.Background(), "cmd", []string{"NEVER"}, 15*time.Millisecond); !errors.Is(err, ErrCommandTimeout) {
		t.Fatalf("expected ErrCommandTimeout, got %v", err)
	}
	if out, err := NewShell(rpc, "1").Read(context.Background()); err != nil || out != "sh-out" {
		t.Fatalf("Shell.Read = %q, %v", out, err)
	}

	list, err := ListModules(context.Background(), rpc, ExploitModuleType)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListModules = %+v, %v", list, err)
	}
	mod, err := LoadModule(context.Background(), rpc, ExploitModuleType, "x")
	if err != nil {
		t.Fatalf("LoadModule: %v", err)
	}
	if !slices.Equal(mod.Info.Targets, []string{"First", "Second"}) {
		t.Fatalf("targets not sorted by index: %+v", mod.Info.Targets)
	}
	if err := mod.SetOption("MODE", "invalid"); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption for bad enum, got %v", err)
	}
	if err := mod.SetOption("TARGET", 0); err != nil {
		t.Fatalf("TARGET should be allowed: %v", err)
	}
	if res, err := mod.Execute(context.Background()); err != nil || res.JobID != 3 || res.UUID != "u-1" {
		t.Fatalf("Execute = %+v, %v", res, err)
	}
	evMod, err := LoadModule(context.Background(), rpc, EvasionModuleType, "windows/x")
	if err != nil {
		t.Fatalf("LoadModule evasion: %v", err)
	}
	if oi, err := evMod.OptionInfo("EVASION_OPT"); err != nil || !oi.Evasion {
		t.Fatalf("evasion option missing flag: %+v, %v", oi, err)
	}
}

func TestEventMonitorLifecycle(t *testing.T) {
	var step atomic.Int32
	rpc := &stubRPC{handler: func(ctx context.Context, method Method, args ...any) (any, error) {
		switch method {
		case SessionList:
			if step.Load() == 0 {
				return map[string]any{"1": map[string]any{"type": "meterpreter"}}, nil
			}
			return map[string]any{}, nil
		case JobList:
			if step.Load() == 0 {
				return map[string]any{"5": "handler"}, nil
			}
			return map[string]any{}, nil
		case SessionMeterpreterRead:
			return map[string]any{"data": "m-data"}, nil
		}
		return map[string]any{}, nil
	}}

	ctx, cancel := context.WithCancel(context.Background())
	mon := NewEventMonitor(ctx, rpc,
		WithEventSessionInterval(5*time.Millisecond),
		WithEventJobInterval(5*time.Millisecond),
		WithEventOutputInterval(5*time.Millisecond),
	)
	mon.WatchSession("1")

	var sawOpen, sawJob, sawOut, sawClose, sawJobStop bool
	deadline := time.After(2 * time.Second)
	for !(sawOpen && sawJob && sawOut && sawClose && sawJobStop) {
		select {
		case ev := <-mon.C():
			switch ev.Type {
			case EventSessionOpened:
				sawOpen = ev.SessionID == "1"
			case EventJobStarted:
				sawJob = ev.Job != nil && ev.Job.ID == "5"
			case EventSessionOutput:
				sawOut = ev.SessionID == "1" && ev.Data == "m-data"
			case EventSessionClosed:
				sawClose = ev.SessionID == "1"
			case EventJobStopped:
				sawJobStop = ev.Job != nil && ev.Job.ID == "5"
			}
			if sawOpen && sawJob && sawOut {
				step.Store(1)
			}
		case <-deadline:
			cancel()
			t.Fatalf("timed out: open=%v job=%v out=%v close=%v jobStop=%v", sawOpen, sawJob, sawOut, sawClose, sawJobStop)
		}
	}
	cancel()
	for range mon.C() {
	}
}

func TestSessionUnknownIDMappedToErrSessionNotFound(t *testing.T) {
	rpc := &stubRPC{handler: func(ctx context.Context, method Method, args ...any) (any, error) {
		return nil, &RPCError{Message: "Unknown Session ID 4"}
	}}
	ctx := context.Background()
	if err := StopSession(ctx, rpc, "4"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("StopSession = %v, want ErrSessionNotFound", err)
	}
	if _, err := CompatibleModules(ctx, rpc, "4"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("CompatibleModules = %v, want ErrSessionNotFound", err)
	}
	ms := NewMeterpreter(rpc, "4")
	if _, err := ms.Read(ctx); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Meterpreter.Read = %v, want ErrSessionNotFound", err)
	}
	if err := ms.Write(ctx, "sysinfo"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Meterpreter.Write = %v, want ErrSessionNotFound", err)
	}
	if _, err := ms.RunSingle(ctx, "sysinfo"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Meterpreter.RunSingle = %v, want ErrSessionNotFound", err)
	}
	if _, err := ms.DirectorySeparator(ctx); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Meterpreter.DirectorySeparator = %v, want ErrSessionNotFound", err)
	}
	sh := NewShell(rpc, "4")
	if _, err := sh.Read(ctx); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Shell.Read = %v, want ErrSessionNotFound", err)
	}
	if err := sh.Write(ctx, "id\n"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Shell.Write = %v, want ErrSessionNotFound", err)
	}
}

func TestConsoleTabsNilAndNullableModuleOptions(t *testing.T) {
	rpc := &stubRPC{handler: func(ctx context.Context, method Method, args ...any) (any, error) {
		switch method {
		case ConsoleTabs:
			return map[string]any{"tabs": nil}, nil
		case ModuleInfo:
			return map[string]any{"name": "x", "rank": "normal"}, nil
		case ModuleOptions:
			return map[string]any{
				"NULLABLE": map[string]any{
					"type": nil, "required": nil, "advanced": nil, "evasion": nil,
					"desc": nil, "default": nil, "enums": nil,
				},
			}, nil
		}
		return map[string]any{}, nil
	}}
	tabs, err := NewConsole(rpc, "1").Tabs(context.Background(), "use ")
	if err != nil || len(tabs) != 0 {
		t.Fatalf("Tabs(nil) = %v, %v", tabs, err)
	}
	mod, err := LoadModule(context.Background(), rpc, ExploitModuleType, "x")
	if err != nil {
		t.Fatalf("LoadModule with nil option fields failed: %v", err)
	}
	if _, err := mod.OptionInfo("NULLABLE"); err != nil {
		t.Fatalf("OptionInfo(NULLABLE): %v", err)
	}
}

func TestExecuteModuleJobIDAndPayloadOptionPrecedenceAndEvasionPayloads(t *testing.T) {
	var gotExecOpts map[string]any
	var gotMethods []Method
	var nextJob any = int64(0)
	rpc := &stubRPC{handler: func(ctx context.Context, method Method, args ...any) (any, error) {
		gotMethods = append(gotMethods, method)
		switch method {
		case ModuleInfo:
			return map[string]any{"name": "x", "rank": "normal"}, nil
		case ModuleOptions:
			if args[0] == string(ExploitModuleType) {
				return map[string]any{
					"RHOSTS":  map[string]any{"type": "address", "required": true},
					"LPORT":   map[string]any{"type": "port", "default": 4444},
					"UNSET":   map[string]any{"type": "string", "default": "should-not-be-sent"},
					"PAYLOAD": map[string]any{"type": "string"},
				}, nil
			}
			return map[string]any{
				"LHOST": map[string]any{"type": "address", "required": true},
				"LPORT": map[string]any{"type": "port", "default": 4444},
			}, nil
		case ModuleExecute:
			gotExecOpts = args[2].(map[string]any)
			return map[string]any{"job_id": nextJob, "uuid": "u"}, nil
		case ModuleCompatibleEvasionPayloads:
			return map[string]any{"payloads": []any{"windows/x64/meterpreter/reverse_tcp"}}, nil
		case ModuleCompatiblePayloads:
			return map[string]any{"payloads": []any{"linux/x64/shell/reverse_tcp"}}, nil
		}
		return map[string]any{}, nil
	}}
	ctx := context.Background()

	exp, err := LoadModule(ctx, rpc, ExploitModuleType, "test/exp")
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.SetOption("RHOSTS", "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	pay, err := LoadModule(ctx, rpc, PayloadModuleType, "linux/x64/meterpreter/reverse_tcp")
	if err != nil {
		t.Fatal(err)
	}
	if err := pay.SetOption("LHOST", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := pay.SetOption("LPORT", 5555); err != nil {
		t.Fatal(err)
	}
	res, err := exp.ExecuteWithPayload(ctx, pay)
	if err != nil || !res.HasJobID || res.JobID != 0 {
		t.Fatalf("ExecuteWithPayload(job 0) = %+v, %v", res, err)
	}
	if gotExecOpts["LPORT"] != 5555 {
		t.Fatalf("payload LPORT clobbered by exploit default: %+v", gotExecOpts)
	}
	if _, sent := gotExecOpts["UNSET"]; sent {
		t.Fatalf("untouched default option was sent to module.execute: %+v", gotExecOpts)
	}

	nextJob = nil
	resNil, err := exp.Execute(ctx)
	if err != nil || resNil.HasJobID || resNil.JobID != -1 {
		t.Fatalf("Execute(job nil) = %+v, %v", resNil, err)
	}

	evPayloads, err := CompatiblePayloadsFor(ctx, rpc, EvasionModuleType, "windows/defender")
	if err != nil || len(evPayloads) != 1 || evPayloads[0] != "windows/x64/meterpreter/reverse_tcp" {
		t.Fatalf("CompatiblePayloadsFor(evasion) = %v, %v", evPayloads, err)
	}
	if !slices.Contains(gotMethods, ModuleCompatibleEvasionPayloads) {
		t.Fatalf("expected %s RPC call, got %v", ModuleCompatibleEvasionPayloads, gotMethods)
	}
}

func TestOptIntBoundsAndFloat32(t *testing.T) {
	if v, err := optInt(map[string]any{"n": float32(42)}, "n"); err != nil || v != 42 {
		t.Fatalf("optInt(float32(42)) = %d, %v", v, err)
	}
	if v, err := optInt(map[string]any{"n": float64(uint64(1) << (strconv.IntSize - 1))}, "n"); err == nil {
		t.Fatalf("optInt accepted out-of-range 1<<(IntSize-1) float as %d", v)
	}
	if _, err := optInt(map[string]any{"n": math.NaN()}, "n"); err == nil {
		t.Fatal("optInt accepted NaN")
	}
	if _, err := optInt(map[string]any{"n": math.Inf(1)}, "n"); err == nil {
		t.Fatal("optInt accepted +Inf")
	}
	if v, err := optInt(map[string]any{"n": float64(1 << 52)}, "n"); err != nil || v != 1<<52 {
		t.Fatalf("optInt(1<<52) = %d, %v", v, err)
	}
}

func TestEventMonitorWaitSessionIdleDrainsInFlightRead(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var entered atomic.Bool
	rpc := &stubRPC{handler: func(ctx context.Context, method Method, args ...any) (any, error) {
		switch method {
		case SessionList:
			return map[string]any{"1": map[string]any{"type": "meterpreter"}}, nil
		case JobList:
			return map[string]any{}, nil
		case SessionMeterpreterRead:
			if entered.CompareAndSwap(false, true) {
				close(started)
				<-release
			}
			return map[string]any{"data": "late-output"}, nil
		}
		return map[string]any{}, nil
	}}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mon := NewEventMonitor(ctx, rpc,
		WithEventSessionInterval(5*time.Millisecond),
		WithEventJobInterval(time.Hour),
		WithEventOutputInterval(5*time.Millisecond),
	)
	mon.WatchSession("1")

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("meterpreter read never started")
	}

	mon.UnwatchSession("1")
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- mon.WaitSessionIdle(ctx, "1")
	}()

	select {
	case err := <-waitDone:
		t.Fatalf("WaitSessionIdle returned before in-flight read finished: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	close(release)
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("WaitSessionIdle error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitSessionIdle did not unblock after in-flight read returned")
	}
}

func TestClientRefusesRedirects(t *testing.T) {
	var trapHits atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trapHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer trap.Close()

	var status atomic.Int32
	status.Store(http.StatusTemporaryRedirect)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL+"/steal", int(status.Load()))
	}))
	defer redir.Close()

	u, err := url.Parse(redir.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	for _, code := range []int32{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		status.Store(code)
		if _, err := NewClient(context.Background(), "secret", WithHost(u.Hostname()), WithPort(port), WithSSL(false)); err == nil || !strings.Contains(err.Error(), "redirects are not allowed") {
			t.Fatalf("login redirect (%d) err = %v", code, err)
		}
		custom := &http.Client{}
		c := NewClientWithToken("tok", WithHost(u.Hostname()), WithPort(port), WithSSL(false), WithHTTPClient(custom))
		if _, err := Version(context.Background(), c); err == nil || !strings.Contains(err.Error(), "redirects are not allowed") {
			t.Fatalf("call redirect (%d) err = %v", code, err)
		}
		if custom.CheckRedirect != nil {
			t.Fatal("custom http.Client CheckRedirect was mutated")
		}
	}
	if hits := trapHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d requests, want 0", hits)
	}
}

func TestLoginRejectedResultWrapsErrNotAuthenticated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "binary/message-pack")
		raw, _ := msgpack.Marshal(map[string]any{"result": "failure"})
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewClient(context.Background(), "bad", WithHost(u.Hostname()), WithPort(port), WithSSL(false))
	if !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("rejected login err = %v, want ErrNotAuthenticated", err)
	}
}

func TestEventMonitorInitialJobsReconcilesStoppedAndReused(t *testing.T) {
	rpc := &stubRPC{handler: func(ctx context.Context, method Method, args ...any) (any, error) {
		switch method {
		case JobList:
			return map[string]any{"2": "reused-new"}, nil
		case SessionList:
			return map[string]any{}, nil
		}
		return map[string]any{}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mon := NewEventMonitor(ctx, rpc,
		WithEventSessionInterval(time.Hour),
		WithEventJobInterval(5*time.Millisecond),
		WithEventOutputInterval(time.Hour),
		WithEventInitialJobs(map[string]string{"1": "gone-job", "2": "reused-old"}),
	)

	var stopped1, stopped2Old, started2New bool
	deadline := time.After(2 * time.Second)
	for !(stopped1 && stopped2Old && started2New) {
		select {
		case ev := <-mon.C():
			if ev.Job == nil {
				continue
			}
			switch {
			case ev.Type == EventJobStopped && ev.Job.ID == "1" && ev.Job.Name == "gone-job":
				stopped1 = true
			case ev.Type == EventJobStopped && ev.Job.ID == "2" && ev.Job.Name == "reused-old":
				stopped2Old = true
			case ev.Type == EventJobStarted && ev.Job.ID == "2" && ev.Job.Name == "reused-new":
				started2New = true
			}
		case <-deadline:
			t.Fatalf("timed out: stopped1=%v stopped2Old=%v started2New=%v", stopped1, stopped2Old, started2New)
		}
	}
}
