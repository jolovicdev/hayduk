package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/jolovicdev/hayduk/internal/engine"
	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func testServer(t *testing.T) (*Server, *httptest.Server, string) {
	t.Helper()
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "testtoken", Options{Version: "test"})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	return s, ts, wsURL
}

func dialWS(t *testing.T, s *Server, url, token string) *websocket.Conn {
	t.Helper()
	h := map[string][]string{"Origin": {strings.Replace(strings.Replace(url, "ws", "http", 1), "/ws", "", 1)}}
	if token != "" {
		h["Cookie"] = []string{s.cookieName + "=" + token}
	}
	c, _, err := websocket.DefaultDialer.Dial(url, h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func readMsg(t *testing.T, c *websocket.Conn) map[string]any {
	t.Helper()
	var m map[string]any
	if err := c.ReadJSON(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestWSRequiresToken(t *testing.T) {
	_, _, wsURL := testServer(t)
	if _, _, err := websocket.DefaultDialer.Dial(wsURL, nil); err == nil {
		t.Fatal("ws accepted without token")
	}
}

// A wildcard bind must not be advertised as [::] or 0.0.0.0: the printed URL
// is what operators type, and those addresses are not destinations.
func TestListenAdvertisesReachableURL(t *testing.T) {
	for _, bind := range []string{"0.0.0.0:0", ":0", "127.0.0.1:0"} {
		e := engine.New(engine.Config{})
		t.Cleanup(e.Shutdown)
		s := New(e, "testtoken", Options{Version: "test"})
		url, err := s.Listen(bind)
		if err != nil {
			t.Fatalf("bind %q: %v", bind, err)
		}
		if strings.Contains(url, "0.0.0.0") || strings.Contains(url, "[::]") {
			s.Close()
			t.Fatalf("bind %q advertised an unreachable URL: %q", bind, url)
		}
		resp, err := http.Get(url)
		s.Close()
		if err != nil {
			t.Fatalf("bind %q: advertised URL %q did not answer: %v", bind, url, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("bind %q: URL %q answered %d, want the token guard's 403", bind, url, resp.StatusCode)
		}
	}
}

// The socket handshake must be seamless: whatever the snapshot already
// carries (events 1..S here) can never be replayed down the stream, and
// everything after it arrives in order with nothing lost in between.
func TestWSHandshakeStreamStartsAfterSnapshot(t *testing.T) {
	s, _, wsURL := testServer(t)

	const joins = 20
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < joins; i++ {
			s.engine.OperatorJoin(fmt.Sprintf("op%02d", i))
			time.Sleep(time.Millisecond) // overlap the dial and handshake
		}
	}()

	c := dialWS(t, s, wsURL, "testtoken")
	hello := readMsg(t, c)
	if hello["type"] != "hello" {
		t.Fatalf("hello %+v", hello)
	}
	snap := readMsg(t, c)
	if snap["type"] != "snapshot" {
		t.Fatalf("snapshot %+v", snap)
	}
	snapSeq := int64(0)
	for _, ev := range snap["state"].(map[string]any)["events"].([]any) {
		if seq := int64(ev.(map[string]any)["seq"].(float64)); seq > snapSeq {
			snapSeq = seq
		}
	}
	<-done

	// every join logs an event; the ones the snapshot already holds (seq ≤
	// snapSeq) must never come down the wire, the rest must all arrive
	streamed := 0
	for int64(streamed) < int64(joins)-snapSeq {
		c.UnderlyingConn().SetReadDeadline(time.Now().Add(5 * time.Second))
		m := readMsg(t, c)
		if m["type"] != "event" {
			continue // operators updates ride along; only events are ordered
		}
		seq := int64(m["seq"].(float64))
		if seq <= snapSeq {
			t.Fatalf("event %d replayed after a snapshot that already holds it", seq)
		}
		if want := snapSeq + int64(streamed) + 1; seq != want {
			t.Fatalf("event %d out of order or lost (want %d)", seq, want)
		}
		streamed++
	}
}

func TestWSHelloThenSnapshot(t *testing.T) {
	s, _, wsURL := testServer(t)
	c := dialWS(t, s, wsURL, "testtoken")

	hello := readMsg(t, c)
	if hello["type"] != "hello" || hello["version"] != "test" {
		t.Fatalf("hello %+v", hello)
	}
	snap := readMsg(t, c)
	if snap["type"] != "snapshot" {
		t.Fatalf("snapshot %+v", snap)
	}
	state, ok := snap["state"].(map[string]any)
	if !ok {
		t.Fatal("snapshot.state missing")
	}
	conn, ok := state["connection"].(map[string]any)
	if !ok || conn["status"] != "disconnected" {
		t.Fatalf("state.connection %+v", conn)
	}
}

func TestWSCommandResponse(t *testing.T) {
	s, _, wsURL := testServer(t)
	c := dialWS(t, s, wsURL, "testtoken")
	readMsg(t, c) // hello
	readMsg(t, c) // snapshot

	c.WriteJSON(protocol.ClientMessage{Type: protocol.KindCommand, ID: 42, Method: "bogus"})
	for {
		m := readMsg(t, c)
		if m["type"] != "response" {
			continue // ignore other broadcasts
		}
		if m["id"].(float64) != 42 {
			t.Fatalf("response id mismatch: %+v", m)
		}
		errBody := m["error"].(map[string]any)
		if errBody["code"] != protocol.CodeUnknownMethod {
			t.Fatalf("error %+v", errBody)
		}
		return
	}
}

func TestStaticServesUIWithToken(t *testing.T) {
	_, ts, _ := testServer(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}

	resp, err := client.Get(ts.URL + "/?token=testtoken")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d after token redirect", resp.StatusCode)
	}

	// plain path with the jar cookie must also pass
	resp2, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("status %d with cookie", resp2.StatusCode)
	}
}

// Hashed build assets may be cached forever; everything else revalidates.
// Text assets gzip when the browser accepts it.
func TestStaticCacheHeadersAndGzip(t *testing.T) {
	_, ts, _ := testServer(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	if _, err := client.Get(ts.URL + "/?token=testtoken"); err != nil {
		t.Fatal(err)
	}

	get := func(path string, acceptGzip bool) *http.Response {
		t.Helper()
		req, err := http.NewRequest("GET", ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if acceptGzip {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	// index: revalidates, gzips, and announces the vary
	resp := get("/", true)
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("index cache-control %q, want no-cache", cc)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("index content-encoding %q, want gzip", ce)
	}
	if vary := resp.Header.Get("Vary"); !strings.Contains(vary, "Accept-Encoding") {
		t.Fatalf("index vary %q, want Accept-Encoding", vary)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatalf("index body is not gzip: %v", err)
	}
	body, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(string(body)), "<html") {
		t.Fatal("gunzipped index is not html")
	}

	// a client that does not accept gzip gets the plain body
	plain := get("/", false)
	if ce := plain.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("plain request came back %q-encoded", ce)
	}

	// hashed assets are immutable and compressible
	matches, err := fs.Glob(distFileSystem(), "assets/*.js")
	if err != nil || len(matches) == 0 {
		t.Fatalf("no built js in the embedded dist: %v %v", matches, err)
	}
	asset := get("/"+matches[0], true)
	if cc := asset.Header.Get("Cache-Control"); cc != "private, max-age=31536000, immutable" {
		t.Fatalf("asset cache-control %q, want private immutable", cc)
	}
	if ce := asset.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("asset content-encoding %q, want gzip", ce)
	}
}

func TestStaticRejectsWithoutToken(t *testing.T) {
	_, ts, _ := testServer(t)
	resp, err := ts.Client().Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestWSCommandCancelledWhenSocketDies(t *testing.T) {
	inFlight := make(chan struct{}, 1)
	done := make(chan struct{})
	fake := &blockingRPC{onCall: func(ctx context.Context) {
		select {
		case inFlight <- struct{}{}:
		default:
		}
		<-ctx.Done()
		close(done)
	}}
	e := engine.New(engine.Config{RPC: fake})
	t.Cleanup(e.Shutdown)
	s := New(e, "testtoken", Options{Version: "test"})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	c := dialWS(t, s, wsURL, "testtoken")
	readMsg(t, c) // hello
	readMsg(t, c) // snapshot

	if err := c.WriteJSON(protocol.ClientMessage{
		Type: protocol.KindCommand, ID: 1, Method: protocol.MethodConnect,
		Params: json.RawMessage(`{"host":"h","port":55553}`),
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("command never reached the rpc layer")
	}
	c.Close() // socket dies mid-command; the command context must be cancelled
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("command context survived socket closure")
	}
}

// blockingRPC routes every call through onCall and fails the RPC.
type blockingRPC struct {
	onCall func(ctx context.Context)
}

func (b *blockingRPC) Call(ctx context.Context, method msfrpc.Method, args ...interface{}) (interface{}, error) {
	b.onCall(ctx)
	return nil, fmt.Errorf("%w: blocked", msfrpc.ErrRPC)
}

func TestOperatorRenameOverWS(t *testing.T) {
	s, wsURL := testTeamServer(t)
	c := dialWS(t, s, wsURL, "testtoken")
	readMsg(t, c) // hello

	send := func(operator string) {
		if err := c.WriteJSON(protocol.ClientMessage{
			Type: protocol.KindCommand, ID: 9, Method: "db.refresh", Operator: operator,
		}); err != nil {
			t.Fatal(err)
		}
	}
	send("dana")
	waitForOperators := func(want string) {
		deadline := time.After(5 * time.Second)
		for {
			ops := s.engine.State().Operators
			if len(ops) == 1 && ops[0] == want {
				return
			}
			select {
			case <-time.After(10 * time.Millisecond):
			case <-deadline:
				t.Fatalf("operators never became [%s]: %+v", want, ops)
			}
		}
	}
	waitForOperators("dana")

	// renaming through the UI sends the new name on later commands; the
	// server must move presence and attribution instead of pinning the first
	send("mile")
	waitForOperators("mile")

	c.Close()
	deadline := time.After(5 * time.Second)
	for len(s.engine.State().Operators) != 0 {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatalf("renamed operator never left: %+v", s.engine.State().Operators)
		}
	}
}

func TestKeepaliveGoroutineExitsAfterClose(t *testing.T) {
	s, _, wsURL := testServer(t)
	time.Sleep(50 * time.Millisecond) // let the server's own setup settle
	before := runtime.NumGoroutine()
	for i := 0; i < 3; i++ {
		c := dialWS(t, s, wsURL, "testtoken")
		readMsg(t, c) // hello
		readMsg(t, c) // snapshot
		c.Close()
	}
	deadline := time.After(5 * time.Second)
	for {
		if runtime.NumGoroutine() <= before {
			return // every per-connection goroutine, keepalive included, exited
		}
		select {
		case <-deadline:
			t.Fatalf("per-connection goroutines lingered after close: %d -> %d", before, runtime.NumGoroutine())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// bootFake answers the engine's full bootstrap; handlers are swappable at
// runtime and see the call context, so a test can park a call until its
// context dies.
type bootFake struct {
	mu       sync.Mutex
	handlers map[msfrpc.Method]func(ctx context.Context, args ...interface{}) (interface{}, error)
}

func (b *bootFake) Call(ctx context.Context, method msfrpc.Method, args ...interface{}) (interface{}, error) {
	b.mu.Lock()
	h := b.handlers[method]
	b.mu.Unlock()
	if h == nil {
		return nil, fmt.Errorf("bootFake: no handler for %s", method)
	}
	return h(ctx, args...)
}

func (b *bootFake) set(method msfrpc.Method, h func(ctx context.Context, args ...interface{}) (interface{}, error)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[method] = h
}

func newBootFake() *bootFake {
	b := &bootFake{handlers: make(map[msfrpc.Method]func(ctx context.Context, args ...interface{}) (interface{}, error))}
	okList := func(key string) func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return func(ctx context.Context, args ...interface{}) (interface{}, error) {
			return map[string]interface{}{key: []interface{}{}}, nil
		}
	}
	setList := func(method msfrpc.Method, key string) {
		b.set(method, func(ctx context.Context, args ...interface{}) (interface{}, error) {
			return map[string]interface{}{key: []interface{}{}}, nil
		})
	}
	b.set(msfrpc.AuthLogin, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"result": "success", "token": "tok"}, nil
	})
	b.set(msfrpc.CoreVersion, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"version": "6.5.2", "ruby": "3.3", "api": "1.0"}, nil
	})
	b.set(msfrpc.SessionList, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return map[string]interface{}{}, nil
	})
	b.set(msfrpc.JobList, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return map[string]interface{}{}, nil
	})
	b.set(msfrpc.DbCurrentWorkspace, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"workspace": "default"}, nil
	})
	setList(msfrpc.ModuleExploits, "modules")
	setList(msfrpc.ModuleAuxiliary, "modules")
	setList(msfrpc.ModulePost, "modules")
	setList(msfrpc.ModulePayloads, "modules")
	setList(msfrpc.ModuleEncoders, "modules")
	setList(msfrpc.ModuleNops, "modules")
	setList(msfrpc.ModuleEvasion, "modules")
	b.set(msfrpc.DbHosts, okList("hosts"))
	b.set(msfrpc.DbServices, okList("services"))
	b.set(msfrpc.DbCreds, okList("creds"))
	b.set(msfrpc.DbLoots, okList("loots"))
	b.set(msfrpc.DbWorkspaces, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"workspaces": []interface{}{"default"}}, nil
	})
	var consoles int32
	b.set(msfrpc.ConsoleCreate, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		id := atomic.AddInt32(&consoles, 1)
		return map[string]interface{}{"id": fmt.Sprintf("%d", id-1)}, nil
	})
	b.set(msfrpc.ConsoleWrite, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"wrote": true}, nil
	})
	b.set(msfrpc.ConsoleRead, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})
	return b
}

// Eight commands stuck in the engine while the tcp link dies: the reader is
// parked on the command semaphore and the writer is idle, so only the
// keepalive notices - its failure must close the connection and cancel the
// stuck commands' contexts.
func TestKeepaliveFailureCancelsStuckCommands(t *testing.T) {
	fake := newBootFake()
	e := engine.New(engine.Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	if eb := e.Connect(context.Background(), protocol.ConnectParams{}); eb != nil {
		t.Fatalf("connect: %+v", eb)
	}
	s := New(e, "testtoken", Options{Version: "test", Keepalive: 20 * time.Millisecond})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	c := dialWS(t, s, wsURL, "testtoken")
	readMsg(t, c) // hello
	readMsg(t, c) // snapshot

	// every workspace.list parks until its command context dies
	entered := make(chan struct{}, maxConcurrentCommands+1)
	var exited atomic.Int32
	fake.set(msfrpc.DbWorkspaces, func(ctx context.Context, args ...interface{}) (interface{}, error) {
		entered <- struct{}{}
		<-ctx.Done()
		exited.Add(1)
		return nil, fmt.Errorf("%w: blocked", msfrpc.ErrRPC)
	})
	send := func(id int64) {
		if err := c.WriteJSON(protocol.ClientMessage{
			Type: protocol.KindCommand, ID: id, Method: protocol.MethodWorkspaceList,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := int64(1); i <= maxConcurrentCommands; i++ {
		send(i)
	}
	// the ninth command must fail fast with CodeBusy instead of parking the reader
	send(maxConcurrentCommands + 1)
	busyResp := readUntilResponse(t, c, maxConcurrentCommands+1)
	if busyResp["ok"] != false {
		t.Fatalf("9th command unexpectedly succeeded: %+v", busyResp)
	}
	if errObj, _ := busyResp["error"].(map[string]any); errObj["code"] != protocol.CodeBusy {
		t.Fatalf("9th command error = %+v, want %q", busyResp["error"], protocol.CodeBusy)
	}

	// operations.cancel must bypass the full semaphore
	if err := c.WriteJSON(protocol.ClientMessage{
		Type: protocol.KindCommand, ID: maxConcurrentCommands + 2, Method: protocol.MethodOperationsCancel,
		Params: json.RawMessage(`{"id":"missing"}`),
	}); err != nil {
		t.Fatal(err)
	}
	cancelResp := readUntilResponse(t, c, maxConcurrentCommands+2)
	if errObj, _ := cancelResp["error"].(map[string]any); errObj != nil && errObj["code"] == protocol.CodeBusy {
		t.Fatalf("operations.cancel was blocked by sem: %+v", cancelResp)
	}

	deadline := time.After(5 * time.Second)
	for i := 0; i < maxConcurrentCommands; i++ {
		select {
		case <-entered:
		case <-deadline:
			t.Fatalf("only %d of %d commands reached the rpc layer", i, maxConcurrentCommands)
		}
	}

	c.UnderlyingConn().Close() // kill the tcp link; no close handshake

	deadline2 := time.After(5 * time.Second)
	for {
		if int(exited.Load()) == maxConcurrentCommands {
			return // the dead link released every stuck command
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline2:
			t.Fatalf("stuck commands were never cancelled when the link died: %d of %d released",
				exited.Load(), maxConcurrentCommands)
		}
	}
}

func TestOperatorJoinOverWS(t *testing.T) {
	s, wsURL := testTeamServer(t)
	c := dialWS(t, s, wsURL, "testtoken")
	readMsg(t, c) // hello

	if err := c.WriteJSON(protocol.ClientMessage{
		Type: protocol.KindCommand, ID: 9, Method: "db.refresh", Operator: "dana",
	}); err != nil {
		t.Fatal(err)
	}

	deadline := time.After(5 * time.Second)
	for len(s.engine.State().Operators) == 0 {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatal("operator never joined")
		}
	}
	if got := s.engine.State().Operators; len(got) != 1 || got[0] != "dana" {
		t.Fatalf("operators %+v", got)
	}

	c.Close()
	deadline = time.After(5 * time.Second)
	for len(s.engine.State().Operators) != 0 {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatal("operator never left after disconnect")
		}
	}
}

// Cookies are not partitioned by port: two instances on one host need
// distinct cookie names, or the second login invalidates the first.
func TestInstancesDoNotOverwriteAuthCookies(t *testing.T) {
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	one := httptest.NewServer(New(e, "token-one", Options{}).Handler())
	two := httptest.NewServer(New(e, "token-two", Options{}).Handler())
	defer one.Close()
	defer two.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	for _, addr := range []string{one.URL + "/?token=token-one", two.URL + "/?token=token-two"} {
		res, err := client.Get(addr)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("login returned %d", res.StatusCode)
		}
	}
	res, err := client.Get(one.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("second instance invalidated the first: HTTP %d", res.StatusCode)
	}
}

// operator.join registers presence without a preceding campaign command;
// a rename moves the entry instead of adding one.
func TestOperatorJoinCommandRegistersPresence(t *testing.T) {
	s, wsURL := testTeamServer(t)
	c := dialWS(t, s, wsURL, "testtoken")
	readMsg(t, c) // hello

	send := func(id int64, operator string) {
		if err := c.WriteJSON(protocol.ClientMessage{
			Type: protocol.KindCommand, ID: id, Method: protocol.MethodOperatorJoin, Operator: operator,
		}); err != nil {
			t.Fatal(err)
		}
	}
	waitForOperators := func(want string) {
		deadline := time.After(5 * time.Second)
		for {
			ops := s.engine.State().Operators
			if len(ops) == 1 && ops[0] == want {
				return
			}
			select {
			case <-time.After(10 * time.Millisecond):
			case <-deadline:
				t.Fatalf("operators never became [%s]: %+v", want, ops)
			}
		}
	}

	send(1, "alice")
	if m := readUntilResponse(t, c, 1); m["ok"] != true {
		t.Fatalf("operator.join response: %+v", m)
	}
	waitForOperators("alice")

	send(2, "bojan")
	readUntilResponse(t, c, 2)
	waitForOperators("bojan")
}

// readUntilResponse skips engine broadcasts, which can precede the response.
func readUntilResponse(t *testing.T, c *websocket.Conn, wantID int64) map[string]any {
	t.Helper()
	for {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		m := readMsg(t, c)
		c.SetReadDeadline(time.Time{})
		if m["type"] != "response" {
			continue
		}
		id, _ := m["id"].(float64)
		if int64(id) != wantID {
			t.Fatalf("response id %v, want %d", m["id"], wantID)
		}
		return m
	}
}
