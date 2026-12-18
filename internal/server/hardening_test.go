package server

import (
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/jolovicdev/hayduk/internal/engine"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func TestSecurityHeaders(t *testing.T) {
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
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for header, want := range map[string]string{
		"Content-Security-Policy": "frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
	} {
		if got := resp.Header.Get(header); !strings.Contains(got, want) {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
}

func TestOperatorTokenBindsIdentity(t *testing.T) {
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "sharedtoken", Options{
		Version: "test", Team: true,
		Operators: map[string]string{"alice-secret-token": "alice"},
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	c := dialWS(t, s, wsURL, "alice-secret-token")

	hello := readMsg(t, c)
	if hello["type"] != "hello" || hello["identity"] != "alice" {
		t.Fatalf("hello %+v", hello)
	}
	readMsg(t, c) // snapshot for bound operator

	// The name is not the browser's to change on a bound token.
	if err := c.WriteJSON(protocol.ClientMessage{
		Type: protocol.KindCommand, ID: 5, Method: protocol.MethodOperatorJoin,
		Operator: "mallory",
	}); err != nil {
		t.Fatal(err)
	}
	if m := readResponse(t, c); m["ok"] != true {
		t.Fatalf("operator.join response %+v", m)
	}
	waitForOperators(t, e, []string{"alice"})
}

func TestSharedTokenStillAllowsChosenName(t *testing.T) {
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "sharedtoken", Options{Version: "test", Team: true})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	c := dialWS(t, s, wsURL, "sharedtoken")
	hello := readMsg(t, c)
	if hello["identity"] != nil && hello["identity"] != "" {
		t.Fatalf("shared token exported an identity: %+v", hello)
	}
	if err := c.WriteJSON(protocol.ClientMessage{
		Type: protocol.KindCommand, ID: 6, Method: protocol.MethodOperatorJoin,
		Operator: "dana",
	}); err != nil {
		t.Fatal(err)
	}
	readResponse(t, c)
	waitForOperators(t, e, []string{"dana"})
}

// readResponse skips the event/resource/snapshot traffic that arrives between a
// command and its answer.
func readResponse(t *testing.T, c *websocket.Conn) map[string]any {
	t.Helper()
	for i := 0; i < 20; i++ {
		m := readMsg(t, c)
		if m["type"] == protocol.KindResponse {
			return m
		}
	}
	t.Fatal("no command response in the stream")
	return nil
}

func waitForOperators(t *testing.T, e *engine.Engine, want []string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		got := e.State().Operators
		if len(got) == len(want) {
			match := true
			for i := range want {
				if got[i] != want[i] {
					match = false
				}
			}
			if match {
				return
			}
		}
		select {
		case <-deadline:
			t.Fatalf("operators %+v, want %+v", got, want)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestListenTLSServesHTTPSAndSetsSecureCookie(t *testing.T) {
	certFile, keyFile := writeTestCertificate(t)
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "testtoken", Options{Version: "test"})
	url, err := s.ListenTLS("127.0.0.1:0", certFile, keyFile)
	if err != nil {
		t.Fatalf("ListenTLS: %v", err)
	}
	t.Cleanup(s.Close)
	if !strings.HasPrefix(url, "https://") {
		t.Fatalf("advertised %q, want https", url)
	}

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(url + "/?token=testtoken")
	if err != nil {
		t.Fatalf("https get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d, want the token redirect", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("cookie %+v", cookies)
	}
}

func TestListenTLSRejectsBadCertificate(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "tok", Options{Version: "test"})
	if _, err := s.ListenTLS("127.0.0.1:0", cert, key); err == nil {
		s.Close()
		t.Fatal("bad certificate accepted")
	}
	if s.ln != nil {
		t.Fatal("listener bound before the certificate was validated")
	}
}

func writeTestCertificate(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hayduk test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestGzipCompressesStaticIndex(t *testing.T) {
	s, ts, _ := testServer(t)
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: s.cookieName, Value: "testtoken"})
	req.Header.Set("Accept-Encoding", "gzip")
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	gr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()
	body, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	if !strings.Contains(strings.ToLower(string(body)), "<!doctype html") {
		t.Fatalf("unexpected decoded body prefix: %q", string(body[:min(len(body), 80)]))
	}
}

func TestQueryTokenSwitchesBoundOperatorAndStripsURL(t *testing.T) {
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "sharedtoken", Options{
		Version: "test", Team: true,
		Operators: map[string]string{
			"alice-secret-token": "alice",
			"bob-secret-token-2": "bob",
		},
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/?token=bob-secret-token-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: s.cookieName, Value: "alice-secret-token"})
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("status=%d location=%q, want 302 -> /", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Value != "bob-secret-token-2" {
		t.Fatalf("cookies = %+v, want updated bob token", cookies)
	}
}

func TestCheckOrigin(t *testing.T) {
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "testtoken", Options{Version: "test"})

	mkReq := func(host, origin string, useTLS bool) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/ws", nil)
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if useTLS {
			r.TLS = &tls.ConnectionState{}
		}
		return r
	}

	cases := []struct {
		name   string
		host   string
		origin string
		tls    bool
		secure bool
		want   bool
	}{
		{"missing origin", "127.0.0.1:8080", "", false, false, false},
		{"matching http", "127.0.0.1:8080", "http://127.0.0.1:8080", false, false, true},
		{"case-insensitive host and scheme", "LocalHost:8080", "HTTP://localhost:8080", false, false, true},
		{"cross host", "127.0.0.1:8080", "http://evil.example:8080", false, false, false},
		{"https origin on http server", "127.0.0.1:8080", "https://127.0.0.1:8080", false, false, false},
		{"http origin on tls request", "127.0.0.1:8080", "http://127.0.0.1:8080", true, false, false},
		{"https origin on tls request", "127.0.0.1:8080", "https://127.0.0.1:8080", true, false, true},
		{"http origin on secure server", "127.0.0.1:8080", "http://127.0.0.1:8080", false, true, false},
		{"https origin on secure server", "127.0.0.1:8080", "https://127.0.0.1:8080", false, true, true},
		{"malformed origin", "127.0.0.1:8080", "://bad", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s.mu.Lock()
			s.secure = tc.secure
			s.mu.Unlock()
			if got := s.checkOrigin(mkReq(tc.host, tc.origin, tc.tls)); got != tc.want {
				t.Fatalf("checkOrigin() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCSPConnectSrcNarrowed(t *testing.T) {
	_, ts, _ := testServer(t)
	resp, err := ts.Client().Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self';") {
		t.Fatalf("CSP missing narrowed connect-src 'self': %q", csp)
	}
	if strings.Contains(csp, "ws:") || strings.Contains(csp, "wss:") {
		t.Fatalf("CSP still permits ws:/wss: wildcard: %q", csp)
	}
}

func TestGuardNoStoreHeaders(t *testing.T) {
	_, ts, _ := testServer(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// 403 missing token
	resp403, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp403.Body.Close()
	if resp403.StatusCode != http.StatusForbidden || resp403.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("403 status=%d cc=%q, want 403 / no-store", resp403.StatusCode, resp403.Header.Get("Cache-Control"))
	}

	// 302 token exchange
	resp302, err := client.Get(ts.URL + "/?token=testtoken")
	if err != nil {
		t.Fatal(err)
	}
	resp302.Body.Close()
	if resp302.StatusCode != http.StatusFound || resp302.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("302 status=%d cc=%q, want 302 / no-store", resp302.StatusCode, resp302.Header.Get("Cache-Control"))
	}
}

func TestDevProxyStripsAuthCookieAndGeneric502(t *testing.T) {
	var gotCookie, gotHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("vite ok"))
	}))
	t.Cleanup(upstream.Close)

	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "testtoken", Options{Version: "test", DevUpstream: upstream.URL})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: s.cookieName, Value: "testtoken"})
	req.AddCookie(&http.Cookie{Name: "other", Value: "keep"})
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy status = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(gotCookie, s.cookieName) || !strings.Contains(gotCookie, "other=keep") {
		t.Fatalf("upstream Cookie = %q, want auth cookie stripped and other kept", gotCookie)
	}
	wantHost := strings.TrimPrefix(upstream.URL, "http://")
	if gotHost != wantHost {
		t.Fatalf("upstream Host = %q, want %q", gotHost, wantHost)
	}

	// Shut down upstream so the proxy returns a generic 502 without err.Error().
	upstream.Close()
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req2.AddCookie(&http.Cookie{Name: s.cookieName, Value: "testtoken"})
	resp2, err := ts.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("dead upstream status = %d, want 502", resp2.StatusCode)
	}
	if strings.TrimSpace(string(body)) != "dev server unreachable" {
		t.Fatalf("502 body leaked detail: %q", string(body))
	}

	// Invalid DevUpstream returns 500.
	sBad := New(e, "testtoken", Options{Version: "test", DevUpstream: "ftp://example.com"})
	tsBad := httptest.NewServer(sBad.Handler())
	t.Cleanup(tsBad.Close)
	reqBad, _ := http.NewRequest(http.MethodGet, tsBad.URL+"/", nil)
	reqBad.AddCookie(&http.Cookie{Name: sBad.cookieName, Value: "testtoken"})
	respBad, err := tsBad.Client().Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusInternalServerError {
		t.Fatalf("invalid upstream status = %d, want 500", respBad.StatusCode)
	}
}

func TestGzipAndCacheEdgeCases(t *testing.T) {
	s, ts, _ := testServer(t)
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}

	doGet := func(path string, headers map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: s.cookieName, Value: "testtoken"})
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	// Range request must bypass gzip and return 206 plain.
	rangeResp := doGet("/", map[string]string{"Accept-Encoding": "gzip", "Range": "bytes=0-10"})
	if rangeResp.StatusCode != http.StatusPartialContent {
		t.Fatalf("Range status = %d, want 206", rangeResp.StatusCode)
	}
	if ce := rangeResp.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("Range Content-Encoding = %q, want empty", ce)
	}

	// gzip;q=0 must not compress, even when wildcard allows it.
	for _, ae := range []string{"gzip;q=0", "gzip;q=0, *;q=1", "deflate"} {
		resp := doGet("/", map[string]string{"Accept-Encoding": ae})
		if ce := resp.Header.Get("Content-Encoding"); ce != "" {
			t.Fatalf("Accept-Encoding %q produced Content-Encoding %q", ae, ce)
		}
	}
	wildResp := doGet("/", map[string]string{"Accept-Encoding": "*;q=0.5"})
	if ce := wildResp.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("Accept-Encoding *;q=0.5 produced Content-Encoding %q, want gzip", ce)
	}

	// 404 under /assets/ must NOT be marked immutable or gzipped.
	miss := doGet("/assets/does-not-exist.js", map[string]string{"Accept-Encoding": "gzip"})
	if miss.StatusCode != http.StatusNotFound {
		t.Fatalf("missing asset status = %d, want 404", miss.StatusCode)
	}
	if cc := miss.Header.Get("Cache-Control"); strings.Contains(cc, "immutable") {
		t.Fatalf("404 asset got immutable Cache-Control: %q", cc)
	}
	if ce := miss.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("404 asset got Content-Encoding: %q", ce)
	}

	// 301 redirect through gzipResponseWriter must NOT set Content-Encoding.
	rec := httptest.NewRecorder()
	gw := gzip.NewWriter(io.Discard)
	gzw := &gzipResponseWriter{ResponseWriter: rec, gw: gw}
	gzw.WriteHeader(http.StatusMovedPermanently)
	gzw.Close()
	if ce := rec.Header().Get("Content-Encoding"); ce != "" {
		t.Fatalf("301 Content-Encoding = %q, want empty", ce)
	}
}

func TestServerCloseTearsDownActiveWS(t *testing.T) {
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s := New(e, "testtoken", Options{Version: "test"})
	baseURL, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/ws"
	c := dialWS(t, s, wsURL, "testtoken")
	readMsg(t, c) // hello
	readMsg(t, c) // snapshot

	s.Close()

	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("expected active websocket to be closed by Server.Close()")
	}
}

func TestSlowConsumerDropped(t *testing.T) {
	c := &wsConn{
		out:  make(chan any, 2),
		done: make(chan struct{}),
	}
	c.send("m1")
	c.send("m2")
	c.send("m3") // overflows out -> must close
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if !closed {
		t.Fatal("slow consumer connection was not closed on buffer overflow")
	}
	select {
	case <-c.done:
	default:
		t.Fatal("done channel not closed when slow consumer dropped")
	}
}

func TestBoundOperatorEmptyPrimaryTokenAndReservedName(t *testing.T) {
	e := engine.New(engine.Config{})
	t.Cleanup(e.Shutdown)
	s1 := New(e, "", Options{
		Version: "test", Team: true,
		Operators: map[string]string{"alice-secret-token": "alice"},
	})
	s2 := New(e, "", Options{
		Version: "test", Team: true,
		Operators: map[string]string{"alice-secret-token": "alice"},
	})
	if s1.cookieName == s2.cookieName {
		t.Fatalf("empty-token servers shared cookieName %q", s1.cookieName)
	}
	if _, ok := s1.tokenIdentity(""); ok {
		t.Fatal("empty token was accepted")
	}

	// Verify unbound shared-token sockets cannot claim reserved operator names.
	s := New(e, "sharedtoken", Options{
		Version: "test", Team: true,
		Operators: map[string]string{"alice-secret-token": "alice"},
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	c := dialWS(t, s, wsURL, "sharedtoken")
	readMsg(t, c) // hello

	// operator.join with reserved name
	sendCmd(t, c, 1, protocol.MethodOperatorJoin, "alice", nil)
	resp := readUntil(t, c, func(m map[string]any) bool { return isResponse(m, 1) })
	if resp["ok"] != false {
		t.Fatalf("unbound socket joined reserved name: %+v", resp)
	}

	// command carrying reserved name before joining
	sendCmd(t, c, 2, "db.refresh", "alice", nil)
	resp = readUntil(t, c, func(m map[string]any) bool { return isResponse(m, 2) })
	if resp["ok"] != false {
		t.Fatalf("unbound socket ran command with reserved name: %+v", resp)
	}

	// join as dana, then try renaming to reserved name via command
	sendCmd(t, c, 3, protocol.MethodOperatorJoin, "dana", nil)
	readUntil(t, c, func(m map[string]any) bool { return isResponse(m, 3) })
	sendCmd(t, c, 4, "db.refresh", "alice", nil)
	resp = readUntil(t, c, func(m map[string]any) bool { return isResponse(m, 4) })
	if resp["ok"] != false {
		t.Fatalf("unbound socket renamed to reserved name: %+v", resp)
	}
	waitForOperators(t, e, []string{"dana"})
}

func TestSingleOpIgnoresClientOperator(t *testing.T) {
	s, _, wsURL := testServer(t)
	c := dialWS(t, s, wsURL, "testtoken")
	readMsg(t, c) // hello
	readMsg(t, c) // snapshot

	sendCmd(t, c, 1, protocol.MethodOperatorJoin, "mallory", nil)
	readUntil(t, c, func(m map[string]any) bool { return isResponse(m, 1) })
	sendCmd(t, c, 2, "db.refresh", "mallory", nil)
	readUntil(t, c, func(m map[string]any) bool { return isResponse(m, 2) })

	if ops := s.engine.State().Operators; len(ops) != 0 {
		t.Fatalf("single-operator mode registered client operator: %+v", ops)
	}
}

func TestServeConnImmediateDisconnectRace(t *testing.T) {
	s, _, wsURL := testServer(t)
	for i := 0; i < 20; i++ {
		h := map[string][]string{
			"Origin": {strings.Replace(strings.Replace(wsURL, "ws", "http", 1), "/ws", "", 1)},
			"Cookie": {s.cookieName + "=testtoken"},
		}
		c, _, err := websocket.DefaultDialer.Dial(wsURL, h)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
}

func TestBroadcastCacheReusesPreparedFrame(t *testing.T) {
	var bc bcastCache
	ev := protocol.EventMsg{Type: protocol.KindEvent, Seq: 7, Level: protocol.LevelInfo, Text: "hi"}
	pm1, ok1 := bc.prepare(ev).(*websocket.PreparedMessage)
	pm2, ok2 := bc.prepare(ev).(*websocket.PreparedMessage)
	if !ok1 || !ok2 || pm1 != pm2 {
		t.Fatalf("expected reused PreparedMessage for equal EventMsg")
	}

	ev2 := ev
	ev2.Seq = 8
	if pm3, _ := bc.prepare(ev2).(*websocket.PreparedMessage); pm3 == nil || pm3 == pm1 {
		t.Fatal("distinct EventMsg reused previous PreparedMessage")
	}

	hosts := []*protocol.HostState{{Address: "10.0.0.1"}}
	hu := protocol.HostsUpdate(hosts)
	h1, _ := bc.prepare(hu).(*websocket.PreparedMessage)
	h2, _ := bc.prepare(hu).(*websocket.PreparedMessage)
	if h1 == nil || h1 != h2 {
		t.Fatal("expected reused PreparedMessage for shared HostsUpdate")
	}

	// Nil vs empty slice must not collide.
	if hNil, _ := bc.prepare(protocol.HostsUpdate(nil)).(*websocket.PreparedMessage); hNil == nil || hNil == h1 {
		t.Fatal("nil HostsUpdate collided with populated HostsUpdate")
	}
	if hEmpty, _ := bc.prepare(protocol.HostsUpdate([]*protocol.HostState{})).(*websocket.PreparedMessage); hEmpty == nil {
		t.Fatal("empty HostsUpdate failed to prepare")
	}

	// Connection updates compare by value rather than pointer address.
	c1, _ := bc.prepare(protocol.ConnectionUpdate(protocol.ConnectionState{Status: "connected", Workspace: "default"})).(*websocket.PreparedMessage)
	c2, _ := bc.prepare(protocol.ConnectionUpdate(protocol.ConnectionState{Status: "connected", Workspace: "default"})).(*websocket.PreparedMessage)
	if c1 == nil || c1 != c2 {
		t.Fatal("equal ConnectionUpdate did not reuse PreparedMessage")
	}

	// Personal messages are never wrapped in PreparedMessage.
	cu := protocol.ConsoleUpdate("alice", &protocol.ConsoleState{Output: "ok"})
	if _, wrapped := bc.prepare(cu).(*websocket.PreparedMessage); wrapped {
		t.Fatal("personal ConsoleUpdate should not be cached as PreparedMessage")
	}
}
