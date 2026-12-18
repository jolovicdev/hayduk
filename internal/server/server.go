// Package server hosts the UI and the operator WebSocket on localhost.
package server

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/gorilla/websocket"

	"github.com/jolovicdev/hayduk/internal/engine"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	maxConcurrentCommands = 8
	operatorNameLimit     = 32
	wsReadLimit           = 8 << 20
	wsDeadline            = 90 * time.Second
	wsPingTimeout         = 5 * time.Second
	assetCacheControl     = "private, max-age=31536000, immutable"
	bcastCacheSize        = 32
)

type Options struct {
	Version     string
	Team        bool
	DevUpstream string
	Keepalive   time.Duration
	Operators   map[string]string
}

func (o Options) keepalive() time.Duration {
	if o.Keepalive <= 0 {
		return 30 * time.Second
	}
	return o.Keepalive
}

type engineInterface interface {
	State() protocol.CampaignState
	SubscribeSnapshot() (*engine.Subscription, protocol.CampaignState)
	SubscribeSnapshotFor(operator string) (*engine.Subscription, protocol.CampaignState)
	ConsoleFor(operator string) *protocol.ConsoleState
	InteractFor(operator string) *protocol.InteractState
	Exec(ctx context.Context, operator, method string, params json.RawMessage) (json.RawMessage, *protocol.ErrorBody)
	OperatorJoin(name string)
	OperatorLeave(name string)
}

type bcastEntry struct {
	msg protocol.ServerMessage
	pm  *websocket.PreparedMessage
}

// bcastCache keeps prepared WebSocket frames for recent shared broadcasts so
// team fan-out marshals and frames each message once across connections.
type bcastCache struct {
	mu   sync.Mutex
	ring [bcastCacheSize]bcastEntry
	next int
}

func (bc *bcastCache) prepare(m protocol.ServerMessage) any {
	if !isSharedBroadcast(m) {
		return m
	}
	bc.mu.Lock()
	defer bc.mu.Unlock()
	for i := 1; i <= bcastCacheSize; i++ {
		e := bc.ring[(bc.next-i+bcastCacheSize)%bcastCacheSize]
		if e.pm != nil && sameBroadcast(e.msg, m) {
			return e.pm
		}
	}
	data, err := json.Marshal(m)
	if err != nil {
		return m
	}
	pm, err := websocket.NewPreparedMessage(websocket.TextMessage, data)
	if err != nil {
		return m
	}
	bc.ring[bc.next] = bcastEntry{msg: m, pm: pm}
	bc.next = (bc.next + 1) % bcastCacheSize
	return pm
}

func isSharedBroadcast(m protocol.ServerMessage) bool {
	switch v := m.(type) {
	case protocol.EventMsg, protocol.SessionOutputMsg:
		return true
	case protocol.ResourceUpdate:
		return v.Resource != protocol.ResConsole && v.Resource != protocol.ResInteract
	}
	return false
}

func sameBroadcast(a, b protocol.ServerMessage) bool {
	switch av := a.(type) {
	case protocol.EventMsg:
		bv, ok := b.(protocol.EventMsg)
		return ok && av == bv
	case protocol.SessionOutputMsg:
		bv, ok := b.(protocol.SessionOutputMsg)
		return ok && av == bv
	case protocol.ResourceUpdate:
		bv, ok := b.(protocol.ResourceUpdate)
		if !ok || av.Resource != bv.Resource {
			return false
		}
		switch av.Resource {
		case protocol.ResConnection:
			if av.Connection == nil || bv.Connection == nil {
				return av.Connection == bv.Connection
			}
			return *av.Connection == *bv.Connection
		case protocol.ResModules:
			return av.Modules == bv.Modules
		case protocol.ResHosts:
			return sameSlice(av.Hosts, bv.Hosts)
		case protocol.ResServices:
			return sameSlice(av.Services, bv.Services)
		case protocol.ResSessions:
			return sameMap(av.Sessions, bv.Sessions)
		case protocol.ResJobs:
			return sameMap(av.Jobs, bv.Jobs)
		case protocol.ResRoutes:
			return sameSlice(av.Routes, bv.Routes)
		case protocol.ResCreds:
			return sameSlice(av.Creds, bv.Creds)
		case protocol.ResLoot:
			return sameSlice(av.Loot, bv.Loot)
		case protocol.ResModuleRanks:
			return sameMap(av.ModuleRanks, bv.ModuleRanks)
		case protocol.ResOperators:
			return sameSlice(av.Operators, bv.Operators)
		case protocol.ResOperations:
			return sameSlice(av.Operations, bv.Operations)
		case protocol.ResListeners:
			return sameSlice(av.Listeners, bv.Listeners)
		}
	}
	return false
}

func sameSlice[T any](a, b []T) bool {
	return (a == nil) == (b == nil) && len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

func sameMap[K comparable, V any](a, b map[K]V) bool {
	return (a == nil) == (b == nil) && len(a) == len(b) && (len(a) == 0 || reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer())
}

type Server struct {
	engine          engineInterface
	token           string
	cookieName      string
	identityByToken map[string]string
	reservedNames   map[string]bool
	opts            Options

	staticHandler http.Handler
	gzipPool      sync.Pool
	devProxy      *httputil.ReverseProxy
	bcast         bcastCache

	mu      sync.Mutex
	secure  bool
	ln      net.Listener
	httpSrv *http.Server
	conns   map[*wsConn]struct{}
	closed  bool
}

func New(e *engine.Engine, token string, opts Options) *Server {
	// Random per-instance cookie name avoids cross-port collisions on one host
	// and avoids a constant name when token is empty (bound-operator mode).
	var cb [6]byte
	if _, err := rand.Read(cb[:]); err != nil {
		panic("server: cannot generate cookie name: " + err.Error())
	}
	cookieName := "hayduk-" + hex.EncodeToString(cb[:])

	identities := make(map[string]string, len(opts.Operators))
	reserved := make(map[string]bool, len(opts.Operators))
	for tok, name := range opts.Operators {
		if tok != "" && name != "" {
			identities[tok] = name
			reserved[name] = true
		}
	}

	s := &Server{
		engine:          e,
		token:           token,
		cookieName:      cookieName,
		identityByToken: identities,
		reservedNames:   reserved,
		opts:            opts,
		staticHandler:   http.FileServerFS(distFileSystem()),
		gzipPool:        sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }},
		conns:           make(map[*wsConn]struct{}),
	}
	if opts.DevUpstream != "" {
		if target, err := url.Parse(opts.DevUpstream); err == nil && (target.Scheme == "http" || target.Scheme == "https") && target.Host != "" {
			s.devProxy = &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(target)
					stripCookie(pr.Out, s.cookieName)
				},
				FlushInterval: -1,
				ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
					http.Error(w, "dev server unreachable", http.StatusBadGateway)
				},
			}
		}
	}
	return s
}

func (s *Server) listen(addr, scheme string, wrap func(net.Listener) net.Listener, secure bool) (string, error) {
	raw, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	ln := raw
	if wrap != nil {
		ln = wrap(raw)
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	s.mu.Lock()
	s.secure, s.ln, s.httpSrv = secure, ln, srv
	s.mu.Unlock()
	go srv.Serve(ln)
	return scheme + "://" + advertiseAddr(raw.Addr().String()), nil
}

func (s *Server) Listen(addr string) (string, error) {
	return s.listen(addr, "http", nil, false)
}

func (s *Server) ListenTLS(addr, certFile, keyFile string) (string, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return "", err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	return s.listen(addr, "https", func(ln net.Listener) net.Listener { return tls.NewListener(ln, cfg) }, true)
}

func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

func (s *Server) isSecure() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.secure
}

func (s *Server) connCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

func (s *Server) trackConn(c *wsConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c *wsConn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func advertiseAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsUnspecified() {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}

func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	srv, ln, conns := s.httpSrv, s.ln, s.conns
	s.conns = make(map[*wsConn]struct{})
	s.mu.Unlock()

	for c := range conns {
		c.close()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	} else if ln != nil {
		_ = ln.Close()
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", s.handleWS)
	mux.Handle("/", s.guard(http.HandlerFunc(s.handleStatic)))
	return s.securityHeaders(mux)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	script := "'self'"
	if s.opts.DevUpstream != "" {
		script = "'self' 'unsafe-inline' 'unsafe-eval'"
	}
	csp := "default-src 'self'; script-src " + script + "; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token := r.URL.Query().Get("token"); token != "" {
			if _, ok := s.tokenIdentity(token); ok {
				w.Header().Set("Cache-Control", "no-store")
				http.SetCookie(w, &http.Cookie{
					Name: s.cookieName, Value: token, Path: "/",
					HttpOnly: true, Secure: s.isSecure(), SameSite: http.SameSiteLaxMode,
				})
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
		}
		if _, ok := s.authorizedToken(r); ok {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "hayduk: invalid or missing token", http.StatusForbidden)
	})
}

func (s *Server) tokenIdentity(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	tb := []byte(token)
	if s.token != "" && subtle.ConstantTimeCompare(tb, []byte(s.token)) == 1 {
		return "", true
	}
	var matched string
	found := false
	for tok, name := range s.identityByToken {
		if subtle.ConstantTimeCompare(tb, []byte(tok)) == 1 {
			matched, found = name, true
		}
	}
	return matched, found
}

func (s *Server) authorizedToken(r *http.Request) (string, bool) {
	ck, err := r.Cookie(s.cookieName)
	if err != nil {
		return "", false
	}
	if _, ok := s.tokenIdentity(ck.Value); !ok {
		return "", false
	}
	return ck.Value, true
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if s.opts.DevUpstream != "" {
		if s.devProxy == nil {
			http.Error(w, "bad dev upstream", http.StatusInternalServerError)
			return
		}
		s.devProxy.ServeHTTP(w, r)
		return
	}
	isAsset := strings.HasPrefix(r.URL.Path, "/assets/")
	if !isAsset {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Add("Vary", "Accept-Encoding")
	useGzip := r.Method == http.MethodGet &&
		r.Header.Get("Range") == "" &&
		acceptsGzip(r.Header.Get("Accept-Encoding")) &&
		gzipCompressible(r.URL.Path)
	if !useGzip && !isAsset {
		s.staticHandler.ServeHTTP(w, r)
		return
	}
	sw := &gzipResponseWriter{ResponseWriter: w, isAsset: isAsset}
	if useGzip {
		gw := s.gzipPool.Get().(*gzip.Writer)
		gw.Reset(w)
		defer func() {
			gw.Reset(io.Discard)
			s.gzipPool.Put(gw)
		}()
		sw.gw = gw
		defer sw.Close()
	}
	s.staticHandler.ServeHTTP(sw, r)
}

func acceptsGzip(header string) bool {
	gzipQ, wildQ := -1.0, -1.0
	for part := range strings.SplitSeq(header, ",") {
		enc, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		enc = strings.ToLower(strings.TrimSpace(enc))
		if enc != "gzip" && enc != "*" {
			continue
		}
		q := 1.0
		for param := range strings.SplitSeq(params, ";") {
			if k, v, ok := strings.Cut(param, "="); ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && parsed >= 0 && parsed <= 1 {
					q = parsed
				} else {
					q = 0
				}
			}
		}
		if enc == "gzip" {
			gzipQ = q
		} else {
			wildQ = q
		}
	}
	if gzipQ >= 0 {
		return gzipQ > 0
	}
	return wildQ > 0
}

func gzipCompressible(p string) bool {
	if p == "/" {
		return true
	}
	switch path.Ext(p) {
	case ".html", ".js", ".mjs", ".css", ".svg", ".json", ".txt", ".webmanifest", ".map":
		return true
	}
	return false
}

// gzipResponseWriter applies immutable asset caching and gzip encoding only on
// 200 OK so 206, 301, 304, 204, and 404 responses pass through untouched.
type gzipResponseWriter struct {
	http.ResponseWriter
	gw          *gzip.Writer
	isAsset     bool
	wroteHeader bool
	wroteGzip   bool
}

func (w *gzipResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if code == http.StatusOK {
		h := w.Header()
		if w.isAsset {
			h.Set("Cache-Control", assetCacheControl)
		}
		if w.gw != nil {
			h.Del("Content-Length")
			h.Set("Content-Encoding", "gzip")
			w.wroteGzip = true
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.wroteGzip {
		return w.gw.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *gzipResponseWriter) Close() {
	if w.wroteGzip {
		w.gw.Close()
	}
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func stripCookie(r *http.Request, name string) {
	cookies := r.Cookies()
	if len(cookies) == 0 {
		return
	}
	kept := make([]string, 0, len(cookies))
	for _, ck := range cookies {
		if ck.Name != name {
			kept = append(kept, ck.String())
		}
	}
	if len(kept) == 0 {
		r.Header.Del("Cookie")
	} else {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func (s *Server) checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	want := "http"
	if r.TLS != nil || s.isSecure() {
		want = "https"
	}
	return strings.EqualFold(u.Scheme, want) && strings.EqualFold(u.Host, r.Host)
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	token, ok := s.authorizedToken(r)
	if !ok {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "unauthorized", http.StatusForbidden)
		return
	}
	upgrader := websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096, CheckOrigin: s.checkOrigin}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	bound, _ := s.tokenIdentity(token)
	go s.serveConn(conn, bound)
}

type wsConn struct {
	conn     *websocket.Conn
	out      chan any
	done     chan struct{}
	cancel   context.CancelFunc
	mu       sync.Mutex
	closed   bool
	operator string
	wg       sync.WaitGroup
}

func (c *wsConn) setOperator(name string) {
	c.mu.Lock()
	c.operator = name
	c.mu.Unlock()
}

func (c *wsConn) getOperator() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.operator
}

func messageFor(operator string, m protocol.ServerMessage) bool {
	switch v := m.(type) {
	case protocol.Snapshot:
		return v.Operator == operator
	case protocol.ConsoleOutputMsg:
		return v.Operator == operator
	case protocol.ResourceUpdate:
		if v.Resource == protocol.ResConsole || v.Resource == protocol.ResInteract {
			return v.Operator == operator
		}
	}
	return true
}

func validOperatorName(name string) bool {
	if name == "" || len([]rune(name)) > operatorNameLimit {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func (c *wsConn) close() {
	c.mu.Lock()
	c.closeLocked()
	c.mu.Unlock()
}

func (c *wsConn) closeLocked() {
	if c.closed {
		return
	}
	c.closed = true
	close(c.out)
	close(c.done)
	if c.cancel != nil {
		c.cancel()
	}
	if c.conn != nil {
		_ = c.conn.Close()
	}
}

func (c *wsConn) send(m any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	select {
	case c.out <- m:
	default:
		c.closeLocked()
	}
}

func (c *wsConn) ping() bool {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return false
	}
	return c.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(wsPingTimeout)) == nil
}

func (s *Server) serveConn(conn *websocket.Conn, bound string) {
	cmdCtx, cmdCancel := context.WithCancel(context.Background())
	c := &wsConn{conn: conn, out: make(chan any, 256), done: make(chan struct{}), cancel: cmdCancel}
	if !s.trackConn(c) {
		cmdCancel()
		_ = conn.Close()
		return
	}
	defer s.untrackConn(c)

	hello := protocol.NewHello(s.opts.Version, s.opts.Team)
	hello.Identity = bound
	c.send(hello)

	// Writer goroutine owns all frame writes.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for m := range c.out {
			conn.SetWriteDeadline(time.Now().Add(wsDeadline))
			var err error
			if pm, ok := m.(*websocket.PreparedMessage); ok {
				err = conn.WritePreparedMessage(pm)
			} else {
				err = conn.WriteJSON(m)
			}
			if err != nil {
				c.close()
				return
			}
		}
	}()

	startPump := func(sub *engine.Subscription) {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		c.wg.Add(1)
		c.mu.Unlock()
		go func() {
			defer c.wg.Done()
			defer c.close()
			for {
				select {
				case m, ok := <-sub.C():
					if !ok {
						return
					}
					if messageFor(c.getOperator(), m) {
						if s.connCount() > 1 {
							c.send(s.bcast.prepare(m))
						} else {
							c.send(m)
						}
					}
				case <-c.done:
					return
				}
			}
		}()
	}

	// Reader goroutine handles subscription, operator registration, and commands.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer c.close()
		operator := ""
		var sub *engine.Subscription
		defer func() {
			if sub != nil {
				sub.Stop()
			}
			if operator != "" {
				s.engine.OperatorLeave(operator)
			}
		}()

		subscribe := func(name string) {
			var snap protocol.CampaignState
			sub, snap = s.engine.SubscribeSnapshotFor(name)
			c.send(protocol.NewSnapshotFor(name, snap))
			startPump(sub)
		}
		register := func(name string) {
			if name == operator {
				return
			}
			if operator != "" {
				s.engine.OperatorLeave(operator)
			}
			operator = name
			c.setOperator(name)
			if sub != nil {
				sub.SetOperator(name)
			}
			s.engine.OperatorJoin(name)
			if sub == nil {
				subscribe(name)
			} else {
				c.send(protocol.ConsoleUpdate(name, s.engine.ConsoleFor(name)))
				c.send(protocol.InteractUpdate(name, s.engine.InteractFor(name)))
			}
		}

		if !s.opts.Team {
			subscribe("")
		} else if bound != "" {
			register(bound)
		}

		conn.SetReadLimit(wsReadLimit)
		conn.SetReadDeadline(time.Now().Add(wsDeadline))
		conn.SetPongHandler(func(string) error {
			conn.SetReadDeadline(time.Now().Add(wsDeadline))
			return nil
		})
		sem := make(chan struct{}, maxConcurrentCommands)
		ctrlSem := make(chan struct{}, 4)
		execCmd := func(m protocol.ClientMessage, op string, release func()) {
			go func() {
				defer release()
				data, errBody := s.engine.Exec(cmdCtx, op, m.Method, m.Params)
				if errBody != nil {
					c.send(protocol.ErrorResponse(m.ID, errBody.Code, errBody.Message))
					return
				}
				c.send(protocol.OKResponse(m.ID, json.RawMessage(data)))
			}()
		}

		for {
			var msg protocol.ClientMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			conn.SetReadDeadline(time.Now().Add(wsDeadline))
			if msg.Type != protocol.KindCommand {
				continue
			}
			name := strings.TrimSpace(msg.Operator)
			checkName := func(invalidMsg string) bool {
				if !validOperatorName(name) {
					c.send(protocol.ErrorResponse(msg.ID, protocol.CodeBadParams, invalidMsg))
					return false
				}
				if s.reservedNames[name] {
					c.send(protocol.ErrorResponse(msg.ID, protocol.CodeBadParams, "operator name is reserved"))
					return false
				}
				return true
			}
			if msg.Method == protocol.MethodOperatorJoin {
				if !s.opts.Team || bound != "" {
					c.send(protocol.OKResponse(msg.ID, nil))
					continue
				}
				if !checkName("operator name must be 1-32 printable characters") {
					continue
				}
				register(name)
				c.send(protocol.OKResponse(msg.ID, nil))
				continue
			}
			if s.opts.Team && bound == "" {
				if operator == "" {
					if !checkName("choose an operator name first") {
						continue
					}
					register(name)
				} else if name != "" && name != operator {
					if !checkName("operator name must be 1-32 printable characters") {
						continue
					}
					register(name)
				}
			}
			slot := sem
			if msg.Method == protocol.MethodOperationsCancel || msg.Method == protocol.MethodDisconnect {
				slot = ctrlSem
			}
			select {
			case slot <- struct{}{}:
				execCmd(msg, operator, func() { <-slot })
			default:
				c.send(protocol.ErrorResponse(msg.ID, protocol.CodeBusy, "too many concurrent commands"))
			}
		}
	}()

	// Keepalive goroutine drops dead links so parked command contexts cancel.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ticker := time.NewTicker(s.opts.keepalive())
		defer ticker.Stop()
		for {
			select {
			case <-c.done:
				return
			case <-ticker.C:
				if !c.ping() {
					c.close()
					return
				}
			}
		}
	}()

	c.wg.Wait()
	cmdCancel()
	_ = conn.Close()
}
