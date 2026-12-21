package msfrpc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vmihailenco/msgpack/v5"
)

const (
	defaultConsolePollInterval = 500 * time.Millisecond
	defaultSessionPollInterval = time.Second
	defaultLoginTimeout        = 30 * time.Second
	defaultCallTimeout         = 2 * time.Minute
	maxDecodedMapSize          = 1 << 20
	maxDecodedMapPrealloc      = 1 << 10
	maxResponseBytes           = 256 << 20
)

type reauthAttempt struct {
	done  chan struct{}
	token string
	err   error
}

type Client struct {
	host                string
	port                int
	uri                 string
	ssl                 bool
	username            string
	password            string
	token               string
	authGen             uint64
	tokenMu             sync.RWMutex
	reauthMu            sync.Mutex
	reauth              *reauthAttempt
	httpClient          *http.Client
	callTimeout         time.Duration
	consolePollInterval time.Duration
	sessionPollInterval time.Duration
}

type ClientOption func(*Client)

func WithHost(host string) ClientOption  { return func(c *Client) { c.host = host } }
func WithPort(port int) ClientOption     { return func(c *Client) { c.port = port } }
func WithURI(uri string) ClientOption    { return func(c *Client) { c.uri = uri } }
func WithSSL(ssl bool) ClientOption      { return func(c *Client) { c.ssl = ssl } }
func WithUsername(u string) ClientOption { return func(c *Client) { c.username = u } }
func WithHTTPClient(h *http.Client) ClientOption {
	return func(c *Client) { c.httpClient = h }
}
func WithCallTimeout(d time.Duration) ClientOption {
	return func(c *Client) { c.callTimeout = d }
}
func WithConsolePollInterval(d time.Duration) ClientOption {
	return func(c *Client) { c.consolePollInterval = d }
}
func WithSessionPollInterval(d time.Duration) ClientOption {
	return func(c *Client) { c.sessionPollInterval = d }
}

func refuseRPCRedirect(*http.Request, []*http.Request) error {
	return errors.New("rpc redirects are not allowed")
}

func newClientBase(opts []ClientOption) *Client {
	c := &Client{
		host:                "127.0.0.1",
		port:                55553,
		uri:                 "/api/",
		ssl:                 true,
		username:            "msf",
		callTimeout:         defaultCallTimeout,
		consolePollInterval: defaultConsolePollInterval,
		sessionPollInterval: defaultSessionPollInterval,
	}
	for _, opt := range opts {
		opt(c)
	}
	if c.httpClient == nil {
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			tr := base.Clone()
			tr.MaxIdleConns = 100
			tr.MaxIdleConnsPerHost = 16
			c.httpClient = &http.Client{Transport: tr, CheckRedirect: refuseRPCRedirect}
		} else {
			c.httpClient = &http.Client{CheckRedirect: refuseRPCRedirect}
		}
	} else if c.httpClient.CheckRedirect == nil {
		hc := *c.httpClient
		hc.CheckRedirect = refuseRPCRedirect
		c.httpClient = &hc
	}
	return c
}

func NewClient(ctx context.Context, password string, opts ...ClientOption) (*Client, error) {
	c := newClientBase(opts)
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultLoginTimeout)
		defer cancel()
	}
	token, err := c.login(ctx, c.username, password)
	if err != nil {
		return nil, err
	}
	c.tokenMu.Lock()
	c.token = token
	c.password = password
	c.tokenMu.Unlock()
	return c, nil
}

func NewClientWithToken(token string, opts ...ClientOption) *Client {
	c := newClientBase(opts)
	c.token = token
	return c
}

func (c *Client) url() string {
	scheme := "http"
	if c.ssl {
		scheme = "https"
	}
	host := strings.TrimSuffix(strings.TrimPrefix(c.host, "["), "]")
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(c.port)) + c.uri
}

func (c *Client) Token() string {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()
	return c.token
}

func (c *Client) hasPassword() bool {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()
	return c.password != ""
}

func (c *Client) Call(ctx context.Context, method Method, args ...any) (any, error) {
	failedToken := c.Token()
	res, err := c.callWithToken(ctx, failedToken, method, args...)
	if err == nil || method == AuthLogin || method == AuthLogout || !c.hasPassword() || !isInvalidTokenError(err) {
		return res, err
	}
	token, err := c.reloginIfStale(ctx, failedToken)
	if err != nil {
		return nil, err
	}
	return c.callWithToken(ctx, token, method, args...)
}

func (c *Client) callWithToken(ctx context.Context, token string, method Method, args ...any) (any, error) {
	if method != AuthLogin && token == "" {
		return nil, ErrNotAuthenticated
	}
	ctx, cancel := c.withCallDeadline(ctx)
	defer cancel()

	reqArgs := make([]any, 0, len(args)+2)
	reqArgs = append(reqArgs, string(method))
	if method != AuthLogin {
		reqArgs = append(reqArgs, token)
	}
	reqArgs = append(reqArgs, args...)

	payload, err := msgpack.Marshal(reqArgs)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url(), bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "binary/message-pack")

	resp, err := c.httpClient.Do(req)
	if resp != nil && resp.Body != nil {
		defer func() {
			_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
			resp.Body.Close()
		}()
	}
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}

	dec := msgpack.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes))
	dec.SetMapDecoder(stringKeyedMap)

	var result any
	if err := dec.Decode(&result); err != nil {
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("request failed: http status %d: %w", resp.StatusCode, err)
		}
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	result = normalizeValue(result)

	// msfrpcd returns structured RPC error maps with non-200 HTTP status codes.
	if rpcErr, ok := responseRPCError(result); ok {
		return nil, rpcErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("request failed: http status %d", resp.StatusCode)
	}
	return result, nil
}

func (c *Client) withCallDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	timeout := c.callTimeout
	if timeout <= 0 {
		timeout = defaultCallTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

func (c *Client) login(ctx context.Context, username, password string) (string, error) {
	result, err := c.callWithToken(ctx, "", AuthLogin, username, password)
	if err != nil {
		return "", err
	}
	m, ok := result.(map[string]any)
	if !ok {
		return "", fmt.Errorf("%w: expected auth result map", ErrUnexpectedResponse)
	}
	if res, ok := m["result"].(string); !ok || res != "success" {
		return "", fmt.Errorf("%w: authentication failed", ErrNotAuthenticated)
	}
	token, ok := m["token"].(string)
	if !ok || token == "" {
		return "", fmt.Errorf("%w: missing auth token", ErrUnexpectedResponse)
	}
	return token, nil
}

func (c *Client) Logout(ctx context.Context) error {
	token := c.Token()
	if token == "" {
		return nil
	}
	_, err := c.callWithToken(ctx, token, AuthLogout, token)
	if err != nil && !isInvalidTokenError(err) {
		return err
	}
	c.tokenMu.Lock()
	c.token = ""
	c.password = ""
	c.authGen++
	c.tokenMu.Unlock()
	return nil
}

func (c *Client) reloginIfStale(ctx context.Context, failedToken string) (string, error) {
	for {
		c.reauthMu.Lock()
		attempt := c.reauth
		if attempt == nil {
			if tok := c.Token(); tok != failedToken {
				c.reauthMu.Unlock()
				return tok, nil
			}
			attempt = &reauthAttempt{done: make(chan struct{})}
			c.reauth = attempt
			c.reauthMu.Unlock()
			c.runReauth(ctx, attempt, failedToken)
			if attempt.err != nil {
				return "", attempt.err
			}
			return c.retryToken(failedToken, attempt.token), nil
		}
		c.reauthMu.Unlock()

		select {
		case <-attempt.done:
			if attempt.err != nil && (errors.Is(attempt.err, context.Canceled) || errors.Is(attempt.err, context.DeadlineExceeded)) && ctx.Err() == nil {
				continue
			}
			if attempt.err != nil {
				return "", attempt.err
			}
			tok := c.retryToken(failedToken, attempt.token)
			if tok == failedToken {
				continue
			}
			return tok, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

func (c *Client) retryToken(failedToken, attemptToken string) string {
	if tok := c.Token(); tok != "" && tok != failedToken && tok != attemptToken {
		return tok
	}
	return attemptToken
}

func (c *Client) runReauth(ctx context.Context, attempt *reauthAttempt, failedToken string) {
	defer func() {
		c.reauthMu.Lock()
		if c.reauth == attempt {
			c.reauth = nil
		}
		c.reauthMu.Unlock()
		close(attempt.done)
	}()

	c.tokenMu.RLock()
	tok := c.token
	gen := c.authGen
	password := c.password
	c.tokenMu.RUnlock()

	if tok != failedToken {
		attempt.token = tok
		return
	}
	if password == "" {
		attempt.err = ErrNotAuthenticated
		return
	}

	token, err := c.login(ctx, c.username, password)
	if err != nil {
		attempt.err = err
		return
	}
	c.tokenMu.Lock()
	if c.authGen == gen {
		c.token = token
	}
	c.tokenMu.Unlock()
	attempt.token = token
}

func (c *Client) consolePollIntervalValue() time.Duration {
	if c.consolePollInterval <= 0 {
		return defaultConsolePollInterval
	}
	return c.consolePollInterval
}

func (c *Client) sessionPollIntervalValue() time.Duration {
	if c.sessionPollInterval <= 0 {
		return defaultSessionPollInterval
	}
	return c.sessionPollInterval
}

func stringKeyedMap(d *msgpack.Decoder) (any, error) {
	n, err := d.DecodeMapLen()
	if err != nil {
		return nil, err
	}
	if n == -1 {
		return nil, nil
	}
	if n > maxDecodedMapSize {
		return nil, fmt.Errorf("msgpack map length %d exceeds limit %d", n, maxDecodedMapSize)
	}
	m := make(map[string]any, min(n, maxDecodedMapPrealloc))
	for range n {
		k, err := d.DecodeInterface()
		if err != nil {
			return nil, err
		}
		v, err := d.DecodeInterface()
		if err != nil {
			return nil, err
		}
		key := keyToString(k)
		if _, exists := m[key]; exists {
			return nil, fmt.Errorf("duplicate map key after normalization: %q", key)
		}
		m[key] = v
	}
	return m, nil
}

func keyToString(key any) string {
	switch k := key.(type) {
	case string:
		return k
	case []byte:
		return string(k)
	default:
		return fmt.Sprintf("%v", k)
	}
}

func normalizeValue(v any) any {
	switch val := v.(type) {
	case []byte:
		return string(val)
	case map[string]any:
		for k, item := range val {
			val[k] = normalizeValue(item)
		}
		return val
	case []any:
		for i, item := range val {
			val[i] = normalizeValue(item)
		}
		return val
	case map[any]any:
		m := make(map[string]any, len(val))
		for k, item := range val {
			m[keyToString(k)] = normalizeValue(item)
		}
		return m
	default:
		return v
	}
}

func asMap(result any) (map[string]any, error) {
	m, ok := result.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: expected map", ErrUnexpectedResponse)
	}
	return m, nil
}

func asString(data map[string]any, key string) (string, error) {
	s, ok := data[key].(string)
	if !ok {
		return "", fmt.Errorf("%w: expected %s string", ErrUnexpectedResponse, key)
	}
	return s, nil
}

func optString(data map[string]any, key string) string {
	s, _ := data[key].(string)
	return s
}

const maxIntFloat = float64(uint64(1) << (strconv.IntSize - 1))

func optInt(data map[string]any, key string) (int, error) {
	raw, ok := data[key]
	if !ok || raw == nil {
		return 0, nil
	}
	switch v := raw.(type) {
	case int:
		return v, nil
	case int8:
		return int(v), nil
	case int16:
		return int(v), nil
	case int32:
		return int(v), nil
	case int64:
		if v < math.MinInt || v > math.MaxInt {
			return 0, fmt.Errorf("%w: %s out of range", ErrUnexpectedResponse, key)
		}
		return int(v), nil
	case uint:
		if uint64(v) > uint64(math.MaxInt) {
			return 0, fmt.Errorf("%w: %s out of range", ErrUnexpectedResponse, key)
		}
		return int(v), nil
	case uint8:
		return int(v), nil
	case uint16:
		return int(v), nil
	case uint32:
		return int(v), nil
	case uint64:
		if v > uint64(math.MaxInt) {
			return 0, fmt.Errorf("%w: %s out of range", ErrUnexpectedResponse, key)
		}
		return int(v), nil
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f || f < float64(math.MinInt) || f >= maxIntFloat {
			return 0, fmt.Errorf("%w: expected %s integer", ErrUnexpectedResponse, key)
		}
		return int(f), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < float64(math.MinInt) || v >= maxIntFloat {
			return 0, fmt.Errorf("%w: expected %s integer", ErrUnexpectedResponse, key)
		}
		return int(v), nil
	default:
		return 0, fmt.Errorf("%w: expected %s integer", ErrUnexpectedResponse, key)
	}
}

func optBool(data map[string]any, key string) (bool, error) {
	raw, ok := data[key]
	if !ok || raw == nil {
		return false, nil
	}
	b, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("%w: expected %s bool", ErrUnexpectedResponse, key)
	}
	return b, nil
}

func asID(item any) (string, bool) {
	switch id := item.(type) {
	case string:
		return id, true
	case []byte:
		return string(id), true
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return fmt.Sprintf("%d", id), true
	default:
		return "", false
	}
}

func asStringSlice(result any, key string) ([]string, error) {
	data, err := asMap(result)
	if err != nil {
		return nil, err
	}
	raw, ok := data[key].([]any)
	if !ok {
		return nil, fmt.Errorf("%w: expected %s list", ErrUnexpectedResponse, key)
	}
	out := make([]string, len(raw))
	for i, item := range raw {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%w: expected %s[%d] string", ErrUnexpectedResponse, key, i)
		}
		out[i] = s
	}
	return out, nil
}

func decodeList[T any](result any, key string, parse func(map[string]any) (*T, error)) ([]*T, error) {
	data, err := asMap(result)
	if err != nil {
		return nil, err
	}
	raw, ok := data[key].([]any)
	if !ok {
		return nil, fmt.Errorf("%w: expected %s list", ErrUnexpectedResponse, key)
	}
	out := make([]*T, len(raw))
	for i, item := range raw {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			return nil, fmt.Errorf("%w: invalid %s entry at index %d", ErrUnexpectedResponse, key, i)
		}
		v, err := parse(m)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func responseResultFailure(result any) bool {
	m, ok := result.(map[string]any)
	if !ok {
		return false
	}
	res, _ := m["result"].(string)
	return res == "failure"
}

func responseResultStatus(result any) (string, error) {
	m, err := asMap(result)
	if err != nil {
		return "", err
	}
	return asString(m, "result")
}

func responseRPCError(result any) (*RPCError, bool) {
	m, ok := result.(map[string]any)
	if !ok {
		return nil, false
	}
	isErr, ok := m["error"].(bool)
	if !ok || !isErr {
		return nil, false
	}
	return &RPCError{Class: optString(m, "error_class"), Message: optString(m, "error_message")}, true
}

func rpcErrorMessage(err error, message string) bool {
	var rpcErr *RPCError
	return errors.As(err, &rpcErr) && strings.EqualFold(rpcErr.Message, message)
}

func rpcErrorPrefix(err error, prefix string) bool {
	var rpcErr *RPCError
	return errors.As(err, &rpcErr) && len(rpcErr.Message) >= len(prefix) && strings.EqualFold(rpcErr.Message[:len(prefix)], prefix)
}

func mapSessionErr(err error, sid string) error {
	if err != nil && rpcErrorPrefix(err, "Unknown Session ID") {
		return fmt.Errorf("%w: %s", ErrSessionNotFound, sid)
	}
	return err
}

func isInvalidTokenError(err error) bool {
	return rpcErrorMessage(err, "Invalid Authentication Token") || rpcErrorMessage(err, "Invalid Token")
}

func waitForPoll(ctx context.Context, interval time.Duration) error {
	t := time.NewTimer(interval)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func commandTimeoutError(parent, cmd context.Context, command string, err error) error {
	if parent.Err() == nil && cmd.Err() != nil {
		return fmt.Errorf("%w: %s", ErrCommandTimeout, command)
	}
	return err
}
