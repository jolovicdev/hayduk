package msfrpc

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func consolePollInterval(rpc RPCCaller) time.Duration {
	if p, ok := rpc.(interface{ consolePollIntervalValue() time.Duration }); ok {
		return p.consolePollIntervalValue()
	}
	return defaultConsolePollInterval
}

func sessionPollInterval(rpc RPCCaller) time.Duration {
	if p, ok := rpc.(interface{ sessionPollIntervalValue() time.Duration }); ok {
		return p.sessionPollIntervalValue()
	}
	return defaultSessionPollInterval
}

func CreateConsole(ctx context.Context, rpc RPCCaller) (*Console, error) {
	res, err := rpc.Call(ctx, ConsoleCreate)
	if err != nil {
		return nil, err
	}
	m, err := asMap(res)
	if err != nil {
		return nil, err
	}
	id, ok := asID(m["id"])
	if !ok || id == "" {
		return nil, fmt.Errorf("%w: console id must be a non-empty string or integer", ErrUnexpectedResponse)
	}
	busy, err := optBool(m, "busy")
	if err != nil {
		return nil, err
	}
	return &Console{ID: id, Prompt: optString(m, "prompt"), Busy: busy}, nil
}

func DestroyConsole(ctx context.Context, rpc RPCCaller, cid string) error {
	res, err := rpc.Call(ctx, ConsoleDestroy, cid)
	if err != nil {
		return err
	}
	if responseResultFailure(res) {
		return fmt.Errorf("%w: %s", ErrConsoleNotFound, cid)
	}
	return nil
}

type ConsoleClient struct {
	rpc          RPCCaller
	CID          string
	pollInterval time.Duration
}

func NewConsole(rpc RPCCaller, cid string) *ConsoleClient {
	return &ConsoleClient{rpc: rpc, CID: cid, pollInterval: consolePollInterval(rpc)}
}

func (c *ConsoleClient) Read(ctx context.Context) (*ConsoleReadResult, error) {
	res, err := c.rpc.Call(ctx, ConsoleRead, c.CID)
	if err != nil {
		return nil, err
	}
	if responseResultFailure(res) {
		return nil, fmt.Errorf("%w: %s", ErrConsoleNotFound, c.CID)
	}
	m, err := asMap(res)
	if err != nil {
		return nil, err
	}
	busy, err := optBool(m, "busy")
	if err != nil {
		return nil, err
	}
	return &ConsoleReadResult{Data: optString(m, "data"), Prompt: optString(m, "prompt"), Busy: busy}, nil
}

func (c *ConsoleClient) Write(ctx context.Context, command string) error {
	if !strings.HasSuffix(command, "\n") {
		command += "\n"
	}
	res, err := c.rpc.Call(ctx, ConsoleWrite, c.CID, command)
	if err != nil {
		return err
	}
	if responseResultFailure(res) {
		return fmt.Errorf("%w: %s", ErrConsoleNotFound, c.CID)
	}
	return nil
}

func (c *ConsoleClient) Tabs(ctx context.Context, line string) ([]string, error) {
	res, err := c.rpc.Call(ctx, ConsoleTabs, c.CID, line)
	if err != nil {
		return nil, err
	}
	if responseResultFailure(res) {
		return nil, fmt.Errorf("%w: %s", ErrConsoleNotFound, c.CID)
	}
	m, err := asMap(res)
	if err != nil {
		return nil, err
	}
	if m["tabs"] == nil {
		return []string{}, nil
	}
	return asStringSlice(res, "tabs")
}

func ListSessions(ctx context.Context, rpc RPCCaller) (map[string]*Session, error) {
	res, err := rpc.Call(ctx, SessionList)
	if err != nil {
		return nil, err
	}
	data, err := asMap(res)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, fmt.Errorf("%w: expected session list map", ErrUnexpectedResponse)
	}
	sessions := make(map[string]*Session, len(data))
	for id, raw := range data {
		m, ok := raw.(map[string]any)
		if !ok || m == nil {
			return nil, fmt.Errorf("%w: nil session %s", ErrUnexpectedResponse, id)
		}
		port, err := optInt(m, "session_port")
		if err != nil {
			return nil, err
		}
		sessions[id] = &Session{
			Type: optString(m, "type"), TunnelLocal: optString(m, "tunnel_local"), TunnelPeer: optString(m, "tunnel_peer"),
			ViaExploit: optString(m, "via_exploit"), ViaPayload: optString(m, "via_payload"),
			Desc: optString(m, "desc"), Info: optString(m, "info"), Workspace: optString(m, "workspace"),
			SessionHost: optString(m, "session_host"), SessionPort: port, TargetHost: optString(m, "target_host"),
			Username: optString(m, "username"), UUID: optString(m, "uuid"), ExploitUUID: optString(m, "exploit_uuid"),
		}
	}
	return sessions, nil
}

func StopSession(ctx context.Context, rpc RPCCaller, sid string) error {
	_, err := rpc.Call(ctx, SessionStop, sid)
	return mapSessionErr(err, sid)
}

func CompatibleModules(ctx context.Context, rpc RPCCaller, sid string) ([]string, error) {
	id, err := strconv.Atoi(sid)
	if err != nil {
		return nil, fmt.Errorf("invalid session id %q: %w", sid, err)
	}
	res, err := rpc.Call(ctx, SessionCompatibleModules, id)
	if err != nil {
		return nil, mapSessionErr(err, sid)
	}
	return asStringSlice(res, "modules")
}

func readDataField(ctx context.Context, rpc RPCCaller, method Method, sid string) (string, error) {
	res, err := rpc.Call(ctx, method, sid)
	if err != nil {
		return "", mapSessionErr(err, sid)
	}
	m, err := asMap(res)
	if err != nil {
		return "", err
	}
	return asString(m, "data")
}

func writeSessionData(ctx context.Context, rpc RPCCaller, method Method, sid, data string) error {
	if !strings.HasSuffix(data, "\n") {
		data += "\n"
	}
	_, err := rpc.Call(ctx, method, sid, data)
	return mapSessionErr(err, sid)
}

type Meterpreter struct {
	rpc          RPCCaller
	SID          string
	pollInterval time.Duration
}

func NewMeterpreter(rpc RPCCaller, sid string) *Meterpreter {
	return &Meterpreter{rpc: rpc, SID: sid, pollInterval: sessionPollInterval(rpc)}
}

func (s *Meterpreter) Read(ctx context.Context) (string, error) {
	return readDataField(ctx, s.rpc, SessionMeterpreterRead, s.SID)
}

func (s *Meterpreter) Write(ctx context.Context, data string) error {
	return writeSessionData(ctx, s.rpc, SessionMeterpreterWrite, s.SID, data)
}

func (s *Meterpreter) RunSingle(ctx context.Context, cmd string) (string, error) {
	if _, err := s.rpc.Call(ctx, SessionMeterpreterRunSingle, s.SID, cmd); err != nil {
		return "", mapSessionErr(err, s.SID)
	}
	if err := waitForPoll(ctx, s.pollInterval); err != nil {
		return "", err
	}
	return s.Read(ctx)
}

func (s *Meterpreter) DirectorySeparator(ctx context.Context) (string, error) {
	res, err := s.rpc.Call(ctx, SessionMeterpreterDirectorySeparator, s.SID)
	if err != nil {
		return "", mapSessionErr(err, s.SID)
	}
	m, err := asMap(res)
	if err != nil {
		return "", err
	}
	return asString(m, "separator")
}

func (s *Meterpreter) RunWithOutput(parent context.Context, cmd string, endStrings []string, timeout time.Duration) (string, error) {
	ends := make([][]byte, len(endStrings))
	for i, end := range endStrings {
		ends[i] = []byte(end)
	}
	return s.RunUntil(parent, cmd, func(out []byte, prevLen int) bool {
		return len(ends) == 0 || outputContainsEnd(out, prevLen, ends)
	}, timeout)
}

func (s *Meterpreter) RunUntil(parent context.Context, cmd string, done func(out []byte, prevLen int) bool, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if err := s.Write(ctx, cmd); err != nil {
		return "", commandTimeoutError(parent, ctx, cmd, err)
	}
	var out []byte
	prevLen := 0
	for {
		data, err := s.Read(ctx)
		if err != nil {
			return string(out), commandTimeoutError(parent, ctx, cmd, err)
		}
		if data != "" {
			out = append(out, data...)
			if done == nil || done(out, prevLen) {
				return string(out), nil
			}
			prevLen = len(out)
		}
		if err := waitForPoll(ctx, s.pollInterval); err != nil {
			return string(out), commandTimeoutError(parent, ctx, cmd, err)
		}
	}
}

func outputContainsEnd(out []byte, prevLen int, ends [][]byte) bool {
	for _, end := range ends {
		start := max(0, prevLen-len(end)+1)
		if bytes.Contains(out[start:], end) {
			return true
		}
	}
	return false
}

type Shell struct {
	rpc          RPCCaller
	SID          string
	pollInterval time.Duration
}

func NewShell(rpc RPCCaller, sid string) *Shell {
	return &Shell{rpc: rpc, SID: sid, pollInterval: sessionPollInterval(rpc)}
}

func (s *Shell) Read(ctx context.Context) (string, error) {
	return readDataField(ctx, s.rpc, SessionShellRead, s.SID)
}

func (s *Shell) Write(ctx context.Context, data string) error {
	return writeSessionData(ctx, s.rpc, SessionShellWrite, s.SID, data)
}
