package engine

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

var postModuleRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_/]*$`)

func isScalarOptionValue(v interface{}) bool {
	switch v.(type) {
	case string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64:
		return true
	}
	return false
}

func (e *Engine) sessionPost(ctx context.Context, operator, ws string, p protocol.SessionPostParams) (json.RawMessage, *protocol.ErrorBody) {
	e.mu.Lock()
	session := e.sessions[p.SID]
	e.mu.Unlock()
	if session == nil {
		return nil, &protocol.ErrorBody{Code: protocol.CodeSessionNotFound, Message: "no session " + p.SID}
	}
	if session.Type != "meterpreter" {
		return nil, badParam("session post modules require a meterpreter session")
	}
	name := strings.TrimPrefix(strings.TrimSpace(p.Module), "post/")
	if !postModuleRe.MatchString(name) {
		return nil, badParam("invalid post module name: " + p.Module)
	}
	normalizeNumericOptions(p.Options)
	line := "run post/" + name
	for _, k := range slices.Sorted(maps.Keys(p.Options)) {
		if !optionNameRe.MatchString(k) {
			return nil, badParam("invalid option name: " + k)
		}
		v := p.Options[k]
		if !isScalarOptionValue(v) {
			return nil, badParam("option " + k + " must be a scalar value")
		}
		if s, ok := v.(string); ok && strings.ContainsAny(s, "\r\n\x00\v\f") {
			return nil, badParam("option " + k + " contains a disallowed control character")
		}
		line += " " + k + "=" + consoleOptionArg(v)
	}
	if strings.ContainsAny(line, "\r\n\x00\v\f") {
		return nil, badParam("post command contains a disallowed control character")
	}
	if eb := e.sessionWrite(ctx, operator, ws, protocol.SessionWriteParams{SID: p.SID, Data: line}); eb != nil {
		return nil, eb
	}
	return mustJSON(protocol.SessionPostPayload{Command: line}), nil
}

func (e *Engine) sessionPostModules(ctx context.Context, rpc msfrpc.RPCCaller, sid string) (json.RawMessage, *protocol.ErrorBody) {
	mods, err := msfrpc.CompatibleModules(ctx, rpc, sid)
	if err != nil {
		if ctx.Err() != nil {
			return nil, mapErr(ctx.Err())
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, mapErr(err)
		}
		e.mu.Lock()
		if e.modules != nil {
			mods = slices.Clone(e.modules.Post)
		}
		e.mu.Unlock()
	}
	out := make([]string, len(mods))
	for i, m := range mods {
		out[i] = strings.TrimPrefix(m, "post/")
	}
	slices.Sort(out)
	return mustJSON(protocol.SessionPostModulesPayload{Modules: out}), nil
}
