package engine

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func (e *Engine) moduleExecute(ctx context.Context, rpc msfrpc.RPCCaller, operator, ws string, p protocol.ModuleExecuteParams) (json.RawMessage, *protocol.ErrorBody) {
	if rpc == nil {
		return nil, notConnected()
	}
	normalizeNumericOptions(p.Options)
	normalizeNumericOptions(p.PayloadOptions)

	loadCtx, cancelLoads := context.WithCancel(ctx)
	defer cancelLoads()
	type loadRes struct {
		mod *msfrpc.Module
		err error
	}
	var payloadCh chan loadRes
	if p.Payload != "" {
		payloadCh = make(chan loadRes, 1)
		go func() {
			mod, err := msfrpc.LoadModule(loadCtx, rpc, msfrpc.PayloadModuleType, p.Payload)
			payloadCh <- loadRes{mod: mod, err: err}
		}()
	}
	drain := func() {
		cancelLoads()
		if payloadCh != nil {
			<-payloadCh
		}
	}
	mod, err := msfrpc.LoadModule(loadCtx, rpc, msfrpc.ModuleType(p.Type), p.Name)
	if err != nil {
		drain()
		return nil, mapErr(err)
	}
	for k, v := range p.Options {
		if err := mod.SetOption(k, v); err != nil {
			drain()
			return nil, mapErr(err)
		}
	}

	var runKey string
	if p.Type == string(msfrpc.ExploitModuleType) && p.Name != handlerModule {
		runKey = e.beginExploitRun(p.Type+"/"+p.Name, ws, operator)
	}
	fail := func(err error) (json.RawMessage, *protocol.ErrorBody) {
		if runKey != "" {
			e.forgetExploitRun(runKey)
		}
		return nil, mapErr(err)
	}
	var res *msfrpc.ModuleExecuteResult
	if payloadCh != nil {
		pr := <-payloadCh
		if pr.err != nil {
			return fail(pr.err)
		}
		for k, v := range p.PayloadOptions {
			if err := pr.mod.SetOption(k, v); err != nil {
				return fail(err)
			}
		}
		res, err = mod.ExecuteWithPayload(ctx, pr.mod)
	} else {
		res, err = mod.Execute(ctx)
	}
	if err != nil {
		e.eventfOpIn(ws, operator, protocol.LevelError, "%s/%s failed: %v", p.Type, p.Name, err)
		return fail(err)
	}
	hasJob := res.HasJobID && res.JobID >= 0
	if hasJob {
		e.eventfOpIn(ws, operator, protocol.LevelSuccess, "%s/%s launched as job %d", p.Type, p.Name, res.JobID)
	} else {
		e.eventfOpIn(ws, operator, protocol.LevelSuccess, "%s/%s ran inline", p.Type, p.Name)
	}
	if runKey != "" {
		jobID := -1
		if hasJob {
			jobID = res.JobID
		}
		e.armExploitRun(runKey, res.UUID, jobID)
	}
	if hasJob && p.Type == string(msfrpc.ExploitModuleType) && p.Name == handlerModule {
		opts := maps.Clone(p.PayloadOptions)
		if opts == nil {
			opts = make(map[string]interface{}, 2)
		}
		for _, k := range []string{"LHOST", "LPORT"} {
			if _, ok := opts[k]; !ok {
				if v, exists := p.Options[k]; exists {
					opts[k] = v
				}
			}
		}
		e.registerListener(operator, res.JobID, p.Payload, opts)
	}
	if p.Type == "post" && p.Name == autorouteModule {
		e.kickRoutePoll()
	}
	return mustJSON(protocol.ExecPayload{JobID: res.JobID, UUID: res.UUID}), nil
}

func normalizeNumericOptions(options map[string]interface{}) {
	for k, v := range options {
		if f, ok := v.(float64); ok && f == float64(int64(f)) {
			options[k] = int64(f)
		}
	}
}

const moduleCacheCap = 512

type moduleMetaFlight struct {
	done             chan struct{}
	infoRaw, optsRaw json.RawMessage
	infoErr, optsErr error
}

func (e *Engine) cachedModuleData(cache *map[string]json.RawMessage, key string) json.RawMessage {
	e.mu.Lock()
	defer e.mu.Unlock()
	return (*cache)[key]
}

func (e *Engine) storeModuleData(cache *map[string]json.RawMessage, rpc msfrpc.RPCCaller, key string, raw json.RawMessage) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rpc != rpc {
		return
	}
	if *cache == nil {
		*cache = make(map[string]json.RawMessage, 32)
	}
	if len(*cache) >= moduleCacheCap {
		clear(*cache)
	}
	(*cache)[key] = raw
}

func (e *Engine) loadModuleMeta(ctx context.Context, rpc msfrpc.RPCCaller, modType, name string, needOptions bool) (json.RawMessage, *protocol.ErrorBody) {
	key := modType + "/" + name
	cache := &e.modInfoCache
	if needOptions {
		cache = &e.modOptionsCache
	}
	if cached := e.cachedModuleData(cache, key); cached != nil {
		return cached, nil
	}
	e.mu.Lock()
	if e.rpc != rpc {
		e.mu.Unlock()
		return nil, notConnected()
	}
	if e.modMetaInflight == nil {
		e.modMetaInflight = make(map[string]*moduleMetaFlight)
	}
	flight, joined := e.modMetaInflight[key]
	if !joined {
		flight = &moduleMetaFlight{done: make(chan struct{})}
		e.modMetaInflight[key] = flight
	}
	e.mu.Unlock()

	if joined {
		select {
		case <-flight.done:
		case <-ctx.Done():
			return nil, mapErr(ctx.Err())
		}
	} else {
		e.runModuleMetaFlight(ctx, rpc, modType, name, key, flight)
	}
	if needOptions {
		if flight.optsErr != nil {
			return nil, mapErr(flight.optsErr)
		}
		return flight.optsRaw, nil
	}
	if flight.infoErr != nil {
		return nil, mapErr(flight.infoErr)
	}
	if flight.infoRaw == nil {
		if flight.optsErr != nil {
			return nil, mapErr(flight.optsErr)
		}
		return nil, &protocol.ErrorBody{Code: protocol.CodeUnexpected, Message: "module info unavailable"}
	}
	return flight.infoRaw, nil
}

func (e *Engine) runModuleMetaFlight(ctx context.Context, rpc msfrpc.RPCCaller, modType, name, key string, flight *moduleMetaFlight) {
	defer func() {
		e.mu.Lock()
		if e.modMetaInflight[key] == flight {
			delete(e.modMetaInflight, key)
		}
		e.mu.Unlock()
		close(flight.done)
	}()
	if rc := e.runContext(); rc != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(rc, 30*time.Second)
		defer cancel()
	}
	mod, err := msfrpc.LoadModule(ctx, rpc, msfrpc.ModuleType(modType), name)
	if err == nil {
		if mod.Info != nil {
			flight.infoRaw = mustJSON(moduleInfoPayload(mod.Info))
			e.storeModuleData(&e.modInfoCache, rpc, key, flight.infoRaw)
		}
		opts := make(map[string]*protocol.ModuleOptionPayload, len(mod.Options()))
		for _, n := range mod.Options() {
			oi, _ := mod.OptionInfo(n)
			opts[n] = &protocol.ModuleOptionPayload{
				Type: oi.Type, Required: oi.Required, Advanced: oi.Advanced,
				Desc: oi.Desc, Default: oi.Default, Enums: oi.Enums,
			}
		}
		flight.optsRaw = mustJSON(opts)
		e.storeModuleData(&e.modOptionsCache, rpc, key, flight.optsRaw)
		return
	}
	flight.optsErr = err
	if info, infoErr := msfrpc.GetModuleInfo(ctx, rpc, msfrpc.ModuleType(modType), name); infoErr == nil {
		flight.infoRaw = mustJSON(moduleInfoPayload(info))
		e.storeModuleData(&e.modInfoCache, rpc, key, flight.infoRaw)
	} else {
		flight.infoErr = infoErr
	}
}

func moduleInfoPayload(info *msfrpc.MsfModuleInfo) protocol.ModuleInfoPayload {
	out := protocol.ModuleInfoPayload{
		Name: info.Name, Description: info.Description, Rank: info.Rank,
		Authors: info.Authors, Targets: info.Targets, FilePath: info.FilePath,
	}
	for _, r := range info.References {
		out.References = append(out.References, protocol.ModuleRefPayload{Type: r.Type, Value: r.Value})
	}
	return out
}

func (e *Engine) moduleCheck(ctx context.Context, rpc msfrpc.RPCCaller, operator, ws string, p protocol.ModuleCheckParams) (json.RawMessage, *protocol.ErrorBody) {
	if rpc == nil {
		return nil, notConnected()
	}
	if p.Type != string(msfrpc.ExploitModuleType) && p.Type != string(msfrpc.AuxiliaryModuleType) {
		return nil, badParam("check is only supported for exploit and auxiliary modules")
	}
	if strings.ContainsAny(p.Name, " \t\r\n'\"\\") {
		return nil, badParam("invalid module name")
	}
	normalizeNumericOptions(p.Options)
	lines := []string{"use " + consoleArg(p.Type+"/"+p.Name)}
	for _, k := range slices.Sorted(maps.Keys(p.Options)) {
		if !optionNameRe.MatchString(k) {
			return nil, badParam("invalid option name: " + k)
		}
		lines = append(lines, "set "+k+" "+consoleOptionArg(p.Options[k]))
	}
	out, err := e.lockedUtilityConsole(ctx, rpc, append(lines, "check"))
	if err != nil {
		return nil, mapErr(err)
	}
	status, msg := parseCheckOutput(out)
	level := protocol.LevelInfo
	if status == "vulnerable" || status == "appears" {
		level = protocol.LevelSuccess
	} else if status == "unsupported" {
		level = protocol.LevelWarn
	}
	e.eventfOpIn(ws, operator, level, "check %s/%s: %s", p.Type, p.Name, msg)
	return mustJSON(protocol.ModuleCheckPayload{Status: status, Message: msg, Output: strings.TrimSpace(out)}), nil
}

var checkVerdicts = []struct {
	substr string
	status string
}{
	{"does not support check", "unsupported"},
	{"does not implement", "unsupported"},
	{"check failed", "unsupported"},
	{"appears to be vulnerable", "appears"},
	{"target is vulnerable", "vulnerable"},
	{"not exploitable", "safe"},
	{"target is safe", "safe"},
	{"cannot be exploited", "safe"},
	{"not vulnerable", "safe"},
}

func parseCheckOutput(out string) (status, message string) {
	var bestLine string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		for _, v := range checkVerdicts {
			if strings.Contains(lower, v.substr) {
				return v.status, line
			}
		}
		if strings.Contains(lower, "service is running") || strings.Contains(lower, "detected") {
			bestLine, status = line, "detected"
		} else if status == "" && (strings.HasPrefix(line, "[+]") || strings.HasPrefix(line, "[-]") || strings.HasPrefix(line, "[*]")) {
			bestLine = line
		}
	}
	if status != "" {
		return status, bestLine
	}
	if bestLine != "" {
		return "unknown", bestLine
	}
	return "unknown", "check finished without a standard verdict"
}
