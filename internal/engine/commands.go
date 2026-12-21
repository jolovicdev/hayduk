package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

type cmdReq struct {
	ctx      context.Context
	e        *Engine
	rpc      msfrpc.RPCCaller
	operator string
	ws       string
}

type cmdSpec struct {
	noRPC bool
	run   func(cmdReq, json.RawMessage) (json.RawMessage, *protocol.ErrorBody)
}

func cmd[P any](fn func(cmdReq, P) (json.RawMessage, *protocol.ErrorBody)) cmdSpec {
	return cmdSpec{run: func(r cmdReq, raw json.RawMessage) (json.RawMessage, *protocol.ErrorBody) {
		var p P
		if eb := parseParams(raw, &p); eb != nil {
			return nil, eb
		}
		return fn(r, p)
	}}
}

func cmdVoid[P any](fn func(cmdReq, P) *protocol.ErrorBody) cmdSpec {
	return cmd(func(r cmdReq, p P) (json.RawMessage, *protocol.ErrorBody) { return nil, fn(r, p) })
}

func cmdNoRPC[P any](fn func(cmdReq, P) (json.RawMessage, *protocol.ErrorBody)) cmdSpec {
	s := cmd(fn)
	s.noRPC = true
	return s
}

func cmdNoRPCVoid[P any](fn func(cmdReq, P) *protocol.ErrorBody) cmdSpec {
	s := cmdVoid(fn)
	s.noRPC = true
	return s
}

func cmdRaw(noRPC bool, fn func(cmdReq) (json.RawMessage, *protocol.ErrorBody)) cmdSpec {
	return cmdSpec{noRPC: noRPC, run: func(r cmdReq, _ json.RawMessage) (json.RawMessage, *protocol.ErrorBody) { return fn(r) }}
}

func cmdMod[P any](ref func(P) (string, string), fn func(cmdReq, P) (json.RawMessage, *protocol.ErrorBody)) cmdSpec {
	return cmd(func(r cmdReq, p P) (json.RawMessage, *protocol.ErrorBody) {
		if eb := requireModuleRef(ref(p)); eb != nil {
			return nil, eb
		}
		return fn(r, p)
	})
}

func cmdSID[P any](sid func(P) string, fn func(cmdReq, P) (json.RawMessage, *protocol.ErrorBody)) cmdSpec {
	return cmd(func(r cmdReq, p P) (json.RawMessage, *protocol.ErrorBody) {
		if sid(p) == "" {
			return nil, badParam("sid is required")
		}
		return fn(r, p)
	})
}

func cmdSIDVoid[P any](sid func(P) string, fn func(cmdReq, P) *protocol.ErrorBody) cmdSpec {
	return cmdSID(sid, func(r cmdReq, p P) (json.RawMessage, *protocol.ErrorBody) { return nil, fn(r, p) })
}

func modRef(p protocol.ModuleRefParams) (string, string)      { return p.Type, p.Name }
func execRef(p protocol.ModuleExecuteParams) (string, string) { return p.Type, p.Name }
func checkRef(p protocol.ModuleCheckParams) (string, string)  { return p.Type, p.Name }
func refSID(p protocol.SessionRefParams) string               { return p.SID }
func fileSID(p protocol.SessionFileRefParams) string          { return p.SID }

var commandHandlers = map[string]cmdSpec{
	protocol.MethodConnect: cmdNoRPC(func(r cmdReq, p protocol.ConnectParams) (json.RawMessage, *protocol.ErrorBody) {
		if p.Host == "" {
			return nil, badParam("host is required")
		}
		if !validPort(p.Port) {
			return nil, badParam("port must be between 1 and 65535")
		}
		if eb := r.e.ConnectAs(r.ctx, p, r.operator); eb != nil {
			return nil, eb
		}
		return mustJSON(r.e.snapshotConn()), nil
	}),
	protocol.MethodDisconnect: cmdRaw(true, func(r cmdReq) (json.RawMessage, *protocol.ErrorBody) {
		r.e.DisconnectAs(r.operator)
		return nil, nil
	}),
	protocol.MethodTeamChat: cmdNoRPCVoid(func(r cmdReq, p protocol.TeamChatParams) *protocol.ErrorBody {
		text := strings.TrimSpace(p.Text)
		if text == "" {
			return badParam("text is required")
		}
		if len([]rune(text)) > chatMaxLen {
			return badParam("message too long")
		}
		if r.operator == "" {
			return badParam("chat needs an operator name")
		}
		r.e.eventfOpIn("", r.operator, protocol.LevelChat, "%s", text)
		return nil
	}),
	protocol.MethodProfileList: cmdRaw(true, func(r cmdReq) (json.RawMessage, *protocol.ErrorBody) {
		return mustJSON(r.e.profiles()), nil
	}),
	protocol.MethodReportHTML: cmdRaw(true, func(r cmdReq) (json.RawMessage, *protocol.ErrorBody) {
		html, eb := r.e.reportDocument()
		if eb != nil {
			return nil, eb
		}
		return mustJSON(protocol.ReportPayload{HTML: html}), nil
	}),
	protocol.MethodConsoleWrite: cmdVoid(func(r cmdReq, p protocol.ConsoleWriteParams) *protocol.ErrorBody {
		if p.Command == "" {
			return badParam("command is required")
		}
		return r.e.consoleWrite(r.ctx, r.operator, p.Command)
	}),
	protocol.MethodConsoleTabs: cmd(func(r cmdReq, p protocol.ConsoleTabsParams) (json.RawMessage, *protocol.ErrorBody) {
		oc, eb := r.e.consoleFor(r.ctx, r.operator)
		if eb != nil {
			return nil, eb
		}
		tabs, err := oc.console.Tabs(r.ctx, p.Line)
		if err != nil {
			return nil, mapErr(err)
		}
		return mustJSON(tabs), nil
	}),
	protocol.MethodModuleInfo: cmdMod(modRef, func(r cmdReq, p protocol.ModuleRefParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.loadModuleMeta(r.ctx, r.rpc, p.Type, p.Name, false)
	}),
	protocol.MethodModuleOptions: cmdMod(modRef, func(r cmdReq, p protocol.ModuleRefParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.loadModuleMeta(r.ctx, r.rpc, p.Type, p.Name, true)
	}),
	protocol.MethodPayloads: cmdMod(modRef, func(r cmdReq, p protocol.ModuleRefParams) (json.RawMessage, *protocol.ErrorBody) {
		key := p.Type + "/" + p.Name
		if cached := r.e.cachedModuleData(&r.e.modPayloadsCache, key); cached != nil {
			return cached, nil
		}
		payloads, err := msfrpc.CompatiblePayloadsFor(r.ctx, r.rpc, msfrpc.ModuleType(p.Type), p.Name)
		if err != nil {
			return nil, mapErr(err)
		}
		raw := mustJSON(payloads)
		r.e.storeModuleData(&r.e.modPayloadsCache, r.rpc, key, raw)
		return raw, nil
	}),
	protocol.MethodModuleExecute: cmdMod(execRef, func(r cmdReq, p protocol.ModuleExecuteParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.moduleExecute(r.ctx, r.rpc, r.operator, r.ws, p)
	}),
	protocol.MethodModuleCheck: cmdMod(checkRef, func(r cmdReq, p protocol.ModuleCheckParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.moduleCheck(r.ctx, r.rpc, r.operator, r.ws, p)
	}),
	protocol.MethodSessionAttach: cmdSIDVoid(refSID, func(r cmdReq, p protocol.SessionRefParams) *protocol.ErrorBody {
		return r.e.attach(r.operator, p.SID)
	}),
	protocol.MethodSessionDetach: cmdVoid(func(r cmdReq, p protocol.SessionDetachParams) *protocol.ErrorBody {
		r.e.detach(r.operator, p.SID)
		return nil
	}),
	protocol.MethodSessionWrite: cmdSIDVoid(func(p protocol.SessionWriteParams) string { return p.SID }, func(r cmdReq, p protocol.SessionWriteParams) *protocol.ErrorBody {
		if p.Data == "" {
			return badParam("data is required")
		}
		return r.e.sessionWrite(r.ctx, r.operator, r.ws, p)
	}),
	protocol.MethodSessionStop: cmdSIDVoid(refSID, func(r cmdReq, p protocol.SessionRefParams) *protocol.ErrorBody {
		return mapErr(msfrpc.StopSession(r.ctx, r.rpc, p.SID))
	}),
	protocol.MethodSessionUpgrade: cmdSIDVoid(func(p protocol.SessionUpgradeParams) string { return p.SID }, func(r cmdReq, p protocol.SessionUpgradeParams) *protocol.ErrorBody {
		if p.LHOST == "" {
			return badParam("lhost is required")
		}
		if !validPort(p.LPORT) {
			return badParam("lport must be between 1 and 65535")
		}
		return r.e.sessionUpgrade(r.ctx, r.operator, r.ws, p)
	}),
	protocol.MethodWorkspaceList: cmdRaw(false, func(r cmdReq) (json.RawMessage, *protocol.ErrorBody) {
		names, err := msfrpc.NewDB(r.rpc).Workspaces(r.ctx)
		if err != nil {
			return nil, mapErr(err)
		}
		return mustJSON(names), nil
	}),
	protocol.MethodWorkspaceSet: cmdVoid(func(r cmdReq, p protocol.WorkspaceSetParams) *protocol.ErrorBody {
		if p.Name == "" {
			return badParam("name is required")
		}
		return r.e.workspaceSet(r.ctx, r.rpc, r.operator, p.Name)
	}),
	protocol.MethodWorkspaceAdd: cmdVoid(func(r cmdReq, p protocol.WorkspaceSetParams) *protocol.ErrorBody {
		name := strings.TrimSpace(p.Name)
		if !validWorkspaceName(name) {
			return badParam("workspace name must be 1-64 printable characters without control characters")
		}
		if err := msfrpc.NewDB(r.rpc).AddWorkspace(r.ctx, name); err != nil {
			return mapErr(err)
		}
		r.e.eventfOpIn(r.ws, r.operator, protocol.LevelInfo, "workspace %s created", name)
		return nil
	}),
	protocol.MethodWorkspaceDelete: cmdVoid(func(r cmdReq, p protocol.WorkspaceSetParams) *protocol.ErrorBody {
		return r.e.workspaceDelete(r.ctx, r.rpc, r.operator, strings.TrimSpace(p.Name))
	}),
	protocol.MethodDBRefresh: cmdRaw(false, func(r cmdReq) (json.RawMessage, *protocol.ErrorBody) {
		return nil, mapErr(r.e.refreshDB(r.ctx))
	}),
	protocol.MethodAttacksFind: cmd(func(r cmdReq, p protocol.AttacksFindParams) (json.RawMessage, *protocol.ErrorBody) {
		if p.Host == "" {
			return nil, badParam("host is required")
		}
		return r.e.attacksFind(p.Host)
	}),
	protocol.MethodHailMary: cmd(func(r cmdReq, p protocol.HailMaryParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.hailMary(r.ctx, r.operator, r.ws, p)
	}),
	protocol.MethodJobStop: cmdVoid(func(r cmdReq, p protocol.JobRefParams) *protocol.ErrorBody {
		if p.ID == "" {
			return badParam("id is required")
		}
		if err := msfrpc.StopJob(r.ctx, r.rpc, p.ID); err != nil {
			return mapErr(err)
		}
		r.e.eventfOpIn(r.ws, r.operator, protocol.LevelInfo, "job %s stopped", p.ID)
		return nil
	}),
	protocol.MethodSessionRun: cmd(func(r cmdReq, p protocol.SessionRunParams) (json.RawMessage, *protocol.ErrorBody) {
		if p.SID == "" || p.Command == "" {
			return nil, badParam("sid and command are required")
		}
		return r.e.sessionRun(r.ctx, p)
	}),
	protocol.MethodSessionFsList: cmdSID(func(p protocol.SessionFsListParams) string { return p.SID }, func(r cmdReq, p protocol.SessionFsListParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.sessionFsList(r.ctx, p)
	}),
	protocol.MethodSessionFileDownload: cmdSID(fileSID, func(r cmdReq, p protocol.SessionFileRefParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.sessionFileDownload(r.ctx, p)
	}),
	protocol.MethodSessionFileUpload: cmdSID(func(p protocol.SessionFileUploadParams) string { return p.SID }, func(r cmdReq, p protocol.SessionFileUploadParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.sessionFileUpload(r.ctx, p)
	}),
	protocol.MethodSessionScreenshot: cmdSID(fileSID, func(r cmdReq, p protocol.SessionFileRefParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.sessionScreenshot(r.ctx, p)
	}),
	protocol.MethodSessionPost: cmd(func(r cmdReq, p protocol.SessionPostParams) (json.RawMessage, *protocol.ErrorBody) {
		if p.SID == "" || p.Module == "" {
			return nil, badParam("sid and module are required")
		}
		return r.e.sessionPost(r.ctx, r.operator, r.ws, p)
	}),
	protocol.MethodSessionPostModules: cmdSID(refSID, func(r cmdReq, p protocol.SessionRefParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.sessionPostModules(r.ctx, r.rpc, p.SID)
	}),
	protocol.MethodWebDelivery: cmd(func(r cmdReq, p protocol.WebDeliveryParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.webDelivery(r.ctx, r.rpc, r.operator, r.ws, p)
	}),
	protocol.MethodPayloadGenerate: cmd(func(r cmdReq, p protocol.PayloadGenerateParams) (json.RawMessage, *protocol.ErrorBody) {
		if p.Payload == "" || p.Format == "" {
			return nil, badParam("payload and format are required")
		}
		return r.e.payloadGenerate(r.ctx, r.rpc, p)
	}),
	protocol.MethodHostAdd: cmdVoid(func(r cmdReq, p protocol.HostAddParams) *protocol.ErrorBody {
		opts := dbHostOpts(r.ws, p.Address)
		setNonEmpty(opts, "name", p.Name)
		setNonEmpty(opts, "os_name", p.OSName)
		setNonEmpty(opts, "comments", p.Comments)
		return r.dbMutate(p.Address, msfrpc.DbReportHost, opts, protocol.LevelInfo, "host %s added", p.Address)
	}),
	protocol.MethodHostDelete: cmdVoid(func(r cmdReq, p protocol.HostRefParams) *protocol.ErrorBody {
		if p.Workspace != "" && p.Workspace != r.ws {
			return badParam("workspace changed; host deletion aborted")
		}
		return r.dbMutate(p.Address, msfrpc.DbDelHost, dbHostOpts(r.ws, p.Address), protocol.LevelInfo, "host %s deleted", p.Address)
	}),
	protocol.MethodHostNote: cmdVoid(func(r cmdReq, p protocol.HostNoteParams) *protocol.ErrorBody {
		opts := dbHostOpts(r.ws, p.Address)
		opts["comments"] = p.Comments
		return r.dbMutate(p.Address, msfrpc.DbReportHost, opts, "", "")
	}),
	protocol.MethodDBImport: cmdVoid(func(r cmdReq, p protocol.DBImportParams) *protocol.ErrorBody {
		if strings.TrimSpace(p.Data) == "" {
			return badParam("data is required")
		}
		return r.dbMutate("ok", msfrpc.DbImportData, map[string]interface{}{"workspace": r.ws, "data": p.Data}, protocol.LevelSuccess, "scan data imported")
	}),
	protocol.MethodServiceDelete: cmd(func(r cmdReq, p protocol.ServiceRefParams) (json.RawMessage, *protocol.ErrorBody) {
		if !validConsoleHost(p.Host) {
			return nil, badParam("invalid host")
		}
		if !validPort(p.Port) {
			return nil, badParam("port must be between 1 and 65535")
		}
		return r.e.serviceDelete(r.ctx, r.rpc, r.operator, r.ws, p)
	}),
	protocol.MethodCredAdd: cmd(func(r cmdReq, p protocol.CredAddParams) (json.RawMessage, *protocol.ErrorBody) {
		if !validConsoleHost(p.Host) || p.User == "" {
			return nil, badParam("valid host and user are required")
		}
		if p.Port != 0 && !validPort(p.Port) {
			return nil, badParam("port must be between 1 and 65535")
		}
		return r.e.credAdd(r.ctx, r.rpc, r.operator, r.ws, p)
	}),
	protocol.MethodCredDelete: cmd(func(r cmdReq, p protocol.CredRefParams) (json.RawMessage, *protocol.ErrorBody) {
		if !validConsoleHost(p.Host) {
			return nil, badParam("valid host is required")
		}
		if p.Port != 0 && !validPort(p.Port) {
			return nil, badParam("port must be between 1 and 65535")
		}
		return r.e.credDelete(r.ctx, r.rpc, r.operator, r.ws, p)
	}),
	protocol.MethodLootDownload: cmd(func(r cmdReq, p protocol.LootRefParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.lootDownload(r.ctx, r.rpc, r.ws, p)
	}),
	protocol.MethodServicesScan: cmd(func(r cmdReq, p protocol.ServiceScanParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.servicesScan(r.ctx, r.operator, r.ws, p)
	}),
	protocol.MethodBruteStart: cmd(func(r cmdReq, p protocol.BruteParams) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.bruteStart(r.operator, r.ws, p)
	}),
	protocol.MethodOperationsCancel: cmdSpec{run: func(r cmdReq, raw json.RawMessage) (json.RawMessage, *protocol.ErrorBody) {
		return r.e.operationsCancel(raw)
	}},
}

func (r cmdReq) dbMutate(reqField string, rpcMethod msfrpc.Method, opts map[string]interface{}, level, format string, args ...any) *protocol.ErrorBody {
	if reqField == "" {
		return badParam("address is required")
	}
	if _, err := r.rpc.Call(r.ctx, rpcMethod, opts); err != nil {
		return mapErr(err)
	}
	if format != "" {
		r.e.eventfOpIn(r.ws, r.operator, level, format, args...)
	}
	r.e.requestRefresh()
	return nil
}

func dbHostOpts(ws, addr string) map[string]interface{} {
	opts := map[string]interface{}{"host": addr}
	setNonEmpty(opts, "workspace", ws)
	return opts
}

func setNonEmpty(m map[string]interface{}, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func (e *Engine) Exec(ctx context.Context, operator, method string, params json.RawMessage) (json.RawMessage, *protocol.ErrorBody) {
	spec, ok := commandHandlers[method]
	if !ok {
		return nil, &protocol.ErrorBody{Code: protocol.CodeUnknownMethod, Message: "no such method: " + method}
	}
	req := cmdReq{ctx: ctx, e: e, operator: operator}
	if !spec.noRPC {
		req.rpc, req.ws = e.dispatchScope()
		if req.rpc == nil {
			return nil, notConnected()
		}
	}
	return spec.run(req, params)
}

func (e *Engine) consoleWrite(ctx context.Context, operator, command string) *protocol.ErrorBody {
	oc, eb := e.consoleFor(ctx, operator)
	if eb != nil {
		return eb
	}
	cmdEcho := strings.TrimRight(strings.ReplaceAll(command, "\r", ""), "\n")
	var echo, prevPrompt string
	var prevPending, hadPrompt, echoed bool
	var writeGen uint64
	e.mu.Lock()
	if e.consoles[operator] == oc {
		prevPrompt, prevPending, echo = oc.prompt, oc.writePending, oc.prompt+cmdEcho+"\n"
		if oc.prompt != "" && bytes.HasSuffix(oc.out, []byte(oc.prompt)) {
			oc.out, hadPrompt = oc.out[:len(oc.out)-len(oc.prompt)], true
		}
		oc.out = appendCapped(oc.out, []byte(echo))
		e.bus.send(protocol.ConsoleOutputMsg{Type: protocol.KindConsoleOutput, Operator: operator, Data: echo})
		oc.writePending, oc.writeGen = true, oc.writeGen+1
		writeGen, echoed = oc.writeGen, true
	}
	e.mu.Unlock()
	if err := oc.console.Write(ctx, command); err != nil {
		if echoed {
			e.mu.Lock()
			if e.consoles[operator] == oc {
				if trimmed, cut := bytes.CutSuffix(oc.out, []byte(echo)); cut {
					oc.out = trimmed
					if hadPrompt && prevPrompt != "" {
						oc.out = appendCapped(oc.out, []byte(prevPrompt))
					}
					e.bus.send(protocol.ConsoleUpdate(operator, &protocol.ConsoleState{Output: string(oc.out)}))
				}
				if oc.writeGen == writeGen {
					oc.writePending = prevPending
				}
			}
			e.mu.Unlock()
		}
		return mapErr(err)
	}
	oc.signalWake()
	return nil
}

func (e *Engine) workspaceSet(ctx context.Context, rpc msfrpc.RPCCaller, operator, name string) *protocol.ErrorBody {
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	e.mu.Lock()
	if e.rpc != rpc {
		e.mu.Unlock()
		return notConnected()
	}
	startGen := e.gen
	e.mu.Unlock()
	if err := msfrpc.NewDB(rpc).SetWorkspace(ctx, name); err != nil {
		return mapErr(err)
	}
	e.mu.Lock()
	if e.gen != startGen || e.rpc != rpc {
		e.mu.Unlock()
		return notConnected()
	}
	e.conn.Workspace, e.hosts, e.services, e.creds, e.loot = name, nil, nil, nil, nil
	e.logfOp(operator, protocol.LevelInfo, "switched to workspace %s", name)
	e.bus.send(protocol.ConnectionUpdate(e.conn))
	e.bus.send(protocol.HostsUpdate(nil))
	e.bus.send(protocol.ServicesUpdate(nil))
	e.bus.send(protocol.CredsUpdate(nil))
	e.bus.send(protocol.LootUpdate(nil))
	e.mu.Unlock()
	if err := e.refreshDBLocked(ctx, true); err != nil && !errors.Is(err, errSuperseded) {
		return mapErr(err)
	}
	return nil
}

func (e *Engine) workspaceDelete(ctx context.Context, rpc msfrpc.RPCCaller, operator, name string) *protocol.ErrorBody {
	if name == "" {
		return badParam("name is required")
	}
	if name == "default" {
		return badParam("cannot delete the default workspace")
	}
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	e.mu.Lock()
	if e.rpc != rpc {
		e.mu.Unlock()
		return notConnected()
	}
	currentWS := e.conn.Workspace
	e.mu.Unlock()
	if name == currentWS {
		return badParam("switch away from workspace " + name + " before deleting it")
	}
	if err := msfrpc.NewDB(rpc).RemoveWorkspace(ctx, name); err != nil {
		return mapErr(err)
	}
	e.eventfOpIn(currentWS, operator, protocol.LevelInfo, "workspace %s deleted", name)
	return nil
}

func notConnected() *protocol.ErrorBody {
	return &protocol.ErrorBody{Code: protocol.CodeNotConnected, Message: "not connected to msfrpcd"}
}

func mapErr(err error) *protocol.ErrorBody {
	if err == nil {
		return nil
	}
	code := protocol.CodeInternal
	switch {
	case errors.Is(err, msfrpc.ErrRPC):
		code = protocol.CodeRPC
	case errors.Is(err, msfrpc.ErrUnexpectedResponse), errors.Is(err, msfrpc.ErrConsoleNotFound):
		code = protocol.CodeUnexpected
	case errors.Is(err, msfrpc.ErrCommandTimeout), errors.Is(err, context.DeadlineExceeded):
		code = protocol.CodeTimeout
	case errors.Is(err, msfrpc.ErrSessionNotFound):
		code = protocol.CodeSessionNotFound
	case errors.Is(err, msfrpc.ErrInvalidOption):
		code = protocol.CodeInvalidOption
	case errors.Is(err, msfrpc.ErrNotAuthenticated), errors.Is(err, errNotConnected), errors.Is(err, errSuperseded):
		code = protocol.CodeNotConnected
	case errors.Is(err, errConsoleLineBreak):
		code = protocol.CodeBadParams
	}
	return &protocol.ErrorBody{Code: code, Message: err.Error()}
}

func isPrintableToken(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validConsoleHost(host string) bool {
	return host != "" && !strings.HasPrefix(host, "-") && isPrintableToken(host)
}

func validWorkspaceName(name string) bool {
	return name != "" && len([]rune(name)) <= 64 && isPrintableToken(name)
}
