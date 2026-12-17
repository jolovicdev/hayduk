package engine

import (
	"bytes"
	"context"
	"strconv"
	"strings"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func (e *Engine) attach(operator, sid string) *protocol.ErrorBody {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sessions[sid] == nil {
		return &protocol.ErrorBody{Code: protocol.CodeSessionNotFound, Message: "no session " + sid}
	}
	if e.interactBufs == nil {
		e.interactBufs = make(map[string][]byte)
	}
	if _, ok := e.interactBufs[sid]; !ok {
		e.interactBufs[sid] = nil
	}
	if e.attached == nil {
		e.attached = make(map[string]map[string]bool)
	}
	if e.attached[operator] == nil {
		e.attached[operator] = make(map[string]bool)
	}
	e.attached[operator][sid] = true
	if e.interactActive == nil {
		e.interactActive = make(map[string]string)
	}
	e.interactActive[operator] = sid
	e.bus.send(protocol.InteractUpdate(operator, &protocol.InteractState{SID: sid, Output: string(e.interactBufs[sid])}))
	e.syncSessionWatchLocked(e.monitor, sid)
	return nil
}

func (e *Engine) detach(operator, sid string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if sid == "" {
		sid = e.interactActive[operator]
	}
	if sid == "" || !e.attached[operator][sid] {
		return
	}
	delete(e.attached[operator], sid)
	if !e.sessionHeldLocked(sid) {
		delete(e.interactBufs, sid)
	}
	if e.interactActive[operator] == sid {
		delete(e.interactActive, operator)
		e.bus.send(protocol.InteractUpdate(operator, &protocol.InteractState{}))
	}
	e.syncSessionWatchLocked(e.monitor, sid)
}

func (e *Engine) sessionWrite(ctx context.Context, operator, ws string, p protocol.SessionWriteParams) *protocol.ErrorBody {
	unlockSID, ok := e.tryAcquireSIDLock(p.SID)
	if !ok {
		return &protocol.ErrorBody{Code: protocol.CodeBusy, Message: "session is busy with a tool transfer"}
	}
	defer unlockSID()

	e.mu.Lock()
	rpc, session, busy := e.rpc, e.sessions[p.SID], e.toolBusy[p.SID]
	_, attached := e.interactBufs[p.SID]
	if rpc == nil {
		e.mu.Unlock()
		return notConnected()
	}
	if session == nil {
		e.mu.Unlock()
		return &protocol.ErrorBody{Code: protocol.CodeSessionNotFound, Message: "no session " + p.SID}
	}
	if !attached {
		e.mu.Unlock()
		return &protocol.ErrorBody{Code: protocol.CodeBusy, Message: "session " + p.SID + " is not attached; attach first"}
	}
	if busy {
		e.mu.Unlock()
		return &protocol.ErrorBody{Code: protocol.CodeBusy, Message: "session is busy with a tool transfer"}
	}
	trimmed := strings.TrimSuffix(p.Data, "\n")
	prompt := p.SID + " sh > "
	if session.Type == "meterpreter" {
		prompt = "meterpreter " + p.SID + " > "
	}
	echo := prompt + trimmed + "\n"
	e.interactBufs[p.SID] = appendCapped(e.interactBufs[p.SID], []byte(echo))
	e.bus.send(protocol.SessionOutputMsg{Type: protocol.KindSessionOutput, SID: p.SID, Data: echo})
	e.mu.Unlock()

	data := trimmed + "\n"
	var err error
	if session.Type == "meterpreter" {
		err = msfrpc.NewMeterpreter(rpc, p.SID).Write(ctx, data)
	} else {
		err = msfrpc.NewShell(rpc, p.SID).Write(ctx, data)
	}
	if err != nil {
		e.rollbackEcho(p.SID, echo)
		e.eventfOpIn(ws, operator, protocol.LevelWarn, "session %s write failed: %v", p.SID, err)
		return mapErr(err)
	}
	return nil
}

func (e *Engine) rollbackEcho(sid, echo string) {
	e.mu.Lock()
	if buf, ok := e.interactBufs[sid]; ok {
		if trimmed, cut := bytes.CutSuffix(buf, []byte(echo)); cut {
			e.interactBufs[sid] = trimmed
			out := string(trimmed)
			for op, active := range e.interactActive {
				if active == sid {
					e.bus.send(protocol.InteractUpdate(op, &protocol.InteractState{SID: sid, Output: out}))
				}
			}
		}
	}
	e.mu.Unlock()
}

func (e *Engine) sessionUpgrade(ctx context.Context, operator, ws string, p protocol.SessionUpgradeParams) *protocol.ErrorBody {
	e.mu.Lock()
	rpc, session := e.rpc, e.sessions[p.SID]
	e.mu.Unlock()
	if rpc == nil {
		return notConnected()
	}
	if session == nil {
		return &protocol.ErrorBody{Code: protocol.CodeSessionNotFound, Message: "no session " + p.SID}
	}
	if session.Type != "shell" {
		return &protocol.ErrorBody{Code: protocol.CodeBadParams, Message: "session " + p.SID + " is " + session.Type + ", only shell sessions upgrade"}
	}
	var sessionOpt interface{} = p.SID
	if id, err := strconv.Atoi(p.SID); err == nil {
		sessionOpt = id
	}
	if _, err := msfrpc.ExecuteModule(ctx, rpc, msfrpc.PostModuleType, "multi/manage/shell_to_meterpreter", map[string]interface{}{
		"SESSION": sessionOpt, "LHOST": p.LHOST, "LPORT": p.LPORT, "HANDLER": true,
	}); err != nil {
		return mapErr(err)
	}
	e.eventfOpIn(ws, operator, protocol.LevelSuccess, "session %s upgrading to meterpreter via %s:%d", p.SID, p.LHOST, p.LPORT)
	return nil
}
