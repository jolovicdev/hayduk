package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/jolovicdev/hayduk/internal/protocol"
)

const operationHistoryCap = 50

type operation struct {
	st     protocol.OperationState
	cancel context.CancelFunc
}

func (e *Engine) beginOperation(kind, operator, ws, target string, start, total int) (string, context.Context, *protocol.ErrorBody) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rpc == nil || e.runCtx == nil {
		return "", nil, notConnected()
	}
	if e.hasRunningOperationLocked(kind) {
		return "", nil, &protocol.ErrorBody{Code: protocol.CodeBusy, Message: "a " + kind + " operation is already running"}
	}
	if e.operations == nil {
		e.operations = make(map[string]*operation)
	}
	e.opSeq++
	id := "op-" + strconv.FormatUint(e.opSeq, 10)
	ctx, cancel := context.WithCancel(e.runCtx)
	e.operations[id] = &operation{
		st: protocol.OperationState{
			ID: id, Kind: kind, Status: protocol.OpRunning,
			Operator: operator, Workspace: ws, Target: target,
			Done: start, Total: total, StartedAt: time.Now().UTC(),
		},
		cancel: cancel,
	}
	e.pruneOperationsLocked()
	e.bus.send(protocol.OperationsUpdate(e.operationListLocked()))
	return id, ctx, nil
}

func (e *Engine) hasRunningOperationLocked(kind string) bool {
	for _, op := range e.operations {
		if op.st.Kind == kind && op.st.Status == protocol.OpRunning {
			return true
		}
	}
	return false
}

func (e *Engine) hasRunningOperation(kind string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.hasRunningOperationLocked(kind)
}

func (e *Engine) advanceOperation(id string, done int, summary string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	op := e.operations[id]
	if op == nil || op.st.Status != protocol.OpRunning {
		return
	}
	if done >= 0 && done > op.st.Done {
		op.st.Done = done
	}
	if summary != "" {
		op.st.Summary = summary
	}
	e.bus.send(protocol.OperationsUpdate(e.operationListLocked()))
}

func (e *Engine) finishOperation(id, status, summary string) {
	e.mu.Lock()
	op := e.operations[id]
	if op == nil || op.st.Status != protocol.OpRunning {
		e.mu.Unlock()
		return
	}
	if status == protocol.OpDone && op.st.Total > 0 {
		op.st.Done = op.st.Total
	}
	op.st.Status, op.st.Summary, op.st.FinishedAt = status, summary, time.Now().UTC()
	cancel := op.cancel
	op.cancel = nil
	e.bus.send(protocol.OperationsUpdate(e.operationListLocked()))
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (e *Engine) cancelOperation(id string) *protocol.ErrorBody {
	e.mu.Lock()
	op := e.operations[id]
	if op == nil {
		e.mu.Unlock()
		return badParam("no operation " + id)
	}
	if op.st.Status != protocol.OpRunning || op.cancel == nil {
		e.mu.Unlock()
		return badParam("operation " + id + " is not running")
	}
	cancel := op.cancel
	e.mu.Unlock()
	cancel()
	return nil
}

func (e *Engine) cancelOperationsLocked() []context.CancelFunc {
	var cancels []context.CancelFunc
	now := time.Now().UTC()
	for _, op := range e.operations {
		if op.st.Status != protocol.OpRunning {
			continue
		}
		if op.cancel != nil {
			cancels = append(cancels, op.cancel)
			op.cancel = nil
		}
		op.st.Status, op.st.Summary, op.st.FinishedAt = protocol.OpCanceled, "connection ended", now
	}
	if len(cancels) > 0 {
		e.bus.send(protocol.OperationsUpdate(e.operationListLocked()))
	}
	return cancels
}

func (e *Engine) operationListLocked() []*protocol.OperationState {
	out := make([]*protocol.OperationState, 0, len(e.operations))
	for _, op := range e.operations {
		st := op.st
		out = append(out, &st)
	}
	slices.SortStableFunc(out, func(a, b *protocol.OperationState) int {
		if ra, rb := a.Status == protocol.OpRunning, b.Status == protocol.OpRunning; ra != rb {
			if ra {
				return -1
			}
			return 1
		}
		if c := b.StartedAt.Compare(a.StartedAt); c != 0 {
			return c
		}
		return cmp.Compare(b.ID, a.ID)
	})
	return out
}

func (e *Engine) pruneOperationsLocked() {
	var finished []*operation
	for _, op := range e.operations {
		if op.st.Status != protocol.OpRunning {
			finished = append(finished, op)
		}
	}
	if len(finished) <= operationHistoryCap {
		return
	}
	slices.SortFunc(finished, func(a, b *operation) int {
		return a.st.StartedAt.Compare(b.st.StartedAt)
	})
	for _, op := range finished[:len(finished)-operationHistoryCap] {
		delete(e.operations, op.st.ID)
	}
}

func (e *Engine) operationByID(id string) *protocol.OperationState {
	e.mu.Lock()
	defer e.mu.Unlock()
	if op := e.operations[id]; op != nil {
		st := op.st
		return &st
	}
	return nil
}

func (e *Engine) operationsCancel(params json.RawMessage) (json.RawMessage, *protocol.ErrorBody) {
	var p protocol.OperationRefParams
	if eb := parseParams(params, &p); eb != nil {
		return nil, eb
	}
	if p.ID == "" {
		return nil, badParam("id is required")
	}
	if eb := e.cancelOperation(p.ID); eb != nil {
		return nil, eb
	}
	return mustJSON(e.operationByID(p.ID)), nil
}
