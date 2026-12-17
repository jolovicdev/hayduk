package engine

import (
	"maps"
	"slices"
	"time"

	"github.com/jolovicdev/hayduk/internal/protocol"
)

func (e *Engine) OperatorJoin(name string)  { e.operatorDelta(name, 1) }
func (e *Engine) OperatorLeave(name string) { e.operatorDelta(name, -1) }

func (e *Engine) operatorDelta(name string, delta int) {
	if name == "" {
		return
	}
	e.mu.Lock()
	if e.operators == nil {
		e.operators = make(map[string]int)
	}
	prev := e.operators[name]
	next := prev + delta
	becamePresent, becameAbsent := false, false
	switch {
	case next <= 0 && prev > 0:
		delete(e.operators, name)
		e.logf(protocol.LevelInfo, "operator %s left", name)
		becameAbsent = true
	case next > 0 && prev == 0:
		e.operators[name] = next
		e.logf(protocol.LevelInfo, "operator %s joined", name)
		becamePresent = true
		if t := e.consoleTimers[name]; t != nil {
			t.Stop()
			delete(e.consoleTimers, name)
		}
	case next > 0:
		e.operators[name] = next
	}
	if becamePresent || becameAbsent {
		e.bus.send(protocol.OperatorsUpdate(e.operatorListLocked()))
	}
	if becameAbsent {
		e.scheduleConsoleDropLocked(name)
	}
	rpc, runCtx := e.rpc, e.runCtx
	e.mu.Unlock()
	if becamePresent && rpc != nil {
		go e.ensureConsole(runCtx, name)
	}
}

func (e *Engine) scheduleConsoleDropLocked(name string) {
	if e.operators[name] > 0 {
		return
	}
	if e.consoleTimers == nil {
		e.consoleTimers = make(map[string]*time.Timer)
	}
	if e.consoleTimerGen == nil {
		e.consoleTimerGen = make(map[string]uint64)
	}
	if old := e.consoleTimers[name]; old != nil {
		old.Stop()
	}
	gen := e.consoleTimerGen[name] + 1
	e.consoleTimerGen[name] = gen
	e.consoleTimers[name] = time.AfterFunc(e.cfg.ConsoleLinger, func() { e.dropOperatorConsole(name, gen) })
}

func (e *Engine) dropOperatorConsole(name string, gen uint64) {
	e.mu.Lock()
	if e.consoleTimers[name] == nil || e.consoleTimerGen[name] != gen || e.operators[name] > 0 {
		e.mu.Unlock()
		return
	}
	delete(e.consoleTimers, name)
	oc := e.consoles[name]
	delete(e.consoles, name)
	cid := ""
	if oc != nil {
		oc.cancel()
		cid = oc.console.CID
	}
	rpc, mon := e.rpc, e.monitor
	for _, sid := range e.detachOperatorLocked(name) {
		e.syncSessionWatchLocked(mon, sid)
	}
	e.mu.Unlock()
	if cid != "" && rpc != nil {
		go releaseConsoles(rpc, []string{cid})
	}
}

func (e *Engine) detachOperatorLocked(name string) []string {
	var unwatch []string
	for sid := range e.attached[name] {
		if !e.sessionHeldByOtherLocked(name, sid) {
			delete(e.interactBufs, sid)
			unwatch = append(unwatch, sid)
		}
	}
	delete(e.attached, name)
	delete(e.interactActive, name)
	return unwatch
}

func (e *Engine) sessionHeldByOtherLocked(name, sid string) bool {
	for op, sids := range e.attached {
		if op != name && sids[sid] {
			return true
		}
	}
	return false
}

func (e *Engine) sessionHeldLocked(sid string) bool { return e.sessionHeldByOtherLocked("\x00", sid) }

func (e *Engine) operatorListLocked() []string {
	return slices.Sorted(maps.Keys(e.operators))
}
