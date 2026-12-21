package engine

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

type operatorConsole struct {
	name         string
	console      *msfrpc.ConsoleClient
	loopCtx      context.Context
	cancel       context.CancelFunc
	wake         chan struct{}
	out          []byte
	prompt       string
	writePending bool
	writeGen     uint64
}

func (oc *operatorConsole) signalWake() {
	if oc.wake == nil {
		return
	}
	select {
	case oc.wake <- struct{}{}:
	default:
	}
}

// adaptivePoll steps 25ms -> 75ms -> ceiling, never exceeding ceiling.
type adaptivePoll struct {
	cur, mid, max time.Duration
	fast          time.Duration
}

func newAdaptivePoll(ceiling time.Duration) adaptivePoll {
	if ceiling <= 0 {
		ceiling = 500 * time.Millisecond
	}
	fast := min(25*time.Millisecond, ceiling)
	mid := min(75*time.Millisecond, ceiling)
	return adaptivePoll{cur: fast, fast: fast, mid: mid, max: ceiling}
}

func (p *adaptivePoll) reset() { p.cur = p.fast }

func (p *adaptivePoll) next() time.Duration {
	d := p.cur
	switch {
	case p.cur < p.mid:
		p.cur = p.mid
	case p.cur < p.max:
		p.cur = p.max
	}
	return d
}

func (e *Engine) consoleGeneration(oc *operatorConsole) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return oc.writeGen
}

func (e *Engine) consoleLoop(ctx context.Context, monitor *msfrpc.EventMonitor, oc *operatorConsole) {
	poll := newAdaptivePoll(e.cfg.OutputInterval)
	timer := time.NewTimer(poll.max)
	defer timer.Stop()
	reset := func(d time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(d)
	}
	fastWake := e.cfg.OutputInterval < 10*time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-oc.wake:
			if fastWake {
				poll.reset()
				reset(poll.next())
			}
			continue
		case <-timer.C:
		}
		gen := e.consoleGeneration(oc)
		result, err := oc.console.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, msfrpc.ErrConsoleNotFound) {
				e.recreateConsole(oc)
				return
			}
			e.monitorError(monitor, err)
			reset(poll.next())
			continue
		}
		if result.Busy || result.Data != "" {
			poll.reset()
		}
		e.consoleRead(oc, result, gen)
		reset(poll.next())
	}
}

func (e *Engine) recreateConsole(oc *operatorConsole) {
	e.mu.Lock()
	if e.consoles[oc.name] != oc {
		e.mu.Unlock()
		return
	}
	delete(e.consoles, oc.name)
	oc.cancel()
	runCtx := e.runCtx
	abandoned := e.consoleAbandonedLocked(oc.name)
	e.logfOp(oc.name, protocol.LevelWarn, "console %s disappeared; recreating", oc.console.CID)
	e.mu.Unlock()
	if runCtx != nil && !abandoned {
		go e.ensureConsole(runCtx, oc.name)
	}
}

func (e *Engine) consoleAbandonedLocked(name string) bool {
	return name != "" && e.operators[name] == 0 && e.consoleTimers[name] == nil
}

func (e *Engine) consoleRead(oc *operatorConsole, result *msfrpc.ConsoleReadResult, readGen uint64) {
	data := cleanOutput(result.Data)
	prompt := cleanOutput(result.Prompt)

	e.mu.Lock()
	if e.consoles[oc.name] != oc {
		e.mu.Unlock()
		return
	}
	e.errStreak = 0
	replaced := false
	if oc.prompt != "" && bytes.HasSuffix(oc.out, []byte(oc.prompt)) &&
		(result.Busy || data != "" || prompt != oc.prompt) {
		oc.out = oc.out[:len(oc.out)-len(oc.prompt)]
		replaced = true
	}
	stream := data
	if data != "" {
		oc.out = appendCapped(oc.out, []byte(data))
	}
	staleRead := oc.writePending && readGen != oc.writeGen
	if !result.Busy && prompt != "" && !staleRead && !bytes.HasSuffix(oc.out, []byte(prompt)) {
		oc.out = appendCapped(oc.out, []byte(prompt))
		stream += prompt
	}
	oc.prompt = prompt
	output := string(oc.out)
	willAck := !result.Busy && oc.writePending && readGen == oc.writeGen
	if willAck || replaced {
		if willAck {
			oc.writePending = false
		}
		e.bus.send(protocol.ConsoleUpdate(oc.name, &protocol.ConsoleState{Output: output}))
	} else if stream != "" {
		e.bus.send(protocol.ConsoleOutputMsg{Type: protocol.KindConsoleOutput, Operator: oc.name, Data: stream})
	}
	e.mu.Unlock()
}

func (e *Engine) consoleFor(ctx context.Context, operator string) (*operatorConsole, *protocol.ErrorBody) {
	e.mu.Lock()
	oc, rpc := e.consoles[operator], e.rpc
	e.mu.Unlock()
	if oc != nil {
		return oc, nil
	}
	if rpc == nil {
		return nil, notConnected()
	}
	oc, err := e.ensureConsole(ctx, operator)
	if err != nil {
		return nil, mapErr(err)
	}
	if oc == nil {
		return nil, notConnected()
	}
	return oc, nil
}

func (e *Engine) lookupConsoleState(name string) (*operatorConsole, msfrpc.RPCCaller, context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if oc := e.consoles[name]; oc != nil {
		return oc, e.rpc, e.runCtx
	}
	if e.rpc == nil || e.runCtx == nil || e.consoleAbandonedLocked(name) {
		return nil, nil, nil
	}
	return nil, e.rpc, e.runCtx
}

func (e *Engine) ensureConsole(ctx context.Context, name string) (*operatorConsole, error) {
	if oc, rpc, runCtx := e.lookupConsoleState(name); oc != nil || rpc == nil || runCtx == nil {
		return oc, nil
	}
	e.consoleMu.Lock()
	defer e.consoleMu.Unlock()
	oc, rpc, runCtx := e.lookupConsoleState(name)
	if oc != nil || rpc == nil || runCtx == nil {
		return oc, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	cctx, cancel := context.WithTimeout(runCtx, 15*time.Second)
	defer cancel()
	con, err := msfrpc.CreateConsole(cctx, rpc)
	if err != nil {
		e.eventfOp(name, protocol.LevelWarn, "console for operator %s unavailable: %v", name, err)
		return nil, err
	}
	loopCtx, loopCancel := context.WithCancel(runCtx)
	oc = &operatorConsole{name: name, console: msfrpc.NewConsole(rpc, con.ID), loopCtx: loopCtx, cancel: loopCancel, wake: make(chan struct{}, 1)}

	e.mu.Lock()
	if e.rpc != rpc || e.consoles[name] != nil || e.consoleAbandonedLocked(name) {
		winner := e.consoles[name]
		e.mu.Unlock()
		loopCancel()
		go releaseConsoles(rpc, []string{con.ID})
		return winner, nil
	}
	if e.consoles == nil {
		e.consoles = make(map[string]*operatorConsole)
	}
	e.consoles[name] = oc
	mon := e.monitor
	e.mu.Unlock()
	go e.consoleLoop(loopCtx, mon, oc)
	return oc, nil
}

func releaseConsoles(rpc msfrpc.RPCCaller, ids []string) {
	if rpc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, id := range ids {
		if id != "" {
			_ = msfrpc.DestroyConsole(ctx, rpc, id)
		}
	}
}
