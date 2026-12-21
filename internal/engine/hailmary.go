package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	hailMaryDefaultPerHost = 10
	hailMaryMaxPerHost     = 50
	hailMaryMaxTotal       = 250
	hailMaryPace           = 500 * time.Millisecond
)

type hailMaryTarget struct {
	host    *protocol.HostState
	matches []protocol.AttackMatch
}

func (e *Engine) hailMary(_ context.Context, operator, ws string, p protocol.HailMaryParams) (json.RawMessage, *protocol.ErrorBody) {
	if len(p.Hosts) == 0 {
		return nil, badParam("no hosts given")
	}
	rpc := e.connectedRPC()
	if rpc == nil {
		return nil, notConnected()
	}
	if e.hasRunningOperation(protocol.OpHailMary) {
		return nil, &protocol.ErrorBody{Code: protocol.CodeBusy, Message: "a " + protocol.OpHailMary + " operation is already running"}
	}
	if p.MaxPerHost <= 0 {
		p.MaxPerHost = hailMaryDefaultPerHost
	} else if p.MaxPerHost > hailMaryMaxPerHost {
		p.MaxPerHost = hailMaryMaxPerHost
	}

	hostSet := make(map[string]bool, len(p.Hosts))
	for _, h := range p.Hosts {
		hostSet[h] = true
	}
	catalogue, exploits, ranks, matchedHosts, services := e.snapshotForAttacks(hostSet)
	if len(matchedHosts) == 0 {
		return nil, badParam("none of those hosts are in the workspace")
	}

	svcsByHost := make(map[string][]*protocol.ServiceState, len(matchedHosts))
	for _, s := range services {
		svcsByHost[s.Host] = append(svcsByHost[s.Host], s)
	}
	if len(catalogue) == 0 && len(exploits) > 0 {
		catalogue = prepareAttacks(exploits)
	}

	targets := make([]hailMaryTarget, 0, len(matchedHosts))
	targetAddrs := make([]string, 0, len(matchedHosts))
	planned := 0
	for _, h := range matchedHosts {
		matches := matchPreparedAttacks(catalogue, svcsByHost[h.Address], h.OSName, ranks)
		if len(matches) > p.MaxPerHost {
			matches = matches[:p.MaxPerHost]
		}
		if len(matches) > 0 {
			rem := hailMaryMaxTotal - planned
			if rem <= 0 {
				continue
			}
			matches = matches[:min(len(matches), rem)]
		}
		planned += len(matches)
		targets = append(targets, hailMaryTarget{host: h, matches: matches})
		targetAddrs = append(targetAddrs, h.Address)
	}

	id, opCtx, eb := e.beginOperation(protocol.OpHailMary, operator, ws, strings.Join(targetAddrs, ","), 0, planned)
	if eb != nil {
		return nil, eb
	}
	go e.runHailMary(opCtx, rpc, id, operator, ws, targets, planned)
	return mustJSON(protocol.HailMaryPayload{Planned: planned, OperationID: id}), nil
}

func (e *Engine) runHailMary(ctx context.Context, rpc msfrpc.RPCCaller, opID, operator, ws string, targets []hailMaryTarget, planned int) {
	status, summary := protocol.OpFailed, "hail mary failed"
	defer func() { e.finishOperation(opID, status, summary) }()

	attempted, launched := 0, 0
	for _, t := range targets {
		if len(t.matches) == 0 {
			e.eventfOpIn(ws, operator, protocol.LevelWarn, "hail mary: no matching exploits for %s", t.host.Address)
			continue
		}
		e.eventfOpIn(ws, operator, protocol.LevelInfo, "hail mary on %s: launching %d exploits", t.host.Address, len(t.matches))
		for _, m := range t.matches {
			if ctx.Err() != nil {
				sum := fmt.Sprintf("hail mary canceled after %d of %d launches", launched, planned)
				status, summary = e.emitOp(ws, operator, protocol.OpCanceled, protocol.LevelWarn, sum, fmt.Sprintf("hail mary aborted after %d launches", launched))
				return
			}
			options := map[string]interface{}{"RHOSTS": t.host.Address}
			if m.Port > 0 {
				options["RPORT"] = m.Port
			}
			if _, eb := e.moduleExecute(ctx, rpc, operator, ws, protocol.ModuleExecuteParams{
				Type: "exploit", Name: m.Name, Options: options,
			}); eb == nil {
				launched++
			}
			attempted++
			e.advanceOperation(opID, attempted, fmt.Sprintf("attempted %d of %d (%d launched)", attempted, planned, launched))
			if attempted >= planned {
				break
			}
			sleepCtx(ctx, hailMaryPace)
		}
	}
	if ctx.Err() != nil {
		sum := fmt.Sprintf("hail mary canceled after %d of %d launches", launched, planned)
		status, summary = e.emitOp(ws, operator, protocol.OpCanceled, protocol.LevelWarn, sum, sum)
		return
	}
	sum := fmt.Sprintf("%d of %d planned launches", launched, planned)
	if planned > 0 && launched == 0 {
		status, summary = e.emitOp(ws, operator, protocol.OpFailed, protocol.LevelWarn, sum, "hail mary finished: "+sum)
		return
	}
	status, summary = e.emitOp(ws, operator, protocol.OpDone, protocol.LevelSuccess, sum, "hail mary finished: "+sum)
}
