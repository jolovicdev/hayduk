package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	bruteAttemptCap = 250
	bruteWorkers    = 3
	brutePace       = 100 * time.Millisecond
	bruteMaxHosts   = 256
	bruteMaxList    = 512
	bruteMaxValue   = 512
)

var bruteModuleRe = regexp.MustCompile(`^scanner/(?:[a-z0-9_]+/)+[a-z0-9_]*_login$`)

type bruteAttempt struct {
	host, user, pass string
	port             int
}

type brutePlan struct {
	module   string
	hosts    []string
	userless bool
	attempts []bruteAttempt
	capped   int
}

func buildBrutePlan(p protocol.BruteParams) (brutePlan, error) {
	module := strings.TrimSpace(p.Module)
	if !bruteModuleRe.MatchString(module) {
		return brutePlan{}, fmt.Errorf("module must be a login scanner refname, got %q", p.Module)
	}
	hosts, err := cleanBruteValues(p.Hosts, bruteMaxHosts, 253, true)
	if err != nil {
		return brutePlan{}, fmt.Errorf("hosts: %w", err)
	}
	if len(hosts) == 0 {
		return brutePlan{}, fmt.Errorf("at least one host is required")
	}
	for _, h := range hosts {
		if !validHostToken(h) {
			return brutePlan{}, fmt.Errorf("invalid host %q", h)
		}
	}
	users, err := cleanBruteValues(p.Users, bruteMaxList, bruteMaxValue, true)
	if err != nil {
		return brutePlan{}, fmt.Errorf("users: %w", err)
	}
	passwords, err := cleanBruteValues(p.Passwords, bruteMaxList, bruteMaxValue, false)
	if err != nil {
		return brutePlan{}, fmt.Errorf("passwords: %w", err)
	}
	if !p.Userless && len(users) == 0 {
		return brutePlan{}, fmt.Errorf("at least one username is required")
	}
	if p.Port != 0 && !validPort(p.Port) {
		return brutePlan{}, fmt.Errorf("port must be between 1 and 65535")
	}
	ports := make(map[string]int, len(p.Ports))
	for h, port := range p.Ports {
		if port != 0 && !validPort(port) {
			return brutePlan{}, fmt.Errorf("invalid port %d for %s", port, strings.TrimSpace(h))
		}
		ports[strings.TrimSpace(h)] = port
	}

	passSet := make(map[string]bool, len(passwords)+1)
	passes := make([]string, 0, len(passwords)+1)
	for _, pw := range passwords {
		passSet[pw] = true
		passes = append(passes, pw)
	}
	if p.AddBlank && !passSet[""] {
		passSet[""] = true
		passes = append(passes, "")
	}
	if len(passes) == 0 && (p.Userless || !p.AddUserAsPass) {
		return brutePlan{}, fmt.Errorf("at least one password is required")
	}

	attemptUsers := users
	if p.Userless {
		attemptUsers = []string{""}
	}
	perHost := len(attemptUsers) * len(passes)
	if !p.Userless && p.AddUserAsPass {
		for _, u := range attemptUsers {
			if u != "" && !passSet[u] {
				perHost++
			}
		}
	}
	total := len(hosts) * perHost
	if total == 0 {
		return brutePlan{}, fmt.Errorf("the plan has no attempts")
	}

	plan := brutePlan{module: module, hosts: hosts, userless: p.Userless, attempts: make([]bruteAttempt, 0, min(total, bruteAttemptCap))}
	push := func(host, user, pass string, port int) bool {
		if len(plan.attempts) >= bruteAttemptCap {
			return false
		}
		plan.attempts = append(plan.attempts, bruteAttempt{host: host, user: user, pass: pass, port: port})
		return true
	}
outer:
	for _, host := range hosts {
		port := p.Port
		if port == 0 {
			port = ports[host]
		}
		for _, user := range attemptUsers {
			for _, pass := range passes {
				if !push(host, user, pass, port) {
					break outer
				}
			}
			if !p.Userless && p.AddUserAsPass && user != "" && !passSet[user] && !push(host, user, user, port) {
				break outer
			}
		}
	}
	plan.capped = max(0, total-len(plan.attempts))
	return plan, nil
}

// cleanBruteValues rejects control characters before optional trimming, drops empties, and dedupes in order.
func cleanBruteValues(in []string, maxCount, maxLen int, trim bool) ([]string, error) {
	capHint := min(len(in), maxCount)
	out, seen := make([]string, 0, capHint), make(map[string]bool, capHint)
	for _, raw := range in {
		if strings.ContainsAny(raw, "\r\n\x00") {
			return nil, fmt.Errorf("value contains a control character")
		}
		v := raw
		if trim {
			v = strings.TrimSpace(raw)
		}
		if v == "" || seen[v] {
			continue
		}
		if len(v) > maxLen {
			return nil, fmt.Errorf("value is longer than %d bytes", maxLen)
		}
		if len(out) >= maxCount {
			return nil, fmt.Errorf("more than %d values", maxCount)
		}
		seen[v] = true
		out = append(out, v)
	}
	return out, nil
}

func bruteAttemptOptions(a bruteAttempt, userless bool) map[string]interface{} {
	opts := map[string]interface{}{"RHOSTS": a.host, "THREADS": 1, "PASSWORD": a.pass}
	if a.port > 0 {
		opts["RPORT"] = a.port
	}
	if !userless {
		opts["USERNAME"] = a.user
	}
	return opts
}

func (e *Engine) bruteStart(operator, ws string, p protocol.BruteParams) (json.RawMessage, *protocol.ErrorBody) {
	plan, err := buildBrutePlan(p)
	if err != nil {
		return nil, badParam(err.Error())
	}
	rpc := e.connectedRPC()
	if rpc == nil {
		return nil, notConnected()
	}
	target := plan.hosts[0]
	if len(plan.hosts) > 1 {
		target = fmt.Sprintf("%d hosts", len(plan.hosts))
	}
	id, ctx, eb := e.beginOperation(protocol.OpBrute, operator, ws, target, 0, len(plan.attempts))
	if eb != nil {
		return nil, eb
	}
	go e.runBrute(ctx, rpc, id, operator, ws, plan)
	return mustJSON(protocol.BrutePayload{OperationID: id, Planned: len(plan.attempts), Capped: plan.capped}), nil
}

func (e *Engine) runBrute(ctx context.Context, rpc msfrpc.RPCCaller, opID, operator, ws string, plan brutePlan) {
	status, summary := protocol.OpFailed, "brute force failed"
	defer func() { e.finishOperation(opID, status, summary) }()

	// Validate module metadata and options once instead of per attempt.
	mod, err := msfrpc.LoadModule(ctx, rpc, msfrpc.AuxiliaryModuleType, plan.module)
	if err != nil {
		if ctx.Err() != nil {
			status, summary = e.emitOp(ws, operator, protocol.OpCanceled, protocol.LevelWarn, "brute force canceled before start", "brute force canceled before start")
			return
		}
		sum := fmt.Sprintf("could not load %s: %v", plan.module, err)
		status, summary = e.emitOp(ws, operator, protocol.OpFailed, protocol.LevelError, sum, "brute force failed: "+sum)
		return
	}
	sample := plan.attempts[0]
	for _, a := range plan.attempts[1:] {
		if sample.port != 0 {
			break
		}
		sample.port = a.port
	}
	for k, v := range bruteAttemptOptions(sample, plan.userless) {
		if err := mod.SetOption(k, v); err != nil {
			sum := fmt.Sprintf("invalid option %s for %s: %v", k, plan.module, err)
			status, summary = e.emitOp(ws, operator, protocol.OpFailed, protocol.LevelError, sum, "brute force failed: "+sum)
			return
		}
	}

	credsBefore, sessionsBefore := e.campaignCounts()
	e.eventfOpIn(ws, operator, protocol.LevelInfo, "brute force started: %d attempt(s) with %s", len(plan.attempts), plan.module)

	var next, done, failures atomic.Int64
	var wg sync.WaitGroup
	for range min(bruteWorkers, len(plan.attempts)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= len(plan.attempts) {
					return
				}
				a := plan.attempts[i]
				if _, err := msfrpc.ExecuteModule(ctx, rpc, msfrpc.AuxiliaryModuleType, plan.module, bruteAttemptOptions(a, plan.userless)); err != nil {
					failures.Add(1)
					if ctx.Err() != nil {
						return
					}
				}
				n := int(done.Add(1))
				e.advanceOperation(opID, n, bruteProgress(a, plan.userless))
				if n >= len(plan.attempts) || !sleepCtx(ctx, brutePace) {
					return
				}
			}
		}()
	}
	wg.Wait()

	if ctx.Err() != nil {
		sum := fmt.Sprintf("brute force canceled after %d of %d attempts", done.Load(), len(plan.attempts))
		status, summary = e.emitOp(ws, operator, protocol.OpCanceled, protocol.LevelWarn, sum, sum)
		return
	}
	if err := e.refreshDB(ctx); err != nil {
		e.eventfOpIn(ws, operator, protocol.LevelWarn, "brute force finished, but the workspace refresh failed: %v", err)
	}
	credsAfter, sessionsAfter := e.campaignCounts()
	doneCount, failCount := done.Load(), failures.Load()
	sum := fmt.Sprintf("%d attempt(s), %d failed, %d new credential(s), %d new session(s)",
		doneCount, failCount, max(0, credsAfter-credsBefore), max(0, sessionsAfter-sessionsBefore))
	if doneCount > 0 && failCount == doneCount {
		status, summary = e.emitOp(ws, operator, protocol.OpFailed, protocol.LevelError, sum, "brute force failed: "+sum)
		return
	}
	status, summary = e.emitOp(ws, operator, protocol.OpDone, protocol.LevelSuccess, sum, "brute force finished: "+sum)
}

func bruteProgress(a bruteAttempt, userless bool) string {
	who := a.user
	if userless || who == "" {
		who = "(password)"
	}
	if a.port > 0 {
		return who + " @ " + net.JoinHostPort(a.host, strconv.Itoa(a.port))
	}
	return who + " @ " + a.host
}

func (e *Engine) campaignCounts() (creds, sessions int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.creds), len(e.sessions)
}
