package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	serviceScanTopPorts     = "1000"
	serviceScanMaxDuration  = 30 * time.Minute
	serviceScanStartGrace   = 30 * time.Second
	serviceScanConsoleWait  = 5 * time.Second
	serviceScanDrainTimeout = 15 * time.Second
	serviceScanRPCTimeout   = 15 * time.Second
	serviceScanMaxPending   = 64 << 10
)

var (
	scanPortPieceRe = regexp.MustCompile(`^[0-9]+(?:-[0-9]+)?$`)
	openPortRe      = regexp.MustCompile(`(?m)(?:^|[\s:])([0-9]{1,5})/(tcp|udp)\s+open(?:\s|$)`)
	scanFailures    = []struct {
		subs []string
		msg  string
	}{
		{[]string{"database not connected", "database isn't connected", "database is not connected"},
			"Metasploit's database is not connected; connect it before scanning services"},
		{[]string{"could not find nmap", "nmap: not found", "nmap not found", "nmap is not installed"},
			"nmap is not installed on the Metasploit host; install nmap or use a portscan module"},
		{[]string{"unknown command: db_nmap", "unknown command db_nmap"},
			"this Metasploit build has no db_nmap command"},
	}
)

func isPlainIP(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Zone() == ""
}

func validHostToken(host string) bool {
	return host != "" && len(host) <= 253 && (validScanHostname(host) || isPlainIP(host))
}

func (e *Engine) emitOp(ws, operator, status, level, summary, msg string) (string, string) {
	e.eventfOpIn(ws, operator, level, "%s", msg)
	return status, summary
}

func addrFam(a netip.Addr) int {
	if a.Is6() {
		return 6
	}
	return 4
}

func parseScanTarget(target string) (norm string, fam int, ok bool) {
	if strings.HasPrefix(target, "-") || len(target) > 253 {
		return "", 0, false
	}
	if addr, err := netip.ParseAddr(target); err == nil && addr.Zone() == "" {
		return addr.String(), addrFam(addr), true
	}
	if strings.Contains(target, "/") {
		if prefix, err := netip.ParsePrefix(target); err == nil && prefix.Addr().Zone() == "" {
			return prefix.String(), addrFam(prefix.Addr()), true
		}
		return "", 0, false
	}
	if !validScanHostname(target) {
		return "", 0, false
	}
	return target, 0, true
}

func normalizeScanTargets(raw string) (string, error) {
	fields := strings.Fields(strings.ReplaceAll(raw, ",", " "))
	if len(fields) == 0 {
		return "", errors.New("target is required")
	}
	if len(fields) > 64 {
		return "", errors.New("too many targets (maximum 64)")
	}
	out := make([]string, 0, len(fields))
	var hasV4, hasV6 bool
	for _, target := range fields {
		norm, fam, ok := parseScanTarget(target)
		if !ok {
			return "", fmt.Errorf("invalid target %q", target)
		}
		hasV4, hasV6 = hasV4 || fam == 4, hasV6 || fam == 6
		out = append(out, norm)
	}
	if hasV4 && hasV6 {
		return "", errors.New("cannot mix IPv4 and IPv6 targets in one scan")
	}
	return strings.Join(out, " "), nil
}

func validScanHostname(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := range len(label) {
			c := label[i]
			alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if (!alnum && c != '-') || (c == '-' && (i == 0 || i == len(label)-1)) {
				return false
			}
		}
	}
	return true
}

func normalizeScanPorts(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 512 {
		return "", errors.New("too many port ranges (maximum 512)")
	}
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || !scanPortPieceRe.MatchString(part) {
			return "", fmt.Errorf("invalid port list %q", raw)
		}
		loText, hiText, isRange := strings.Cut(part, "-")
		lo, err := strconv.Atoi(loText)
		if err != nil || !validPort(lo) {
			return "", fmt.Errorf("invalid port %q", loText)
		}
		if isRange {
			hi, err := strconv.Atoi(hiText)
			if err != nil || hi < lo || !validPort(hi) {
				return "", fmt.Errorf("invalid port range %q", part)
			}
			out = append(out, strconv.Itoa(lo)+"-"+strconv.Itoa(hi))
			continue
		}
		out = append(out, strconv.Itoa(lo))
	}
	return strings.Join(out, ","), nil
}

func serviceScanCommand(target, ports string, skipDiscovery bool) string {
	args := []string{"db_nmap", "-sV", "--version-light", "-T4", "--open"}
	for tok := range strings.FieldsSeq(target) {
		if _, fam, ok := parseScanTarget(tok); ok && fam == 6 {
			args = append(args, "-6")
			break
		}
	}
	if ports != "" {
		args = append(args, "-p", ports)
	} else {
		args = append(args, "--top-ports", serviceScanTopPorts)
	}
	if skipDiscovery {
		args = append(args, "-Pn")
	}
	return strings.Join(append(args, target), " ")
}

func openPortCount(output string) int { return len(openPortRe.FindAllStringSubmatchIndex(output, -1)) }

func serviceScanSpecificFailure(lower string) string {
	for _, f := range scanFailures {
		for _, sub := range f.subs {
			if strings.Contains(lower, sub) {
				return f.msg
			}
		}
	}
	if strings.Contains(lower, "no such file or directory") && strings.Contains(lower, "nmap") {
		return scanFailures[1].msg
	}
	return ""
}

func serviceScanFailure(output string) string {
	lower := strings.ToLower(output)
	if msg := serviceScanSpecificFailure(lower); msg != "" {
		return msg
	}
	if (strings.Contains(lower, "[-] error") || strings.Contains(lower, "[-] unknown command")) && !strings.Contains(lower, "nmap done") {
		return genericScanErr
	}
	return ""
}

const genericScanErr = "db_nmap reported an error; check the target and the Metasploit console"

type scanOutputResult struct {
	openPorts int
	failure   string
}

type scanOutputTracker struct {
	pending, fatalErr                  string
	sawNmapDone, startedScan, hasError bool
	openPorts                          int
}

func (t *scanOutputTracker) feed(rawChunk string) {
	data := t.pending + cleanOutput(rawChunk)
	for {
		line, rest, ok := strings.Cut(data, "\n")
		if !ok {
			break
		}
		t.processLine(line)
		data = rest
	}
	if len(data) > serviceScanMaxPending {
		t.processLine(data[:serviceScanMaxPending])
		data = data[serviceScanMaxPending:]
	}
	t.pending = data
}

func (t *scanOutputTracker) finish() {
	if t.pending != "" {
		t.processLine(t.pending)
		t.pending = ""
	}
}

func (t *scanOutputTracker) processLine(line string) {
	if line == "" {
		return
	}
	lower := strings.ToLower(line)
	if strings.Contains(lower, "nmap done") {
		t.sawNmapDone, t.startedScan = true, true
	} else if strings.Contains(lower, "starting nmap") || strings.Contains(lower, "nmap scan report") {
		t.startedScan = true
	}
	t.openPorts += openPortCount(line)
	if msg := serviceScanSpecificFailure(lower); msg != "" {
		if t.fatalErr == "" {
			t.fatalErr = msg
		}
		t.startedScan = true
		return
	}
	if strings.Contains(lower, "[-] error") || strings.Contains(lower, "[-] unknown command") {
		t.hasError, t.startedScan = true, true
	}
}

func (t *scanOutputTracker) result() scanOutputResult {
	if t.fatalErr == "" && t.hasError && !t.sawNmapDone {
		return scanOutputResult{openPorts: t.openPorts, failure: genericScanErr}
	}
	return scanOutputResult{openPorts: t.openPorts, failure: t.fatalErr}
}

func (e *Engine) servicesScan(_ context.Context, operator, ws string, p protocol.ServiceScanParams) (json.RawMessage, *protocol.ErrorBody) {
	target, err := normalizeScanTargets(p.Target)
	if err != nil {
		return nil, badParam(err.Error())
	}
	ports, err := normalizeScanPorts(p.Ports)
	if err != nil {
		return nil, badParam(err.Error())
	}
	rpc := e.connectedRPC()
	if rpc == nil {
		return nil, notConnected()
	}
	id, ctx, eb := e.beginOperation(protocol.OpScan, operator, ws, target, 0, 0)
	if eb != nil {
		return nil, eb
	}
	go e.runServiceScan(ctx, rpc, id, operator, ws, target, ports, p.SkipDiscovery)
	return mustJSON(protocol.ServiceScanPayload{Target: target, Ports: ports, OperationID: id}), nil
}

func (e *Engine) runServiceScan(ctx context.Context, rpc msfrpc.RPCCaller, opID, operator, ws, target, ports string, skipDiscovery bool) {
	status, summary := protocol.OpFailed, "service scan failed"
	defer func() { e.finishOperation(opID, status, summary) }()

	e.eventfOpIn(ws, operator, protocol.LevelInfo, "service scan started on %s", target)
	res, err := e.runScanConsole(ctx, rpc, serviceScanCommand(target, ports, skipDiscovery))
	if err != nil {
		if ctx.Err() != nil {
			status, summary = e.emitOp(ws, operator, protocol.OpCanceled, protocol.LevelWarn, "service scan canceled", "service scan canceled on "+target)
			return
		}
		msg := "service scan failed: " + err.Error()
		status, summary = e.emitOp(ws, operator, protocol.OpFailed, protocol.LevelError, msg, msg)
		return
	}
	if res.failure != "" {
		msg := "service scan failed: " + res.failure
		status, summary = e.emitOp(ws, operator, protocol.OpFailed, protocol.LevelError, msg, msg)
		return
	}

	before := e.serviceCount()
	if err := e.refreshDB(ctx); err != nil {
		if ctx.Err() != nil {
			status, summary = e.emitOp(ws, operator, protocol.OpCanceled, protocol.LevelWarn, "service scan canceled", "service scan canceled on "+target)
			return
		}
		msg := "service scan finished, but the workspace refresh failed: " + err.Error()
		status, summary = e.emitOp(ws, operator, protocol.OpFailed, protocol.LevelWarn, msg, msg)
		return
	}
	found, added := res.openPorts, e.serviceCount()-before
	switch {
	case found == 0:
		sum := "no open ports found; check the target and port range"
		status, summary = e.emitOp(ws, operator, protocol.OpDone, protocol.LevelWarn, sum, fmt.Sprintf("service scan finished on %s: %s", target, sum))
	case added > 0:
		sum := fmt.Sprintf("%d open port(s), %d new service row(s)", found, added)
		status, summary = e.emitOp(ws, operator, protocol.OpDone, protocol.LevelSuccess, sum, fmt.Sprintf("service scan finished on %s: %d open port(s) detected, %d new service row(s)", target, found, added))
	default:
		sum := fmt.Sprintf("%d open port(s) detected", found)
		status, summary = e.emitOp(ws, operator, protocol.OpDone, protocol.LevelSuccess, sum, fmt.Sprintf("service scan finished on %s: %s", target, sum))
	}
}

func (e *Engine) serviceCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.services)
}

func scanTimeoutErr(ctx, scanCtx context.Context, err error) error {
	if errors.Is(scanCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		return fmt.Errorf("scan exceeded %s", serviceScanMaxDuration)
	}
	return err
}

func (e *Engine) runScanConsole(ctx context.Context, rpc msfrpc.RPCCaller, command string) (scanOutputResult, error) {
	scanCtx, cancelScan := context.WithTimeout(ctx, serviceScanMaxDuration)
	defer cancelScan()

	cctx, ccancel := context.WithTimeout(scanCtx, serviceScanRPCTimeout)
	con, err := msfrpc.CreateConsole(cctx, rpc)
	ccancel()
	if err != nil {
		return scanOutputResult{}, scanTimeoutErr(ctx, scanCtx, err)
	}
	console := msfrpc.NewConsole(rpc, con.ID)
	defer func() {
		if ctx.Err() != nil || scanCtx.Err() != nil {
			ictx, icancel := context.WithTimeout(context.Background(), serviceScanConsoleWait)
			_ = console.Write(ictx, "\x03")
			icancel()
		}
		dctx, dcancel := context.WithTimeout(context.Background(), serviceScanConsoleWait)
		defer dcancel()
		_ = msfrpc.DestroyConsole(dctx, rpc, con.ID)
	}()

	dctx, dcancel := context.WithTimeout(scanCtx, serviceScanDrainTimeout)
	err = e.drainScanConsole(dctx, console)
	dcancel()
	if err != nil {
		return scanOutputResult{}, scanTimeoutErr(ctx, scanCtx, err)
	}
	wctx, wcancel := context.WithTimeout(scanCtx, serviceScanRPCTimeout)
	err = console.Write(wctx, command+"\n")
	wcancel()
	if err != nil {
		return scanOutputResult{}, scanTimeoutErr(ctx, scanCtx, err)
	}

	var tracker scanOutputTracker
	started, idle, step, startedScan := time.Now(), 0, 0, false
	steady := min(e.cfg.OutputInterval, 200*time.Millisecond)
	for {
		if !sleepCtx(scanCtx, adaptivePollDelay(step, steady)) {
			tracker.finish()
			return tracker.result(), scanTimeoutErr(ctx, scanCtx, ctx.Err())
		}
		result, err := readConsoleTimeout(scanCtx, console, serviceScanRPCTimeout)
		if err != nil {
			tracker.finish()
			return tracker.result(), scanTimeoutErr(ctx, scanCtx, err)
		}
		tracker.feed(result.Data)
		startedScan = startedScan || tracker.startedScan || result.Busy
		if result.Busy || result.Data != "" {
			idle, step = 0, 0
			continue
		}
		step++
		if !startedScan {
			if time.Since(started) < serviceScanStartGrace {
				continue
			}
			tracker.finish()
			return tracker.result(), errors.New("scan command produced no output; check that nmap is available on the Metasploit host")
		}
		if idle++; idle >= 3 {
			tracker.finish()
			return tracker.result(), nil
		}
	}
}

func (e *Engine) drainScanConsole(ctx context.Context, console *msfrpc.ConsoleClient) error {
	quiet, step := 0, 0
	steady := min(e.cfg.OutputInterval, 100*time.Millisecond)
	for quiet < 3 {
		if !sleepCtx(ctx, adaptivePollDelay(step, steady)) {
			return ctx.Err()
		}
		result, err := readConsoleTimeout(ctx, console, serviceScanRPCTimeout)
		if err != nil {
			return err
		}
		if result.Busy || result.Data != "" {
			quiet, step = 0, 0
		} else {
			quiet++
			step++
		}
	}
	return nil
}
