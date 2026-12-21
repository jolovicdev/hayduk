package engine

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	autorouteModule = "multi/manage/autoroute"
	routeRPCTimeout = 10 * time.Second
	routeDrainReads = 5
	routeEmptyRetry = 3
)

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// adaptivePollDelay ramps 25ms -> 100ms -> steady so fast replies return immediately.
func adaptivePollDelay(step int, steady time.Duration) time.Duration {
	if steady >= 10*time.Second {
		return steady
	}
	switch step {
	case 0:
		return min(25*time.Millisecond, steady)
	case 1:
		return min(100*time.Millisecond, steady)
	default:
		return steady
	}
}

func readConsoleTimeout(ctx context.Context, con *msfrpc.ConsoleClient, timeout time.Duration) (*msfrpc.ConsoleReadResult, error) {
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return con.Read(rctx)
}

func maskToPrefix(mask string) string {
	addr, err := netip.ParseAddr(mask)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	ones, bits := net.IPMask(addr.AsSlice()).Size()
	if bits == 0 {
		return ""
	}
	return strconv.Itoa(ones)
}

func isNumericSessionID(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func parseRoutes(data string) []*protocol.RouteState {
	var routes []*protocol.RouteState
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[2] != "Session" || !isNumericSessionID(fields[3]) {
			continue
		}
		subnetAddr, err1 := netip.ParseAddr(fields[0])
		maskAddr, err2 := netip.ParseAddr(fields[1])
		if err1 != nil || err2 != nil || subnetAddr.Zone() != "" || maskAddr.Zone() != "" || maskAddr.Is4() != subnetAddr.Is4() {
			continue
		}
		suffix := maskToPrefix(fields[1])
		if suffix == "" {
			suffix = maskAddr.String()
		}
		r := &protocol.RouteState{Subnet: subnetAddr.String() + "/" + suffix, SessionID: fields[3]}
		if key := r.Subnet + " via " + r.SessionID; !seen[key] {
			seen[key] = true
			routes = append(routes, r)
		}
	}
	slices.SortFunc(routes, func(a, b *protocol.RouteState) int {
		return cmp.Or(cmp.Compare(a.Subnet, b.Subnet), cmp.Compare(a.SessionID, b.SessionID))
	})
	return routes
}

func routeKey(r *protocol.RouteState) string { return r.Subnet + " via " + r.SessionID }

func (e *Engine) routeLoop(ctx context.Context, monitor *msfrpc.EventMonitor, console *msfrpc.ConsoleClient) {
	e.drainRouteBanner(ctx, console)
	poll := func() {
		if console == nil {
			console = e.recreateRouteConsole(ctx, monitor, nil)
			if console == nil {
				return
			}
		}
		if e.pollRoutes(ctx, monitor, console) {
			console = e.recreateRouteConsole(ctx, monitor, console)
		}
	}
	poll()
	ticker := time.NewTicker(e.cfg.RouteInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		case <-e.routeKick:
			poll()
		}
	}
}

func (e *Engine) recreateRouteConsole(ctx context.Context, monitor *msfrpc.EventMonitor, old *msfrpc.ConsoleClient) *msfrpc.ConsoleClient {
	e.mu.Lock()
	if e.monitor != monitor || e.rpc == nil || (old != nil && e.routeConsole != old) {
		e.mu.Unlock()
		return nil
	}
	rpc := e.rpc
	if old != nil {
		e.routeConsole = nil
		e.logf(protocol.LevelWarn, "route console %s disappeared; recreating", old.CID)
	}
	e.mu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, routeRPCTimeout)
	con, err := msfrpc.CreateConsole(cctx, rpc)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			e.monitorError(monitor, err)
		}
		return nil
	}
	next := msfrpc.NewConsole(rpc, con.ID)
	e.mu.Lock()
	if e.monitor != monitor || e.rpc != rpc {
		e.mu.Unlock()
		go releaseConsoles(rpc, []string{con.ID})
		return nil
	}
	e.routeConsole = next
	e.mu.Unlock()
	e.drainRouteBanner(ctx, next)
	return next
}

func (e *Engine) drainRouteBanner(ctx context.Context, console *msfrpc.ConsoleClient) {
	for i := range routeDrainReads {
		if ctx.Err() != nil {
			return
		}
		res, err := readConsoleTimeout(ctx, console, routeRPCTimeout)
		if err != nil || (!res.Busy && res.Data == "") || !sleepCtx(ctx, adaptivePollDelay(i, e.cfg.OutputInterval)) {
			return
		}
	}
}

func (e *Engine) kickRoutePoll() {
	select {
	case e.routeKick <- struct{}{}:
	default:
	}
}

func (e *Engine) pollRoutes(ctx context.Context, monitor *msfrpc.EventMonitor, console *msfrpc.ConsoleClient) (recreate bool) {
	wctx, wcancel := context.WithTimeout(ctx, routeRPCTimeout)
	err := console.Write(wctx, "route\n")
	wcancel()
	if err != nil {
		if errors.Is(err, msfrpc.ErrConsoleNotFound) {
			return true
		}
		e.monitorError(monitor, err)
		return false
	}
	var (
		data              string
		res               *msfrpc.ConsoleReadResult
		step, empty, busy int
	)
	for {
		if !sleepCtx(ctx, adaptivePollDelay(step, e.cfg.OutputInterval)) {
			return false
		}
		step++
		if res, err = readConsoleTimeout(ctx, console, routeRPCTimeout); err != nil {
			if errors.Is(err, msfrpc.ErrConsoleNotFound) {
				return true
			}
			e.monitorError(monitor, err)
			return false
		}
		data += res.Data
		if !res.Busy && data == "" && empty < routeEmptyRetry {
			empty++
			continue
		}
		if res.Busy && busy < 10 {
			busy++
			continue
		}
		break
	}
	if res.Busy {
		return false
	}
	cleaned := cleanOutput(data)
	lower := strings.ToLower(cleaned)
	if !strings.Contains(lower, "routing table") && !strings.Contains(lower, "no routes") {
		return false
	}
	routes := parseRoutes(cleaned)

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.routeConsole != console || slices.EqualFunc(e.routes, routes, func(a, b *protocol.RouteState) bool { return *a == *b }) {
		return false
	}
	routeSet := func(list []*protocol.RouteState) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, r := range list {
			m[routeKey(r)] = true
		}
		return m
	}
	current, next := routeSet(e.routes), routeSet(routes)
	for _, r := range e.routes {
		if !next[routeKey(r)] {
			e.logf(protocol.LevelInfo, "route removed: %s through session %s", r.Subnet, r.SessionID)
		}
	}
	for _, r := range routes {
		if !current[routeKey(r)] {
			e.logf(protocol.LevelInfo, "route added: %s through session %s", r.Subnet, r.SessionID)
		}
	}
	e.routes = routes
	e.bus.send(protocol.RoutesUpdate(routes))
	return false
}
