package engine

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func isPermanentAuthError(err error) bool {
	return err != nil && (errors.Is(err, msfrpc.ErrNotAuthenticated) ||
		strings.Contains(strings.ToLower(err.Error()), "login failed"))
}

func (e *Engine) reconnect() {
	e.mu.Lock()
	if e.rpc == nil || e.conn.Status != "connected" || e.connecting {
		e.mu.Unlock()
		return
	}
	gen := e.gen
	opCancels := e.cancelOperationsLocked()
	cancel, dropRPC, dropConsoleIDs, dropRouteCID := e.teardownLinkLocked(false)
	reconnCtx, reconnCancel := context.WithCancel(context.Background())
	e.reconnectCancel = reconnCancel
	e.clearInteractLocked()
	hadListeners := e.clearListenersLocked()
	p := protocol.ConnectParams{
		Host: e.conn.Host, Port: e.conn.Port, SSL: e.conn.SSL,
		Username: e.conn.Username, Password: e.lastPassword,
	}
	e.conn.Status = "reconnecting"
	e.logf(protocol.LevelWarn, "connection lost; reconnecting to %s:%d", p.Host, p.Port)
	e.bus.send(protocol.ConnectionUpdate(e.conn))
	if hadListeners {
		e.bus.send(protocol.ListenersUpdate([]*protocol.ListenerState{}))
	}
	e.mu.Unlock()
	defer func() {
		reconnCancel()
		e.mu.Lock()
		if e.gen == gen {
			e.reconnectCancel = nil
		}
		e.mu.Unlock()
	}()
	for _, opCancel := range opCancels {
		opCancel()
	}
	if cancel != nil {
		cancel()
	}
	go release(dropRPC, dropConsoleIDs, dropRouteCID)

	backoff := time.Second
	const maxBackoff = 10 * time.Second
	for {
		e.mu.Lock()
		abandoned := e.conn.Status == "disconnected" || e.gen != gen
		e.mu.Unlock()
		if abandoned || reconnCtx.Err() != nil {
			return
		}
		err := e.bootstrap(reconnCtx, p, gen)
		if err == nil {
			e.mu.Lock()
			if e.gen == gen+1 {
				e.reconnectCancel, e.conn.Status, e.conn.Error, e.errStreak = nil, "connected", "", 0
				e.logf(protocol.LevelSuccess, "reconnected to %s:%d", p.Host, p.Port)
				e.bus.send(protocol.ConnectionUpdate(e.conn))
				e.broadcastSnapshotsLocked()
			}
			e.mu.Unlock()
			return
		}
		if errors.Is(err, errSuperseded) || reconnCtx.Err() != nil {
			return
		}
		if isPermanentAuthError(err) {
			e.mu.Lock()
			if e.gen == gen {
				e.reconnectCancel, e.lastPassword = nil, ""
				hadRoutes, hadSessions, hadJobs := len(e.routes) > 0, len(e.sessions) > 0, len(e.jobs) > 0
				e.routes, e.preparedAttacks = nil, nil
				e.sessions = make(map[string]*protocol.SessionState)
				e.jobs = make(map[string]*protocol.JobState)
				e.conn.Status, e.conn.Error = "disconnected", err.Error()
				e.logf(protocol.LevelError, "reconnect stopped: authentication failed: %v", err)
				e.bus.send(protocol.ConnectionUpdate(e.conn))
				if hadRoutes {
					e.bus.send(protocol.RoutesUpdate([]*protocol.RouteState{}))
				}
				if hadSessions {
					e.bus.send(protocol.SessionsUpdate(map[string]*protocol.SessionState{}))
				}
				if hadJobs {
					e.bus.send(protocol.JobsUpdate(map[string]*protocol.JobState{}))
				}
			}
			e.mu.Unlock()
			return
		}
		timer := time.NewTimer(backoff)
		select {
		case <-reconnCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}
