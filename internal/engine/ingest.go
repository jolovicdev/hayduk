package engine

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func (e *Engine) ingest(m *msfrpc.EventMonitor, ch <-chan msfrpc.Event) {
	for ev := range ch {
		switch ev.Type {
		case msfrpc.EventSessionOpened:
			e.sessionOpened(m, ev)
		case msfrpc.EventSessionClosed:
			e.sessionClosed(m, ev)
		case msfrpc.EventSessionOutput:
			e.sessionOutput(m, ev)
		case msfrpc.EventJobStarted:
			e.jobChanged(m, ev.Job.ID, ev.Job.Name, true)
		case msfrpc.EventJobStopped:
			e.jobChanged(m, ev.Job.ID, ev.Job.Name, false)
		case msfrpc.EventError:
			e.monitorError(m, ev.Err)
		}
	}
}

func (e *Engine) setSessionTagLocked(sid string, tag sessionTag) {
	if e.sessionTags == nil {
		e.sessionTags = make(map[string]sessionTag)
	}
	e.sessionTags[sid] = tag
}

func (e *Engine) sessionOpened(m *msfrpc.EventMonitor, ev msfrpc.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if m != e.monitor {
		return
	}
	if _, exists := e.sessions[ev.SessionID]; exists {
		return
	}
	st := sessionState(ev.SessionID, ev.Session, e.conn.Workspace)
	exploitUUID := ""
	if ev.Session != nil {
		exploitUUID = ev.Session.ExploitUUID
	}
	operator := e.markExploitSessionWithIDLocked(ev.SessionID, st.ViaExploit, exploitUUID)
	st.OpenedBy = operator
	e.setSessionTagLocked(ev.SessionID, sessionTag{workspace: st.Workspace, uuid: st.UUID, operator: operator})
	e.sessions[ev.SessionID] = st
	e.logfOp(operator, protocol.LevelSuccess, "session %s opened (%s) on %s via %s",
		ev.SessionID, st.Type, hostLabel(st.TargetHost), st.ViaExploit)
	e.bus.send(protocol.SessionsUpdate(copyMap(e.sessions)))
}

func sessionState(id string, s *msfrpc.Session, ws string) *protocol.SessionState {
	st := &protocol.SessionState{ID: id, OpenedAt: time.Now().UTC(), Workspace: ws}
	if s == nil {
		return st
	}
	st.Type, st.TunnelPeer = s.Type, s.TunnelPeer
	st.ViaExploit, st.ViaPayload = s.ViaExploit, s.ViaPayload
	st.Info, st.Username, st.UUID = s.Info, daemonSessionUsername(s), s.UUID
	st.TargetHost, st.SessionHost = cleanSessionHost(s.TargetHost), cleanSessionHost(s.SessionHost)
	if st.TargetHost == "" {
		st.TargetHost = sessionTargetHost(s)
	}
	return st
}

func (e *Engine) sessionClosed(m *msfrpc.EventMonitor, ev msfrpc.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if m != e.monitor {
		return
	}
	if _, exists := e.sessions[ev.SessionID]; !exists {
		return
	}
	e.removeSessionLocked(ev.SessionID)
	e.logf(protocol.LevelWarn, "session %s closed", ev.SessionID)
	e.dropSessionViewsLocked(ev.SessionID)
	e.bus.send(protocol.SessionsUpdate(copyMap(e.sessions)))
}

func (e *Engine) dropSessionViewsLocked(sid string) {
	delete(e.interactBufs, sid)
	for op, sids := range e.attached {
		if !sids[sid] {
			continue
		}
		delete(sids, sid)
		if e.interactActive[op] == sid {
			delete(e.interactActive, op)
			e.bus.send(protocol.InteractUpdate(op, &protocol.InteractState{}))
		}
	}
	e.syncSessionWatchLocked(e.monitor, sid)
}

func (e *Engine) reconcileSessions(ctx context.Context) {
	rpc := e.connectedRPC()
	if rpc == nil {
		return
	}
	snapshotAt := time.Now()
	live, err := msfrpc.ListSessions(ctx, rpc)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rpc != rpc {
		return
	}
	e.errStreak = 0
	changed := false
	for sid, st := range e.sessions {
		ds, listed := live[sid]
		if !listed {
			if !st.OpenedAt.After(snapshotAt) {
				e.removeSessionLocked(sid)
				e.logf(protocol.LevelWarn, "session %s closed", sid)
				e.dropSessionViewsLocked(sid)
				changed = true
			}
			continue
		}
		next := *st
		if !enrichSessionState(&next, ds) {
			continue
		}
		e.sessions[sid] = &next
		if next.UUID != "" {
			if tag := e.sessionTags[sid]; tag.uuid == "" {
				tag.uuid = next.UUID
				if tag.workspace == "" {
					tag.workspace = next.Workspace
				}
				if tag.operator == "" {
					tag.operator = next.OpenedBy
				}
				e.setSessionTagLocked(sid, tag)
			}
		}
		changed = true
	}
	if changed {
		e.bus.send(protocol.SessionsUpdate(copyMap(e.sessions)))
	}
}

func (e *Engine) removeSessionLocked(sid string) {
	delete(e.sessions, sid)
	delete(e.sessionTags, sid)
}

func (e *Engine) sessionOutput(m *msfrpc.EventMonitor, ev msfrpc.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if m != e.monitor || e.toolBusy[ev.SessionID] {
		return
	}
	if _, attached := e.interactBufs[ev.SessionID]; !attached {
		return
	}
	if data := cleanOutput(ev.Data); data != "" {
		e.interactBufs[ev.SessionID] = appendCapped(e.interactBufs[ev.SessionID], []byte(data))
		e.bus.send(protocol.SessionOutputMsg{Type: protocol.KindSessionOutput, SID: ev.SessionID, Data: data})
	}
}

func (e *Engine) jobChanged(m *msfrpc.EventMonitor, id, name string, started bool) {
	e.mu.Lock()
	if m != e.monitor {
		e.mu.Unlock()
		return
	}
	var listenerPersist listenerSnap
	listenersChanged := false
	if started {
		if _, exists := e.jobs[id]; exists {
			e.mu.Unlock()
			return
		}
		e.jobs[id] = &protocol.JobState{ID: id, Name: name, StartedAt: time.Now().UTC()}
		e.logf(protocol.LevelInfo, "job %s started (%s)", id, name)
	} else {
		delete(e.jobs, id)
		e.finishExploitJobLocked(id)
		listenersChanged, listenerPersist = e.removeListenerLocked(id)
		e.logf(protocol.LevelInfo, "job %s stopped", id)
	}
	e.bus.send(protocol.JobsUpdate(copyMap(e.jobs)))
	if listenersChanged {
		e.bus.send(protocol.ListenersUpdate(deepSlice(e.listeners)))
	}
	e.mu.Unlock()
	e.saveListeners(listenerPersist)
	if !started && strings.Contains(name, "manage/autoroute") {
		e.kickRoutePoll()
	}
}

const monitorErrLogCooldown = 30 * time.Second

func (e *Engine) monitorError(m *msfrpc.EventMonitor, err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, msfrpc.ErrSessionNotFound) {
		return
	}
	e.mu.Lock()
	if m != e.monitor {
		e.mu.Unlock()
		return
	}
	e.errStreak++
	msg := err.Error()
	now := time.Now()
	if e.errStreak == 1 && (msg != e.lastErrText || now.Sub(e.lastErrAt) >= monitorErrLogCooldown) {
		e.lastErrText, e.lastErrAt = msg, now
		e.logf(protocol.LevelWarn, "rpc error: %v", err)
	}
	reconnect := e.errStreak >= errStreakLimit && e.rpc != nil && e.conn.Status == "connected"
	e.mu.Unlock()
	if reconnect {
		go e.reconnect()
	}
}

func appendCapped(buf, data []byte) []byte {
	buf = append(buf, data...)
	if len(buf) > streamCap {
		buf = buf[len(buf)-streamCap:]
	}
	return buf
}

func hostLabel(host string) string {
	if host == "" {
		return "unknown host"
	}
	return host
}
