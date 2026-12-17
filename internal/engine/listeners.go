package engine

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/protocol"
)

const handlerModule = "multi/handler"

func listenerOptionString(opts map[string]interface{}, key string) string {
	s, _ := opts[key].(string)
	return s
}

func listenerOptionPort(opts map[string]interface{}, key string) int {
	switch v := opts[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	}
	return 0
}

func isListenerJobName(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "handler") || strings.Contains(lower, "web_delivery")
}

type listenerSnap struct {
	seq  uint64
	list []*protocol.ListenerState
}

func (e *Engine) saveListeners(snap listenerSnap) {
	if e.cfg.Store == nil || snap.list == nil {
		return
	}
	e.listenerPersistMu.Lock()
	defer e.listenerPersistMu.Unlock()
	if snap.seq < e.listenerWrittenSeq {
		return
	}
	e.listenerWrittenSeq = snap.seq
	_ = e.cfg.Store.SaveListeners(snap.list)
}

func (e *Engine) listenersToPersistLocked() listenerSnap {
	if e.cfg.Store == nil {
		return listenerSnap{}
	}
	e.listenerPersistSeq++
	return listenerSnap{seq: e.listenerPersistSeq, list: deepSlice(e.listeners)}
}

func (e *Engine) registerListener(operator string, jobID int, payload string, opts map[string]interface{}) {
	if jobID < 0 {
		return
	}
	st := &protocol.ListenerState{
		JobID: strconv.Itoa(jobID), Payload: payload,
		Lhost: listenerOptionString(opts, "LHOST"), Lport: listenerOptionPort(opts, "LPORT"),
		Operator: operator, StartedAt: time.Now().UTC(),
	}
	e.mu.Lock()
	if e.rpc == nil {
		e.mu.Unlock()
		return
	}
	if i := slices.IndexFunc(e.listeners, func(l *protocol.ListenerState) bool { return l != nil && l.JobID == st.JobID }); i >= 0 {
		e.listeners[i] = st
	} else {
		e.listeners = append(e.listeners, st)
	}
	e.bus.send(protocol.ListenersUpdate(deepSlice(e.listeners)))
	persisted := e.listenersToPersistLocked()
	e.mu.Unlock()
	e.saveListeners(persisted)
}

func (e *Engine) removeListenerLocked(jobID string) (bool, listenerSnap) {
	n := len(e.listeners)
	e.listeners = slices.DeleteFunc(e.listeners, func(l *protocol.ListenerState) bool {
		return l != nil && l.JobID == jobID
	})
	if len(e.listeners) == n {
		return false, listenerSnap{}
	}
	return true, e.listenersToPersistLocked()
}

func (e *Engine) seedListenersLocked(loaded []*protocol.ListenerState, liveJobs map[string]string, reconciled bool) listenerSnap {
	e.listeners = nil
	if e.cfg.Store == nil {
		return listenerSnap{}
	}
	kept := make([]*protocol.ListenerState, 0, len(loaded))
	for _, l := range loaded {
		if l == nil {
			continue
		}
		if reconciled {
			if name, live := liveJobs[l.JobID]; !live || !isListenerJobName(name) {
				continue
			}
		}
		kept = append(kept, l)
	}
	e.listeners = kept
	if reconciled {
		return e.listenersToPersistLocked()
	}
	return listenerSnap{}
}

func (e *Engine) clearListenersLocked() bool {
	had := len(e.listeners) > 0
	e.listeners = nil
	return had
}
