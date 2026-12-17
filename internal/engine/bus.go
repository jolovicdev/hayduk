package engine

import (
	"maps"
	"sync"

	"github.com/jolovicdev/hayduk/internal/protocol"
)

const busQueueCap = 8192

type busMsg struct {
	seq int64
	m   protocol.ServerMessage
}

type busSub struct {
	ch       chan protocol.ServerMessage
	after    int64
	filtered bool
	operator string
}

// bus fans messages out without blocking producers; slow subscribers are
// closed so clients reconnect and resnapshot.
type bus struct {
	mu          sync.Mutex
	cond        *sync.Cond
	queue       []busMsg
	subs        map[int]*busSub
	nextID      int
	seq         int64
	stopped     bool
	overflow    bool
	overflowSeq int64
	stopOnce    sync.Once
}

func newBus() *bus {
	b := &bus{subs: make(map[int]*busSub)}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *bus) shutdown() {
	b.stopOnce.Do(func() {
		b.mu.Lock()
		b.stopped = true
		b.cond.Broadcast()
		b.mu.Unlock()
	})
}

func (b *bus) send(m protocol.ServerMessage) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		return
	}
	b.seq++
	b.queue = append(b.queue, busMsg{seq: b.seq, m: m})
	if len(b.queue) > busQueueCap {
		b.overflow, b.overflowSeq, b.queue = true, b.seq, nil
	}
	b.cond.Signal()
}

func (b *bus) subscribe() (int, chan protocol.ServerMessage) { return b.subscribeOpt(false, "") }

func (b *bus) subscribeFor(operator string) (int, chan protocol.ServerMessage) {
	return b.subscribeOpt(true, operator)
}

func (b *bus) subscribeOpt(filtered bool, operator string) (int, chan protocol.ServerMessage) {
	ch := make(chan protocol.ServerMessage, 256)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		close(ch)
		return 0, ch
	}
	b.nextID++
	b.subs[b.nextID] = &busSub{ch: ch, after: b.seq, filtered: filtered, operator: operator}
	return b.nextID, ch
}

func (b *bus) unsubscribe(id int) {
	b.mu.Lock()
	delete(b.subs, id)
	b.mu.Unlock()
}

func (b *bus) setOperator(id int, operator string) {
	b.mu.Lock()
	if s := b.subs[id]; s != nil {
		s.operator = operator
	}
	b.mu.Unlock()
}

func busShouldDeliver(s busSub, m protocol.ServerMessage) bool {
	if !s.filtered {
		return true
	}
	switch v := m.(type) {
	case protocol.Snapshot:
		return v.Operator == s.operator
	case protocol.ConsoleOutputMsg:
		return v.Operator == s.operator
	case protocol.ResourceUpdate:
		return (v.Resource != protocol.ResConsole && v.Resource != protocol.ResInteract) || v.Operator == s.operator
	}
	return true
}

func (b *bus) run() {
	for {
		b.mu.Lock()
		for len(b.queue) == 0 && !b.stopped && !b.overflow {
			b.cond.Wait()
		}
		if b.overflow {
			cutoff := b.overflowSeq
			b.overflow = false
			maps.DeleteFunc(b.subs, func(_ int, s *busSub) bool {
				if s.after < cutoff {
					close(s.ch)
					return true
				}
				return false
			})
			b.mu.Unlock()
			continue
		}
		if len(b.queue) == 0 {
			for _, s := range b.subs {
				close(s.ch)
			}
			clear(b.subs)
			b.mu.Unlock()
			return
		}
		m := b.queue[0]
		b.queue[0] = busMsg{}
		b.queue = b.queue[1:]
		if len(b.queue) == 0 {
			b.queue = nil
		}
		subs := make([]busSub, 0, len(b.subs))
		for _, s := range b.subs {
			subs = append(subs, *s)
		}
		b.mu.Unlock()

		for _, s := range subs {
			if m.seq <= s.after || !busShouldDeliver(s, m.m) {
				continue
			}
			select {
			case s.ch <- m.m:
			default:
				b.drop(s.ch)
			}
		}
	}
}

func (b *bus) drop(ch chan protocol.ServerMessage) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, s := range b.subs {
		if s.ch == ch {
			close(ch)
			delete(b.subs, id)
			return
		}
	}
}
