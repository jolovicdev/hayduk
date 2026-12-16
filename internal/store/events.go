package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	eventQueueCap     = 4096
	eventFlushEvery   = 500 * time.Millisecond
	eventFlushBatch   = 64
	maxEventLineBytes = 4 << 20
)

// maxEventFileSize is a variable so tests can force rotation cheaply.
var maxEventFileSize int64 = 32 << 20

// eventLog is an append-only JSONL log owned by one writer goroutine.
type eventLog struct {
	path     string
	ch       chan *protocol.EventEntry
	flushReq chan chan error
	done     chan struct{}
	wg       sync.WaitGroup

	mu            sync.RWMutex // guards closed
	closed        bool
	writeMu       sync.Mutex // guards f, w, size, rotateBackoff, err
	f             *os.File
	w             *bufio.Writer
	size          int64
	rotateBackoff int64
	err           error
	dropped       atomic.Int64
}

func openEventLog(path string) (*eventLog, error) {
	l := &eventLog{
		path:     path,
		ch:       make(chan *protocol.EventEntry, eventQueueCap),
		flushReq: make(chan chan error, 1),
		done:     make(chan struct{}),
	}
	if err := l.openFile(); err != nil {
		return nil, err
	}
	l.wg.Add(1)
	go l.run()
	return l, nil
}

func (l *eventLog) openFile() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.w, l.size = f, bufio.NewWriterSize(f, 32<<10), st.Size()
	return nil
}

func (l *eventLog) finishFlush(closeFile bool) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	l.flushLocked()
	if closeFile {
		l.closeFileLocked()
	}
	return l.err
}

func (l *eventLog) lastErr() error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	return l.err
}

func (l *eventLog) run() {
	defer close(l.done)
	defer l.wg.Done()
	ticker := time.NewTicker(eventFlushEvery)
	defer ticker.Stop()
	pending := 0
	for {
		select {
		case entry, ok := <-l.ch:
			if !ok {
				l.finishFlush(true)
				return
			}
			l.writeEntry(entry)
			if pending++; pending >= eventFlushBatch {
				l.finishFlush(false)
				pending = 0
			}
		case req := <-l.flushReq:
			// Drain queued entries before answering so flushNow is FIFO.
			closing := false
		drain:
			for {
				select {
				case entry, ok := <-l.ch:
					if !ok {
						closing = true
						break drain
					}
					l.writeEntry(entry)
				default:
					break drain
				}
			}
			req <- l.finishFlush(closing)
			if closing {
				return
			}
			pending = 0
		case <-ticker.C:
			l.finishFlush(false)
			pending = 0
		}
	}
}

func (l *eventLog) append(entry *protocol.EventEntry) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return
	}
	select {
	case l.ch <- entry:
	default:
		l.dropped.Add(1)
	}
}

func (l *eventLog) writeEntry(entry *protocol.EventEntry) {
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if l.w == nil {
		l.dropped.Add(1)
		return
	}
	threshold := maxEventFileSize
	if l.rotateBackoff > 0 {
		threshold = l.rotateBackoff
	}
	if l.size >= threshold {
		l.rotateLocked()
		if l.w == nil {
			l.dropped.Add(1)
			return
		}
	}
	n, err := l.w.Write(line)
	if err == nil {
		if err = l.w.WriteByte('\n'); err == nil {
			n++
		}
	}
	if err != nil {
		l.err = err
		return
	}
	l.size += int64(n)
}

func (l *eventLog) rotateLocked() {
	l.flushLocked()
	l.closeFileLocked()
	if err := os.Rename(l.path, l.path+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		l.err = err
		l.rotateBackoff = max(l.size+maxEventFileSize, l.size+1)
		if openErr := l.openFile(); openErr != nil {
			l.err = openErr
		}
		return
	}
	l.rotateBackoff = 0
	if err := l.openFile(); err != nil {
		l.err = err
	}
}

func (l *eventLog) flushLocked() {
	if l.w != nil {
		if err := l.w.Flush(); err != nil {
			l.err = err
		}
	}
}

func (l *eventLog) closeFileLocked() {
	if l.f != nil {
		if err := l.f.Close(); err != nil && l.err == nil {
			l.err = err
		}
	}
	l.f, l.w = nil, nil
}

func (l *eventLog) flushNow() error {
	req := make(chan error, 1)
	select {
	case l.flushReq <- req:
	case <-l.done:
		return l.lastErr()
	}
	select {
	case err := <-req:
		return err
	case <-l.done:
		return l.lastErr()
	}
}

func (l *eventLog) close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.ch)
	l.mu.Unlock()
	l.wg.Wait()
	return l.lastErr()
}

type eventRing struct {
	buf   []*protocol.EventEntry
	limit int
	next  int
	count int
}

func newEventRing(limit int) *eventRing {
	return &eventRing{buf: make([]*protocol.EventEntry, limit), limit: limit}
}

func (r *eventRing) push(e *protocol.EventEntry) {
	if r.limit <= 0 {
		return
	}
	r.buf[r.next] = e
	r.next = (r.next + 1) % r.limit
	if r.count < r.limit {
		r.count++
	}
}

func (r *eventRing) snapshot() []*protocol.EventEntry {
	if r.count == 0 {
		return nil
	}
	out := make([]*protocol.EventEntry, r.count)
	if r.count < r.limit {
		copy(out, r.buf[:r.count])
		return out
	}
	n := copy(out, r.buf[r.next:])
	copy(out[n:], r.buf[:r.next])
	return out
}

func readEventsInto(path string, ring *eventRing) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64<<10)
	for {
		line, tooLong, rerr := readLineLimited(br, maxEventLineBytes)
		if !tooLong {
			if line = bytes.TrimRight(line, "\r\n"); len(line) > 0 {
				var entry protocol.EventEntry
				if json.Unmarshal(line, &entry) == nil {
					ring.push(&entry)
				}
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// readLineLimited reads through the next newline or EOF, capping buffered bytes
// at maxLen. Lines exceeding maxLen are drained and flagged tooLong.
func readLineLimited(br *bufio.Reader, maxLen int) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		frag, rerr := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(frag) > maxLen {
				tooLong, buf = true, nil
			} else if rerr != bufio.ErrBufferFull && len(buf) == 0 {
				line = frag
			} else {
				buf = append(buf, frag...)
			}
		}
		if rerr == bufio.ErrBufferFull {
			continue
		}
		if !tooLong && line == nil {
			line = buf
		}
		return line, tooLong, rerr
	}
}
