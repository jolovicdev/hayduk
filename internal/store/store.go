// Package store persists the parts of a campaign that must outlive the
// process: the event/audit log, the module-rank cache, the listener registry
// and saved connection profiles.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"

	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	eventsFileName    = "events.jsonl"
	rotatedEventsName = "events.jsonl.1"
	ranksFileName     = "ranks.json"
	listenersFileName = "listeners.json"
	profilesFileName  = "profiles.json"
	maxProfiles       = 10
)

// Store is a directory-backed persistence handle safe for concurrent use.
type Store struct {
	dir    string
	events *eventLog
	mu     sync.Mutex // guards JSON snapshots
}

// Open creates the data directory if needed and starts the event writer.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("store: empty data directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: create %s: %w", dir, err)
	}
	events, err := openEventLog(filepath.Join(dir, eventsFileName))
	if err != nil {
		return nil, err
	}
	return &Store{dir: dir, events: events}, nil
}

func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	return s.events.close()
}

func (s *Store) AppendEvent(e *protocol.EventEntry) {
	if s != nil && e != nil {
		s.events.append(e)
	}
}

func (s *Store) Flush() error {
	if s == nil {
		return nil
	}
	return s.events.flushNow()
}

// LoadEvents returns up to limit of the newest persisted events, oldest first.
// Malformed and oversized lines are skipped.
func (s *Store) LoadEvents(limit int) ([]*protocol.EventEntry, error) {
	if s == nil || limit <= 0 {
		return nil, nil
	}
	if s.events != nil {
		s.events.writeMu.Lock()
		defer s.events.writeMu.Unlock()
		s.events.flushLocked()
	}
	ring := newEventRing(limit)
	for _, name := range []string{rotatedEventsName, eventsFileName} {
		if err := readEventsInto(s.path(name), ring); err != nil {
			return nil, err
		}
	}
	return ring.snapshot(), nil
}

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

func saveJSON(s *Store, name string, v any) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeJSONAtomic(s.path(name), v)
}

func loadJSON[T any](s *Store, name string) T {
	var zero T
	if s == nil {
		return zero
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out T
	if err := readJSON(s.path(name), &out); err != nil {
		return zero
	}
	return out
}

func (s *Store) SaveRanks(ranks map[string]string) error {
	return saveJSON(s, ranksFileName, maps.Clone(ranks))
}

func (s *Store) LoadRanks() map[string]string {
	return loadJSON[map[string]string](s, ranksFileName)
}

func (s *Store) SaveListeners(listeners []*protocol.ListenerState) error {
	return saveJSON(s, listenersFileName, listeners)
}

func (s *Store) LoadListeners() []*protocol.ListenerState {
	return loadJSON[[]*protocol.ListenerState](s, listenersFileName)
}

// SaveProfile records a connection (never its password), newest first, capped.
func (s *Store) SaveProfile(p protocol.ProfilePayload) ([]protocol.ProfilePayload, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var profiles []protocol.ProfilePayload
	_ = readJSON(s.path(profilesFileName), &profiles)
	next := make([]protocol.ProfilePayload, 1, min(len(profiles)+1, maxProfiles))
	next[0] = p
	for _, old := range profiles {
		if old.Host == p.Host && old.Port == p.Port && old.Username == p.Username && old.SSL == p.SSL {
			continue
		}
		if len(next) == maxProfiles {
			break
		}
		next = append(next, old)
	}
	if err := writeJSONAtomic(s.path(profilesFileName), next); err != nil {
		return nil, err
	}
	return next, nil
}

func (s *Store) ListProfiles() []protocol.ProfilePayload {
	return loadJSON[[]protocol.ProfilePayload](s, profilesFileName)
}

func writeJSONAtomic(path string, v any) (err error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp, open, renamed := f.Name(), true, false
	defer func() {
		if open {
			_ = f.Close()
		}
		if !renamed {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	open = false
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	renamed = true
	return nil
}

func readJSON(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}
