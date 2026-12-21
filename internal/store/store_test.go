package store

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jolovicdev/hayduk/internal/protocol"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testEvent(seq int64, text string) *protocol.EventEntry {
	return &protocol.EventEntry{
		Seq: seq, Time: time.Date(2026, 11, 4, 12, 0, int(seq), 0, time.UTC),
		Level: protocol.LevelInfo, Text: text, Operator: "dana", Workspace: "default",
	}
}

func TestEventLogRoundtripAndSequence(t *testing.T) {
	st := openTestStore(t)
	for i := int64(1); i <= 3; i++ {
		st.AppendEvent(testEvent(i, fmt.Sprintf("event %d", i)))
	}
	if err := st.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	events, err := st.LoadEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Seq != 1 || events[2].Text != "event 3" {
		t.Fatalf("events %+v", events)
	}
	if events[2].Operator != "dana" || events[2].Workspace != "default" {
		t.Fatalf("attribution lost: %+v", events[2])
	}
}

func TestEventLogLimitKeepsNewest(t *testing.T) {
	st := openTestStore(t)
	for i := int64(1); i <= 5; i++ {
		st.AppendEvent(testEvent(i, fmt.Sprintf("event %d", i)))
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	events, err := st.LoadEvents(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Seq != 4 || events[1].Seq != 5 {
		t.Fatalf("newest events %+v", events)
	}
}

func TestEventLogSkipsMalformedLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, eventsFileName)
	content := `{"seq":1,"level":"info","text":"good one"}
not json
{"seq":2,"level":"info","text":"good two"}
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	events, err := st.LoadEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Text != "good one" || events[1].Text != "good two" {
		t.Fatalf("events %+v", events)
	}
}

func TestEventLogRotates(t *testing.T) {
	old := maxEventFileSize
	maxEventFileSize = 120
	t.Cleanup(func() { maxEventFileSize = old })

	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for i := int64(1); i <= 3; i++ {
		st.AppendEvent(testEvent(i, fmt.Sprintf("rotation %d", i)))
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, rotatedEventsName)); err != nil {
		t.Fatalf("no rotated log: %v", err)
	}
	events, err := st.LoadEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("rotation lost events: %+v", events)
	}
}

func TestSnapshotsRoundtrip(t *testing.T) {
	st := openTestStore(t)
	if err := st.SaveRanks(map[string]string{"exploit/windows/smb/ms17_010": "great"}); err != nil {
		t.Fatal(err)
	}
	if ranks := st.LoadRanks(); ranks["exploit/windows/smb/ms17_010"] != "great" {
		t.Fatalf("ranks %+v", ranks)
	}

	listeners := []*protocol.ListenerState{{
		JobID: "3", Payload: "windows/x64/meterpreter/reverse_tcp",
		Lhost: "10.0.0.99", Lport: 4444, Operator: "dana",
	}}
	if err := st.SaveListeners(listeners); err != nil {
		t.Fatal(err)
	}
	if got := st.LoadListeners(); len(got) != 1 || got[0].JobID != "3" || got[0].Lport != 4444 {
		t.Fatalf("listeners %+v", got)
	}
}

func TestProfilesUpsertNewestFirstAndCapped(t *testing.T) {
	st := openTestStore(t)
	for i := 0; i < maxProfiles+3; i++ {
		_, err := st.SaveProfile(protocol.ProfilePayload{
			Host: fmt.Sprintf("10.0.0.%d", i), Port: 55553, Username: "msf",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	profiles := st.ListProfiles()
	if len(profiles) != maxProfiles {
		t.Fatalf("profiles %d, want cap %d", len(profiles), maxProfiles)
	}
	if profiles[0].Host != fmt.Sprintf("10.0.0.%d", maxProfiles+2) {
		t.Fatalf("newest profile not first: %+v", profiles[0])
	}

	// saving an existing endpoint moves it to the front without duplicating
	_, err := st.SaveProfile(protocol.ProfilePayload{Host: profiles[1].Host, Port: 55553, Username: "msf"})
	if err != nil {
		t.Fatal(err)
	}
	got := st.ListProfiles()
	if len(got) != maxProfiles || got[0].Host != profiles[1].Host {
		t.Fatalf("upsert result %+v", got)
	}
}

func TestCloseIsIdempotentAndStopsAppends(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	st.AppendEvent(testEvent(1, "after close")) // must not panic
}

func TestOpenRejectsEmptyDir(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("empty data dir accepted")
	}
}

func TestLoadEventsNilAndInvalidLimit(t *testing.T) {
	var nilStore *Store
	if got := nilStore.Dir(); got != "" {
		t.Fatalf("nil Dir() = %q, want empty", got)
	}
	if evs, err := nilStore.LoadEvents(10); err != nil || evs != nil {
		t.Fatalf("nil LoadEvents = (%v, %v), want (nil, nil)", evs, err)
	}
	st := openTestStore(t)
	if evs, err := st.LoadEvents(0); err != nil || evs != nil {
		t.Fatalf("limit=0 LoadEvents = (%v, %v), want (nil, nil)", evs, err)
	}
}

func TestLoadEventsSkipsOversizedLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, eventsFileName)
	big := make([]byte, maxEventLineBytes+128)
	for i := range big {
		big[i] = 'a'
	}
	content := `{"seq":1,"level":"info","text":"before"}` + "\n" +
		`{"seq":2,"level":"info","text":"` + string(big) + `"}` + "\n" +
		`{"seq":3,"level":"info","text":"after"}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	events, err := st.LoadEvents(10)
	if err != nil {
		t.Fatalf("LoadEvents failed on oversized line: %v", err)
	}
	if len(events) != 2 || events[0].Text != "before" || events[1].Text != "after" {
		t.Fatalf("events = %+v, want [before, after]", events)
	}
}

func TestLoadEventsRingBufferExactCapacity(t *testing.T) {
	dir := t.TempDir()
	rot := `{"seq":1,"level":"info","text":"e1"}` + "\n" +
		`{"seq":2,"level":"info","text":"e2"}` + "\n"
	cur := `{"seq":3,"level":"info","text":"e3"}` + "\n" +
		`{"seq":4,"level":"info","text":"e4"}` + "\n" +
		`{"seq":5,"level":"info","text":"e5"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, rotatedEventsName), []byte(rot), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, eventsFileName), []byte(cur), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	events, err := st.LoadEvents(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || cap(events) != 3 {
		t.Fatalf("len=%d cap=%d, want 3/3", len(events), cap(events))
	}
	if events[0].Seq != 3 || events[1].Seq != 4 || events[2].Seq != 5 {
		t.Fatalf("unexpected sequence: %+v", events)
	}
}

func TestEventLogRotationErrorBacksOff(t *testing.T) {
	old := maxEventFileSize
	maxEventFileSize = 100
	t.Cleanup(func() { maxEventFileSize = old })

	dir := t.TempDir()
	// Make events.jsonl.1 a non-empty directory so os.Rename fails.
	blocker := filepath.Join(dir, rotatedEventsName)
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocker, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for i := int64(1); i <= 5; i++ {
		st.AppendEvent(testEvent(i, fmt.Sprintf("backoff test event %d", i)))
	}
	flushErr := st.Flush()
	if flushErr == nil {
		t.Fatal("expected rotation error from Flush()")
	}
	st.events.writeMu.Lock()
	backoff := st.events.rotateBackoff
	st.events.writeMu.Unlock()
	if backoff <= maxEventFileSize {
		t.Fatalf("expected rotateBackoff > %d, got %d", maxEventFileSize, backoff)
	}
}

func TestLoadEventsConcurrentWithRotation(t *testing.T) {
	old := maxEventFileSize
	maxEventFileSize = 450
	t.Cleanup(func() { maxEventFileSize = old })

	st := openTestStore(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := int64(1); i <= 60; i++ {
			st.AppendEvent(testEvent(i, fmt.Sprintf("concurrent event %d", i)))
			if i%10 == 0 {
				_ = st.Flush()
			}
		}
	}()
	for i := 0; i < 40; i++ {
		if _, err := st.LoadEvents(5); err != nil {
			t.Fatalf("concurrent LoadEvents: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	<-done
	if err := st.Flush(); err != nil {
		t.Fatalf("final flush: %v", err)
	}
	events, err := st.LoadEvents(5)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 5 || events[len(events)-1].Seq != 60 {
		t.Fatalf("events = %+v, want 5 events ending at seq 60", events)
	}
}

func TestWriteJSONAtomicCleansTempAndSets0600(t *testing.T) {
	st := openTestStore(t)
	if err := st.SaveRanks(map[string]string{"a/b": "excellent"}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(st.Dir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Fatalf("stale temp file left behind: %s", e.Name())
		}
	}
	info, err := os.Stat(filepath.Join(st.Dir(), ranksFileName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ranks.json perm = %04o, want 0600", info.Mode().Perm())
	}
}
