package engine

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
)

// The error streak counts consecutive failures; a successful db round trip
// resets it.
func TestSuccessfulRefreshClearsMonitorErrorStreak(t *testing.T) {
	e := connectedEngine(t, stdFake())

	e.mu.Lock()
	mon := e.monitor
	e.mu.Unlock()
	e.monitorError(mon, errors.New("transient blip one"))
	e.monitorError(mon, errors.New("transient blip two"))

	if err := e.refreshDB(context.Background()); err != nil {
		t.Fatalf("refresh failed: %v", err)
	}

	e.mu.Lock()
	streak := e.errStreak
	e.mu.Unlock()
	if streak != 0 {
		t.Fatalf("a successful db round trip must clear the error streak, got %d", streak)
	}
}

// msf caps unpaged db.* reads at 100 rows; the refresh walks the pages.
func TestRefreshFetchesAllDatabasePages(t *testing.T) {
	e := testEngine(t)
	f := stdFake()
	e.rpc = f
	for _, table := range []struct {
		method msfrpc.Method
		key    string
	}{
		{msfrpc.DbHosts, "hosts"}, {msfrpc.DbServices, "services"}, {msfrpc.DbCreds, "creds"}, {msfrpc.DbLoots, "loots"},
	} {
		f.set(table.method, func(args ...interface{}) (interface{}, error) {
			opts := args[0].(map[string]interface{})
			limit, offset := 100, 0
			if v, ok := opts["limit"].(int); ok {
				limit = v
			}
			if v, ok := opts["offset"].(int); ok {
				offset = v
			}
			rows := []interface{}{}
			for i := offset; i < 105 && i < offset+limit; i++ {
				rows = append(rows, map[string]interface{}{
					"address": fmt.Sprintf("10.0.0.%d", i+1), "host": "10.0.0.1", "name": fmt.Sprintf("row-%d", i),
				})
			}
			return map[string]interface{}{table.key: rows}, nil
		})
	}
	if err := e.refreshDB(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := e.State()
	for name, n := range map[string]int{"hosts": len(s.Hosts), "services": len(s.Services), "creds": len(s.Creds), "loot": len(s.Loot)} {
		if n != 105 {
			t.Errorf("%s: 105 rows in the database, %d in the campaign", name, n)
		}
	}
}

// The four database collections are independent RPCs. Fetch them together
// instead of paying their latency one after another.
func TestRefreshFetchesCollectionsConcurrently(t *testing.T) {
	started := make(chan string, 4)
	release := make(chan struct{})
	fake := stdFake()
	for _, table := range []struct {
		method msfrpc.Method
		key    string
	}{
		{msfrpc.DbHosts, "hosts"}, {msfrpc.DbServices, "services"},
		{msfrpc.DbCreds, "creds"}, {msfrpc.DbLoots, "loots"},
	} {
		table := table
		fake.set(table.method, func(args ...interface{}) (interface{}, error) {
			started <- table.key
			<-release
			return map[string]interface{}{table.key: []interface{}{}}, nil
		})
	}
	e := testEngine(t)
	e.rpc = fake
	e.conn.Workspace = "default"
	e.gen = 1

	done := make(chan error, 1)
	go func() { done <- e.refreshDB(context.Background()) }()
	for i := 0; i < 4; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			close(release)
			t.Fatal("refresh started collections one at a time")
		}
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("refresh: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("concurrent refresh did not finish")
	}
}

// A collection of exactly dbMaxRows answers every page full and then one
// empty page. The walk must ask for that final page instead of reporting
// the collection as over the cap.
func TestFetchAllPagesExactlyAtCap(t *testing.T) {
	fetch := func(_ context.Context, opts map[string]interface{}) ([]*int, error) {
		offset := opts["offset"].(int)
		if offset >= dbMaxRows {
			return nil, nil
		}
		rows := make([]*int, dbPageSize)
		for i := range rows {
			v := offset + i
			rows[i] = &v
		}
		return rows, nil
	}
	got, err := fetchAllPages(context.Background(), "default", fetch)
	if err != nil {
		t.Fatalf("exactly-at-cap collection rejected: %v", err)
	}
	if len(got) != dbMaxRows {
		t.Fatalf("got %d rows, want %d", len(got), dbMaxRows)
	}
}

func TestWorkspaceSetSuppressesDiscoveryLogsAndCanceledRefreshQuiet(t *testing.T) {
	fake := stdFake()
	ws := "default"
	fake.set(msfrpc.DbCurrentWorkspace, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"workspace": ws}, nil
	})
	fake.set(msfrpc.DbSetWorkspace, func(args ...interface{}) (interface{}, error) {
		ws = args[0].(string)
		return map[string]interface{}{"result": "success"}, nil
	})
	fake.set(msfrpc.DbHosts, func(args ...interface{}) (interface{}, error) {
		if ws == "eng2" {
			return map[string]interface{}{"hosts": []interface{}{
				map[string]interface{}{"address": "10.1.0.1", "name": "box1"},
			}}, nil
		}
		return map[string]interface{}{"hosts": []interface{}{}}, nil
	})
	fake.set(msfrpc.DbCreds, func(args ...interface{}) (interface{}, error) {
		if ws == "eng2" {
			return map[string]interface{}{"creds": []interface{}{
				map[string]interface{}{"host": "10.1.0.1", "user": "root", "pass": "pw"},
			}}, nil
		}
		return map[string]interface{}{"creds": []interface{}{}}, nil
	})
	e := connectedEngine(t, fake)
	if _, eb := e.Exec(context.Background(), "milo", "workspace.set", []byte(`{"name":"eng2"}`)); eb != nil {
		t.Fatalf("workspace.set: %+v", eb)
	}
	for _, ev := range e.State().Events {
		if ev.Text == "discovered host 10.1.0.1 (box1)" || ev.Text == "1 new credentials" {
			t.Fatalf("unexpected discovery event on workspace switch: %q", ev.Text)
		}
	}

	fake.setError(msfrpc.DbHosts, context.Canceled)
	before := len(e.State().Events)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.refreshDB(cctx); err == nil {
		t.Fatal("expected canceled refresh error")
	}
	if len(e.State().Events) != before {
		t.Fatalf("canceled refresh logged an event: %+v", e.State().Events[before:])
	}
}

func TestHostRPCsIncludeWorkspace(t *testing.T) {
	fake := stdFake()
	var reported, deleted []map[string]interface{}
	fake.set(msfrpc.DbReportHost, func(args ...interface{}) (interface{}, error) {
		reported = append(reported, args[0].(map[string]interface{}))
		return map[string]interface{}{"result": "success"}, nil
	})
	fake.set(msfrpc.DbDelHost, func(args ...interface{}) (interface{}, error) {
		deleted = append(deleted, args[0].(map[string]interface{}))
		return map[string]interface{}{"result": "success"}, nil
	})
	e := connectedEngine(t, fake)
	e.mu.Lock()
	e.conn.Workspace = "alpha"
	e.mu.Unlock()
	if _, eb := e.Exec(context.Background(), "", "db.host_add", []byte(`{"address":"10.0.0.9"}`)); eb != nil {
		t.Fatal(eb)
	}
	if _, eb := e.Exec(context.Background(), "", "db.host_note", []byte(`{"address":"10.0.0.9","comments":"hi"}`)); eb != nil {
		t.Fatal(eb)
	}
	if _, eb := e.Exec(context.Background(), "", "db.host_delete", []byte(`{"address":"10.0.0.9","workspace":"alpha"}`)); eb != nil {
		t.Fatal(eb)
	}
	if _, eb := e.Exec(context.Background(), "", "db.host_delete", []byte(`{"address":"10.0.0.9","workspace":"beta"}`)); eb == nil || eb.Code != "bad_params" {
		t.Fatalf("stale-workspace host_delete = %+v, want bad_params", eb)
	}
	if reported[0]["workspace"] != "alpha" || reported[1]["workspace"] != "alpha" || len(deleted) != 1 || deleted[0]["workspace"] != "alpha" {
		t.Fatalf("missing workspace on host RPCs: reported=%v deleted=%v", reported, deleted)
	}
}

type ctxRPC struct {
	fn func(ctx context.Context, method msfrpc.Method, args ...any) (any, error)
}

func (c ctxRPC) Call(ctx context.Context, method msfrpc.Method, args ...any) (any, error) {
	return c.fn(ctx, method, args...)
}

func TestParallelFetchPreservesOriginatingError(t *testing.T) {
	dbBoom := errors.New("db backend failure")
	rpc := ctxRPC{fn: func(ctx context.Context, method msfrpc.Method, args ...any) (any, error) {
		if method == msfrpc.DbServices || method == msfrpc.ModulePost {
			return nil, dbBoom
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}

	for range 20 {
		_, _, _, _, err := fetchWorkspaceCollections(context.Background(), msfrpc.NewDB(rpc), "default")
		if !errors.Is(err, dbBoom) {
			t.Fatalf("fetchWorkspaceCollections err = %v, want %v", err, dbBoom)
		}
		_, err = fetchModuleIndex(context.Background(), rpc)
		if !errors.Is(err, dbBoom) {
			t.Fatalf("fetchModuleIndex err = %v, want %v", err, dbBoom)
		}
	}
}
