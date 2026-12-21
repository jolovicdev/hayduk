package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const routeTable = "\nIPv4 Active Routing Table\n=========================\n\n" +
	"Subnet             Netmask            Gateway\n" +
	"------             -------            -------\n" +
	"10.99.0.0          255.255.255.0      Session 1\n" +
	"192.168.0.0        255.255.0.0        Session 3\n\n\n"

func TestParseRoutes(t *testing.T) {
	routes := parseRoutes(routeTable)
	if len(routes) != 2 {
		t.Fatalf("got %+v", routes)
	}
	if routes[0].Subnet != "10.99.0.0/24" || routes[0].SessionID != "1" {
		t.Errorf("route 0 %+v", routes[0])
	}
	if routes[1].Subnet != "192.168.0.0/16" || routes[1].SessionID != "3" {
		t.Errorf("route 1 %+v", routes[1])
	}
}

func TestParseRoutesEmptyAndNoise(t *testing.T) {
	if got := parseRoutes("[*] There are currently no routes defined.\nmsf > "); got != nil {
		t.Fatalf("empty table should parse to nil, got %+v", got)
	}
	local := "IPv4 Active Routing Table\nSubnet Netmask Gateway\n10.0.0.0 255.255.255.0 Local\n"
	if got := parseRoutes(local); got != nil {
		t.Fatalf("local gateways are not pivots, got %+v", got)
	}
	banner := "msf v6 banner\nroute\n[*] There are currently no routes defined.\n"
	if got := parseRoutes(banner); got != nil {
		t.Fatalf("banner noise should parse to nil, got %+v", got)
	}
}

func TestMaskToPrefix(t *testing.T) {
	cases := map[string]string{
		"255.255.255.0":   "24",
		"255.255.0.0":     "16",
		"255.0.0.0":       "8",
		"255.255.255.255": "32",
		"0.0.0.0":         "0",
		"255.255.255.252": "30",
		"255.0.255.0":     "",
		"255.255.255.253": "",
		"ffff:ffff::":     "32",
		"ffff:0:ffff::":   "",
		"::":              "0",
	}
	for mask, want := range cases {
		if got := maskToPrefix(mask); got != want {
			t.Errorf("maskToPrefix(%s) = %q, want %q", mask, got, want)
		}
	}
}

func TestParseRoutesIPv6ValidationAndDedup(t *testing.T) {
	raw := "IPv6 Active Routing Table\n" +
		"2001:db8::         ffff:ffff::        Session 2\n" +
		"2001:db8::         ffff:0:ffff::      Session 2\n" +
		"10.0.0.0           255.0.255.0        Session 1\n" +
		"10.99.0.0          255.255.255.0      Session 1\n" +
		"10.99.0.0          255.255.255.0      Session 1\n" +
		"not-an-ip          255.255.255.0      Session 1\n" +
		"10.0.0.0           not-a-mask         Session 1\n" +
		"10.0.0.0           255.255.255.0      abc\n" +
		"10.0.0.0           ffff:ffff::        Session 1\n"
	routes := parseRoutes(raw)
	if len(routes) != 4 {
		t.Fatalf("got %d routes: %+v", len(routes), routes)
	}
	want := []protocol.RouteState{
		{Subnet: "10.0.0.0/255.0.255.0", SessionID: "1"},
		{Subnet: "10.99.0.0/24", SessionID: "1"},
		{Subnet: "2001:db8::/32", SessionID: "2"},
		{Subnet: "2001:db8::/ffff:0:ffff::", SessionID: "2"},
	}
	for i, w := range want {
		if *routes[i] != w {
			t.Errorf("route[%d] = %+v, want %+v", i, *routes[i], w)
		}
	}
}

func TestRoutePollIgnoresBusyPartialOutput(t *testing.T) {
	fake := stdFake()
	var consoles int32
	fake.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"id": string(rune('0' + atomic.AddInt32(&consoles, 1) - 1))}, nil
	})
	var routeWritten atomic.Bool
	fake.set(msfrpc.ConsoleWrite, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" {
			routeWritten.Store(true)
		}
		return map[string]interface{}{"wrote": true}, nil
	})
	// first poll sees the full table; the next poll returns a busy half
	// table first (msfrpcd still printing), then the rest that completes it;
	// a later empty idle read must not wipe valid routes
	var polls int32
	fake.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" && routeWritten.Load() {
			switch atomic.AddInt32(&polls, 1) {
			case 1:
				return map[string]interface{}{"data": routeTable, "prompt": "msf > ", "busy": false}, nil
			case 2:
				half := "IPv4 Active Routing Table\nSubnet Netmask Gateway\n" +
					"10.99.0.0          255.255.255.0      Session 1\n"
				return map[string]interface{}{"data": half, "prompt": "", "busy": true}, nil
			case 3:
				rest := "192.168.0.0        255.255.0.0        Session 3\n\nmsf > "
				return map[string]interface{}{"data": rest, "prompt": "msf > ", "busy": false}, nil
			default:
				return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
			}
		}
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})

	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: 5 * time.Millisecond, RefreshInterval: time.Hour,
		RouteInterval: 15 * time.Millisecond})
	t.Cleanup(e.Shutdown)

	if err := e.Connect(context.Background(), protocol.ConnectParams{Host: "h", Port: 55553, Password: "p"}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	waitFor(t, func() bool { return len(e.State().Routes) == 2 })

	// the busy poll and empty idle reads after it must settle without
	// ever logging the half table as removals or wiping valid routes
	waitFor(t, func() bool { return atomic.LoadInt32(&polls) >= 5 })
	for _, ev := range e.State().Events {
		if ev != nil && strings.Contains(ev.Text, "route removed") {
			t.Fatalf("busy partial table or empty read was parsed as removals: %s", ev.Text)
		}
	}
	if got := e.State().Routes; len(got) != 2 {
		t.Fatalf("routes after busy poll: %+v", got)
	}
}

// An autoroute job ending means the route table just changed; the poller
// must re-poll then instead of waiting out its full interval.
func TestAutorouteJobEndKicksRoutePoll(t *testing.T) {
	fake := stdFake()
	var consoles int32
	fake.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"id": string(rune('0' + atomic.AddInt32(&consoles, 1) - 1))}, nil
	})
	var table atomic.Value
	table.Store("[*] There are currently no routes defined.\n")
	var routeWrites int32
	fake.set(msfrpc.ConsoleWrite, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" {
			atomic.AddInt32(&routeWrites, 1)
		}
		return map[string]interface{}{"wrote": true}, nil
	})
	fake.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" && atomic.LoadInt32(&routeWrites) > 0 {
			return map[string]interface{}{"data": table.Load().(string), "prompt": "msf > ", "busy": false}, nil
		}
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})
	var jobs atomic.Value
	jobs.Store(map[string]interface{}{})
	fake.set(msfrpc.JobList, func(args ...interface{}) (interface{}, error) {
		return jobs.Load().(map[string]interface{}), nil
	})

	// the route ticker would never fire; only a kick can surface the change
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: 5 * time.Millisecond,
		OutputInterval: 5 * time.Millisecond, RefreshInterval: time.Hour,
		RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	sub := e.Subscribe()
	defer sub.Stop()

	if err := e.Connect(context.Background(), protocol.ConnectParams{Host: "h", Port: 55553, Password: "p"}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	waitFor(t, func() bool { return atomic.LoadInt32(&routeWrites) >= 1 }) // bootstrap poll done

	jobs.Store(map[string]interface{}{"7": "Post: multi/manage/autoroute"})
	waitFor(t, func() bool { return e.State().Jobs["7"] != nil }) // job started, then ends
	table.Store(routeTable)
	jobs.Store(map[string]interface{}{})

	waitFor(t, func() bool { return len(e.State().Routes) == 2 })
	waitEvent(t, sub, "route added: 10.99.0.0/24 through session 1")
	if got := atomic.LoadInt32(&routeWrites); got < 2 {
		t.Fatalf("autoroute job end must re-poll routes, got %d route console writes", got)
	}
}

// msfrpcd streams a large table across console reads and each read drains
// only what printed since the last one, so the poll must assemble the chunks
// before parsing; the final chunk alone reads as lost routes.
func TestRoutePollAssemblesChunkedTable(t *testing.T) {
	fake := stdFake()
	var consoles int32
	fake.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"id": string(rune('0' + atomic.AddInt32(&consoles, 1) - 1))}, nil
	})
	var routeWritten atomic.Bool
	fake.set(msfrpc.ConsoleWrite, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" {
			routeWritten.Store(true)
		}
		return map[string]interface{}{"wrote": true}, nil
	})
	var polls int32
	fake.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" && routeWritten.Load() {
			switch atomic.AddInt32(&polls, 1) {
			case 1:
				half := "IPv4 Active Routing Table\nSubnet Netmask Gateway\n" +
					"10.99.0.0          255.255.255.0      Session 1\n"
				return map[string]interface{}{"data": half, "prompt": "", "busy": true}, nil
			default:
				rest := "192.168.0.0        255.255.0.0        Session 3\n\nmsf > "
				return map[string]interface{}{"data": rest, "prompt": "msf > ", "busy": false}, nil
			}
		}
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})

	// RouteInterval keeps this to the bootstrap poll, so the table must come
	// out of that one poll's two reads complete
	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: 5 * time.Millisecond, RefreshInterval: time.Hour,
		RouteInterval: time.Hour})
	t.Cleanup(e.Shutdown)

	if err := e.Connect(context.Background(), protocol.ConnectParams{Host: "h", Port: 55553, Password: "p"}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	waitFor(t, func() bool { return len(e.State().Routes) == 2 })
	for _, ev := range e.State().Events {
		if ev != nil && strings.Contains(ev.Text, "route removed") {
			t.Fatalf("chunked table was parsed as removals: %s", ev.Text)
		}
	}
	if got := e.State().Routes; got[0].Subnet != "10.99.0.0/24" || got[1].Subnet != "192.168.0.0/16" {
		t.Fatalf("routes from chunked table: %+v", got)
	}
}

func TestRoutePollTracksChanges(t *testing.T) {
	fake := stdFake()
	var consoles int32
	fake.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"id": string(rune('0' + atomic.AddInt32(&consoles, 1) - 1))}, nil
	})
	var table atomic.Value
	table.Store(routeTable)
	fake.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" { // route console, not the operator's
			return map[string]interface{}{"data": table.Load().(string), "prompt": "msf > ", "busy": false}, nil
		}
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})

	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: 5 * time.Millisecond, RefreshInterval: time.Hour,
		RouteInterval: 15 * time.Millisecond})
	t.Cleanup(e.Shutdown)
	sub := e.Subscribe()
	defer sub.Stop()

	if err := e.Connect(context.Background(), protocol.ConnectParams{Host: "h", Port: 55553, Password: "p"}); err != nil {
		t.Fatalf("connect: %+v", err)
	}

	waitFor(t, func() bool {
		routes := e.State().Routes
		return len(routes) == 2 && routes[0].Subnet == "10.99.0.0/24"
	})
	waitEvent(t, sub, "route added: 10.99.0.0/24 through session 1")

	table.Store("[*] There are currently no routes defined.\n")
	waitFor(t, func() bool { return len(e.State().Routes) == 0 })
	waitEvent(t, sub, "route removed: 192.168.0.0/16 through session 3")

	e.Disconnect()
	if got := e.State().Routes; len(got) != 0 {
		t.Fatalf("routes must clear on disconnect, got %+v", got)
	}
}

// The UI runs autoroute through module.execute. When the post module runs
// inline (job 0) no job ever starts or stops, so the job-end kick never
// fires; executing autoroute must kick the route poller itself or the new
// pivot waits out the periodic poll before it reaches the topology.
func TestInlineAutorouteKicksRoutePoll(t *testing.T) {
	fake := stdFake()
	var consoles int32
	fake.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		id := atomic.AddInt32(&consoles, 1) - 1
		return map[string]interface{}{"id": string(rune('0' + id))}, nil
	})
	var table atomic.Value
	table.Store("[*] There are currently no routes defined.\n")
	var routeWrites int32
	fake.set(msfrpc.ConsoleWrite, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" {
			atomic.AddInt32(&routeWrites, 1)
		}
		return map[string]interface{}{"wrote": true}, nil
	})
	fake.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "1" {
			return map[string]interface{}{"data": table.Load().(string), "prompt": "msf > ", "busy": false}, nil
		}
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})
	fake.set(msfrpc.ModuleInfo, okModuleInfo())
	fake.set(msfrpc.ModuleOptions, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{
			"SESSION": map[string]interface{}{"type": "integer", "required": true, "desc": "s"},
			"CMD":     map[string]interface{}{"type": "string", "required": false, "desc": "c"},
			"SUBNET":  map[string]interface{}{"type": "address", "required": false, "desc": "n"},
			"NETMASK": map[string]interface{}{"type": "address", "required": false, "desc": "m"},
		}, nil
	})
	// inline run: job_id nil, no job events will ever fire for this launch
	fake.set(msfrpc.ModuleExecute, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"job_id": nil, "uuid": "u-inline"}, nil
	})

	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: 5 * time.Millisecond, RefreshInterval: time.Hour,
		RouteInterval: time.Hour}) // periodic poll effectively disabled
	t.Cleanup(e.Shutdown)
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	waitFor(t, func() bool { return atomic.LoadInt32(&routeWrites) >= 1 })

	table.Store(routeTable)
	if _, eb := e.Exec(context.Background(), "", "module.execute", json.RawMessage(
		`{"type":"post","name":"multi/manage/autoroute","options":{"SESSION":"1","CMD":"add","SUBNET":"10.99.0.0","NETMASK":"255.255.255.0"}}`)); eb != nil {
		t.Fatalf("autoroute execute: %+v", eb)
	}
	waitFor(t, func() bool { return len(e.State().Routes) == 2 })
}

func TestRouteLoopRecreatesDestroyedConsole(t *testing.T) {
	fake := stdFake()
	var created int32
	fake.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		n := atomic.AddInt32(&created, 1)
		return map[string]interface{}{"id": fmt.Sprintf("%d", n-1)}, nil
	})
	var failedOnce atomic.Bool
	fake.set(msfrpc.ConsoleWrite, func(args ...interface{}) (interface{}, error) {
		// Console "1" is the initial route console; simulate msfrpcd destroying it once.
		if len(args) > 0 && args[0] == "1" && failedOnce.CompareAndSwap(false, true) {
			return map[string]interface{}{"result": "failure"}, nil
		}
		return map[string]interface{}{"wrote": true}, nil
	})
	fake.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		if len(args) > 0 && args[0] == "2" {
			return map[string]interface{}{"data": routeTable, "prompt": "msf > ", "busy": false}, nil
		}
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})

	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: 5 * time.Millisecond, RefreshInterval: time.Hour,
		RouteInterval: 15 * time.Millisecond})
	t.Cleanup(e.Shutdown)
	if err := e.Connect(context.Background(), protocol.ConnectParams{}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	waitFor(t, func() bool { return len(e.State().Routes) == 2 })
	if got := atomic.LoadInt32(&created); got < 3 {
		t.Fatalf("expected recreated route console (>=3 creates), got %d", got)
	}
}
