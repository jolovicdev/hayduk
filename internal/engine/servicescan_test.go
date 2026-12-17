package engine

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func TestNormalizeScanTargets(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"192.168.1.10", "192.168.1.10", true},
		{"192.168.1.0/24", "192.168.1.0/24", true},
		{"10.0.0.0/8, 172.16.0.0/12", "10.0.0.0/8 172.16.0.0/12", true},
		{"2001:0db8::0001", "2001:db8::1", true},
		{"2001:0db8::/32", "2001:db8::/32", true},
		{"vulnbox.local", "vulnbox.local", true},
		{"host-01.example.com 10.0.0.5", "host-01.example.com 10.0.0.5", true},
		{"", "", false},
		{"fe80::1%eth0", "", false},
		{"10.0.0.1 2001:db8::1", "", false},
		{"10.0.0.0/24 2001:db8::/32", "", false},
		{"10.0.0.1; id", "", false},
		{"-Pn 10.0.0.1", "", false},
		{"10.0.0.0/99", "", false},
		{"bad_host", "", false},
		{"-sV", "", false},
		{"a b;c", "", false},
	}
	for _, tc := range cases {
		got, err := normalizeScanTargets(tc.in)
		if tc.ok && err != nil {
			t.Errorf("normalizeScanTargets(%q) failed: %v", tc.in, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("normalizeScanTargets(%q) accepted invalid input", tc.in)
		}
		if tc.ok && got != tc.want {
			t.Errorf("normalizeScanTargets(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeScanPorts(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "", true},
		{"22", "22", true},
		{"22,80,443", "22,80,443", true},
		{"8000-8100, 22", "8000-8100,22", true},
		{" 1 - 65535 ", "", false}, // spaces inside a range are not nmap syntax
		{"0", "", false},
		{"65536", "", false},
		{"443-80", "", false},
		{"22; id", "", false},
		{"22,", "", false},
	}
	for _, tc := range cases {
		got, err := normalizeScanPorts(tc.in)
		if tc.ok && err != nil {
			t.Errorf("normalizeScanPorts(%q) failed: %v", tc.in, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("normalizeScanPorts(%q) accepted invalid input", tc.in)
		}
		if tc.ok && got != tc.want {
			t.Errorf("normalizeScanPorts(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestServiceScanCommand(t *testing.T) {
	got := serviceScanCommand("10.0.0.5", "22,80", false)
	want := "db_nmap -sV --version-light -T4 --open -p 22,80 10.0.0.5"
	if got != want {
		t.Fatalf("command = %q, want %q", got, want)
	}
	if strings.Contains(got, " -- ") {
		t.Fatalf("command %q must not contain -- before db_nmap's trailing -oX flag", got)
	}
	gotV6 := serviceScanCommand("2001:db8::1", "22", true)
	wantV6 := "db_nmap -sV --version-light -T4 --open -6 -p 22 -Pn 2001:db8::1"
	if gotV6 != wantV6 {
		t.Fatalf("ipv6 command = %q, want %q", gotV6, wantV6)
	}
	if !strings.Contains(serviceScanCommand("10.0.0.0/24", "", true), "--top-ports 1000") {
		t.Fatal("empty ports should scan nmap's top 1000")
	}
	if !strings.Contains(serviceScanCommand("10.0.0.0/24", "", true), "-Pn 10.0.0.0/24") {
		t.Fatal("skip discovery should add -Pn before target")
	}
}

func TestServiceScanFailure(t *testing.T) {
	cases := map[string]string{
		"[-] Database not connected":                      "database is not connected",
		"[!] Could not find nmap. Please install nmap.":   "nmap is not installed",
		"sh: 1: nmap: not found":                          "nmap is not installed",
		"[-] Unknown command: db_nmap.":                   "no db_nmap",
		"[*] Nmap done: 1 IP address (1 host up) scanned": "",
	}
	for output, want := range cases {
		got := serviceScanFailure(output)
		if want == "" {
			if got != "" {
				t.Errorf("serviceScanFailure(%q) = %q, want no error", output, got)
			}
			continue
		}
		if !strings.Contains(got, want) {
			t.Errorf("serviceScanFailure(%q) = %q, want %q", output, got, want)
		}
	}
}

func TestOpenPortCount(t *testing.T) {
	out := `
[*] Nmap: 22/tcp   open          ssh     OpenSSH 8.9p1
[*] Nmap: 80/tcp   open          http    Apache httpd 2.4.7
[*] Nmap: 53/udp   open|filtered domain
[*] Nmap: 161/udp  open
[*] Nmap: 8080/tcp closed        http-proxy
`
	if got := openPortCount(out); got != 3 {
		t.Fatalf("openPortCount = %d, want 3", got)
	}
}

func TestScanOutputTrackerIncrementalPastCapAndANSI(t *testing.T) {
	var tr scanOutputTracker
	tr.feed("[-] Error: transient warning\n")
	// Feed >1 MiB of noise split across ANSI sequences and chunks.
	noise := "\x1b[32m[*] Nmap: filler line padding to exceed one megabyte cap\x1b[0m\n"
	for i := 0; i < 20000; i++ {
		tr.feed(noise)
	}
	// Split an open port line across two chunks with ANSI escapes.
	tr.feed("[*] Nmap: \x1b[1m443/tcp ")
	tr.feed("open\x1b[0m https\n")
	tr.feed("[*] Nmap: 53/udp open|filtered domain\n")
	tr.feed("[*] Nmap done: 1 IP address (1 host up) scanned\n")
	tr.finish()

	res := tr.result()
	if res.openPorts != 1 {
		t.Fatalf("openPorts = %d, want 1", res.openPorts)
	}
	if res.failure != "" {
		t.Fatalf("saw Nmap done past 1 MiB, want no failure, got %q", res.failure)
	}
}

func TestServiceScanCancelInterruptsConsoleAndAudits(t *testing.T) {
	fake := stdFake()
	var (
		mu       sync.Mutex
		writes   []string
		started  atomic.Bool
		destroys atomic.Int32
	)
	fake.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"id": "scan-1"}, nil
	})
	fake.set(msfrpc.ConsoleWrite, func(args ...interface{}) (interface{}, error) {
		if len(args) >= 2 {
			data, _ := args[1].(string)
			mu.Lock()
			writes = append(writes, data)
			mu.Unlock()
			if strings.HasPrefix(data, "db_nmap ") {
				started.Store(true)
			}
		}
		return map[string]interface{}{"wrote": true}, nil
	})
	fake.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		if started.Load() {
			return map[string]interface{}{"data": "[*] Starting Nmap 7.94\n", "busy": true}, nil
		}
		return map[string]interface{}{"data": "", "busy": false}, nil
	})
	fake.set(msfrpc.ConsoleDestroy, func(args ...interface{}) (interface{}, error) {
		destroys.Add(1)
		return map[string]interface{}{"result": "success"}, nil
	})

	e := connectedEngine(t, fake)
	raw, eb := e.Exec(context.Background(), "alice", protocol.MethodServicesScan,
		json.RawMessage(`{"target":"10.0.0.5"}`))
	if eb != nil {
		t.Fatalf("services.scan: %+v", eb)
	}
	var payload protocol.ServiceScanPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	waitFor(t, started.Load)

	if _, eb := e.Exec(context.Background(), "alice", protocol.MethodOperationsCancel,
		json.RawMessage(`{"id":"`+payload.OperationID+`"}`)); eb != nil {
		t.Fatalf("cancel: %+v", eb)
	}
	waitFor(t, func() bool {
		return destroys.Load() == 1
	})
	waitFor(t, func() bool {
		for _, op := range e.State().Operations {
			if op != nil && op.ID == payload.OperationID {
				return op.Status == protocol.OpCanceled
			}
		}
		return false
	})

	mu.Lock()
	gotWrites := append([]string(nil), writes...)
	mu.Unlock()
	sawInterrupt := false
	for _, w := range gotWrites {
		if strings.HasPrefix(w, "\x03") {
			sawInterrupt = true
		}
	}
	if !sawInterrupt {
		t.Fatalf("cancel must send \\x03 interrupt before Destroy, writes=%q", gotWrites)
	}
	sawWarn := false
	for _, ev := range e.State().Events {
		if ev != nil && ev.Level == protocol.LevelWarn && strings.Contains(ev.Text, "service scan canceled") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatal("canceled scan must emit LevelWarn audit event")
	}
}

func TestServicesScanRejectsInjectionBeforeStarting(t *testing.T) {
	e := connectedEngine(t, stdFake())
	_, eb := e.Exec(context.Background(), "", protocol.MethodServicesScan,
		json.RawMessage(`{"target":"10.0.0.1; touch /tmp/pwned"}`))
	if eb == nil || eb.Code != protocol.CodeBadParams {
		t.Fatalf("want bad_params, got %+v", eb)
	}
	e.mu.Lock()
	running := e.hasRunningOperationLocked(protocol.OpScan)
	e.mu.Unlock()
	if running {
		t.Fatal("invalid scan started a worker")
	}
}

func TestServicesScanHonorsSingleScanSlot(t *testing.T) {
	e := connectedEngine(t, stdFake())
	if _, _, eb := e.beginOperation(protocol.OpScan, "", "default", "10.0.0.1", 0, 0); eb != nil {
		t.Fatalf("occupy scan slot: %+v", eb)
	}
	_, eb := e.Exec(context.Background(), "", protocol.MethodServicesScan,
		json.RawMessage(`{"target":"10.0.0.1"}`))
	if eb == nil || eb.Code != protocol.CodeBusy {
		t.Fatalf("want busy, got %+v", eb)
	}
}
