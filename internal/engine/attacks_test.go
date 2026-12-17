package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func TestServiceToken(t *testing.T) {
	cases := []struct {
		name string
		port int
		want string
	}{
		{"smb", 445, "smb"},
		{"microsoft-ds", 445, "smb"},
		{"https", 443, "http"},
		{"", 3389, "rdp"},
		{"ms-sql-s", 0, "mssql"},
		{"unknown", 0, ""},
		{"tcpwrapped", 0, ""},
		{"tcp", 445, ""},
		{"udp", 0, ""},
		{"", 139, "netbios"},
		{"", 0, ""},
	}
	for _, c := range cases {
		if got := serviceToken(c.name, c.port); got != c.want {
			t.Errorf("serviceToken(%q, %d) = %q, want %q", c.name, c.port, got, c.want)
		}
	}
}

func TestMatchAttacks(t *testing.T) {
	exploits := []string{
		"windows/smb/ms17_010_eternalblue",
		"multi/http/workspace_one_upload",
		"linux/ssh/fortinet_backdoor",
		"unix/ftp/vsftpd_234_backdoor",
		"windows/rdp/cve_2019_0708_bluekeep",
		"multi/misc/legend_bot_exec",
	}
	services := []*protocol.ServiceState{
		{Host: "10.0.0.5", Port: 445, Proto: "tcp", Name: "smb"},
		{Host: "10.0.0.5", Port: 80, Proto: "tcp", Name: "http"},
	}

	matches := matchAttacks(exploits, services, "Windows 10")
	if len(matches) != 2 {
		t.Fatalf("got %d matches, want 2: %+v", len(matches), matches)
	}
	if matches[0].Name != "windows/smb/ms17_010_eternalblue" {
		t.Errorf("os-matched exploit should sort first, got %s", matches[0].Name)
	}
	if matches[0].Reason != "service smb · windows" {
		t.Errorf("reason %q", matches[0].Reason)
	}
	if matches[1].Name != "multi/http/workspace_one_upload" || matches[1].Reason != "service http" {
		t.Errorf("second match %+v", matches[1])
	}
}

func TestMatchAttacksNoServices(t *testing.T) {
	got := matchAttacks([]string{"windows/smb/ms17_010_eternalblue"}, nil, "windows")
	if got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty matches without services, got %#v", got)
	}
	svc := []*protocol.ServiceState{{Port: 0, Proto: "tcp", Name: "unknown"}}
	got = matchAttacks([]string{"windows/smb/ms17_010_eternalblue"}, svc, "")
	if got == nil || len(got) != 0 {
		t.Fatalf("unnamed unknown services should return empty slice, got %#v", got)
	}
}

// Only services recorded as open (or recorded without a state) can match;
// hail mary fires at matches, and a closed port must not draw exploits.
func TestMatchAttacksSkipsClosedServices(t *testing.T) {
	exploits := []string{
		"windows/smb/ms17_010_eternalblue",
		"multi/http/workspace_one_upload",
	}
	services := []*protocol.ServiceState{
		{Host: "10.0.0.5", Port: 445, Proto: "tcp", Name: "smb", State: "closed"},
		{Host: "10.0.0.5", Port: 80, Proto: "tcp", Name: "http", State: "open"},
		{Host: "10.0.0.5", Port: 22, Proto: "tcp", Name: "ssh"}, // no state recorded
	}
	matches := matchAttacks(exploits, services, "")
	if len(matches) != 1 || matches[0].Name != "multi/http/workspace_one_upload" {
		t.Fatalf("only the open service should match, got %+v", matches)
	}
	if got := matchAttacks(exploits[:1], services[:1], ""); len(got) != 0 {
		t.Fatalf("a closed service must not match, got %+v", got)
	}
}

func TestMatchAttacksCap(t *testing.T) {
	var exploits []string
	for i := 0; i < attackMatchCap+50; i++ {
		exploits = append(exploits, "multi/http/mod"+string(rune('a'+i%26))+string(rune('0'+i/26)))
	}
	matches := matchAttacks(exploits, []*protocol.ServiceState{{Port: 80, Name: "http"}}, "")
	if len(matches) != attackMatchCap {
		t.Fatalf("cap not applied: %d", len(matches))
	}
}

// A match's port is the endpoint the module speaks to. A fingerprinted
// service name beats the well-known-port guess: an SMB match struck on the
// named 445 row must not be displaced by netbios on 139 - launching with
// RPORT 139 sends smb exploits at the wrong endpoint.
func TestMatchAttacksTargetsFingerprintedPort(t *testing.T) {
	exploits := []string{"windows/smb/ms17_010_eternalblue"}
	services := []*protocol.ServiceState{
		{Host: "h", Port: 139, Proto: "tcp"},
		{Host: "h", Port: 445, Proto: "tcp", Name: "smb"},
	}
	matches := matchAttacks(exploits, services, "windows")
	if len(matches) != 1 || matches[0].Port != 445 {
		t.Fatalf("smb match must target 445, got %+v", matches)
	}
	// without a fingerprint the well-known port still resolves to 445:
	// 139 is netbios and only matches netbios modules
	unnamed := []*protocol.ServiceState{
		{Host: "h", Port: 139, Proto: "tcp"},
		{Host: "h", Port: 445, Proto: "tcp"},
	}
	matches = matchAttacks(exploits, unnamed, "windows")
	if len(matches) != 1 || matches[0].Port != 445 {
		t.Fatalf("heuristic rows must still resolve smb to 445, got %+v", matches)
	}
}

// Transport names are not services: a scanner recording "tcp" would
// otherwise match every module with "tcp" in its path - the way a docker
// exploit got suggested for a Windows host.
func TestMatchAttacksIgnoresTransportNames(t *testing.T) {
	exploits := []string{
		"windows/brightstor/discovery_tcp",
		"linux/http/docker_daemon_tcp",
		"windows/smb/ms17_010_eternalblue",
	}
	transport := []*protocol.ServiceState{{Host: "h", Port: 445, Proto: "tcp", Name: "tcp"}}
	if got := matchAttacks(exploits, transport, "windows"); len(got) != 0 {
		t.Fatalf("transport-named rows must not match, got %+v", got)
	}
}

func TestServiceTokenStripsTLSPrefixes(t *testing.T) {
	cases := map[string]string{
		"ssl/mysql":        "mysql",
		"tls/microsoft-ds": "smb",
		"ssl/unknown":      "",
		"tls/ssl":          "",
		"ssl/":             "",
		"ssl/http":         "http",
	}
	for in, want := range cases {
		if got := serviceToken(in, 443); got != want {
			t.Errorf("serviceToken(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchAttacksTokenBoundariesAndOSPlatforms(t *testing.T) {
	exploits := []string{
		"windows/misc/psexec",
		"windows/misc/powershell_runner",
		"linux/misc/tftp_upload",
		"linux/misc/circle_ci_rce",
		"linux/misc/ftp_upload",
		"osx/http/apple_bug",
		"macos/http/apple_bug2",
		"freebsd/http/bsd_bug",
		"openbsd/http/obsd_bug",
		"solaris/http/sol_bug",
		"android/http/droid_bug",
	}
	svcs := []*protocol.ServiceState{
		{Host: "h", Port: 1, Name: "exec"},
		{Host: "h", Port: 2, Name: "shell"},
		{Host: "h", Port: 3, Name: "ftp"},
		{Host: "h", Port: 4, Name: "irc"},
	}
	got := matchAttacks(exploits, svcs, "")
	if len(got) != 1 || got[0].Name != "linux/misc/ftp_upload" {
		t.Fatalf("expected only delimited ftp_upload match, got %+v", got)
	}

	osCases := []struct {
		osName string
		want   string
	}{
		{"macOS 14.5", "osx"},
		{"Darwin 23.0", "osx"},
		{"FreeBSD 13", "freebsd"},
		{"OpenBSD 7.4", "openbsd"},
		{"SunOS 5.11", "solaris"},
		{"Android 14 (Linux)", "android"},
	}
	for _, tc := range osCases {
		if p := osPathPrefix(tc.osName); p != tc.want {
			t.Errorf("osPathPrefix(%q) = %q, want %q", tc.osName, p, tc.want)
		}
	}
	osxMatches := matchAttacks(exploits, []*protocol.ServiceState{{Host: "h", Port: 80, Name: "http"}}, "macOS 14")
	if len(osxMatches) != 2 {
		t.Fatalf("macOS should keep osx/ and macos/ and exclude freebsd/openbsd/solaris/android, got %+v", osxMatches)
	}
}

// Hail Mary fires at everything the matcher returns, so modules that never
// fire at a host over the wire must not appear.
func TestMatchAttacksSkipsNonRemoteCategories(t *testing.T) {
	exploits := []string{
		"windows/local/ms14_070_tcpip_ioctl",
		"windows/fileformat/vlc_smb_uri",
		"windows/dos/smb/smb_loris",
		"windows/smb/psexec",
	}
	services := []*protocol.ServiceState{{Host: "h", Port: 445, Proto: "tcp", Name: "smb"}}
	matches := matchAttacks(exploits, services, "windows")
	if len(matches) != 1 || matches[0].Name != "windows/smb/psexec" {
		t.Fatalf("only the remote exploit should match, got %+v", matches)
	}
}

// A known host OS gates the platform segment; multi-platform exploits stay.
func TestMatchAttacksFiltersForeignPlatforms(t *testing.T) {
	exploits := []string{
		"linux/ssh/fortinet_backdoor",
		"unix/ssh/xxx_backdoor",
		"windows/smb/psexec",
		"multi/ssh/xxx_exec",
	}
	services := []*protocol.ServiceState{
		{Host: "h", Port: 22, Proto: "tcp", Name: "ssh"},
		{Host: "h", Port: 445, Proto: "tcp", Name: "smb"},
	}
	matches := matchAttacks(exploits, services, "Windows 7 Ultimate")
	names := []string{}
	for _, m := range matches {
		names = append(names, m.Name)
	}
	if len(matches) != 2 || matches[0].Name != "windows/smb/psexec" || matches[1].Name != "multi/ssh/xxx_exec" {
		t.Fatalf("foreign platforms must not match a windows host, got %v", names)
	}
	// linux hosts accept unix exploits and the other way round
	matches = matchAttacks(exploits, services, "Linux")
	if len(matches) != 3 {
		t.Fatalf("linux should keep linux, unix and multi, got %v", matches)
	}
	// unknown OS keeps everything
	if got := matchAttacks(exploits, services, ""); len(got) != 4 {
		t.Fatalf("unknown OS must not filter, got %v", got)
	}
}

func TestAttacksFindCommand(t *testing.T) {
	fake := stdFake()
	fake.setList(msfrpc.ModuleExploits, "modules",
		"windows/smb/ms17_010_eternalblue", "multi/http/test_upload", "linux/local/nothing")
	fake.set(msfrpc.DbHosts, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"hosts": []interface{}{map[string]interface{}{
			"host": "10.0.0.5", "address": "10.0.0.5", "os_name": "Windows Server 2016",
		}}}, nil
	})
	fake.set(msfrpc.DbServices, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"services": []interface{}{
			map[string]interface{}{"host": "10.0.0.5", "port": 445, "proto": "tcp", "name": "smb"},
			map[string]interface{}{"host": "10.0.0.5", "port": 80, "proto": "tcp", "name": "http"},
		}}, nil
	})

	e := New(Config{RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour})
	t.Cleanup(e.Shutdown)
	if err := e.Connect(context.Background(), protocol.ConnectParams{Host: "127.0.0.1", Port: 55553, Password: "x"}); err != nil {
		t.Fatal(err)
	}

	raw, eb := e.attacksFind("10.0.0.5")
	if eb != nil {
		t.Fatalf("attacksFind: %v", eb)
	}
	var payload protocol.AttacksPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Host != "10.0.0.5" || len(payload.Matches) != 2 {
		t.Fatalf("payload %+v", payload)
	}
	if payload.Matches[0].Name != "windows/smb/ms17_010_eternalblue" {
		t.Fatalf("ordering %+v", payload.Matches)
	}

	if _, eb := e.attacksFind("10.9.9.9"); eb == nil || eb.Code != protocol.CodeBadParams {
		t.Fatalf("unknown host should be bad_params, got %+v", eb)
	}
}

// A module whose refname contains several service tokens must resolve to
// one of them the same way every run and in both service-row orders: the
// segment token wins (sourcegraph_gitserver_sshcmd is an http module), and
// the port must be the one belonging to that service.
func TestMatchAttacksResolvesMultiTokenModulesDeterministically(t *testing.T) {
	exploits := []string{
		"linux/http/sourcegraph_gitserver_sshcmd",
		"linux/ssh/libssh_auth_bypass",
	}
	orders := [][]*protocol.ServiceState{
		{
			{Host: "h", Port: 8080, Proto: "tcp", Name: "http"},
			{Host: "h", Port: 2222, Proto: "tcp", Name: "ssh"},
		},
		{
			{Host: "h", Port: 2222, Proto: "tcp", Name: "ssh"},
			{Host: "h", Port: 8080, Proto: "tcp", Name: "http"},
		},
	}
	for _, services := range orders {
		for i := 0; i < 50; i++ { // map iteration order must not leak into the pick
			matches := matchAttacks(exploits, services, "")
			byName := map[string]protocol.AttackMatch{}
			for _, m := range matches {
				byName[m.Name] = m
			}
			sshcmd, ok := byName["linux/http/sourcegraph_gitserver_sshcmd"]
			if !ok {
				t.Fatalf("sshcmd module not matched: %+v", matches)
			}
			if sshcmd.Reason != "service http" || sshcmd.Port != 8080 {
				t.Fatalf("sshcmd resolved to %q port %d, want service http port 8080", sshcmd.Reason, sshcmd.Port)
			}
			ssh, ok := byName["linux/ssh/libssh_auth_bypass"]
			if !ok {
				t.Fatalf("ssh module not matched: %+v", matches)
			}
			if ssh.Reason != "service ssh" || ssh.Port != 2222 {
				t.Fatalf("ssh resolved to %q port %d, want service ssh port 2222", ssh.Reason, ssh.Port)
			}
		}
	}
}

func TestMatchAttacksPrefersHigherRanks(t *testing.T) {
	exploits := []string{
		"windows/smb/aaa_manual_bug",
		"windows/smb/bbb_uncached_bug",
		"windows/smb/ccc_good_bug",
		"windows/smb/zzz_excellent_bug",
		"multi/smb/aaa_excellent_multi",
	}
	services := []*protocol.ServiceState{
		{Host: "10.0.0.5", Port: 445, Proto: "tcp", Name: "smb"},
	}
	ranks := map[string]string{
		"exploit/windows/smb/aaa_manual_bug":    "manual",
		"exploit/windows/smb/ccc_good_bug":      "good",
		"exploit/windows/smb/zzz_excellent_bug": "excellent",
		"exploit/multi/smb/aaa_excellent_multi": "excellent",
	}
	matches := matchPreparedAttacks(prepareAttacks(exploits), services, "Windows 10", ranks)
	want := []string{
		"windows/smb/zzz_excellent_bug",
		"windows/smb/ccc_good_bug",
		"windows/smb/bbb_uncached_bug",
		"windows/smb/aaa_manual_bug",
		"multi/smb/aaa_excellent_multi",
	}
	if len(matches) != len(want) {
		t.Fatalf("got %d matches, want %d: %+v", len(matches), len(want), matches)
	}
	for i, name := range want {
		if matches[i].Name != name {
			t.Fatalf("match[%d] = %s, want %s (full: %+v)", i, matches[i].Name, name, matches)
		}
	}
	if matches[0].Rank != "excellent" || matches[3].Rank != "manual" {
		t.Fatalf("ranks not attached: %+v", matches)
	}
}

func BenchmarkMatchAttacks(b *testing.B) {
	plats := []string{"windows", "linux", "unix", "multi", "osx", "freebsd"}
	cats := []string{"http", "smb", "ssh", "ftp", "rdp", "smtp", "imap", "dns", "misc", "local", "fileformat", "dos"}
	exploits := make([]string, 0, 3200)
	for i := range 3200 {
		exploits = append(exploits, fmt.Sprintf("%s/%s/mod_%04d_check", plats[i%len(plats)], cats[i%len(cats)], i))
	}
	prepared := prepareAttacks(exploits)
	services := []*protocol.ServiceState{
		{Host: "10.0.0.5", Port: 445, Proto: "tcp", Name: "smb", State: "open"},
		{Host: "10.0.0.5", Port: 80, Proto: "tcp", Name: "http", State: "open"},
		{Host: "10.0.0.5", Port: 3389, Proto: "tcp", Name: "rdp", State: "open"},
	}
	ranks := map[string]string{
		"exploit/windows/smb/mod_0001_check": "excellent",
		"exploit/windows/rdp/mod_0004_check": "great",
	}
	b.ResetTimer()
	for range b.N {
		got := matchPreparedAttacks(prepared, services, "Windows Server 2019", ranks)
		if len(got) == 0 {
			b.Fatal("expected matches")
		}
	}
}
