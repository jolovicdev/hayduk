package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Team mode must catch every bind that can only serve this machine, including
// loopback by hostname: "localhost" is not a literal IP.
func TestLoopbackOnly(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.255.0.1", true},
		{"::1", true},
		{"::1%lo", true}, // scoped loopback: ParseIP rejects it, Listen binds it
		{"::ffff:127.0.0.1", true},
		{"fe80::1%eth0", false},
		{"localhost", true},
		{"", false}, // wildcard bind: every interface
		{"0.0.0.0", false},
		{"::", false},
		{"192.168.1.10", false},
	}
	for _, c := range cases {
		if got := loopbackOnly(c.host); got != c.want {
			t.Errorf("loopbackOnly(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// Team mode must also refuse wildcard binds: the advertised link carries the
// listen host, and [::] or 0.0.0.0 is not an address a remote operator can
// open.
func TestWildcardHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"", true}, // ":8787" binds every interface
		{"0.0.0.0", true},
		{"::", true},
		{"::ffff:0.0.0.0", true}, // mapped unspecified
		{"127.0.0.1", false},
		{"::1", false},
		{"192.168.1.10", false},
		{"localhost", false}, // a name, not an address; Listen resolves it
	}
	for _, c := range cases {
		if got := wildcardHost(c.host); got != c.want {
			t.Errorf("wildcardHost(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func writeOpFile(t *testing.T, content string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operators.conf")
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadOperatorTokensEmpty(t *testing.T) {
	m, names, err := loadOperatorTokens("", nil, false)
	if err != nil || m != nil || names != nil {
		t.Fatalf("empty: got (%v, %v, %v), want (nil, nil, nil)", m, names, err)
	}
}

func TestLoadOperatorTokensFromFile(t *testing.T) {
	content := "# team operators\n\nalice = 0123456789abcdef==\nbob=fedcba9876543210\n"
	path := writeOpFile(t, content, 0o600)

	if _, _, err := loadOperatorTokens(path, nil, false); err == nil {
		t.Fatal("accepted operators file without --team")
	}

	got, names, err := loadOperatorTokens(path, nil, true)
	if err != nil {
		t.Fatalf("valid 0600 file failed: %v", err)
	}
	if got["0123456789abcdef=="] != "alice" || got["fedcba9876543210"] != "bob" {
		t.Fatalf("unexpected mapping: %+v", got)
	}
	if len(names) != 2 || names[0] != "alice" || names[1] != "bob" {
		t.Fatalf("unexpected names: %+v", names)
	}

	// Read-only owner-only (0400) must also be accepted.
	ro := writeOpFile(t, "alice=0123456789abcdef\n", 0o400)
	if _, _, err := loadOperatorTokens(ro, nil, true); err != nil {
		t.Fatalf("valid 0400 file failed: %v", err)
	}
}

func TestLoadOperatorTokensRejectsLoosePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}
	for _, perm := range []os.FileMode{0o640, 0o644, 0o604, 0o666} {
		path := writeOpFile(t, "alice=0123456789abcdef\n", perm)
		if _, _, err := loadOperatorTokens(path, nil, true); err == nil {
			t.Errorf("accepted operators file with mode %04o", perm)
		}
	}
	if _, _, err := loadOperatorTokens(t.TempDir(), nil, true); err == nil {
		t.Fatal("accepted directory as operators file")
	}
	empty := writeOpFile(t, "# only comments\n\n", 0o600)
	if _, _, err := loadOperatorTokens(empty, nil, true); err == nil {
		t.Fatal("accepted empty operators file")
	}
}

func TestLoadOperatorTokensFromEnv(t *testing.T) {
	file := writeOpFile(t, "milo=1111111111111111\n", 0o600)
	env := []string{
		"HAYDUK_OPERATORS_FILE=" + file,
		"HAYDUK_OPERATORS=ana=2222222222222222,zoe=3333333333333333",
		"HAYDUK_OPERATOR_carol=4444444444444444",
		"HAYDUK_OPERATOR_bob=5555555555555555",
	}

	if _, _, err := loadOperatorTokens("", env, false); err == nil {
		t.Fatal("accepted env operators without --team")
	}

	got, names, err := loadOperatorTokens("", env, true)
	if err != nil {
		t.Fatalf("valid env failed: %v", err)
	}
	want := map[string]string{
		"1111111111111111": "milo",
		"2222222222222222": "ana",
		"3333333333333333": "zoe",
		"4444444444444444": "carol",
		"5555555555555555": "bob",
	}
	for tok, name := range want {
		if got[tok] != name {
			t.Fatalf("token %q -> %q, want %q", tok, got[tok], name)
		}
	}
	// File order first, then HAYDUK_OPERATORS order, then sorted HAYDUK_OPERATOR_*
	wantNames := []string{"milo", "ana", "zoe", "bob", "carol"}
	if strings.Join(names, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("names = %v, want %v", names, wantNames)
	}

	// Multiline HAYDUK_OPERATORS with comments works too.
	multiEnv := []string{"HAYDUK_OPERATORS=# ops\nalice=aaaaaaaaaaaaaaaa\nbob=bbbbbbbbbbbbbbbb\n"}
	got, _, err = loadOperatorTokens("", multiEnv, true)
	if err != nil || got["aaaaaaaaaaaaaaaa"] != "alice" || got["bbbbbbbbbbbbbbbb"] != "bob" {
		t.Fatalf("multiline env: got=%v err=%v", got, err)
	}

	// Explicit --operators-file overrides HAYDUK_OPERATORS_FILE.
	override := writeOpFile(t, "override=6666666666666666\n", 0o600)
	got, _, err = loadOperatorTokens(override, []string{"HAYDUK_OPERATORS_FILE=" + file}, true)
	if err != nil || got["6666666666666666"] != "override" || got["1111111111111111"] != "" {
		t.Fatalf("flag override failed: got=%v err=%v", got, err)
	}
}

func TestLoadOperatorTokensValidationAndNoSecretLeak(t *testing.T) {
	secret := "supersecretvalue123456"
	cases := []struct {
		name string
		env  []string
	}{
		{"short token", []string{"HAYDUK_OPERATOR_alice=short"}},
		{"whitespace in token", []string{"HAYDUK_OPERATOR_alice=01234567 89abcdef"}},
		{"duplicate name", []string{"HAYDUK_OPERATORS=alice=0123456789abcdef,alice=fedcba9876543210"}},
		{"duplicate token", []string{"HAYDUK_OPERATORS=alice=" + secret + ",bob=" + secret}},
		{"missing equals", []string{"HAYDUK_OPERATORS=" + secret}},
		{"long name", []string{"HAYDUK_OPERATOR_" + strings.Repeat("a", 33) + "=" + secret}},
	}
	for _, tc := range cases {
		_, _, err := loadOperatorTokens("", tc.env, true)
		if err == nil {
			t.Errorf("%s: expected error", tc.name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error message leaked secret token: %v", tc.name, err)
		}
	}
}

func TestValidOperatorTokenCookieAndURLSafe(t *testing.T) {
	valid := []string{
		"0123456789abcdef",
		"0123456789abcdef==",
		"AbCdEf_0123-4567~.!$",
	}
	for _, tok := range valid {
		if !validOperatorToken(tok) {
			t.Errorf("validOperatorToken(%q) = false, want true", tok)
		}
	}
	invalid := []string{
		"short-token",
		"0123456789abcd\"f",
		"0123456789abcd;f",
		"0123456789abcd\\f",
		"0123456789abcd,f",
		"0123456789abcd+f",
		"0123456789abcd&f",
		"0123456789abcd#f",
		"0123456789abcd%f",
		"0123456789abcd?f",
		"0123456789abcd f",
		"0123456789abcd\nf",
		"0123456789abcdé",
	}
	for _, tok := range invalid {
		if validOperatorToken(tok) {
			t.Errorf("validOperatorToken(%q) = true, want false", tok)
		}
	}
}

func TestValidateTeamListenAndIP(t *testing.T) {
	reject := []string{
		":8787",
		"0:8787",
		"0.0.0.0:8787",
		"[::]:8787",
		"127.0.0.1:8787",
		"[::1]:8787",
		"localhost:8787",
	}
	for _, addr := range reject {
		if err := validateTeamListen(addr); err == nil {
			t.Errorf("validateTeamListen(%q) = nil, want error", addr)
		}
	}
	accept := []string{
		"192.0.2.10:8787",
		"192.168.1.10:8787",
	}
	for _, addr := range accept {
		if err := validateTeamListen(addr); err != nil {
			t.Errorf("validateTeamListen(%q) = %v, want nil", addr, err)
		}
	}
	if err := validateTeamIP(nil); err == nil {
		t.Error("validateTeamIP(nil) = nil, want error")
	}
}
