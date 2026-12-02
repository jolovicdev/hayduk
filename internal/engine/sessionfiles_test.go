package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jolovicdev/go-msf/v2"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

func TestParseFsListing(t *testing.T) {
	linux := `Listing: /home/msfadmin
=======================

Mode              Size  Type  Last modified              Name
----              ----  ----  -------------              ----
100644/rw-r--r--  220   fil   2023-08-04 12:00:00 +0000  .bash_logout
040755/rwxr-xr-x  4096  dir   2023-08-04 12:00:00 +0000  .ssh
100644/rw-r--r--  1234  fil   2024-01-02 03:04:05 +0000  my file.txt
`
	entries, path, errText := parseFsListing(linux)
	if errText != "" || path != "/home/msfadmin" {
		t.Fatalf("path %q err %q", path, errText)
	}
	if len(entries) != 3 {
		t.Fatalf("entries %+v", entries)
	}
	if entries[1].Name != ".ssh" || entries[1].Kind != "dir" || entries[1].Size != 4096 {
		t.Fatalf("dir row %+v", entries[1])
	}
	// a name with spaces survives: everything after date/time/zone is the name
	if entries[2].Name != "my file.txt" || entries[2].Kind != "file" || entries[2].Modified != "2024-01-02 03:04:05 +0000" {
		t.Fatalf("spaced row %+v", entries[2])
	}

	windows := `Listing: C:\Users
=================

Mode              Size  Type  Last modified              Name
----              ----  ----  -------------              ----
040777/rwxrwxrwx  0     dir   2024-01-01 00:00:00 +0000  Public
100666/rw-rw-rw-  512   fil   2024-01-01 00:00:00 +0000  desktop.ini
`
	entries, path, errText = parseFsListing(windows)
	if errText != "" || path != `C:\Users` || len(entries) != 2 || entries[0].Kind != "dir" {
		t.Fatalf("windows: path %q err %q entries %+v", path, errText, entries)
	}

	entries, _, errText = parseFsListing("No entries exist in /empty\n")
	if errText != "" || len(entries) != 0 {
		t.Fatalf("empty dir: err %q entries %+v", errText, entries)
	}

	_, _, errText = parseFsListing("[-] The system cannot find the path specified.\n")
	if !strings.Contains(errText, "cannot find the path") {
		t.Fatalf("error listing: %q", errText)
	}
}

// meterpreterFake seeds one meterpreter session and routes tool reads by the
// command that was run, so fs_list can answer pwd and ls differently.
func meterpreterFake(fake *fakeRPC, sid string, reads func(cmd string) string) *[]string {
	fake.set(gomsf.SessionList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{
			sid: map[string]interface{}{"type": "meterpreter", "target_host": "10.0.0.5"},
		}, nil
	})
	var mu sync.Mutex
	var cmds []string
	last := ""
	fake.set(gomsf.SessionMeterpreterRunSingle, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		defer mu.Unlock()
		last = args[1].(string)
		cmds = append(cmds, last)
		return map[string]interface{}{"result": "success"}, nil
	})
	fake.set(gomsf.SessionMeterpreterWrite, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		defer mu.Unlock()
		last = strings.TrimSuffix(args[1].(string), "\n")
		cmds = append(cmds, last)
		return map[string]interface{}{"wrote": true}, nil
	})
	fake.set(gomsf.SessionMeterpreterRead, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		cmd := last
		mu.Unlock()
		return map[string]interface{}{"data": reads(cmd)}, nil
	})
	fake.set(gomsf.SessionMeterpreterDirectorySeparator, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"separator": "/"}, nil
	})
	return &cmds
}

func TestSessionFsListReturnsRows(t *testing.T) {
	fake := stdFake()
	meterpreterFake(fake, "4", func(cmd string) string {
		if cmd == "pwd" {
			return "/home/msfadmin\n"
		}
		return "Listing: /home/msfadmin\n\nMode  Size  Type  Last modified  Name\n----  ----  ----  -------------  ----\n" +
			"040755/rwxr-xr-x  4096  dir  2023-08-04 12:00:00 +0000  docs\n"
	})
	e := toolsEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })
	raw, eb := e.Exec(context.Background(), "", protocol.MethodSessionFsList, json.RawMessage(`{"sid":"4"}`))
	if eb != nil {
		t.Fatalf("fs_list: %+v", eb)
	}
	var payload protocol.FsListPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Path != "/home/msfadmin" || payload.Separator != "/" || len(payload.Entries) != 1 {
		t.Fatalf("payload %+v", payload)
	}
	if payload.Entries[0].Name != "docs" || payload.Entries[0].Kind != "dir" {
		t.Fatalf("entry %+v", payload.Entries[0])
	}
}

// transferFake answers RunWithOutput commands: onWrite returns one or more
// output chunks delivered across successive reads so tests can exercise
// multi-chunk streaming before the terminal marker.
func transferFake(fake *fakeRPC, sid string, onWrite func(cmd string) []string) *[]string {
	var mu sync.Mutex
	var cmds []string
	var queue []string
	fake.set(gomsf.SessionList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{
			sid: map[string]interface{}{"type": "meterpreter", "target_host": "10.0.0.5"},
		}, nil
	})
	fake.set(gomsf.SessionMeterpreterWrite, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		defer mu.Unlock()
		cmd := strings.TrimSuffix(args[1].(string), "\n")
		cmds = append(cmds, cmd)
		queue = append(queue, onWrite(cmd)...)
		return map[string]interface{}{"wrote": true}, nil
	})
	fake.set(gomsf.SessionMeterpreterRead, func(args ...interface{}) (interface{}, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(queue) == 0 {
			return map[string]interface{}{"data": ""}, nil
		}
		data := queue[0]
		queue = queue[1:]
		return map[string]interface{}{"data": data}, nil
	})
	return &cmds
}

var (
	irbDataTagRe  = regexp.MustCompile(`HDK_D_([0-9a-f]+):`)
	irbErrTagRe   = regexp.MustCompile(`HDK_E_([0-9a-f]+):`)
	irbEndTagRe   = regexp.MustCompile(`HDK_Z_([0-9a-f]+)`)
	irbPathRe     = regexp.MustCompile(`p = Base64\.strict_decode64\("([A-Za-z0-9+/=]+)"\)`)
	irbDataRe     = regexp.MustCompile(`d = Base64\.strict_decode64\("([A-Za-z0-9+/=]+)"\)`)
	irbFileModeRe = regexp.MustCompile(`client\.fs\.file\.new\(p, "([a-z]+)"\)`)
)

// extractIRBExpr verifies that cmd is a valid single-line single-quoted
// `irb -e '...'` invocation with no embedded single quotes or line breaks.
func extractIRBExpr(t *testing.T, cmd string) string {
	t.Helper()
	if !strings.HasPrefix(cmd, "irb -e '") || !strings.HasSuffix(cmd, "'") {
		t.Fatalf("expected irb -e '...' command, got %q", cmd)
	}
	expr := cmd[len("irb -e '") : len(cmd)-1]
	if strings.ContainsAny(expr, "'\r\n") {
		t.Fatalf("irb expression must not contain single quotes or line breaks: %q", expr)
	}
	return expr
}

func remoteEngine(t *testing.T, fake *fakeRPC) *Engine {
	t.Helper()
	e := New(Config{
		RPC: fake, SessionInterval: time.Hour, JobInterval: time.Hour,
		OutputInterval: time.Hour, RefreshInterval: time.Hour, RouteInterval: time.Hour,
	})
	t.Cleanup(e.Shutdown)
	if err := e.Connect(context.Background(), protocol.ConnectParams{Host: "10.9.9.9"}); err != nil {
		t.Fatalf("connect: %+v", err)
	}
	return e
}

func TestSessionFileDownloadStreamsBytesOverRemoteLink(t *testing.T) {
	fake := stdFake()
	content := []byte("remote file bytes\x00\xff across chunks")
	var gotPath string
	transferFake(fake, "4", func(cmd string) []string {
		expr := extractIRBExpr(t, cmd)
		mPath := irbPathRe.FindStringSubmatch(expr)
		mData := irbDataTagRe.FindStringSubmatch(expr)
		mEnd := irbEndTagRe.FindStringSubmatch(expr)
		if mPath == nil || mData == nil || mEnd == nil {
			t.Fatalf("unexpected download expr: %s", expr)
		}
		decodedPath, err := base64.StdEncoding.DecodeString(mPath[1])
		if err != nil {
			t.Fatalf("bad path base64: %v", err)
		}
		gotPath = string(decodedPath)
		tag := mData[1]
		part1 := base64.StdEncoding.EncodeToString(content[:12])
		part2 := base64.StdEncoding.EncodeToString(content[12:])
		return []string{
			"meterpreter > [*] You are executing expressions in core\n" +
				"HDK_D_" + tag + ":" + part1 + "\n",
			"HDK_D_" + tag + ":" + part2 + "\nHDK_Z_" + tag + "\n",
		}
	})

	// Connect to a remote msfrpcd host without any staging directory.
	e := remoteEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })
	wantPath := `C:\Users\O'Brien\my "doc".bin`
	raw, eb := e.Exec(context.Background(), "", protocol.MethodSessionFileDownload, json.RawMessage(
		`{"sid":"4","path":`+string(mustJSON(wantPath))+`}`))
	if eb != nil {
		t.Fatalf("file_download: %+v", eb)
	}
	if gotPath != wantPath {
		t.Fatalf("decoded remote path = %q, want %q", gotPath, wantPath)
	}
	var payload protocol.FileTransferPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(payload.DataBase64)
	if err != nil || !bytes.Equal(decoded, content) {
		t.Fatalf("round-trip mismatch: got %q (%v), want %q", decoded, err, content)
	}
	if payload.Filename != `my "doc".bin` || payload.Size != len(content) || payload.SavedPath != "" {
		t.Fatalf("payload %+v", payload)
	}
}

func TestSessionFileDownloadEmptyFile(t *testing.T) {
	fake := stdFake()
	transferFake(fake, "4", func(cmd string) []string {
		expr := extractIRBExpr(t, cmd)
		tag := irbEndTagRe.FindStringSubmatch(expr)[1]
		return []string{"HDK_Z_" + tag + "\n"}
	})
	e := remoteEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })
	raw, eb := e.Exec(context.Background(), "", protocol.MethodSessionFileDownload, json.RawMessage(
		`{"sid":"4","path":"/tmp/empty.txt"}`))
	if eb != nil {
		t.Fatalf("empty file download: %+v", eb)
	}
	var payload protocol.FileTransferPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Filename != "empty.txt" || payload.Size != 0 || payload.DataBase64 != "" {
		t.Fatalf("empty payload %+v", payload)
	}
}

func TestSessionFileDownloadRemoteError(t *testing.T) {
	fake := stdFake()
	transferFake(fake, "4", func(cmd string) []string {
		expr := extractIRBExpr(t, cmd)
		tag := irbErrTagRe.FindStringSubmatch(expr)[1]
		msg := base64.StdEncoding.EncodeToString([]byte("stdapi_fs_file_open: Operation failed: 2"))
		return []string{"HDK_E_" + tag + ":" + msg + "\nHDK_Z_" + tag + "\n"}
	})
	e := remoteEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })
	_, eb := e.Exec(context.Background(), "", protocol.MethodSessionFileDownload, json.RawMessage(
		`{"sid":"4","path":"/missing"}`))
	if eb == nil || !strings.Contains(eb.Message, "Operation failed: 2") {
		t.Fatalf("expected target file error, got %+v", eb)
	}
}

func TestSessionFileUploadStreamsChunkedBytesOverRemoteLink(t *testing.T) {
	origChunk := uploadChunkBytes
	uploadChunkBytes = 5
	t.Cleanup(func() { uploadChunkBytes = origChunk })

	fake := stdFake()
	content := []byte("upload\x00bytes\xff1234")
	var (
		gotPath     string
		modes       []string
		reassembled []byte
	)
	transferFake(fake, "4", func(cmd string) []string {
		expr := extractIRBExpr(t, cmd)
		mPath := irbPathRe.FindStringSubmatch(expr)
		mData := irbDataRe.FindStringSubmatch(expr)
		mMode := irbFileModeRe.FindStringSubmatch(expr)
		mEnd := irbEndTagRe.FindStringSubmatch(expr)
		if mPath == nil || mData == nil || mMode == nil || mEnd == nil {
			t.Fatalf("unexpected upload expr: %s", expr)
		}
		p, _ := base64.StdEncoding.DecodeString(mPath[1])
		d, _ := base64.StdEncoding.DecodeString(mData[1])
		gotPath = string(p)
		modes = append(modes, mMode[1])
		reassembled = append(reassembled, d...)
		return []string{"HDK_Z_" + mEnd[1] + "\n"}
	})

	// Connect to a remote msfrpcd host without any staging directory.
	e := remoteEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })
	raw, eb := e.Exec(context.Background(), "", protocol.MethodSessionFileUpload, json.RawMessage(
		`{"sid":"4","path":"/remote/dir/file.bin","dataBase64":"`+base64.StdEncoding.EncodeToString(content)+`"}`))
	if eb != nil {
		t.Fatalf("file_upload: %+v", eb)
	}
	var payload protocol.SessionRunPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/remote/dir/file.bin" {
		t.Fatalf("path = %q", gotPath)
	}
	if !bytes.Equal(reassembled, content) {
		t.Fatalf("reassembled = %q, want %q", reassembled, content)
	}
	// First chunk truncates/creates ("wb"), subsequent chunks append ("ab").
	if len(modes) != 4 || modes[0] != "wb" || modes[1] != "ab" || modes[2] != "ab" || modes[3] != "ab" {
		t.Fatalf("upload modes = %v, want [wb ab ab ab]", modes)
	}
	if !strings.Contains(payload.Output, "Uploaded") {
		t.Fatalf("unexpected upload output: %q", payload.Output)
	}
}

func TestSessionFileUploadValidation(t *testing.T) {
	fake := stdFake()
	meterpreterFake(fake, "4", func(cmd string) string { return "" })
	e := remoteEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })

	for _, body := range []string{
		`{"sid":"4","path":"","dataBase64":"aGk="}`,
		`{"sid":"4","path":"/tmp/x","dataBase64":"not-base64!!!"}`,
		`{"sid":"4","path":"/tmp/x","dataBase64":""}`,
	} {
		if _, eb := e.Exec(context.Background(), "", protocol.MethodSessionFileUpload, json.RawMessage(body)); eb == nil {
			t.Errorf("accepted invalid upload %s", body)
		}
	}
}

func TestSessionScreenshotStreamsInlineOverRemoteLink(t *testing.T) {
	fake := stdFake()
	jpeg := []byte("\xff\xd8\xff\xe0fake-jpeg-bytes")
	transferFake(fake, "4", func(cmd string) []string {
		expr := extractIRBExpr(t, cmd)
		if !strings.Contains(expr, "client.ui.screenshot(50)") {
			t.Fatalf("unexpected screenshot expr: %s", expr)
		}
		tag := irbDataTagRe.FindStringSubmatch(expr)[1]
		return []string{
			"HDK_D_" + tag + ":" + base64.StdEncoding.EncodeToString(jpeg) + "\n",
			"HDK_Z_" + tag + "\n",
		}
	})
	e := remoteEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })
	raw, eb := e.Exec(context.Background(), "", protocol.MethodSessionScreenshot, json.RawMessage(`{"sid":"4"}`))
	if eb != nil {
		t.Fatalf("screenshot: %+v", eb)
	}
	var payload protocol.FileTransferPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(payload.DataBase64)
	if err != nil || !bytes.Equal(decoded, jpeg) {
		t.Fatalf("image round-trip: %q (%v)", decoded, err)
	}
	if !strings.HasSuffix(payload.Filename, ".jpeg") || payload.Size != len(jpeg) || payload.SavedPath != "" {
		t.Fatalf("payload %+v", payload)
	}
}

func TestSessionScreenshotErrorSurfacesCleanly(t *testing.T) {
	fake := stdFake()
	transferFake(fake, "4", func(cmd string) []string {
		expr := extractIRBExpr(t, cmd)
		tag := irbErrTagRe.FindStringSubmatch(expr)[1]
		msg := base64.StdEncoding.EncodeToString([]byte("No screenshot data was returned."))
		return []string{"HDK_E_" + tag + ":" + msg + "\nHDK_Z_" + tag + "\n"}
	})
	e := remoteEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["4"] != nil })
	_, eb := e.Exec(context.Background(), "", protocol.MethodSessionScreenshot, json.RawMessage(`{"sid":"4"}`))
	if eb == nil || !strings.Contains(eb.Message, "No screenshot data") {
		t.Fatalf("expected screenshot error, got %+v", eb)
	}
}

func TestParseFramedTransferErrors(t *testing.T) {
	frame := transferFrame{
		dataPrefix: "HDK_D_abc:",
		errPrefix:  "HDK_E_abc:",
		endMarker:  "HDK_Z_abc",
	}
	if _, eb := parseFramedTransfer("[-] Unknown command: irb.\n", frame); eb == nil || !strings.Contains(eb.Message, "irb") {
		t.Fatalf("unknown irb: %+v", eb)
	}
	if _, eb := parseFramedTransfer("HDK_D_abc:!!!invalid!!!\nHDK_Z_abc\n", frame); eb == nil {
		t.Fatal("accepted corrupt base64 chunk")
	}
	if _, eb := parseFramedTransfer("partial output without end marker\n", frame); eb == nil {
		t.Fatal("accepted truncated response without end marker")
	}
}

func TestSessionToolsRejectShellSessions(t *testing.T) {
	fake := stdFake()
	fake.set(gomsf.SessionList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{
			"5": map[string]interface{}{"type": "shell", "target_host": "10.0.0.6"},
		}, nil
	})
	e := toolsEngine(t, fake)
	waitFor(t, func() bool { return e.State().Sessions["5"] != nil })
	_, eb := e.Exec(context.Background(), "", protocol.MethodSessionFsList, json.RawMessage(`{"sid":"5"}`))
	if eb == nil || eb.Code != protocol.CodeBadParams {
		t.Fatalf("shell fs_list: %+v", eb)
	}
}
