package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	maxTransferBytes     = 64 << 20
	downloadChunkBytes   = 64 * 1024
	uploadOverallTimeout = 10 * time.Minute
)

var uploadChunkBytes = 192 * 1024

type sidLock struct {
	ch   chan struct{}
	refs int
}

func (e *Engine) getSIDLock(sid string) (uint64, *sidLock, func()) {
	e.mu.Lock()
	gen := e.gen
	if e.sidLocks == nil {
		e.sidLocks = make(map[string]*sidLock)
	}
	lk := e.sidLocks[sid]
	if lk == nil {
		lk = &sidLock{ch: make(chan struct{}, 1)}
		e.sidLocks[sid] = lk
	}
	lk.refs++
	e.mu.Unlock()

	releaseRef := func() {
		e.mu.Lock()
		lk.refs--
		if lk.refs == 0 && e.sidLocks[sid] == lk {
			delete(e.sidLocks, sid)
		}
		e.mu.Unlock()
	}
	return gen, lk, releaseRef
}

func (e *Engine) acquireSIDLock(ctx context.Context, sid string) (uint64, func(), error) {
	gen, lk, releaseRef := e.getSIDLock(sid)
	select {
	case lk.ch <- struct{}{}:
		return gen, func() { <-lk.ch; releaseRef() }, nil
	case <-ctx.Done():
		releaseRef()
		return 0, nil, ctx.Err()
	}
}

func (e *Engine) tryAcquireSIDLock(sid string) (func(), bool) {
	_, lk, releaseRef := e.getSIDLock(sid)
	select {
	case lk.ch <- struct{}{}:
		return func() { <-lk.ch; releaseRef() }, true
	default:
		releaseRef()
		return nil, false
	}
}

func (e *Engine) syncSessionWatchLocked(mon *msfrpc.EventMonitor, sid string) {
	if mon == nil || sid == "" {
		return
	}
	if e.sessionHeldLocked(sid) && !e.toolBusy[sid] {
		mon.WatchSession(sid)
	} else {
		mon.UnwatchSession(sid)
	}
}

func (e *Engine) beginTool(sid string) (*msfrpc.Meterpreter, func(), *protocol.ErrorBody) {
	return e.beginToolCtx(context.Background(), sid)
}

func (e *Engine) beginToolCtx(ctx context.Context, sid string) (*msfrpc.Meterpreter, func(), *protocol.ErrorBody) {
	gen, unlockSID, err := e.acquireSIDLock(ctx, sid)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	e.mu.Lock()
	rpc, session, mon := e.rpc, e.sessions[sid], e.monitor
	var eb *protocol.ErrorBody
	switch {
	case rpc == nil || e.gen != gen:
		eb = notConnected()
	case session == nil:
		eb = &protocol.ErrorBody{Code: protocol.CodeSessionNotFound, Message: "no session " + sid}
	case session.Type != "meterpreter":
		eb = badParam("session tools need a meterpreter session; use Interact for shells")
	}
	if eb != nil {
		e.mu.Unlock()
		unlockSID()
		return nil, nil, eb
	}
	if e.toolBusy == nil {
		e.toolBusy = make(map[string]bool)
	}
	e.toolBusy[sid] = true
	e.syncSessionWatchLocked(mon, sid)
	e.mu.Unlock()

	release := func() {
		e.mu.Lock()
		if e.gen == gen {
			delete(e.toolBusy, sid)
			if e.monitor == mon {
				e.syncSessionWatchLocked(mon, sid)
			}
		}
		e.mu.Unlock()
		unlockSID()
	}
	if mon != nil {
		if err := mon.WaitSessionIdle(ctx, sid); err != nil {
			release()
			return nil, nil, mapErr(err)
		}
	}
	return msfrpc.NewMeterpreter(rpc, sid), release, nil
}

func randomName() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

func (e *Engine) sessionFsList(ctx context.Context, p protocol.SessionFsListParams) (json.RawMessage, *protocol.ErrorBody) {
	if strings.ContainsAny(p.Path, "\r\n\x00") {
		return nil, badParam("path contains a disallowed control character")
	}
	path := strings.TrimSpace(p.Path)
	if strings.HasPrefix(path, "-") {
		return nil, badParam("path must not start with '-'")
	}
	ms, done, eb := e.beginToolCtx(ctx, p.SID)
	if eb != nil {
		return nil, eb
	}
	defer done()
	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	if path == "" {
		out, err := ms.RunSingle(rctx, "pwd")
		if err != nil {
			return nil, mapErr(err)
		}
		path = strings.TrimSpace(cleanOutput(out))
		if strings.ContainsAny(path, "\r\n\x00") || strings.HasPrefix(path, "-") {
			return nil, badParam("resolved working directory is not a valid path")
		}
	}
	out, err := ms.RunSingle(rctx, "ls "+consoleArg(path))
	if err != nil {
		return nil, mapErr(err)
	}
	entries, listedPath, perr := parseFsListing(cleanOutput(out))
	if perr != "" {
		return nil, badParam(perr)
	}
	if listedPath != "" {
		path = listedPath
	}
	sep, err := ms.DirectorySeparator(rctx)
	if err != nil || sep == "" {
		sep = "/"
		if strings.Contains(path, "\\") {
			sep = "\\"
		}
	}
	return mustJSON(protocol.FsListPayload{Path: path, Separator: sep, Entries: entries}), nil
}

func parseFsListing(out string) (entries []protocol.FsEntry, listedPath, errText string) {
	var errLines []string
	inTable := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "Listing:"); ok {
			listedPath = strings.TrimSpace(rest)
			continue
		}
		if strings.HasPrefix(line, "[-]") {
			errLines = append(errLines, line)
			continue
		}
		if strings.HasPrefix(line, "No entries exist") {
			return nil, listedPath, ""
		}
		fields := strings.Fields(line)
		if fields[0] == "Mode" {
			inTable = true
			continue
		}
		if !inTable || len(fields) < 4 || strings.HasPrefix(fields[0], "-") {
			continue
		}
		var kind string
		switch fields[2] {
		case "dir":
			kind = "dir"
		case "fil":
			kind = "file"
		default:
			continue
		}
		size, _ := strconv.ParseInt(fields[1], 10, 64)
		var name, modified string
		if di := findDateField(fields); di >= 0 && di+3 <= len(fields) {
			modified, name = strings.Join(fields[di:di+3], " "), strings.Join(fields[di+3:], " ")
		} else {
			name = strings.Join(fields[3:], " ")
		}
		if name != "" {
			entries = append(entries, protocol.FsEntry{Name: name, Size: size, Kind: kind, Modified: modified})
		}
	}
	if len(entries) == 0 && len(errLines) > 0 {
		return nil, listedPath, strings.Join(errLines, " ")
	}
	if !inTable && len(entries) == 0 && listedPath == "" && len(errLines) == 0 && strings.TrimSpace(out) != "" {
		return nil, "", "could not read a directory listing from: " + firstLine(out)
	}
	return entries, listedPath, ""
}

func findDateField(fields []string) int {
	for i := 3; i < len(fields); i++ {
		if f := fields[i]; len(f) == 10 && f[4] == '-' && f[7] == '-' {
			if _, err := time.Parse("2006-01-02", f); err == nil {
				return i
			}
		}
	}
	return -1
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	if len(line) > 160 {
		return line[:160] + "…"
	}
	return line
}

func firstErrorLine(s string) (string, bool) {
	for _, raw := range strings.Split(s, "\n") {
		if line := strings.TrimSpace(raw); strings.HasPrefix(line, "[-]") {
			return firstLine(line), true
		}
	}
	return firstLine(s), false
}

func hasErrorLine(s string) bool { _, ok := firstErrorLine(s); return ok }
func errorLine(s string) string  { line, _ := firstErrorLine(s); return line }

func remoteBaseName(path string) string {
	trimmed := strings.TrimRight(path, "/\\")
	if trimmed == "" {
		return "/"
	}
	if i := strings.LastIndexAny(trimmed, "/\\"); i >= 0 {
		return trimmed[i+1:]
	}
	return trimmed
}

type transferFrame struct {
	dataPrefix, errPrefix, endMarker string
}

func newTransferFrame() transferFrame {
	tag := randomName()
	return transferFrame{
		dataPrefix: "HDK_D_" + tag + ":",
		errPrefix:  "HDK_E_" + tag + ":",
		endMarker:  "HDK_Z_" + tag,
	}
}

func runFramedIRB(ctx context.Context, ms *msfrpc.Meterpreter, frame transferFrame, body string, timeout time.Duration, verifyTotal bool) ([]byte, *protocol.ErrorBody) {
	expr := fmt.Sprintf(`require "base64"; begin; %s; rescue ::Exception => e; print_line("%s" + Base64.strict_encode64(e.message.to_s)); print_line("%s"); end`,
		body, frame.errPrefix, frame.endMarker)
	endBytes := []byte(frame.endMarker)
	errUnknown := []byte("Unknown command: irb")
	errRun := []byte("[-] Error while running command irb")
	out, err := ms.RunUntil(ctx, "irb -e '"+expr+"'", func(buf []byte, prevLen int) bool {
		// Wait for the newline terminating the endMarker line so a split
		// "HDK_Z_<tag>" / ":<total>\n" read never truncates the byte count.
		if idx := bytes.Index(buf, endBytes); idx >= 0 && bytes.IndexByte(buf[idx+len(endBytes):], '\n') >= 0 {
			return true
		}
		start := max(0, prevLen-len(errRun)+1)
		return bytes.Contains(buf[start:], errUnknown) || bytes.Contains(buf[start:], errRun)
	}, timeout)
	if err != nil {
		return nil, mapErr(err)
	}
	return parseFramedTransferChecked(cleanOutput(out), frame, verifyTotal)
}

func parseFramedTransfer(listing string, frame transferFrame) ([]byte, *protocol.ErrorBody) {
	return parseFramedTransferChecked(listing, frame, false)
}

func parseFramedTransferChecked(listing string, frame transferFrame, verifyTotal bool) ([]byte, *protocol.ErrorBody) {
	var (
		data, decBuf             []byte
		errText                  string
		sawEnd, hasTotal         bool
		expectTotal, expectedSeq int64
	)
	for _, raw := range strings.Split(listing, "\n") {
		if _, after, ok := strings.Cut(raw, frame.errPrefix); ok {
			b64 := strings.TrimSpace(after)
			if dec, err := base64.StdEncoding.DecodeString(b64); err == nil {
				errText = strings.TrimSpace(string(dec))
			} else {
				errText = b64
			}
			continue
		}
		if _, after, ok := strings.Cut(raw, frame.dataPrefix); ok {
			seqStr, b64, hasSeq := strings.Cut(strings.TrimSpace(after), ":")
			if !hasSeq {
				return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "missing sequence number in transfer chunk from meterpreter"}
			}
			if seq, err := strconv.ParseInt(seqStr, 10, 64); err != nil || seq != expectedSeq {
				return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "out-of-order or missing transfer chunk from meterpreter"}
			}
			expectedSeq++
			maxDec := base64.StdEncoding.DecodedLen(len(b64))
			if cap(decBuf) < maxDec {
				decBuf = make([]byte, maxDec)
			}
			n, err := base64.StdEncoding.Decode(decBuf[:maxDec], []byte(b64))
			if err != nil {
				return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "corrupt transfer chunk from meterpreter"}
			}
			if len(data)+n > maxTransferBytes {
				return nil, badParam(fmt.Sprintf("file exceeds browser transfer cap (%d bytes)", maxTransferBytes))
			}
			data = append(data, decBuf[:n]...)
			continue
		}
		if _, after, ok := strings.Cut(raw, frame.endMarker); ok {
			sawEnd = true
			if totalStr, ok := strings.CutPrefix(strings.TrimSpace(after), ":"); ok {
				n, err := strconv.ParseInt(strings.TrimSpace(totalStr), 10, 64)
				if err != nil || n < 0 {
					return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "invalid transfer byte count from meterpreter"}
				}
				hasTotal, expectTotal = true, n
			}
		}
	}
	if errText != "" {
		return nil, badParam(errText)
	}
	if !sawEnd {
		if strings.Contains(listing, "Unknown command: irb") {
			return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "meterpreter session does not support irb channel transfer"}
		}
		if line, hasErr := firstErrorLine(listing); hasErr {
			return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: line}
		}
		return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "incomplete transfer response from meterpreter"}
	}
	if verifyTotal && !hasTotal {
		return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "missing total byte count from meterpreter transfer"}
	}
	if hasTotal && int64(len(data)) != expectTotal {
		return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: fmt.Sprintf("transfer byte count mismatch: got %d, expected %d", len(data), expectTotal)}
	}
	return data, nil
}

func (e *Engine) withTransferTool(ctx context.Context, sid string, fn func(*msfrpc.Meterpreter) (json.RawMessage, *protocol.ErrorBody)) (json.RawMessage, *protocol.ErrorBody) {
	ms, done, eb := e.beginToolCtx(ctx, sid)
	if eb != nil {
		return nil, eb
	}
	defer done()
	return fn(ms)
}

func (e *Engine) sessionFileDownload(ctx context.Context, p protocol.SessionFileRefParams) (json.RawMessage, *protocol.ErrorBody) {
	if strings.TrimSpace(p.Path) == "" {
		return nil, badParam("path is required")
	}
	return e.withTransferTool(ctx, p.SID, func(ms *msfrpc.Meterpreter) (json.RawMessage, *protocol.ErrorBody) {
		frame := newTransferFrame()
		body := fmt.Sprintf(
			`p = Base64.strict_decode64("%s").force_encoding("UTF-8"); f = client.fs.file.new(p, "rb"); n = 0; seq = 0; begin; while (c = f.read(%d)); break if c.empty?; n += c.bytesize; raise "file exceeds browser transfer cap (%d bytes)" if n > %d; print_line("%s" + seq.to_s + ":" + Base64.strict_encode64(c)); seq += 1; end; rescue EOFError; ensure; f.close if f; end; print_line("%s:" + n.to_s)`,
			base64.StdEncoding.EncodeToString([]byte(p.Path)), downloadChunkBytes, maxTransferBytes, maxTransferBytes, frame.dataPrefix, frame.endMarker,
		)
		data, eb := runFramedIRB(ctx, ms, frame, body, 120*time.Second, true)
		if eb != nil {
			return nil, eb
		}
		return mustJSON(protocol.FileTransferPayload{
			Filename: remoteBaseName(p.Path), DataBase64: base64.StdEncoding.EncodeToString(data), Size: len(data),
		}), nil
	})
}

func (e *Engine) sessionFileUpload(ctx context.Context, p protocol.SessionFileUploadParams) (json.RawMessage, *protocol.ErrorBody) {
	if strings.TrimSpace(p.Path) == "" {
		return nil, badParam("path is required")
	}
	// DecodedLen overestimates padded base64 by up to 2 bytes; exact len(data)
	// is enforced immediately after decoding.
	if base64.StdEncoding.DecodedLen(len(p.DataBase64)) > maxTransferBytes+2 {
		return nil, badParam(fmt.Sprintf("upload exceeds browser transfer cap (%d bytes)", maxTransferBytes))
	}
	data, err := base64.StdEncoding.DecodeString(p.DataBase64)
	if err != nil {
		return nil, badParam("dataBase64 is not valid base64")
	}
	if len(data) == 0 {
		return nil, badParam("nothing to upload")
	}
	if len(data) > maxTransferBytes {
		return nil, badParam(fmt.Sprintf("upload is %d bytes; browser transfers are capped at %d", len(data), maxTransferBytes))
	}
	uploadCtx, cancel := context.WithTimeout(ctx, uploadOverallTimeout)
	defer cancel()
	return e.withTransferTool(uploadCtx, p.SID, func(ms *msfrpc.Meterpreter) (json.RawMessage, *protocol.ErrorBody) {
		pathB64 := base64.StdEncoding.EncodeToString([]byte(p.Path))
		chunkSize := uploadChunkBytes
		if chunkSize <= 0 {
			chunkSize = 192 * 1024
		}
		for offset := 0; offset < len(data); offset += chunkSize {
			mode := "ab"
			if offset == 0 && !p.Append {
				mode = "wb"
			}
			frame := newTransferFrame()
			body := fmt.Sprintf(
				`p = Base64.strict_decode64("%s").force_encoding("UTF-8"); d = Base64.strict_decode64("%s"); f = client.fs.file.new(p, "%s"); begin; i = 0; while i < d.bytesize; w = f.write(d.byteslice(i, d.bytesize - i)); raise "short write to remote file" if w.nil? || w <= 0; i += w; end; ensure; f.close if f; end; print_line("%s")`,
				pathB64, base64.StdEncoding.EncodeToString(data[offset:min(offset+chunkSize, len(data))]), mode, frame.endMarker,
			)
			if _, eb := runFramedIRB(uploadCtx, ms, frame, body, 120*time.Second, false); eb != nil {
				return nil, eb
			}
		}
		return mustJSON(protocol.SessionRunPayload{Output: fmt.Sprintf("[*] Uploaded %d bytes -> %s", len(data), p.Path)}), nil
	})
}

func (e *Engine) sessionScreenshot(ctx context.Context, p protocol.SessionFileRefParams) (json.RawMessage, *protocol.ErrorBody) {
	return e.withTransferTool(ctx, p.SID, func(ms *msfrpc.Meterpreter) (json.RawMessage, *protocol.ErrorBody) {
		frame := newTransferFrame()
		body := fmt.Sprintf(
			`d = client.ui.screenshot(50); raise "No screenshot data was returned." if d.nil? || d.empty?; raise "screenshot exceeds browser transfer cap (%d bytes)" if d.bytesize > %d; print_line("%s0:" + Base64.strict_encode64(d)); print_line("%s:" + d.bytesize.to_s)`,
			maxTransferBytes, maxTransferBytes, frame.dataPrefix, frame.endMarker,
		)
		data, eb := runFramedIRB(ctx, ms, frame, body, 60*time.Second, true)
		if eb != nil {
			return nil, eb
		}
		if len(data) == 0 {
			return nil, badParam("No screenshot data was returned.")
		}
		return mustJSON(protocol.FileTransferPayload{
			Filename: fmt.Sprintf("screenshot-%s.jpeg", randomName()[:8]), DataBase64: base64.StdEncoding.EncodeToString(data), Size: len(data),
		}), nil
	})
}
