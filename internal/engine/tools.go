package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const (
	utilityOutputCap     = 1 << 20
	maxPayloadIterations = 50
)

var (
	errConsoleLineBreak = errors.New("console command contains a line break")
	optionNameRe        = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

	textPayloadFormats = map[string]bool{
		"base64": true, "hex": true, "c": true, "csharp": true, "java": true,
		"python": true, "powershell": true, "ps1": true, "ruby": true, "sh": true,
	}
	binaryPayloadFormats = map[string]bool{
		"exe": true, "elf": true, "macho": true, "msi": true,
		"apk": true, "war": true, "jar": true, "raw": true,
	}
	payloadFormatExt = map[string]string{
		"powershell": "ps1", "python": "py", "ruby": "rb", "csharp": "cs",
		"raw": "bin", "base64": "b64", "hex": "hex",
	}
)

func (e *Engine) lockedUtilityConsole(ctx context.Context, rpc msfrpc.RPCCaller, lines []string) (string, error) {
	return e.lockedUtilityConsoleUntil(ctx, rpc, lines, nil)
}

func (e *Engine) lockedUtilityConsoleUntil(ctx context.Context, rpc msfrpc.RPCCaller, lines []string, until func(string) bool) (string, error) {
	return e.utilityConsole(ctx, rpc, lines, until)
}

func appendUtilityOutput(out *strings.Builder, data string) {
	if data == "" || out.Len() >= utilityOutputCap {
		return
	}
	if rem := utilityOutputCap - out.Len(); len(data) > rem {
		data = data[:rem]
	}
	out.WriteString(data)
}

func (e *Engine) utilityConsole(ctx context.Context, rpc msfrpc.RPCCaller, lines []string, until func(string) bool) (string, error) {
	for _, line := range lines {
		if strings.ContainsAny(line, "\r\n") {
			return "", errConsoleLineBreak
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	con, err := msfrpc.CreateConsole(ctx, rpc)
	if err != nil {
		return "", err
	}
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dcancel()
		_ = msfrpc.DestroyConsole(dctx, rpc, con.ID)
	}()
	mc := msfrpc.NewConsole(rpc, con.ID)
	ceiling := min(e.cfg.OutputInterval, 100*time.Millisecond)
	if e.utilityPoll > 0 {
		ceiling = e.utilityPoll
	}
	poll := newAdaptivePoll(ceiling)
	sleep := func(c context.Context) error {
		t := time.NewTimer(poll.next())
		defer t.Stop()
		select {
		case <-c.Done():
			return c.Err()
		case <-t.C:
			return nil
		}
	}
	var out strings.Builder
	drain := func() error {
		poll.reset()
		sawBusy, sawData, idleReads, emptyIdleReads := false, false, 0, 0
		for {
			if err := sleep(ctx); err != nil {
				return err
			}
			res, err := mc.Read(ctx)
			if err != nil {
				return err
			}
			if res.Data != "" {
				appendUtilityOutput(&out, res.Data)
				sawData = true
				poll.reset()
			}
			if res.Busy {
				sawBusy, idleReads, emptyIdleReads = true, 0, 0
				poll.reset()
				continue
			}
			idleReads++
			if res.Data == "" {
				emptyIdleReads++
			} else {
				emptyIdleReads = 0
			}
			if (sawBusy && emptyIdleReads >= 2) || (!sawBusy && sawData && res.Data == "") || idleReads >= 6 {
				return nil
			}
		}
	}
	if err := drain(); err != nil {
		return "", err
	}
	out.Reset()
	for _, line := range lines {
		if err := mc.Write(ctx, line+"\n"); err != nil {
			return cleanOutput(out.String()), err
		}
		if err := drain(); err != nil {
			return cleanOutput(out.String()), err
		}
	}
	if until != nil {
		waitCtx, waitCancel := context.WithTimeout(ctx, 30*time.Second)
		defer waitCancel()
		poll.reset()
		for !until(cleanOutput(out.String())) {
			if err := sleep(waitCtx); err != nil {
				if ctx.Err() != nil {
					return cleanOutput(out.String()), ctx.Err()
				}
				return cleanOutput(out.String()), nil
			}
			res, err := mc.Read(waitCtx)
			if err != nil {
				if waitCtx.Err() != nil && ctx.Err() == nil {
					return cleanOutput(out.String()), nil
				}
				return cleanOutput(out.String()), err
			}
			if res.Data != "" {
				appendUtilityOutput(&out, res.Data)
				poll.reset()
			}
		}
	}
	return cleanOutput(out.String()), nil
}

func (e *Engine) sessionRun(ctx context.Context, p protocol.SessionRunParams) (json.RawMessage, *protocol.ErrorBody) {
	return e.withTransferTool(ctx, p.SID, func(ms *msfrpc.Meterpreter) (json.RawMessage, *protocol.ErrorBody) {
		rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		out, err := ms.RunSingle(rctx, p.Command)
		if err != nil {
			return nil, mapErr(err)
		}
		return mustJSON(protocol.SessionRunPayload{Output: cleanOutput(out)}), nil
	})
}

func (e *Engine) payloadGenerate(ctx context.Context, rpc msfrpc.RPCCaller, p protocol.PayloadGenerateParams) (json.RawMessage, *protocol.ErrorBody) {
	if rpc == nil {
		return nil, notConnected()
	}
	if !textPayloadFormats[p.Format] && !binaryPayloadFormats[p.Format] {
		return nil, badParam("unsupported format: " + p.Format)
	}
	if strings.ContainsAny(p.Payload, " \t\r\n") {
		return nil, badParam("invalid payload name")
	}
	if p.Iterations < 0 || p.Iterations > maxPayloadIterations {
		return nil, badParam(fmt.Sprintf("iterations must be between 0 and %d", maxPayloadIterations))
	}
	normalizeNumericOptions(p.Options)
	opts := make(map[string]interface{}, len(p.Options)+3)
	for k, v := range p.Options {
		if !optionNameRe.MatchString(k) {
			return nil, badParam("invalid payload option name: " + k)
		}
		if s, ok := v.(string); ok && strings.ContainsAny(s, "\r\n") {
			return nil, badParam(errConsoleLineBreak.Error())
		}
		if strings.EqualFold(k, "Iterations") {
			n, ok := optionInt(v)
			if !ok || n < 0 || n > maxPayloadIterations {
				return nil, badParam(fmt.Sprintf("iterations must be between 0 and %d", maxPayloadIterations))
			}
			opts["Iterations"] = n
			continue
		}
		opts[k] = v
	}
	opts["Format"] = p.Format
	if enc := strings.TrimSpace(p.Encoder); enc != "" {
		if strings.ContainsAny(enc, " \t\r\n") {
			return nil, badParam("invalid encoder name")
		}
		opts["Encoder"] = enc
	}
	if p.Iterations > 0 {
		opts["Iterations"] = p.Iterations
	}
	res, err := msfrpc.ExecuteModule(ctx, rpc, msfrpc.PayloadModuleType, p.Payload, opts)
	if err != nil {
		return nil, mapErr(err)
	}
	if res == nil || len(res.Payload) == 0 {
		return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "payload generation produced empty output"}
	}
	if len(res.Payload) > maxTransferBytes {
		return nil, badParam(fmt.Sprintf("generated payload exceeds browser transfer cap (%d bytes)", maxTransferBytes))
	}
	rawBytes := []byte(res.Payload)
	out := protocol.PayloadGeneratePayload{
		Filename:   payloadFilename(p.Payload, p.Format),
		DataBase64: base64.StdEncoding.EncodeToString(rawBytes),
		Size:       len(rawBytes),
	}
	if textPayloadFormats[p.Format] {
		out.Text = res.Payload
	}
	return mustJSON(out), nil
}

func optionInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return parsed, true
		}
	}
	return 0, false
}

func payloadFilename(payload, format string) string {
	base := payload
	if i := strings.LastIndex(payload, "/"); i >= 0 {
		base = payload[i+1:]
	}
	if mapped, ok := payloadFormatExt[format]; ok {
		return base + "." + mapped
	}
	return base + "." + format
}

// serviceProtoConflict refuses deletes when tcp and udp share a port because
// msfconsole's `services -d` ignores protocol filters and deletes both.
func (e *Engine) serviceProtoConflict(host string, port int) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var protos []string
	for _, s := range e.services {
		if s != nil && s.Host == host && s.Port == port && s.Proto != "" && !slices.Contains(protos, s.Proto) {
			protos = append(protos, s.Proto)
		}
	}
	if len(protos) < 2 {
		return ""
	}
	slices.Sort(protos)
	return fmt.Sprintf("%s:%d is recorded on %s, and msfconsole cannot delete one protocol at a time",
		host, port, strings.Join(protos, " and "))
}

func (e *Engine) runDBConsole(ctx context.Context, rpc msfrpc.RPCCaller, operator, ws, line, badSub, badMsg, okFmt string, okArgs ...any) (json.RawMessage, *protocol.ErrorBody) {
	out, err := e.lockedUtilityConsole(ctx, rpc, []string{line})
	if err != nil {
		return nil, mapErr(err)
	}
	if badSub != "" && strings.Contains(out, badSub) {
		return nil, badParam(badMsg)
	}
	e.eventfOpIn(ws, operator, protocol.LevelInfo, okFmt, okArgs...)
	e.requestRefresh()
	return nil, nil
}

func (e *Engine) serviceDelete(ctx context.Context, rpc msfrpc.RPCCaller, operator, ws string, p protocol.ServiceRefParams) (json.RawMessage, *protocol.ErrorBody) {
	if conflict := e.serviceProtoConflict(p.Host, p.Port); conflict != "" {
		return nil, badParam(conflict)
	}
	return e.runDBConsole(ctx, rpc, operator, ws,
		fmt.Sprintf("services -d -p %d %s", p.Port, consoleArg(p.Host)),
		"Deleted 0 services", fmt.Sprintf("no service %s:%d to delete", p.Host, p.Port),
		"service %s:%d deleted", p.Host, p.Port)
}

func consoleArg(v string) string {
	if v == "" || (!strings.HasPrefix(v, "-") && !strings.ContainsAny(v, " \t\v\f'\"\\;#$`|&<>()*?[]~!")) {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func consoleOptionArg(v interface{}) string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return "''"
		}
		return consoleArg(t)
	case bool, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, float32, float64:
		return fmt.Sprintf("%v", v)
	default:
		return consoleArg(fmt.Sprintf("%v", v))
	}
}

func (e *Engine) credAdd(ctx context.Context, rpc msfrpc.RPCCaller, operator, ws string, p protocol.CredAddParams) (json.RawMessage, *protocol.ErrorBody) {
	parts := []string{"creds add", "address:" + consoleArg(p.Host)}
	if p.Port > 0 {
		parts = append(parts, fmt.Sprintf("port:%d", p.Port), "protocol:tcp")
	}
	if p.Service != "" {
		parts = append(parts, "service-name:"+consoleArg(p.Service))
	}
	parts = append(parts, "user:"+consoleArg(p.User))
	if p.Pass != "" {
		parts = append(parts, "password:"+consoleArg(p.Pass))
	}
	out, err := e.lockedUtilityConsole(ctx, rpc, []string{strings.Join(parts, " ")})
	if err != nil {
		return nil, mapErr(err)
	}
	if strings.Contains(out, "Failed to add") || strings.Contains(out, "Unknown key") {
		return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "msfrpcd rejected the credential"}
	}
	e.eventfOpIn(ws, operator, protocol.LevelInfo, "credential for %s on %s added", p.User, p.Host)
	e.requestRefresh()
	return nil, nil
}

func (e *Engine) credDelete(ctx context.Context, rpc msfrpc.RPCCaller, operator, ws string, p protocol.CredRefParams) (json.RawMessage, *protocol.ErrorBody) {
	parts := []string{"creds -d", consoleArg(p.Host)}
	if p.Port > 0 {
		parts = append(parts, fmt.Sprintf("-p %d", p.Port))
	}
	if p.User != "" {
		parts = append(parts, "-u "+consoleArg(p.User))
	}
	return e.runDBConsole(ctx, rpc, operator, ws, strings.Join(parts, " "),
		"Deleted 0 creds", "no matching credential to delete",
		"credential for %s deleted", p.Host)
}

func (e *Engine) lootDownload(ctx context.Context, rpc msfrpc.RPCCaller, ws string, p protocol.LootRefParams) (json.RawMessage, *protocol.ErrorBody) {
	if rpc == nil {
		return nil, notConnected()
	}
	if p.Host == "" {
		return nil, badParam("host is required")
	}
	db := msfrpc.NewDB(rpc)
	for offset := 0; ; offset += dbPageSize {
		opts := map[string]interface{}{"workspace": ws, "limit": dbPageSize, "offset": offset}
		setNonEmpty(opts, "ltype", p.Type)
		setNonEmpty(opts, "name", p.Name)
		loots, err := db.Loots(ctx, opts)
		if err != nil {
			return nil, mapErr(err)
		}
		for _, l := range loots {
			if l != nil && l.Host == p.Host && l.Type == p.Type && l.Name == p.Name {
				return mustJSON(protocol.LootPayload{Data: l.Data}), nil
			}
		}
		if len(loots) < dbPageSize {
			break
		}
		if offset >= dbMaxRows {
			return nil, &protocol.ErrorBody{Code: protocol.CodeInternal, Message: "loot collection exceeds the paging cap"}
		}
	}
	return nil, badParam("no such loot entry")
}
