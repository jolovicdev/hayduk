# AGENTS.md

Instructions for AI agents setting up, running, or modifying **Hayduk** — a single-binary Go + SolidJS web GUI for Metasploit Framework (`msfrpcd`).

> **Scope & authorization:** Hayduk is an authorized penetration testing tool. Never point it, its Docker lab, or Metasploit sessions at systems without explicit authorization.

## Set up and run Hayduk

Hayduk is a client for `msfrpcd`; it does not bundle Metasploit Framework.

### 1. Get the binary

- **Prebuilt release:** download the archive for the host OS/arch from [GitHub Releases](https://github.com/jolovicdev/hayduk/releases/latest) and extract `hayduk`.
- **Build from source** (requires Go 1.26+, Node.js 22/24, npm, Make):
  ```bash
  make        # builds UI, copies into internal/server/dist, compiles ./bin/hayduk
  ```

### 2. Start `msfrpcd` (or the local Docker lab)

- **Local Metasploit (loopback only):**
  ```bash
  msfrpcd -P '<strong-password>' -S -f -a 127.0.0.1 -p 55553
  ```
- **Remote / non-loopback `msfrpcd`:** always **remove `-S`** so RPC uses TLS, and enable **Use SSL** when connecting:
  ```bash
  msfrpcd -P '<strong-password>' -f -a <bind-ip> -p 55553
  ```
- **Disposable Docker lab** (starts PostgreSQL + `msfrpcd` on `127.0.0.1:55553`, user `msf`, pass `testpass123`, SSL off; add `--with-vulnbox` for DVWA + SSH test targets):
  ```bash
  scripts/msf/up.sh --with-vulnbox
  # tear down when done:
  scripts/msf/down.sh
  ```

### 3. Launch Hayduk

- **Single-operator (default loopback bind):**
  ```bash
  ./hayduk --no-browser   # omit --no-browser on a desktop to open automatically
  ```
  Startup prints a one-time link `http://127.0.0.1:<port>/?token=<token>`. Visiting it exchanges `?token=` for an `HttpOnly` cookie and redirects to `/`.

- **Team mode (multi-operator with TLS and bound per-operator tokens):**
  1. Never pass operator tokens as CLI flags. Store them in a `0600` file (`name=token`, one per line, `#` comments allowed, tokens >= 16 chars, unique names and tokens):
     ```bash
     install -m 600 /dev/null operators.conf
     cat <<'EOF' > operators.conf
     milo=<16+ char secret>
     ana=<16+ char secret>
     EOF
     ```
     Alternatively, pass them via environment variables: `HAYDUK_OPERATORS_FILE=/path/to/operators.conf`, `HAYDUK_OPERATORS="milo=<secret>,ana=<secret>"`, or `HAYDUK_OPERATOR_<name>=<secret>`.
  2. Start Hayduk on an explicit non-loopback interface address (loopback and wildcard binds like `0.0.0.0` / `::` are refused with `--team`):
     ```bash
     ./hayduk --team --listen <interface-ip>:8787 \
       --tls-cert server.crt --tls-key server.key \
       --operators-file operators.conf
     ```
  3. Each operator opens `https://<interface-ip>:8787/?token=<their-token>`. Loaded operator tokens are not echoed to stdout.

- **Key flags:** `--listen`, `--team`, `--operators-file`, `--tls-cert` / `--tls-key`, `--data-dir`, `--no-persist`, `--no-browser`, `--dev` / `--dev-upstream`, `--version`.

### 4. Driving or verifying a running instance

- **Auth handshake:** `GET /?token=<token>` sets cookie `hayduk-<hash>` and returns `302 -> /`. Pass that cookie when connecting to `ws(s)://<host>/ws`.
- **WebSocket protocol:** JSON envelopes defined in `internal/protocol/protocol.go` (generated to `ui/src/protocol/types.ts`). Server sends `hello`, then `snapshot` (in `--team` shared-token mode, send `operator.join` first; bound operator tokens snapshot immediately). Send commands as `{"type":"command","id":1,"method":"connect","params":{...}}`.
- **Remote file transfers & screenshots:** `session.file_download`, `session.file_upload`, and `session.screenshot` stream bytes directly over Meterpreter channels; no shared filesystem is required for local, Docker, SSH-tunneled, or remote `msfrpcd`.

## Repository map

- `cmd/hayduk/` — CLI entrypoint, bind validation, `0600` file and env operator token loader (`operators.go`).
- `internal/protocol/` — WebSocket wire contract (`protocol.go`), source of truth for `ui/src/protocol/types.ts`.
- `internal/msfrpc/` — Native MessagePack `msfrpcd` HTTP/HTTPS RPC client, single-flight re-authentication, direct map decoders, and event monitor.
- `internal/engine/` — Campaign state, per-operator consoles, operations, pivoting, report generation, and direct Meterpreter-channel file/screenshot transfers (`sessionfiles.go`).
- `internal/server/` — HTTP/HTTPS server, cookie/token auth, CSP/security headers, WebSocket fan-out, and embedded UI (`internal/server/dist/`).
- `internal/store/` — Disk persistence (`events.jsonl`, rank cache, listeners, saved profiles without passwords).
- `ui/` — SolidJS + TypeScript + Vite frontend (`ui/src/`), Vitest unit tests, and Phosphor/IBM Plex assets.
- `scripts/msf/` — Disposable Docker Compose Metasploit + PostgreSQL + target lab.

## Development & verification commands

```bash
# Dev loop (two terminals)
cd ui && npm run dev
make dev                                              # proxies UI to 127.0.0.1:5173

# Protocol bindings (required whenever internal/protocol/protocol.go changes)
go run github.com/gzuidhof/tygo@v0.2.21 generate
git diff --exit-code -- ui/src/protocol/types.ts

# Rebuild embedded UI (required whenever ui/src changes)
make ui
diff -qr ui/dist internal/server/dist

# Full local check (matches .github/workflows/ci.yml)
gofmt -l ./cmd ./internal
go vet ./...
go vet -tags integration ./...
go test -race ./...
npm --prefix ui test
npm --prefix ui run lint
CGO_ENABLED=0 go build -trimpath -o bin/hayduk ./cmd/hayduk

# Live integration tests (requires scripts/msf/up.sh --with-vulnbox)
make integration
```

## Conventions & invariants

- **Protocol drift is a CI failure:** edit `internal/protocol/protocol.go`, then run `tygo@v0.2.21 generate` instead of hand-editing `ui/src/protocol/types.ts`.
- **Embedded UI drift is a CI failure:** after editing `ui/`, run `make ui` so `internal/server/dist` matches `ui/dist` byte-for-byte.
- **Single-reader ownership on `msfrpcd`:** only `internal/engine` reads watched console/session streams. Any one-shot Meterpreter command must serialize per session via `beginToolCtx` / `beginTool`, and one-shot console commands must use a disposable console via `utilityConsole`.
- **No disk staging for transfers:** keep browser uploads, downloads, and screenshots streaming over Meterpreter channels (`sessionfiles.go`) rather than writing target files on the `msfrpcd` host.
- **Keep secrets out of argv, logs, and errors:** never accept tokens via CLI flags, never echo tokens in error messages or startup logs, and never persist `msfrpcd` passwords in saved profiles.
- **Public repo hygiene:** never commit real credentials, tokens, engagement loot/hosts, or local machine paths. Follow `SECURITY.md` for threat-model expectations.
