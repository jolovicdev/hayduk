# Security policy

Hayduk is a graphical attack management console for Metasploit, for use
against systems you are authorized to test. This file records the trust
model so operators can decide where the tool may run.

## Threat model

### The link between browser and hayduk

Every hayduk instance is authenticated by bearer tokens exchanged for an
`HttpOnly`, `SameSite=Lax` cookie via `/?token=...` (and immediately redirected
to `/` so the token does not linger in the address bar). Anyone who obtains a
valid token gains full control of the connected `msfrpcd` session: launching
exploits, reading credentials and loot, and driving sessions.

- Without `--tls-cert` and `--tls-key`, traffic runs over plain HTTP/WS and the
  cookie is not marked `Secure`. Enable TLS whenever Hayduk listens on a
  non-loopback address.
- All responses set `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and
  `Permissions-Policy`.

### Team mode

Team mode (`--team`) shares one `msfrpcd` campaign across several operators:

- By default, operators share the ephemeral bearer link printed at startup and
  choose their own display label; labels are unauthenticated in shared-token
  mode.
- For bound per-operator identities, load tokens from a `0600` file
  (`--operators-file` or `HAYDUK_OPERATORS_FILE`) or environment variables
  (`HAYDUK_OPERATORS`, `HAYDUK_OPERATOR_<name>`). Operator tokens are never
  accepted as CLI flags so they cannot leak into shell history or `ps aux`
  output, and loaded operator tokens are not echoed back to stdout.
- Use `--tls-cert` and `--tls-key` whenever `--team` runs over a network.

Run team mode only on networks you trust, treat bearer tokens like passwords,
and prefer single-operator mode on a loopback bind whenever a shared campaign
is not required.

### The link between hayduk and `msfrpcd`

- Never run `msfrpcd` with `-S` (SSL disabled) on a non-loopback address;
  enable TLS on `msfrpcd` and check **Use SSL** in Hayduk's connect dialog.
- Browser file transfers and inline screenshots stream directly over
  Meterpreter channels without staging files on the `msfrpcd` host's disk.

### The lab in scripts/msf

The disposable docker lab binds `msfrpcd` to `127.0.0.1` only, with a
documented throwaway password. The vulnbox and sshbox containers publish
no ports and are reachable only inside the lab network. Never point the
lab's credentials or containers at production systems.

## Reporting a vulnerability

Open a private security advisory on GitHub (Report a vulnerability) or
contact the maintainer at https://github.com/jolovicdev. Please do not
open public issues for vulnerabilities.
