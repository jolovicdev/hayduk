export const CONNECT_DEFAULTS = { host: "127.0.0.1", port: 55553, ssl: false, username: "msf" };

export function parsePort(text: string): number | undefined {
  const t = text.trim();
  if (!/^\d+$/.test(t)) return undefined;
  const n = Number(t);
  return n >= 1 && n <= 65535 ? n : undefined;
}

export function loadConnectDefaults(storage?: Pick<Storage, "getItem">): typeof CONNECT_DEFAULTS {
  const d = { ...CONNECT_DEFAULTS };
  let store = storage;
  if (!store) { try { store = localStorage; } catch { return d; } }
  for (const k of Object.keys(CONNECT_DEFAULTS) as (keyof typeof CONNECT_DEFAULTS)[]) {
    let v: string | null = null;
    try { v = store.getItem("hayduk." + k); } catch { continue; }
    if (v === null) continue;
    if (k === "port") { const p = parsePort(v); if (p !== undefined) d.port = p; }
    else if (k === "ssl") d.ssl = v === "true";
    else d[k] = v;
  }
  return d;
}

const ERROR_HINTS: [RegExp, string][] = [
  [/login failed/, "Login failed - msfrpcd rejected the username or password."],
  [/connection refused|no connection could be made/, "Connection refused - nothing is answering at that host and port; is msfrpcd running?"],
  [/timeout|timed out|deadline exceeded/, "Timed out reaching msfrpcd - check the host, port, and SSL setting."],
  [/tls|ssl|handshake|http response to https/, "Protocol mismatch - try toggling the SSL option to match how msfrpcd runs."],
];

export function friendlyConnectError(raw: string): { primary: string; detail: string } {
  const detail = raw.trim(), lower = detail.toLowerCase();
  const hit = ERROR_HINTS.find(([re]) => re.test(lower));
  return hit ? { primary: hit[1], detail } : { primary: detail, detail: "" };
}
