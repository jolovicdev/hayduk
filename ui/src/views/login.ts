import { SERVICE_NAMES, SERVICE_PORTS, serviceMatches } from "./serviceCatalog";

export interface LoginModule {
  module: string; label: string; kind: "test" | "session"; moduleType: "auxiliary" | "exploit";
  userKey: string; passKey: string; domainKey?: string; ports: number[]; names: string[]; payloads?: string[];
}

const lm = (
  proto: string, module: string, label: string, kind: "test" | "session",
  keys: [string, string, string?], payloads?: string[],
): LoginModule => ({
  module, label, kind, moduleType: kind === "test" ? "auxiliary" : "exploit",
  userKey: keys[0], passKey: keys[1], ...(keys[2] ? { domainKey: keys[2] } : {}),
  ports: SERVICE_PORTS[proto]!, names: SERVICE_NAMES[proto]!, ...(payloads ? { payloads } : {}),
});

const SMB_KEYS: [string, string, string] = ["SMBUser", "SMBPass", "SMBDomain"];
const STD_KEYS: [string, string] = ["USERNAME", "PASSWORD"];
const WIN_PAY = ["windows/x64/meterpreter/reverse_tcp", "windows/meterpreter/reverse_tcp"];

export const LOGIN_MODULES: LoginModule[] = [
  lm("smb", "scanner/smb/smb_login", "SMB · test credentials", "test", SMB_KEYS),
  lm("smb", "windows/smb/psexec", "SMB · PsExec session", "session", SMB_KEYS, [...WIN_PAY, "windows/x64/shell/reverse_tcp"]),
  lm("ssh", "scanner/ssh/ssh_login", "SSH · test credentials", "test", STD_KEYS),
  lm("ssh", "multi/ssh/sshexec", "SSH · session", "session", STD_KEYS,
    ["linux/x64/meterpreter/reverse_tcp", "linux/x86/meterpreter/reverse_tcp", "linux/x64/shell/reverse_tcp"]),
  lm("winrm", "scanner/winrm/winrm_login", "WinRM · test credentials", "test", STD_KEYS),
  lm("winrm", "windows/winrm/winrm_script_exec", "WinRM · session", "session", STD_KEYS, WIN_PAY),
];

export function loginOptions(services: readonly { port?: number; name: string; state?: string }[]): (LoginModule & { port?: number })[] {
  const found: (LoginModule & { port?: number })[] = [];
  for (const m of LOGIN_MODULES) {
    const hit = services.find(s => serviceMatches(s, m.names, m.ports));
    if (hit) found.push({ ...m, port: hit.port });
  }
  return found;
}

export const rankCreds = (creds: readonly { user?: string; pass?: string }[]) =>
  [...creds].sort((a, b) => Number(!!b.user && !!b.pass) - Number(!!a.user && !!a.pass));

export const looksLikeNtlmHash = (value: string) =>
  /^[0-9a-fA-F]{32}(:[0-9a-fA-F]{32})?$/.test(value.trim());

export const selectLoginPayload = (chosen: string, payloads?: readonly string[]) =>
  !payloads?.length ? "" : chosen && payloads.includes(chosen) ? chosen : payloads[0] ?? "";

export function collectTargetCreds(
  targets: readonly string[],
  credsByHost: ReadonlyMap<string, readonly { user?: string; pass?: string }[]>,
  allCreds: readonly ({ user?: string; pass?: string } | null | undefined)[] = [],
): { user?: string; pass?: string }[] {
  const seen = new Set<string>(), out: { user?: string; pass?: string }[] = [];
  const add = (c: { user?: string; pass?: string } | null | undefined) => {
    if (!c) return;
    const key = `${c.user ?? ""}\0${c.pass ?? ""}`;
    if (!seen.has(key)) { seen.add(key); out.push(c); }
  };
  for (const host of targets) for (const c of credsByHost.get(host) ?? []) add(c);
  if (out.length === 0) for (const c of allCreds) add(c);
  return rankCreds(out);
}
