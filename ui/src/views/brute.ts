import { SERVICE_NAMES, SERVICE_PORTS, matchingServicePort, serviceMatches } from "./serviceCatalog";

export interface BruteAttempt { host: string; user: string; pass: string; port?: number; }
export interface BrutePlan { module: string; attempts: BruteAttempt[]; capped: number; }
export interface BruteService { host: string; port: number; name: string; state?: string; }
export interface LoginScanner {
  service: string; label: string; module: string; names: string[]; ports: number[]; userless?: boolean;
}
export interface BruteInput {
  hosts: string[]; users: string[]; passes: string[]; module: string;
  userless?: boolean; addBlank?: boolean; addUserAsPass?: boolean;
  cap?: number; port?: number; ports?: Record<string, number | undefined>;
}

const scanner = (service: string, label: string, userless?: boolean): LoginScanner => ({
  service, label, module: `scanner/${service}/${service}_login`,
  names: SERVICE_NAMES[service]!, ports: SERVICE_PORTS[service]!,
  ...(userless ? { userless } : {}),
});

export const LOGIN_SCANNERS: LoginScanner[] = [
  scanner("smb", "SMB"), scanner("ssh", "SSH"), scanner("ftp", "FTP"),
  scanner("telnet", "Telnet"), scanner("mssql", "MSSQL"), scanner("mysql", "MySQL"),
  scanner("postgres", "PostgreSQL"), scanner("vnc", "VNC", true),
];

export const BRUTE_CAP = 250;

export function parseLines(text: string): string[] {
  const out: string[] = [], seen = new Set<string>();
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line && !seen.has(line)) { seen.add(line); out.push(line); }
  }
  return out;
}

export const matchesLoginScanner = (service: { port?: number; name?: string; state?: string }, s: LoginScanner) =>
  serviceMatches(service, s.names, s.ports);

export const defaultScannerForHost = (host: string | undefined, services: readonly (BruteService | undefined)[]) =>
  !host ? undefined : LOGIN_SCANNERS.find(s => services.some(svc => !!svc && svc.host === host && matchesLoginScanner(svc, s)));

export const servicePortForHost = (host: string, s: LoginScanner, services: readonly (BruteService | undefined)[]) =>
  matchingServicePort(host, s.names, s.ports, services);

export function buildBrutePlan(input: BruteInput): BrutePlan {
  const cap = input.cap ?? BRUTE_CAP;
  const passes = [...input.passes];
  if (input.addBlank && !passes.includes("")) passes.push("");
  const users = input.userless ? [""] : input.users;
  const attempts: BruteAttempt[] = [];
  let capped = 0;
  const push = (host: string, user: string, pass: string) => {
    if (attempts.length >= cap) { capped++; return; }
    const port = input.port ?? input.ports?.[host];
    attempts.push({ host, user, pass, ...(port ? { port } : {}) });
  };
  for (const host of input.hosts) {
    for (const user of users) {
      for (const pass of passes) push(host, user, pass);
      if (input.addUserAsPass && user !== "" && !passes.includes(user)) push(host, user, user);
    }
  }
  return { module: input.module, attempts, capped };
}

export function attemptOptions(a: BruteAttempt, userless?: boolean): Record<string, unknown> {
  const options: Record<string, unknown> = { RHOSTS: a.host, THREADS: 1 };
  if (a.port) options.RPORT = a.port;
  if (!userless) options.USERNAME = a.user;
  options.PASSWORD = a.pass;
  return options;
}
