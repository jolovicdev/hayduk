export interface ProcessRow { pid: string; ppid: string; name: string; detail: string; }
export interface PortForwardRow { local: string; remote: string; reverse?: boolean; }

export const MAX_UPLOAD_BYTES = 64 * 1024 * 1024;
export const UPLOAD_CHUNK_BYTES = 384 * 1024;

export function parseProcesses(output: string): ProcessRow[] {
  const rows: ProcessRow[] = [];
  for (const line of output.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\S+)\s*(.*)$/.exec(line);
    if (m && m[3] !== "Name" && !/^-+$/.test(m[3]!)) {
      rows.push({ pid: m[1]!, ppid: m[2]!, name: m[3]!, detail: (m[4] ?? "").trim() });
    }
  }
  return rows;
}

export const joinRemote = (dir: string, name: string, sep: string) =>
  !dir ? name : dir.endsWith(sep) ? dir + name : dir + sep + name;

export function parentRemote(path: string, sep: string): string {
  if (/^[A-Za-z]:[\\/]?$/.test(path)) return path.length === 2 ? path + sep : path;
  const trimmed = path.endsWith(sep) && path.length > sep.length ? path.slice(0, -sep.length) : path;
  const idx = trimmed.lastIndexOf(sep);
  if (idx < 0) return ".";
  if (idx === 0) return sep;
  const head = trimmed.slice(0, idx);
  return /^[A-Za-z]:$/.test(head) ? head + sep : head;
}

export const isValidForwardHost = (host: string) => {
  const t = host.trim();
  return t.length > 0 && !t.startsWith("-") && !/[\s'"\x00-\x1f\x7f]/.test(t);
};

export function parsePortForwards(output: string): PortForwardRow[] {
  const rows: PortForwardRow[] = [];
  for (const line of output.split("\n")) {
    const m = /(\[[0-9a-fA-F:%._-]+\]:\d+|\d{1,3}(?:\.\d{1,3}){3}:\d+|\*:\d+)\s*(?:->|=>|→)\s*(\S+)/.exec(line);
    if (m) { rows.push({ local: m[1]!, remote: m[2]! }); continue; }
    const idx = /^\s*\d+\s+(\S+)\s+(\S+)(?:\s+(Forward|Reverse))?\s*$/i.exec(line);
    if (idx && /:\d+$/.test(idx[1]!) && /:\d+$/.test(idx[2]!)) {
      const reverse = /^reverse$/i.test(idx[3] ?? "");
      rows.push(reverse ? { local: idx[1]!, remote: idx[2]!, reverse: true } : { local: idx[1]!, remote: idx[2]! });
    }
  }
  return rows;
}
