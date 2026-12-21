export function ageOf(openedAt: string | undefined, now = Date.now()): string {
  const opened = openedAt ? new Date(openedAt).getTime() : NaN;
  if (!Number.isFinite(opened)) return "-";
  const s = Math.max(0, (now - opened) / 1000);
  return s < 60 ? `${Math.floor(s)}s` : s < 3600 ? `${Math.floor(s / 60)}m` : `${Math.floor(s / 3600)}h`;
}

export const interactPrompt = (sessionType: string | undefined, sid: string) =>
  sessionType === "meterpreter" ? `meterpreter ${sid} > ` : `${sid} sh > `;

export const formatHostPort = (host: string, port: number | string) =>
  `${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}`;

export function parseMaxPerHost(text: string): number | undefined {
  const t = text.trim();
  if (!/^\d+$/.test(t)) return undefined;
  const n = Number(t);
  return n >= 1 && n <= 50 ? n : undefined;
}
