export const HISTORY_CAP = 500;

export function pushHistory(history: string[], cmd: string): string[] {
  const trimmed = cmd.trim();
  if (!trimmed || history.at(-1) === trimmed) return history;
  const next = [...history, trimmed];
  return next.length > HISTORY_CAP ? next.slice(next.length - HISTORY_CAP) : next;
}

export function recallHistory(history: string[], idx: number, key: "up" | "down"): { idx: number; text: string } {
  const next = key === "up" ? Math.min(idx + 1, history.length - 1) : Math.max(idx - 1, -1);
  return { idx: next, text: next === -1 ? "" : (history[history.length - 1 - next] ?? "") };
}

export function applyCompletion(line: string, options: string[]): string | null {
  if (!options.length) return null;
  if (options.length === 1) return options[0] === line ? null : options[0]!;
  let prefix = options[0]!;
  for (const o of options.slice(1)) {
    while (!o.startsWith(prefix)) prefix = prefix.slice(0, -1);
  }
  return prefix.length > line.length ? prefix : null;
}
