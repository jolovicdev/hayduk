import type { Position } from "./layout";

const STORAGE_KEY = "hayduk.topology.positions.v3";
const keyFor = (workspace?: string) => (workspace ? `${STORAGE_KEY}:${workspace}` : STORAGE_KEY);

export function loadPositions(storage?: Pick<Storage, "getItem">, workspace?: string): Map<string, Position> {
  try {
    const raw = (storage ?? localStorage).getItem(keyFor(workspace));
    const stored = raw ? JSON.parse(raw) : null;
    if (!stored || typeof stored !== "object" || Array.isArray(stored)) return new Map();
    const out = new Map<string, Position>();
    for (const [addr, val] of Object.entries(stored)) {
      const p = val as Partial<Position> | null;
      if (typeof p?.x === "number" && Number.isFinite(p.x) && typeof p?.y === "number" && Number.isFinite(p.y)) {
        out.set(addr, { x: p.x, y: p.y });
      }
    }
    return out;
  } catch { return new Map(); }
}

export function savePositions(positions: Map<string, Position>, storage?: Pick<Storage, "setItem">, workspace?: string) {
  try { (storage ?? localStorage).setItem(keyFor(workspace), JSON.stringify(Object.fromEntries(positions))); } catch { /* ignore */ }
}

export function pruneStale(positions: Map<string, Position>, live: Set<string>): Map<string, Position> {
  const pruned = new Map<string, Position>();
  for (const [addr, pos] of positions) if (live.has(addr)) pruned.set(addr, pos);
  return pruned;
}
