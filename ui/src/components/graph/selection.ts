import type { Position } from "./layout";

export interface WorldBox { x1: number; y1: number; x2: number; y2: number }

export function toggleHostSelection(current: ReadonlySet<string>, address: string, additive: boolean): Set<string> {
  if (!additive) return new Set([address]);
  const next = new Set(current);
  if (!next.delete(address)) next.add(address);
  return next;
}

export function pruneHostSelection(current: ReadonlySet<string>, liveAddresses: ReadonlySet<string>): Set<string> {
  const next = new Set<string>();
  for (const addr of current) if (liveAddresses.has(addr)) next.add(addr);
  return next;
}

export function hostsInMarquee(positions: ReadonlyMap<string, Position>, box: WorldBox, nodeW: number, nodeH: number): string[] {
  const l = Math.min(box.x1, box.x2), r = Math.max(box.x1, box.x2);
  const t = Math.min(box.y1, box.y2), b = Math.max(box.y1, box.y2);
  const hit: string[] = [];
  for (const [addr, p] of positions) {
    if (p.x + nodeW >= l && p.x <= r && p.y + nodeH >= t && p.y <= b) hit.push(addr);
  }
  return hit;
}

export function formatRhosts(addresses: readonly string[]): string {
  const seen = new Set<string>();
  for (const raw of addresses) {
    const addr = raw.trim();
    if (addr) seen.add(addr);
  }
  return [...seen].join(" ");
}
