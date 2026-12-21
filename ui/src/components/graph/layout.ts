export const NW = 240, NH = 124;
export const GROUP_INSET = 22, GROUP_HEADER = 66;
const HGAP = 26, VGAP = 36, GROUP_GAP = 40;
const OCTET = /^\d{1,3}$/;
const MAX_HOST_COLUMNS = 8;

export interface Position { x: number; y: number }
export interface GroupBounds extends Position { w: number; h: number; count: number }
export interface LayoutPlan { columns: number; groupColumns: number }

export const fitLabel = (text: string, maxChars: number): string =>
  text.length <= maxChars ? text : text.slice(0, Math.max(1, maxChars - 1)) + "…";

function ipv4ToInt(addr: string): number | undefined {
  const parts = addr.split(".");
  if (parts.length !== 4) return undefined;
  let value = 0;
  for (const p of parts) {
    if (!OCTET.test(p)) return undefined;
    const o = Number(p);
    if (o > 255) return undefined;
    value = value * 256 + o;
  }
  return value;
}

export function subnetKey(addr: string): string {
  if (ipv4ToInt(addr) === undefined) return "other";
  const parts = addr.split(".");
  return `${parts[0]}.${parts[1]}.${parts[2]}`;
}

export function cidrCovers(route: string, addr: string): boolean {
  const slash = route.lastIndexOf("/");
  const prefixText = slash < 0 ? "32" : route.slice(slash + 1);
  if (prefixText === "") return false;
  const bits = Number(prefixText);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const net = ipv4ToInt(slash < 0 ? route : route.slice(0, slash));
  const ip = ipv4ToInt(addr);
  if (net === undefined || ip === undefined) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((net & mask) >>> 0) === ((ip & mask) >>> 0);
}

export function geometrySignature(
  hosts: readonly ({ address: string } | null | undefined)[],
  routes: readonly ({ subnet: string; sessionId: string } | null | undefined)[],
  sessions: Readonly<Record<string, { targetHost?: string; sessionHost?: string } | null | undefined>>,
): string {
  const hostPart = hosts.filter(Boolean).map(h => h!.address).join("|");
  const routePart = routes.filter(Boolean).map(r => {
    const s = sessions[r!.sessionId];
    return `${r!.subnet}>${r!.sessionId}@${s ? (s.targetHost || s.sessionHost || "") : ""}`;
  }).join("|");
  return `${hostPart}#${routePart}`;
}

const numCmp = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true });

function groupedAddresses(hosts: { address: string }[]): Map<string, string[]> {
  const groups = new Map<string, string[]>();
  for (const h of hosts) {
    const k = subnetKey(h.address);
    const list = groups.get(k);
    if (list) list.push(h.address);
    else groups.set(k, [h.address]);
  }
  return new Map([...groups].sort(([a], [b]) =>
    a === "other" ? 1 : b === "other" ? -1 : numCmp(a, b)
  ).map(([k, list]) => [k, list.sort((a, b) =>
    k === "other" ? numCmp(a, b) : Number(a.split(".")[3] ?? 0) - Number(b.split(".")[3] ?? 0)
  )]));
}

const groupHeight = (count: number, cols: number) => {
  const rows = Math.ceil(count / cols);
  return GROUP_HEADER + rows * NH + Math.max(0, rows - 1) * VGAP + GROUP_INSET;
};

const groupWidth = (count: number, cols: number) => {
  const used = Math.min(count, cols);
  return used * NW + (used - 1) * HGAP + GROUP_INSET * 2;
};

function stackMetrics(counts: number[], cols: number, stacks: number) {
  const heights = counts.map(c => groupHeight(c, cols));
  const widths = counts.map(c => groupWidth(c, cols));
  const stackW = new Array<number>(stacks).fill(0);
  const stackH = new Array<number>(stacks).fill(0);
  const stackOf = heights.map((h, i) => {
    let target = 0;
    for (let s = 1; s < stacks; s++) if (stackH[s]! < stackH[target]!) target = s;
    stackW[target] = Math.max(stackW[target]!, widths[i]!);
    stackH[target] = stackH[target]! + h + GROUP_GAP;
    return target;
  });
  return { heights, stackOf, stackW, stackH };
}

export function baseLayout(hosts: { address: string }[], columns = 3, groupColumns = 1): Map<string, Position> {
  const positions = new Map<string, Position>();
  const groups = [...groupedAddresses(hosts).values()];
  const { heights, stackOf, stackW } = stackMetrics(groups.map(g => g.length), columns, groupColumns);
  const stackX: number[] = [];
  let x = 0;
  for (let s = 0; s < groupColumns; s++) { stackX.push(x); x += stackW[s]! + GROUP_GAP; }
  const stackY = new Array<number>(groupColumns).fill(0);
  groups.forEach((addresses, i) => {
    const s = stackOf[i]!;
    const base = stackY[s]!;
    addresses.forEach((address, idx) => {
      positions.set(address, {
        x: stackX[s]! + GROUP_INSET + (idx % columns) * (NW + HGAP),
        y: base + GROUP_HEADER + Math.floor(idx / columns) * (NH + VGAP),
      });
    });
    stackY[s] = base + heights[i]! + GROUP_GAP;
  });
  return positions;
}

export function layoutHosts(hosts: { address: string }[], sticky: Map<string, Position>, columns = 3, groupColumns = 1): Map<string, Position> {
  const positions = baseLayout(hosts, columns, groupColumns);
  for (const [address, pos] of sticky) if (positions.has(address)) positions.set(address, pos);
  return positions;
}

export function layoutWithHeld(hosts: { address: string }[], held: Map<string, Position>, columns: number, groupColumns: number): Map<string, Position> {
  const base = baseLayout(hosts, columns, groupColumns);
  const positions = new Map<string, Position>();
  const anchors = new Map<string, Position>();
  for (const [addr, pos] of held) {
    if (!base.has(addr)) continue;
    positions.set(addr, pos);
    const k = subnetKey(addr);
    const a = anchors.get(k);
    if (!a || pos.y < a.y || (pos.y === a.y && pos.x < a.x)) anchors.set(k, { x: pos.x, y: pos.y });
  }
  const occupied = (x: number, y: number) => {
    for (const p of positions.values()) {
      if (x < p.x + NW && x + NW > p.x && y < p.y + NH && y + NH > p.y) return true;
    }
    return false;
  };
  for (const [addr, slot] of base) {
    if (positions.has(addr)) continue;
    const anchor = anchors.get(subnetKey(addr));
    if (!anchor) { positions.set(addr, slot); continue; }
    let placed = false;
    for (let r = 0; r < 512 && !placed; r++) {
      for (let c = 0; c < 32 && !placed; c++) {
        const x = anchor.x + c * (NW + HGAP), y = anchor.y + r * (NH + VGAP);
        if (!occupied(x, y)) { positions.set(addr, { x, y }); placed = true; }
      }
    }
    if (!placed) positions.set(addr, slot);
  }
  return positions;
}

export function subnetGroups(hosts: { address: string }[], positions: Map<string, Position> = baseLayout(hosts)): Map<string, GroupBounds> {
  const groups = new Map<string, GroupBounds>();
  for (const [key, addresses] of groupedAddresses(hosts)) {
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity, count = 0;
    for (const addr of addresses) {
      const p = positions.get(addr);
      if (!p) continue;
      count++;
      if (p.x < minX) minX = p.x;
      if (p.y < minY) minY = p.y;
      if (p.x + NW > maxX) maxX = p.x + NW;
      if (p.y + NH > maxY) maxY = p.y + NH;
    }
    if (count === 0) continue;
    groups.set(key, {
      x: minX - GROUP_INSET, y: minY - GROUP_HEADER,
      w: maxX - minX + GROUP_INSET * 2, h: maxY - minY + GROUP_HEADER + GROUP_INSET,
      count: addresses.length,
    });
  }
  return groups;
}

export function layoutPlan(hosts: { address: string }[], width: number, height: number, routeWidth: number): LayoutPlan {
  const counts = [...groupedAddresses(hosts).values()].map(a => a.length);
  if (counts.length === 0 || width <= 0 || height <= 0) return { columns: 3, groupColumns: 1 };
  const maxCols = Math.min(MAX_HOST_COLUMNS, Math.max(...counts));
  let best: LayoutPlan = { columns: 1, groupColumns: 1 };
  let bestScale = 0;
  for (let columns = 1; columns <= maxCols; columns++) {
    for (let groupColumns = 1; groupColumns <= counts.length; groupColumns++) {
      const { stackW, stackH } = stackMetrics(counts, columns, groupColumns);
      const w = stackW.reduce((sum, sw) => sum + sw, 0) + (groupColumns - 1) * GROUP_GAP;
      const h = Math.max(0, ...stackH.map(sh => sh > 0 ? sh - GROUP_GAP : 0));
      const scale = Math.min(width / (w + routeWidth), height / h);
      if (scale > bestScale) { best = { columns, groupColumns }; bestScale = scale; }
    }
  }
  return best;
}

export function pivotPath(from: Position, to: Position, lane: number): string {
  const rowLane = from.y + 18;
  const dir = to.y < rowLane ? -1 : 1;
  const exit = to.x < lane ? -1 : 1;
  const r = Math.min(8, Math.abs(to.y - rowLane) / 2);
  return `M ${from.x} ${from.y} V ${rowLane - 8} Q ${from.x} ${rowLane} ${from.x + 8} ${rowLane} H ${lane - r} Q ${lane} ${rowLane} ${lane} ${rowLane + dir * r} V ${to.y - dir * r} Q ${lane} ${to.y} ${lane + exit * r} ${to.y} H ${to.x}`;
}
