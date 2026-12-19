import type { RouteState, SessionState } from "../../protocol/types";
import { NH, NW, cidrCovers, subnetKey, type GroupBounds, type Position } from "./layout";

export const GHOST_W = 220;
export const GHOST_H = 100;
export const GHOST_GAP = 18;
export const LOD_SCALE = 0.3;

export interface Viewport extends Position { s: number }
export interface Ghost extends Position { label: string }
export interface WorldBounds extends Position { w: number; h: number }
export interface RoutedGroupPair { route: { subnet: string; sessionId: string }; covered: Set<string> }
export interface RouteEdge {
  sessionID: string;
  subnet: string;
  group: string;
  from: Position;
  to: Position;
  lane: number;
  label: Position;
  labelW: number;
}

export const routeLabelWidth = (sessionId: string): number => Math.max(64, 40 + sessionId.length * 7);

function rightEdgeOf(groups: ReadonlyMap<string, GroupBounds>): number {
  let max = 0;
  for (const g of groups.values()) if (g.x + g.w > max) max = g.x + g.w;
  return max;
}

function sessionPos(
  sessionId: string,
  sessions: Readonly<Record<string, SessionState | undefined>>,
  positions: ReadonlyMap<string, Position>,
): Position | undefined {
  const s = sessions[sessionId];
  const host = s?.targetHost || s?.sessionHost;
  return host ? positions.get(host) : undefined;
}

export function computeRoutedGroups(
  routes: readonly (RouteState | null | undefined)[],
  hosts: readonly { address: string }[],
): RoutedGroupPair[] {
  const pairs: RoutedGroupPair[] = [];
  for (const route of routes) {
    if (!route?.subnet || !route.sessionId) continue;
    const covered = new Set<string>();
    for (const host of hosts) {
      if (cidrCovers(route.subnet, host.address)) covered.add(subnetKey(host.address));
    }
    pairs.push({ route: { subnet: route.subnet, sessionId: route.sessionId }, covered });
  }
  return pairs;
}

export function computeGhosts(
  routed: readonly RoutedGroupPair[],
  groups: ReadonlyMap<string, GroupBounds>,
  positions: ReadonlyMap<string, Position>,
  sessions: Readonly<Record<string, SessionState | undefined>>,
): Map<string, Ghost> {
  const result = new Map<string, Ghost>();
  const right = rightEdgeOf(groups) + 100;
  let lastY: number | undefined;
  for (const { route, covered } of routed) {
    if (covered.size > 0 || result.has(route.subnet)) continue;
    const src = sessionPos(route.sessionId, sessions, positions);
    let y = src ? src.y + NH / 2 - GHOST_H / 2 : result.size * (GHOST_H + GHOST_GAP);
    if (lastY !== undefined) y = Math.max(y, lastY + GHOST_H + GHOST_GAP);
    result.set(route.subnet, { label: route.subnet, x: right, y });
    lastY = y;
  }
  return result;
}

export function computeRouteEdges(
  routed: readonly RoutedGroupPair[],
  groups: ReadonlyMap<string, GroupBounds>,
  positions: ReadonlyMap<string, Position>,
  ghosts: ReadonlyMap<string, Ghost>,
  sessions: Readonly<Record<string, SessionState | undefined>>,
): RouteEdge[] {
  const result: RouteEdge[] = [];
  const rightEdge = rightEdgeOf(groups);
  const push = (sessionID: string, subnet: string, group: string, from: Position, to: Position, labelOf: (lane: number) => Position) => {
    const lane = rightEdge + 48 + result.length * 14;
    result.push({ sessionID, subnet, group, from, to, lane, label: labelOf(lane), labelW: routeLabelWidth(sessionID) });
  };
  for (const { route, covered } of routed) {
    const src = sessionPos(route.sessionId, sessions, positions);
    if (!src) continue;
    const from = { x: src.x + NW / 2, y: src.y + NH };
    let drawn = false;
    for (const key of covered) {
      const g = groups.get(key);
      if (!g) continue;
      const to = { x: g.x + g.w, y: g.y + 30 };
      push(route.sessionId, route.subnet, key, from, to, (lane) => ({ x: lane, y: to.y - 30 }));
      drawn = true;
    }
    if (drawn) continue;
    const ghost = ghosts.get(route.subnet);
    if (ghost) push(route.sessionId, route.subnet, "", from, { x: ghost.x, y: ghost.y + GHOST_H / 2 }, () => ({ x: ghost.x + GHOST_W / 2, y: ghost.y - 30 }));
  }
  return result;
}

export function computeWorldBounds(
  groups: ReadonlyMap<string, GroupBounds>,
  ghosts: ReadonlyMap<string, Ghost>,
  routes: readonly RouteEdge[],
): WorldBounds | undefined {
  if (groups.size === 0 && ghosts.size === 0) return undefined;
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  const expand = (x1: number, y1: number, x2: number, y2: number) => {
    if (x1 < minX) minX = x1;
    if (y1 < minY) minY = y1;
    if (x2 > maxX) maxX = x2;
    if (y2 > maxY) maxY = y2;
  };
  for (const g of groups.values()) expand(g.x, g.y, g.x + g.w, g.y + g.h);
  for (const g of ghosts.values()) expand(g.x, g.y, g.x + GHOST_W, g.y + GHOST_H);
  for (const r of routes) {
    expand(
      Math.min(r.label.x - r.labelW / 2, r.from.x, r.to.x),
      Math.min(r.label.y, r.from.y, r.to.y),
      Math.max(r.lane + 10, r.label.x + r.labelW / 2, r.from.x, r.to.x),
      Math.max(r.from.y + 18, r.to.y),
    );
  }
  return { x: minX, y: minY, w: maxX - minX, h: maxY - minY };
}

export function computeChipLayout(
  camera: Viewport,
  groups: ReadonlyMap<string, GroupBounds>,
  canvasHeight: number,
): Map<string, Position> {
  const out = new Map<string, Position>();
  if (camera.s >= LOD_SCALE) return out;
  const placed: { x1: number; y1: number; x2: number; y2: number }[] = [];
  const limit = canvasHeight - 20, halfW = 78, halfH = 16;
  const chips = [...groups]
    .map(([key, g]) => ({ key, x: camera.x + (g.x + g.w / 2) * camera.s, y: camera.y + (g.y + g.h / 2) * camera.s }))
    .sort((a, b) => a.y - b.y);
  for (const chip of chips) {
    for (let col = 0; col < 6; col++) {
      const x = chip.x + col * 170;
      let y = col === 0 ? chip.y : 16;
      while (placed.some(r => x - halfW < r.x2 && x + halfW > r.x1 && y - halfH < r.y2 && y + halfH > r.y1)) y += 34;
      if (y + halfH <= limit || col === 5) {
        y = Math.min(y, Math.max(16, limit - halfH));
        placed.push({ x1: x - halfW, y1: y - halfH, x2: x + halfW, y2: y + halfH });
        out.set(chip.key, { x, y });
        break;
      }
    }
  }
  return out;
}
