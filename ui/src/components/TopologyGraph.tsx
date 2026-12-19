import { For, Show, createEffect, createMemo, createSignal, on, onCleanup, onMount } from "solid-js";
import type { HostState } from "../protocol/types";
import {
  connection, credsByHostMemo, hosts as storeHosts, routes as storeRoutes,
  servicesByHostMemo, sessions as storeSessions, sessionsByHostMemo,
} from "../stores/store";
import { autorouteRemove, parseRouteTarget, removeRouteItems, runAutoroute } from "../views/pivot";
import { serviceOpen } from "../views/serviceState";
import { osBadge } from "../views/os";
import { OsHardwareGlyph, detectOsFamily, type OsFamily } from "./OsIcon";
import { flash } from "../statusflash";
import { errorMessage } from "../errors";
import { copyWithFeedback } from "../clipboard";
import { openContextMenuFor } from "./contextmenu";
import {
  EMPTY_TOPOLOGY_FILTER, filterTopologyHosts, isTopologyFilterActive,
  type AccessFilter, type OsFilter, type TopologyFilter,
} from "./graph/filter";
import { formatRhosts, hostsInMarquee, type WorldBox } from "./graph/selection";
import {
  NH, NW, fitLabel, geometrySignature, layoutHosts, layoutPlan, layoutWithHeld,
  pivotPath, subnetGroups, type GroupBounds, type LayoutPlan, type Position,
} from "./graph/layout";
import {
  GHOST_H, GHOST_W, LOD_SCALE, computeChipLayout, computeGhosts, computeRouteEdges,
  computeRoutedGroups, computeWorldBounds, type Viewport,
} from "./graph/routing";
import { loadPositions, pruneStale, savePositions } from "./graph/positions";
import { clamp } from "../stores/panels";

interface HostMeta {
  nameLabel: string;
  addrLabel: string;
  osKey: string;
  osText: string;
  family: OsFamily;
  aria: string;
  title: string;
}

const onActivateKey = (fn: (e: KeyboardEvent) => void) => (e: KeyboardEvent) => {
  if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fn(e); }
};

const movedPast = (sx: number, sy: number, e: PointerEvent) => Math.abs(e.clientX - sx) + Math.abs(e.clientY - sy) > 4;

export function TopologyGraph(props: {
  selected: () => ReadonlySet<string>;
  onSelect: (addr: string | undefined, additive?: boolean) => void;
  onSelectMany: (addrs: string[], additive?: boolean) => void;
  onInteract: (sid: string) => void;
  onLaunch: (hosts: string[]) => void;
  onLogin: (hosts: string[]) => void;
  onPivot: (sid: string) => void;
  onScanSubnet: (target: string) => void;
  onBrute: (hosts: string[]) => void;
  onHailMary: (hosts: string[]) => void;
  onDeleteHosts: (hosts: string[]) => void;
}) {
  let svgEl!: SVGSVGElement;
  let contextEl!: HTMLDivElement;
  let resizeObserver: ResizeObserver | undefined;
  let fitFrame = 0;
  let moveFrame = 0;
  let rectLeft = 0;
  let rectTop = 0;
  let hasCanvas = false;

  const workspace = createMemo(() => connection().workspace || undefined);
  const [view, setView] = createSignal<Viewport>({ x: 0, y: 0, s: 1 });
  const [sticky, setSticky] = createSignal(loadPositions(undefined, workspace()));
  const [dragPos, setDragPos] = createSignal<(Position & { address: string }) | null>(null);
  const [marquee, setMarquee] = createSignal<WorldBox | null>(null);
  const [filter, setFilter] = createSignal<TopologyFilter>({ ...EMPTY_TOPOLOGY_FILTER });
  const [canvas, setCanvas] = createSignal({ width: 900, height: 500 });
  const [fittedScale, setFittedScale] = createSignal(0);
  const [userMoved, setUserMoved] = createSignal(false);

  const syncOrigin = () => {
    if (!svgEl) return;
    const r = svgEl.getBoundingClientRect();
    rectLeft = r.left;
    rectTop = r.top;
  };

  createEffect(on(workspace, (ws) => {
    setSticky(loadPositions(undefined, ws));
    setUserMoved(false);
    scheduleFit();
  }, { defer: true }));

  const allHosts = createMemo(() => storeHosts().filter((h): h is HostState => !!h));
  const filterActive = createMemo(() => isTopologyFilterActive(filter()));
  const hosts = createMemo(() => filterTopologyHosts(allHosts(), servicesByHostMemo(), sessionsByHostMemo(), credsByHostMemo(), filter()));
  const hostMeta = createMemo(() => {
    const map = new Map<string, HostMeta>();
    for (const h of hosts()) {
      const badge = osBadge(h);
      const name = h.name || h.address;
      map.set(h.address, {
        nameLabel: fitLabel(name, 18),
        addrLabel: fitLabel(h.address, 19),
        osKey: badge.key,
        osText: fitLabel(badge.label === "WIN" ? "WINDOWS" : badge.label, 12),
        family: detectOsFamily(h),
        aria: `${name}, ${h.address}`,
        title: `${name} · ${h.address}`,
      });
    }
    return map;
  });
  const hostGeometry = createMemo(() => hosts().map(h => h.address).join("\x1f"));
  const hostSlots = createMemo(() => {
    const key = hostGeometry();
    return key === "" ? [] : key.split("\x1f").map(address => ({ address }));
  });

  let heldPlan: LayoutPlan = { columns: 3, groupColumns: 1 };
  const plan = createMemo(() => {
    const routeWidth = storeRoutes().length > 0 ? GHOST_W + 100 : 0;
    const slots = hostSlots();
    const { width, height } = canvas();
    if (userMoved()) return heldPlan;
    return (heldPlan = layoutPlan(slots, Math.max(16, width - 48), Math.max(16, height - 48), routeWidth));
  });

  const positions = createMemo<Map<string, Position>>(prev => {
    const { columns, groupColumns } = plan();
    if (userMoved() && prev) {
      const held = new Map(prev);
      for (const [a, p] of sticky()) held.set(a, p);
      return layoutWithHeld(hostSlots(), held, columns, groupColumns);
    }
    return layoutHosts(hostSlots(), sticky(), columns, groupColumns);
  });

  const serviceCounts = createMemo(() => {
    const counts = new Map<string, number>();
    for (const [addr, list] of servicesByHostMemo()) {
      let n = 0;
      for (const s of list) if (serviceOpen(s)) n++;
      if (n > 0) counts.set(addr, n);
    }
    return counts;
  });

  const groups = createMemo(() => subnetGroups(hostSlots(), positions()));
  const chipLayout = createMemo(() => computeChipLayout(view(), groups(), canvas().height));
  const routedGroups = createMemo(() => computeRoutedGroups(storeRoutes(), hostSlots()));
  const ghosts = createMemo(() => computeGhosts(routedGroups(), groups(), positions(), storeSessions()));
  const routes = createMemo(() => computeRouteEdges(routedGroups(), groups(), positions(), ghosts(), storeSessions()));
  const routedKeys = createMemo(() => new Set(routes().filter(e => e.group).map(e => e.group)));
  const worldBounds = createMemo(() => computeWorldBounds(groups(), ghosts(), routes()));

  function fit() {
    if (!svgEl) return;
    setUserMoved(false);
    const bounds = worldBounds();
    if (!bounds) return;
    let { width, height } = canvas();
    if (!hasCanvas) {
      const r = svgEl.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) return;
      rectLeft = r.left;
      rectTop = r.top;
      width = r.width;
      height = r.height;
    }
    if (width === 0 || height === 0) return;
    const sidePad = 24;
    const topPad = (contextEl?.offsetHeight || 34) + 16;
    const availW = Math.max(16, width - sidePad * 2);
    const availH = Math.max(16, height - topPad - 44);
    const s = Math.min(availW / bounds.w, availH / bounds.h, 1.12);
    setView({ s, x: sidePad + (availW - bounds.w * s) / 2 - bounds.x * s, y: topPad + (availH - bounds.h * s) / 2 - bounds.y * s });
    setFittedScale(s);
  }

  function focusZone(group: GroupBounds) {
    const { width, height } = canvas();
    const s = Math.max(LOD_SCALE + 0.01, Math.min(width / group.w, height / group.h, 1.12));
    setUserMoved(true);
    setView({ s, x: width / 2 - (group.x + group.w / 2) * s, y: height / 2 - (group.y + group.h / 2) * s });
  }

  const scheduleFit = () => { cancelAnimationFrame(fitFrame); fitFrame = requestAnimationFrame(fit); };

  function zoom(multiplier: number, x?: number, y?: number) {
    const { width, height } = canvas();
    const fx = x ?? width / 2, fy = y ?? height / 2;
    const cur = view();
    const s = clamp(cur.s * multiplier, 0.005, 4);
    setUserMoved(true);
    setView({ s, x: fx - (fx - cur.x) * (s / cur.s), y: fy - (fy - cur.y) * (s / cur.s) });
  }

  function onWheel(e: WheelEvent) {
    e.preventDefault();
    zoom(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - rectLeft, e.clientY - rectTop);
  }

  const removeRoute = (r: { subnet: string; sessionId: string }) =>
    void runAutoroute(autorouteRemove(r.sessionId, parseRouteTarget(r.subnet)))
      .catch(e => flash(errorMessage(e) || `could not remove route ${r.subnet}`));

  function openRouteMenu(subnet: string, sub: string, matched: { subnet: string; sessionId: string }[], e: MouseEvent) {
    openContextMenuFor(e, [
      { head: subnet, sub },
      { icon: "wifi-high", label: "Scan this subnet…", fn: () => props.onScanSubnet(subnet) },
      { sep: true },
      ...removeRouteItems(matched, removeRoute, false),
    ]);
  }

  function nodeMenu(address: string, e: MouseEvent) {
    const sel = props.selected();
    if (sel.size > 1 && sel.has(address)) {
      const group = [...sel];
      const targets = formatRhosts(group);
      openContextMenuFor(e, [
        { head: `${group.length} hosts selected`, sub: targets.length > 36 ? `${targets.slice(0, 36)}…` : targets },
        { icon: "wifi-high", label: "Scan services…", fn: () => props.onScanSubnet(targets) },
        { icon: "key", label: "Login / Pass the Hash…", fn: () => props.onLogin(group) },
        { icon: "rocket-launch", label: "Launch module (RHOSTS)…", fn: () => props.onLaunch(group) },
        { icon: "password", label: "Brute force logins…", fn: () => props.onBrute(group) },
        { icon: "fire", label: "Hail Mary…", fn: () => props.onHailMary(group) },
        { sep: true },
        { icon: "copy", label: "Copy addresses", fn: () => copyWithFeedback(targets) },
        { icon: "x", label: `Delete ${group.length} hosts`, danger: true, fn: () => props.onDeleteHosts(group) },
      ]);
      return;
    }
    props.onSelect(address, false);
    const items: Parameters<typeof openContextMenuFor>[1] = [{ head: address, sub: "host" }];
    for (const s of sessionsByHostMemo().get(address) ?? []) {
      items.push(
        { icon: "terminal-window", label: `Interact with session ${s.id}`, fn: () => props.onInteract(s.id) },
        { icon: "signpost", label: `Pivot via session ${s.id}…`, fn: () => props.onPivot(s.id) },
      );
    }
    items.push(
      { icon: "wifi-high", label: "Scan services…", fn: () => props.onScanSubnet(address) },
      { icon: "rocket-launch", label: "Launch…", fn: () => props.onLaunch([address]) },
      { icon: "key", label: "Login / Pass the Hash…", fn: () => props.onLogin([address]) },
      { sep: true },
      { icon: "copy", label: "Copy address", hint: address, fn: () => copyWithFeedback(address) },
      { icon: "x", label: "Delete host", danger: true, fn: () => props.onDeleteHosts([address]) },
    );
    openContextMenuFor(e, items);
  }

  type Gesture =
    | { kind: "chip"; key: string; sx: number; sy: number; moved: boolean }
    | { kind: "routed"; subnet: string; sx: number; sy: number; moved: boolean }
    | { kind: "drag"; address: string; dx: number; dy: number; sx: number; sy: number; moved: boolean; additive: boolean }
    | { kind: "box"; wx: number; wy: number; sx: number; sy: number; moved: boolean; additive: boolean }
    | { kind: "pan"; vx: number; vy: number; sx: number; sy: number; moved: boolean };

  let gesture: Gesture | undefined;
  let pendingPt: { x: number; y: number } | null = null;

  const toWorld = (cx: number, cy: number) => {
    const v = view();
    return { x: (cx - rectLeft - v.x) / v.s, y: (cy - rectTop - v.y) / v.s };
  };

  function applyPendingMove() {
    moveFrame = 0;
    const pt = pendingPt;
    if (!pt || !gesture?.moved) return;
    pendingPt = null;
    if (gesture.kind === "box") {
      const w = toWorld(pt.x, pt.y);
      setMarquee({ x1: gesture.wx, y1: gesture.wy, x2: w.x, y2: w.y });
    } else if (gesture.kind === "drag") {
      const w = toWorld(pt.x, pt.y);
      setDragPos({ address: gesture.address, x: w.x - gesture.dx, y: w.y - gesture.dy });
    } else if (gesture.kind === "pan") {
      const g = gesture;
      setView(v => ({ ...v, x: g.vx + pt.x - g.sx, y: g.vy + pt.y - g.sy }));
    }
  }

  function clearGesture() {
    gesture = undefined;
    pendingPt = null;
    svgEl.classList.remove("panning");
  }

  function onPointerDown(e: PointerEvent) {
    if (e.button !== 0) return;
    syncOrigin();
    const target = e.target as Element;
    const chip = target.closest<SVGGElement>(".topo-zone-chip");
    const ghost = !chip ? target.closest<SVGGElement>(".topo-ghost") : null;
    const node = !chip && !ghost ? target.closest<SVGGElement>(".topo-node") : null;
    if (chip?.dataset.zone) {
      gesture = { kind: "chip", key: chip.dataset.zone, sx: e.clientX, sy: e.clientY, moved: false };
    } else if (ghost?.dataset.ghost) {
      gesture = { kind: "routed", subnet: ghost.dataset.ghost, sx: e.clientX, sy: e.clientY, moved: false };
    } else if (node?.dataset.address) {
      const pos = positions().get(node.dataset.address);
      if (!pos) return;
      const w = toWorld(e.clientX, e.clientY);
      gesture = { kind: "drag", address: node.dataset.address, dx: w.x - pos.x, dy: w.y - pos.y, sx: e.clientX, sy: e.clientY, moved: false, additive: e.shiftKey || e.ctrlKey || e.metaKey };
    } else if (e.shiftKey) {
      const w = toWorld(e.clientX, e.clientY);
      gesture = { kind: "box", wx: w.x, wy: w.y, sx: e.clientX, sy: e.clientY, moved: false, additive: e.ctrlKey || e.metaKey };
    } else {
      const v = view();
      gesture = { kind: "pan", vx: v.x, vy: v.y, sx: e.clientX, sy: e.clientY, moved: false };
      svgEl.classList.add("panning");
    }
    svgEl.setPointerCapture(e.pointerId);
  }

  function onPointerMove(e: PointerEvent) {
    if (!gesture) return;
    if (!gesture.moved && movedPast(gesture.sx, gesture.sy, e)) {
      gesture.moved = true;
      if (gesture.kind === "drag" || gesture.kind === "pan") setUserMoved(true);
    }
    if (!gesture.moved || gesture.kind === "chip" || gesture.kind === "routed") return;
    pendingPt = { x: e.clientX, y: e.clientY };
    if (!moveFrame) moveFrame = requestAnimationFrame(applyPendingMove);
  }

  function endPointer() {
    if (moveFrame) { cancelAnimationFrame(moveFrame); applyPendingMove(); }
    const g = gesture;
    if (g?.kind === "chip" && !g.moved) { const grp = groups().get(g.key); if (grp) focusZone(grp); }
    else if (g?.kind === "routed" && !g.moved) props.onScanSubnet(g.subnet);
    else if (g?.kind === "box" && g.moved) {
      const box = marquee();
      if (box) props.onSelectMany(hostsInMarquee(positions(), box, NW, NH), g.additive);
      setMarquee(null);
    } else if (g?.kind === "drag") {
      if (!g.moved) props.onSelect(g.address, g.additive);
      else {
        const dropped = dragPos();
        const committed = new Map(sticky());
        if (dropped && dropped.address === g.address) committed.set(dropped.address, { x: dropped.x, y: dropped.y });
        const pruned = pruneStale(committed, new Set(allHosts().map(h => h.address)));
        setSticky(pruned);
        savePositions(pruned, undefined, workspace());
        setDragPos(null);
      }
    } else if (g?.kind === "pan" && !g.moved) props.onSelect(undefined, false);
    clearGesture();
  }

  function cancelPointer() {
    if (moveFrame) { cancelAnimationFrame(moveFrame); moveFrame = 0; }
    setDragPos(null);
    setMarquee(null);
    clearGesture();
  }

  onMount(() => {
    const onFit = () => fit();
    const onZoom = (e: Event) => zoom((e as CustomEvent).detail?.k ?? 1);
    window.addEventListener("hayduk:fit", onFit);
    window.addEventListener("hayduk:zoom", onZoom);
    window.addEventListener("resize", syncOrigin);
    resizeObserver = new ResizeObserver(() => {
      const r = svgEl.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) return;
      hasCanvas = true;
      rectLeft = r.left;
      rectTop = r.top;
      setCanvas({ width: r.width, height: r.height });
      if (!userMoved()) scheduleFit();
    });
    resizeObserver.observe(svgEl);
    scheduleFit();
    onCleanup(() => {
      cancelAnimationFrame(fitFrame);
      cancelAnimationFrame(moveFrame);
      resizeObserver?.disconnect();
      window.removeEventListener("hayduk:fit", onFit);
      window.removeEventListener("hayduk:zoom", onZoom);
      window.removeEventListener("resize", syncOrigin);
    });
  });

  const geometry = createMemo(() => `${geometrySignature(hosts(), storeRoutes(), storeSessions())}|${filterActive() ? "f" : ""}`);
  createEffect(on(geometry, () => { if (!userMoved()) scheduleFit(); }, { defer: true }));

  const patchFilter = (patch: Partial<TopologyFilter>) => {
    setUserMoved(false);
    setFilter(prev => ({ ...prev, ...patch }));
  };

  return (
    <>
      <div class="map-context" ref={contextEl}>
        <span>
          <span class="map-context-dot"></span>
          {groups().size} subnet{groups().size === 1 ? "" : "s"}
          <span class="map-context-divider">/</span>
          {filterActive() ? `${hosts().length} of ${allHosts().length} hosts` : `${hosts().length} hosts`}
        </span>
        <Show when={props.selected().size > 1}>
          <span class="map-sel-pill">
            {props.selected().size} selected
            <button onClick={() => props.onSelect(undefined, false)} aria-label="Clear host selection" title="Clear selection">
              <i aria-hidden="true" class="ph ph-x"></i>
            </button>
          </span>
        </Show>
        <Show when={allHosts().length > 0}>
          <div class="map-filters" aria-label="Dynamic workspace filters">
            <input class="map-filter-input" value={filter().query} placeholder="Filter hosts…"
              aria-label="Filter hosts by address, port, or service"
              onInput={(e) => patchFilter({ query: e.currentTarget.value })} autocomplete="off" spellcheck={false} />
            <select class="map-filter-select" value={filter().access} aria-label="Filter by access status"
              onChange={(e) => patchFilter({ access: e.currentTarget.value as AccessFilter })}>
              <option value="all">All access</option>
              <option value="sessions">Live sessions</option>
              <option value="creds">Creds found</option>
              <option value="none">No access</option>
            </select>
            <select class="map-filter-select" value={filter().os} aria-label="Filter by OS family"
              onChange={(e) => patchFilter({ os: e.currentTarget.value as OsFilter })}>
              <option value="all">All OS</option>
              <option value="win">Windows</option>
              <option value="linux">Linux</option>
              <option value="apple">macOS</option>
              <option value="android">Android</option>
              <option value="other">Other</option>
            </select>
            <Show when={hosts().length > 0}>
              <button onClick={() => props.onSelectMany(hosts().map(h => h.address), false)} title="Select all hosts currently visible on the map">
                <i aria-hidden="true" class="ph ph-check"></i>Select ({hosts().length})
              </button>
            </Show>
            <Show when={filterActive()}>
              <button onClick={() => patchFilter(EMPTY_TOPOLOGY_FILTER)} title="Reset dynamic workspace filters">
                <i aria-hidden="true" class="ph ph-x"></i>Reset
              </button>
            </Show>
          </div>
        </Show>
        <Show when={hosts().length > 0 && fittedScale() > 0 && fittedScale() < 0.1}>
          <span class="map-context-hint" role="status">dense map at this size — zoom into a subnet, or use the Services view</span>
        </Show>
        <button onClick={() => { setSticky(new Map()); savePositions(new Map(), undefined, workspace()); scheduleFit(); }}
          title="Arrange hosts to fit the canvas; replaces saved positions">
          <i aria-hidden="true" class="ph ph-graph"></i>Arrange
        </button>
      </div>
      <svg id="topo" ref={svgEl} role="group" aria-label="Campaign network topology"
        classList={{ lod: view().s < LOD_SCALE }}
        onPointerEnter={syncOrigin} onWheel={onWheel} onPointerDown={onPointerDown}
        onPointerMove={onPointerMove} onPointerUp={endPointer} onPointerCancel={cancelPointer}>
        <defs>
          <filter id="topo-node-shadow" x="-15%" y="-15%" width="130%" height="145%">
            <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#000000" flood-opacity=".42" />
          </filter>
          <marker id="topo-route-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto" markerUnits="strokeWidth">
            <path d="M 0 0 L 7 3.5 L 0 7 z" />
          </marker>
        </defs>
        <Show when={worldBounds()}>
          <g transform={`translate(${view().x} ${view().y}) scale(${view().s})`}>
            <g class="topo-zones">
              <For each={[...groups().keys()]}>{(key) => {
                const g = () => groups().get(key)!;
                return (
                  <g class="topo-zone">
                    <rect class="topo-zone-panel" x={g().x} y={g().y} width={g().w} height={g().h} rx="8" />
                    <rect class="topo-zone-band" x={g().x + 1} y={g().y + 1} width={g().w - 2} height="44" rx="7" />
                    <path class="topo-zone-rule" d={`M ${g().x} ${g().y + 45} H ${g().x + g().w}`} />
                    <g transform={`translate(${g().x + 15} ${g().y + 12})`}>
                      <circle class="topo-zone-icon" cx="4" cy="11" r="2" />
                      <circle class="topo-zone-icon" cx="14" cy="6" r="2" />
                      <circle class="topo-zone-icon" cx="14" cy="16" r="2" />
                      <path class="topo-zone-link" d="M 5.8 10.1 L 12.2 6.9 M 5.8 11.9 L 12.2 15.1" />
                    </g>
                    <text class="topo-zone-name" x={g().x + 40} y={g().y + 27}>{key === "other" ? "OTHER HOSTS" : `${key}.0/24`}</text>
                    <text class="topo-zone-meta" x={g().x + g().w - 16} y={g().y + 27} text-anchor="end">
                      {g().count} {g().count === 1 ? "HOST" : "HOSTS"}
                    </text>
                    <Show when={routedKeys().has(key)}>
                      <text class="topo-zone-route-note" x={g().x + 40} y={g().y + 40}>ROUTED VIA PIVOT</text>
                      <circle class="topo-route-port" cx={g().x + g().w} cy={g().y + 23} r="4" />
                    </Show>
                  </g>
                );
              }}</For>
            </g>
            <g class="topo-routes">
              <For each={routes()}>{route => (
                <g onContextMenu={e => openRouteMenu(route.subnet, "pivot route", [{ subnet: route.subnet, sessionId: route.sessionID }], e)}>
                  <path class="topo-route-halo" d={pivotPath(route.from, route.to, route.lane)} />
                  <path class="topo-route-line" d={pivotPath(route.from, route.to, route.lane)} marker-end="url(#topo-route-arrow)" />
                  <g class="topo-route-label" transform={`translate(${route.label.x} ${route.label.y})`}>
                    <rect x={-route.labelW / 2} width={route.labelW} height="20" rx="4" />
                    <text x="0" y="13.5">SESSION {route.sessionID}</text>
                  </g>
                </g>
              )}</For>
            </g>
            <g class="topo-hosts">
              <For each={hosts().map(h => h.address)}>{address => {
                const meta = () => hostMeta().get(address)!;
                const pos = () => { const live = dragPos(); return live?.address === address ? live : positions().get(address); };
                const sessCount = () => sessionsByHostMemo().get(address)?.length ?? 0;
                const hasCreds = () => (credsByHostMemo().get(address)?.length ?? 0) > 0;
                const state = () => sessCount() > 0 ? "access" : hasCreds() ? "login" : "idle";
                const svcs = () => serviceCounts().get(address) ?? 0;
                return (
                  <Show when={pos()}>{point => (
                    <g class="topo-node" classList={{ selected: props.selected().has(address), access: state() === "access", login: state() === "login" }}
                      data-address={address} transform={`translate(${point().x} ${point().y})`} tabIndex={0} role="button"
                      aria-label={meta().aria} onContextMenu={e => nodeMenu(address, e)}
                      onKeyDown={onActivateKey(e => props.onSelect(address, e.shiftKey || e.ctrlKey || e.metaKey))}>
                      <title>{meta().title}</title>
                      <rect class="topo-node-shell" width={NW} height={NH} rx="7" />
                      <rect class="topo-node-footer" x="1" y="88" width={NW - 2} height="35" rx="6" />
                      <path class="topo-node-divider" d={`M 1 88 H ${NW - 1}`} />
                      <g transform="translate(14 18)"><OsHardwareGlyph family={meta().family} state={state()} /></g>
                      <text class={`topo-node-os ${meta().osKey}`} x="66" y="29">{meta().osText}</text>
                      <text class="topo-node-svcs-top" x={NW - 13} y="29" text-anchor="end">{svcs()} {svcs() === 1 ? "PORT" : "PORTS"}</text>
                      <text class="topo-node-name" x="66" y="49">{meta().nameLabel}</text>
                      <text class="topo-node-address" x="66" y="68">{meta().addrLabel}</text>
                      <circle class="topo-host-status" cx="19" cy="106" r="3.4" />
                      <text class="topo-host-state" x="29" y="109.5">
                        {sessCount() > 0 ? `${sessCount()} LIVE SESSION${sessCount() === 1 ? "" : "S"}` : hasCreds() ? "LOGIN AVAILABLE" : "DISCOVERED"}
                      </text>
                    </g>
                  )}</Show>
                );
              }}</For>
            </g>
            <g class="topo-ghosts">
              <For each={[...ghosts().keys()]}>{(key) => {
                const ghost = () => ghosts().get(key)!;
                return (
                  <g class="topo-ghost" data-ghost={key} transform={`translate(${ghost().x} ${ghost().y})`}
                    role="button" tabIndex={0} aria-label={`Scan routed network ${ghost().label}`}
                    onKeyDown={onActivateKey(() => props.onScanSubnet(key))}
                    onContextMenu={e => openRouteMenu(key, "routed network",
                      storeRoutes().filter((r): r is NonNullable<typeof r> => !!r && r.subnet === key).map(r => ({ subnet: r.subnet, sessionId: r.sessionId })), e)}>
                    <title>{`Click to scan ${ghost().label} · Right-click for route options`}</title>
                    <rect class="topo-ghost-shell" width={GHOST_W} height={GHOST_H} rx="7" />
                    <g transform="translate(14 31)">
                      <rect class="topo-ghost-icon-bg" width="32" height="32" rx="6" />
                      <circle class="topo-ghost-icon" cx="10" cy="16" r="2.2" />
                      <circle class="topo-ghost-icon" cx="22" cy="10" r="2.2" />
                      <circle class="topo-ghost-icon" cx="22" cy="22" r="2.2" />
                      <path class="topo-ghost-link" d="M 12 15 L 20 11 M 12 17 L 20 21" />
                    </g>
                    <text class="topo-ghost-kicker" x="58" y="29">ROUTED NETWORK</text>
                    <text class="topo-ghost-address" x="58" y="52">{fitLabel(ghost().label, 19)}</text>
                    <text class="topo-ghost-meta" x="58" y="75">Click to scan subnet →</text>
                  </g>
                );
              }}</For>
            </g>
            <Show when={marquee()}>{(box) => (
              <rect class="topo-marquee" x={Math.min(box().x1, box().x2)} y={Math.min(box().y1, box().y2)}
                width={Math.abs(box().x2 - box().x1)} height={Math.abs(box().y2 - box().y1)} rx="3" />
            )}</Show>
          </g>
        </Show>
        <Show when={chipLayout().size > 0}>
          <g class="topo-chips">
            <For each={[...groups().keys()]}>{(key) => {
              const chip = () => chipLayout().get(key);
              const count = () => groups().get(key)?.count ?? 0;
              return <Show when={chip()}>{(c) => (
                <g class="topo-zone-chip" role="button" tabIndex={0} data-zone={key}
                  aria-label={`Zoom to ${key === "other" ? "other hosts" : `subnet ${key}.0/24`}`}
                  transform={`translate(${c().x} ${c().y})`}
                  onKeyDown={onActivateKey(() => { const g = groups().get(key); if (g) focusZone(g); })}>
                  <rect class="topo-zone-chip-hit" x="-78" y="-16" width="156" height="32" rx="4" fill="transparent" />
                  <text class="topo-zone-chip-name" text-anchor="middle" y="4">
                    {key === "other" ? "Other hosts" : `${key}.0/24`} · {count()}
                  </text>
                </g>
              )}</Show>;
            }}</For>
          </g>
        </Show>
      </svg>
      <output class="map-scale" aria-label="Graph zoom">{Math.round(view().s * 100)}%</output>
    </>
  );
}
