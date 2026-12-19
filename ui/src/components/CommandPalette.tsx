import { For, Show, createEffect, createMemo, createSignal, on, onCleanup, onMount } from "solid-js";
import { hosts, modules, sessions } from "../stores/store";
import { buildModuleIndex, searchModuleIndex } from "./moduleIndex";

export interface PaletteItem { id: string; icon: string; label: string; sub?: string; kind: string; run: () => void }

const STATIC_ITEMS: [string, string, string, string, string, string?][] = [
  ["act-discover", "crosshair", "Discover hosts…", "ACTION", "discover", "Campaign"],
  ["act-scan", "wifi-high", "Scan services…", "ACTION", "act:scan", "Campaign"],
  ["act-find", "lightning", "Find attacks…", "ACTION", "find", "Campaign"],
  ["act-brute", "key", "Brute force logins…", "ACTION", "brute", "Campaign"],
  ["act-hail", "fire", "Hail Mary…", "ACTION", "hail", "Campaign"],
  ["act-report", "download-simple", "Export HTML report", "ACTION", "report", "File"],
  ["view-topo", "graph", "Topology map", "VIEW", "stage:topo", "1"],
  ["view-svc", "table", "Services table", "VIEW", "stage:svc", "2"],
  ["view-hosts", "stack", "Hosts table", "VIEW", "stage:hosts", "3"],
  ["view-focus", "arrows-out-simple", "Toggle map focus mode", "VIEW", "focus"],
  ["view-fit", "corners-out", "Fit topology to view", "VIEW", "fit", "F"],
  ["tab-console", "terminal-window", "Framework console", "DOCK", "tab:console"],
  ["tab-interact", "terminal", "Session interact", "DOCK", "tab:interact"],
  ["tab-sessions", "broadcast", "Sessions", "DOCK", "tab:sessions"],
  ["tab-listeners", "plug", "Listeners", "DOCK", "tab:listeners"],
  ["tab-jobs", "gear", "Background jobs", "DOCK", "tab:jobs"],
  ["tab-ops", "pulse", "Operations", "DOCK", "tab:ops"],
  ["tab-creds", "key", "Credentials", "DOCK", "tab:creds"],
  ["tab-loot", "archive", "Loot", "DOCK", "tab:loot"],
  ["tab-events", "pulse", "Event log", "DOCK", "tab:events"],
];

export function CommandPalette(props: {
  connected: boolean;
  onClose: () => void;
  onAction: (action: string) => void;
  onSelectHost: (addr: string) => void;
  onInteract: (sid: string) => void;
  onLaunchModule: (type: string, path: string) => void;
}) {
  const [query, setQuery] = createSignal("");
  const [idx, setIdx] = createSignal(0);
  let inputEl!: HTMLInputElement;
  let listEl: HTMLDivElement | undefined;

  onMount(() => {
    inputEl?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { e.preventDefault(); props.onClose(); } };
    document.addEventListener("keydown", onKey, true);
    onCleanup(() => document.removeEventListener("keydown", onKey, true));
  });

  const baseItems = createMemo<PaletteItem[]>(() => {
    const out: PaletteItem[] = STATIC_ITEMS
      .filter(([, , , kind]) => props.connected || kind !== "ACTION")
      .map(([id, icon, label, kind, action, sub]) => ({ id, icon, label, kind, sub, run: () => props.onAction(action) }));
    for (const s of Object.values(sessions())) {
      if (s) out.push({ id: `sess-${s.id}`, icon: "broadcast", label: `Session ${s.id} · ${s.type}`, sub: s.targetHost || s.username || "", kind: "SESSION", run: () => props.onInteract(s.id) });
    }
    for (const h of hosts()) {
      if (h) out.push({ id: `host-${h.address}`, icon: "target", label: h.name ? `${h.name} (${h.address})` : h.address, sub: [h.osName, h.osFlavor].filter(Boolean).join(" "), kind: "HOST", run: () => props.onSelectHost(h.address) });
    }
    return out;
  });

  const moduleIndex = createMemo(() => buildModuleIndex(modules()));

  const results = createMemo<PaletteItem[]>(() => {
    const q = query().trim().toLowerCase();
    const terms = q ? q.split(/\s+/) : [];
    const matched = terms.length === 0
      ? baseItems().slice(0, 18)
      : baseItems().filter(item => {
          const hay = `${item.label} ${item.sub ?? ""} ${item.kind}`.toLowerCase();
          return terms.every(t => hay.includes(t));
        });
    if (q.length >= 2 && props.connected) {
      const modHits = searchModuleIndex(moduleIndex(), terms, 24).map(m => ({
        id: `mod-${m.type}-${m.path}`, icon: "rocket-launch", label: m.path, sub: m.type, kind: "MODULE",
        run: () => props.onLaunchModule(m.type, m.path),
      }));
      return [...matched.slice(0, 14), ...modHits];
    }
    return matched.slice(0, 32);
  });

  createEffect(on(query, () => setIdx(0), { defer: true }));
  createEffect(() => {
    const len = results().length;
    if (len === 0) setIdx(0);
    else if (idx() >= len) setIdx(len - 1);
  });
  createEffect(() => {
    idx(); results();
    listEl?.querySelector<HTMLElement>(".cmdk-item.sel")?.scrollIntoView?.({ block: "nearest" });
  });

  const execute = (item: PaletteItem | undefined) => { if (item) { props.onClose(); item.run(); } };

  function onInputKey(e: KeyboardEvent) {
    const list = results();
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (list.length > 0) setIdx(i => (i + (e.key === "ArrowDown" ? 1 : list.length - 1)) % list.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      execute(list[idx()]);
    }
  }

  return (
    <div class="modalback cmdk-back show" onClick={(e) => { if (e.target === e.currentTarget) props.onClose(); }}>
      <div class="modal cmdk" role="dialog" aria-modal="true" aria-label="Command palette">
        <div class="cmdk-input-wrap">
          <i aria-hidden="true" class="ph ph-magnifying-glass"></i>
          <input ref={inputEl} value={query()} onInput={(e) => setQuery(e.currentTarget.value)} onKeyDown={onInputKey}
            placeholder="Jump to host, session, view, action, or module…" autocomplete="off" spellcheck={false} />
          <kbd>ESC</kbd>
        </div>
        <div class="cmdk-list" ref={listEl}>
          <Show when={results().length > 0} fallback={<div class="cmdk-empty">No matching commands, hosts, or modules.</div>}>
            <For each={results()}>{(item, i) => (
              <button class="cmdk-item" classList={{ sel: i() === idx() }} aria-current={i() === idx() ? "true" : undefined}
                onMouseEnter={() => setIdx(i())} onClick={() => execute(item)}>
                <i aria-hidden="true" class={`ph ph-${item.icon}`}></i>
                <span class="cmdk-label">{item.label}</span>
                <Show when={item.sub}><span class="cmdk-sub">{item.sub}</span></Show>
                <span class="cmdk-kind">{item.kind}</span>
              </button>
            )}</For>
          </Show>
        </div>
        <div class="cmdk-foot">
          <span><kbd>↑</kbd><kbd>↓</kbd> navigate</span>
          <span><kbd>↵</kbd> run</span>
          <span>type 2+ chars to search modules</span>
        </div>
      </div>
    </div>
  );
}
