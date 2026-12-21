import { Show, createEffect, createMemo, createSignal, on, onCleanup, onMount } from "solid-js";
import { ContextMenuRoot, closeContextMenu, openContextMenu } from "./components/contextmenu";
import { ModuleTree } from "./components/ModuleTree";
import { TopologyGraph } from "./components/TopologyGraph";
import { Splitter } from "./components/Splitter";
import { TopBar } from "./components/TopBar";
import { NotebookDock } from "./components/NotebookDock";
import { AppModals, type ModalState } from "./views/AppModals";
import { ServicesView } from "./views/ServicesView";
import { HostsView } from "./views/HostsView";
import { Inspector } from "./views/Inspector";
import { runningCount } from "./views/operations";
import {
  boundIdentity, connection as conn, creds, hosts, jobs, modules, operations, operators,
  serverVersion, services, sessions, setTeamJoinError, setTeamReady, team as teamMode, teamReady,
} from "./stores/store";
import { attach, beginInteractSwitch } from "./stores/interact";
import { markChatRead, unreadChat } from "./stores/events";
import { ws } from "./ws/singleton";
import { currentOperator, setOperator } from "./ws/client";
import { saveOperator } from "./ws/operator";
import { flash } from "./statusflash";
import { errorMessage } from "./errors";
import { downloadBytes } from "./bytes";
import { deleteHostsAction, switchWorkspaceAction } from "./appActions";
import { formatRhosts, pruneHostSelection, toggleHostSelection } from "./components/graph/selection";
import { DEFAULT_PANELS, clamp, clampNotebook, clampPanels, type PanelSizes } from "./stores/panels";

type Stage = "topo" | "svc" | "hosts";
const STAGE_KEYS: Record<string, Stage> = { "1": "topo", "2": "svc", "3": "hosts" };

function loadPanels(): PanelSizes {
  try {
    const raw = localStorage.getItem("hayduk.panels");
    if (raw) return clampPanels(JSON.parse(raw), window.innerHeight);
  } catch { /* defaults */ }
  return { ...DEFAULT_PANELS };
}

export default function App() {
  const [tab, setTab] = createSignal("console");
  const [stage, setStage] = createSignal<Stage>("topo");
  const [selectedHosts, setSelectedHosts] = createSignal<Set<string>>(new Set());
  const [modal, setModal] = createSignal<ModalState>(null);
  const [grid, setGrid] = createSignal(true);
  const [graphFocus, setGraphFocus] = createSignal(false);
  const [leftOpen, setLeftOpen] = createSignal(true);
  const [rightOpen, setRightOpen] = createSignal(true);
  const [nbMax, setNbMax] = createSignal(false);
  const [workspaces, setWorkspaces] = createSignal<string[]>([]);
  const [panels, setPanels] = createSignal(loadPanels());
  const [switchingOperator, setSwitchingOperator] = createSignal(false);
  const [operatorBusy, setOperatorBusy] = createSignal(false);
  const [operatorDraft, setOperatorDraftRaw] = createSignal("");
  const setOperatorDraft = (v: string) => { setTeamJoinError(""); setOperatorDraftRaw(v); };

  const openModal = (m: Exclude<ModalState, null>) => setModal(m);
  const closeModal = () => setModal(null);
  const savePanels = () => { try { localStorage.setItem("hayduk.panels", JSON.stringify(panels())); } catch { /* ignore */ } };
  const connected = createMemo(() => conn().status === "connected");
  const liveCount = createMemo(() => Object.keys(sessions()).length);
  const jobCount = createMemo(() => Object.keys(jobs()).length);
  const runningOps = createMemo(() => runningCount(operations()));
  const totalModules = createMemo(() => {
    const m = modules();
    return m ? [m.exploits, m.auxiliary, m.post, m.payloads, m.encoders, m.nops, m.evasion].reduce((a, v) => a + (v?.length ?? 0), 0) : 0;
  });

  const selectedHostList = createMemo(() => [...selectedHosts()]);
  const selectedHost = createMemo(() => (selectedHostList().length === 1 ? selectedHostList()[0] : undefined));
  const rhostsPrefill = createMemo(() => formatRhosts(selectedHostList()) || undefined);

  createEffect(() => {
    const cur = selectedHosts();
    if (cur.size === 0) return;
    const live = new Set(hosts().filter((h): h is NonNullable<typeof h> => !!h).map(h => h.address));
    for (const addr of cur) {
      if (!live.has(addr)) { setSelectedHosts(pruneHostSelection(cur, live)); return; }
    }
  });

  function selectHost(addr: string | undefined, additive = false) {
    if (!addr) { setSelectedHosts(new Set<string>()); return; }
    setSelectedHosts(prev => toggleHostSelection(prev, addr, additive));
    if (!rightOpen()) setRightOpen(true);
  }

  function selectManyHosts(addrs: string[], additive = false) {
    setSelectedHosts(prev => {
      const next = additive ? new Set(prev) : new Set<string>();
      for (const addr of addrs) next.add(addr);
      return next;
    });
    if (addrs.length > 0 && !rightOpen()) setRightOpen(true);
  }

  const showStage = (s: Stage) => { setNbMax(false); setStage(s); };
  const showTab = (t: string) => { setGraphFocus(false); setTab(t); };
  const fit = () => window.dispatchEvent(new CustomEvent("hayduk:fit"));
  const zoom = (dir: number) => window.dispatchEvent(new CustomEvent("hayduk:zoom", { detail: { k: dir > 0 ? 1.2 : 1 / 1.2 } }));
  const openScan = (mode: "discovery" | "services", target?: string) => openModal({ kind: "scanner", mode, target });
  const openWithHosts = (kind: "hail" | "brute", addrs: string[]) => { selectManyHosts(addrs, false); openModal({ kind }); };

  const deleteHosts = deleteHostsAction({
    command: (method, params) => ws.command(method, params),
    workspace: () => conn().workspace,
    onDeleted: (succeeded) => setSelectedHosts(prev => {
      const next = new Set(prev);
      succeeded.forEach(a => next.delete(a));
      return next;
    }),
    flash,
  });

  function openInteract(sid: string) {
    attach(sid).then(() => showTab("interact"), (e) => flash(errorMessage(e) || `could not attach to session ${sid}`));
  }

  const switchWorkspace = switchWorkspaceAction({
    command: (method, params) => ws.command(method, params),
    onSwitched: () => setSelectedHosts(new Set<string>()),
    flash,
  });

  createEffect(on(() => conn().workspace, () => setSelectedHosts(new Set<string>()), { defer: true }));
  createEffect(() => { if (tab() === "events" && unreadChat() > 0) markChatRead(); });

  async function openWorkspaceMenu(anchor: HTMLElement) {
    if (!connected()) return;
    try {
      const list = await ws.command<string[]>("workspace.list");
      setWorkspaces(Array.isArray(list) ? list : []);
    } catch { /* needs connected db */ }
    const rect = anchor.getBoundingClientRect();
    const active = conn().workspace;
    openContextMenu(rect.left, rect.bottom + 4, [
      { head: "Workspaces", sub: "switch, create, or delete msf workspace" },
      ...workspaces().map(w => ({ label: w, icon: w === active ? "check" : undefined, fn: () => void switchWorkspace(w) })),
      { sep: true },
      { icon: "plus", label: "New workspace…", fn: () => openModal({ kind: "workspace" }) },
      ...workspaces().filter(w => w !== "default" && w !== active).map(w => ({
        icon: "x", label: `Delete "${w}"`, danger: true,
        fn: () => void ws.command("workspace.delete", { name: w })
          .then(() => flash(`deleted workspace ${w}`), (e) => flash(errorMessage(e) || `could not delete workspace ${w}`)),
      })),
    ]);
  }

  function cancelOperator() {
    if (!teamReady()) return;
    setTeamJoinError("");
    setSwitchingOperator(false);
  }

  async function commitOperator() {
    if (operatorBusy()) return;
    const name = operatorDraft().trim();
    if (!name) return;
    const prev = currentOperator();
    setOperatorBusy(true);
    setTeamJoinError("");
    setOperator(name);
    const interactSwitch = name !== prev ? beginInteractSwitch(name) : null;
    try {
      await ws.command("operator.join");
    } catch (e) {
      interactSwitch?.rollback();
      if (currentOperator() === name) setOperator(prev);
      setTeamJoinError(errorMessage(e) || `could not join as ${name}`);
      return;
    } finally {
      setOperatorBusy(false);
    }
    interactSwitch?.commit();
    saveOperator(name);
    setTeamJoinError("");
    setTeamReady(true);
    setSwitchingOperator(false);
  }

  function disconnect() {
    if (teamMode() && conn().status !== "disconnected") openModal({ kind: "teamDisconnect" });
    else void ws.command("disconnect").catch(() => {});
  }

  async function exportReport() {
    try {
      const res = await ws.command<{ html?: string }>("report.html");
      if (typeof res?.html !== "string" || !res.html.trim()) throw new Error("server returned an empty report");
      downloadBytes(`hayduk-report-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.html`,
        new TextEncoder().encode(res.html), "text/html;charset=utf-8");
      flash("report exported");
    } catch (e) {
      flash(errorMessage(e) || "report export failed");
    }
  }

  function runPaletteAction(action: string) {
    if (action === "discover") openScan("discovery");
    else if (action === "act:scan") openScan("services");
    else if (action === "find" || action === "brute" || action === "hail") openModal({ kind: action });
    else if (action === "report") void exportReport();
    else if (action === "focus") { setNbMax(false); setGraphFocus(v => !v); }
    else if (action === "fit") { setStage("topo"); fit(); }
    else if (action.startsWith("stage:")) showStage(action.slice(6) as Stage);
    else if (action.startsWith("tab:")) showTab(action.slice(4));
  }

  onMount(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        const m = modal();
        if (m && m.kind !== "cmd") return;
        if (!m && document.querySelector('[role="dialog"], .modalback.show')) return;
        e.preventDefault();
        setModal(cur => cur?.kind === "cmd" ? null : { kind: "cmd" });
        return;
      }
      if (e.key === "Escape") {
        closeContextMenu();
        setModal(m => m && (m.kind === "cmd" || m.kind === "about" || m.kind === "keys") ? null : m);
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey || e.isComposing) return;
      const el = document.activeElement;
      if (el && (["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) || (el instanceof HTMLElement && el.isContentEditable))) return;
      if (document.querySelector('[role="dialog"]')) return;
      if (STAGE_KEYS[e.key]) showStage(STAGE_KEYS[e.key]!);
      else if ((e.key === "f" || e.key === "F") && stage() === "topo") fit();
      else if (e.key === "[") setLeftOpen(v => !v);
      else if (e.key === "]") setRightOpen(v => !v);
    };
    const onResize = () => setPanels(p => clampPanels(p, window.innerHeight));
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", onResize);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("resize", onResize);
    });
  });

  const stageButtons: [Stage, string, string][] = [["topo", "graph", "Topology"], ["svc", "table", "Services"], ["hosts", "stack", "Hosts"]];

  return (
    <div
      class="app"
      classList={{
        "graph-focused": graphFocus(), "no-left": !leftOpen(), "no-right": !rightOpen(), "nb-max": nbMax() && !graphFocus(),
      }}
      style={{ "--w-left": `${panels().left}px`, "--w-right": `${panels().right}px`, "--h-nb": `${panels().nb}px` }}
    >
      <TopBar
        conn={conn} connected={connected}
        hostCount={() => hosts().length} serviceCount={() => services().length}
        liveCount={liveCount} credCount={() => creds().length}
        teamMode={teamMode} boundIdentity={boundIdentity}
        operatorName={currentOperator} operators={operators}
        leftOpen={leftOpen} rightOpen={rightOpen} grid={grid}
        onDisconnect={disconnect} onExportReport={() => void exportReport()}
        onShowAbout={() => openModal({ kind: "about" })} onShowKeys={() => openModal({ kind: "keys" })}
        onOpenScan={(mode) => openScan(mode)}
        onOpenBrute={() => openModal({ kind: "brute" })} onOpenFind={() => openModal({ kind: "find" })}
        onOpenHail={() => openModal({ kind: "hail" })} onOpenCmd={() => openModal({ kind: "cmd" })}
        onStage={showStage} onTab={showTab}
        onToggleLeft={() => setLeftOpen(v => !v)} onToggleRight={() => setRightOpen(v => !v)} onToggleGrid={() => setGrid(v => !v)}
        onSwitchOperator={() => {
          setTeamJoinError("");
          setOperatorDraftRaw(currentOperator());
          setSwitchingOperator(true);
        }}
        onOpenWorkspaces={(anchor) => void openWorkspaceMenu(anchor)}
      />

      <aside class="left card">
        <div class="panelhead">
          <i aria-hidden="true" class="ph ph-stack"></i>
          <span class="pt">Modules</span>
          <span class="pc">{totalModules().toLocaleString()}</span>
          <button class="ibtn" onClick={() => setLeftOpen(false)} aria-label="Collapse modules panel" title="Hide modules ([)">
            <i aria-hidden="true" class="ph ph-x"></i>
          </button>
        </div>
        <ModuleTree onLaunch={(type, path) => openModal({ kind: "launch", req: { type, path, host: rhostsPrefill() } })} />
      </aside>

      <main class="stage card">
        <div class="stagehead">
          <Show when={!leftOpen() && !graphFocus()}>
            <button class="ibtn" onClick={() => setLeftOpen(true)} aria-label="Show modules panel" title="Show modules ([)">
              <i aria-hidden="true" class="ph ph-stack"></i>
            </button>
          </Show>
          <div class="seg">
            {stageButtons.map(([id, icon, label]) => (
              <button aria-pressed={stage() === id} classList={{ on: stage() === id }} onClick={() => setStage(id)}>
                <i aria-hidden="true" class={`ph ph-${icon}`}></i>{label}
              </button>
            ))}
          </div>
          <span class="spacer"></span>
          <Show when={stage() === "topo"}>
            <div class="zoomui">
              <button class="zbtn" aria-label="Zoom out" onClick={() => zoom(-1)} title="Zoom out"><i aria-hidden="true" class="ph ph-minus"></i></button>
              <button class="zbtn" aria-label="Zoom in" onClick={() => zoom(1)} title="Zoom in"><i aria-hidden="true" class="ph ph-plus"></i></button>
              <button class="zbtn" aria-label="Fit to view" onClick={fit} title="Fit graph to view (F)"><i aria-hidden="true" class="ph ph-corners-out"></i></button>
            </div>
          </Show>
          <button class="graph-focus" aria-pressed={graphFocus()} onClick={() => { setNbMax(false); setGraphFocus(v => !v); }}
            aria-label={graphFocus() ? "Exit focus" : "Focus stage"}
            title={graphFocus() ? "Exit focus mode" : "Maximize stage and inspector"}>
            <i aria-hidden="true" class="ph ph-arrows-out-simple"></i><span class="focus-label">{graphFocus() ? "Exit focus" : "Focus"}</span>
          </button>
          <Show when={!rightOpen()}>
            <button class="ibtn" onClick={() => setRightOpen(true)} aria-label="Show inspector panel" title="Show inspector (])">
              <i aria-hidden="true" class="ph ph-target"></i>
            </button>
          </Show>
        </div>
        <div class="stagebody" classList={{ gridbg: stage() === "topo" && grid() }}>
          <div class="view" id="view-topo" hidden={stage() !== "topo"}>
            <TopologyGraph
              selected={selectedHosts} onSelect={selectHost} onSelectMany={selectManyHosts} onInteract={openInteract}
              onLaunch={(addrs) => {
                selectManyHosts(addrs, false);
                flash(`${addrs.length === 1 ? `host ${addrs[0]}` : `${addrs.length} hosts`} selected; launch a module from the tree or Ctrl+K`);
              }}
              onLogin={(addrs) => { selectManyHosts(addrs, false); openModal({ kind: "login", hosts: addrs }); }}
              onPivot={(sid) => openModal({ kind: "pivot", sid })}
              onScanSubnet={(target) => openScan("services", target)}
              onBrute={(addrs) => openWithHosts("brute", addrs)}
              onHailMary={(addrs) => openWithHosts("hail", addrs)}
              onDeleteHosts={(addrs) => void deleteHosts(addrs)}
            />
            <Show when={hosts().length === 0}>
              <div class="map-empty">
                <div class="empty-symbol"><i aria-hidden="true" class="ph ph-graph"></i></div>
                <h2>No hosts in workspace</h2>
                <p>Run host discovery, import an Nmap/Nessus scan, or add a host manually.</p>
                <button class="tbtn primary" disabled={!connected()} onClick={() => openScan("discovery")}>
                  <i aria-hidden="true" class="ph ph-plus"></i>Discover hosts
                </button>
              </div>
            </Show>
            <div class="legend">
              <span><i class="sw neutral"></i>DISCOVERED</span>
              <span><i class="sw dot"></i>LIVE SESSION</span>
              <span><i class="sw sq"></i>CREDS</span>
              <span><i class="sw dash"></i>PIVOT</span>
            </div>
          </div>
          <div class="view" hidden={stage() !== "svc"}>
            <ServicesView onInspect={(addr) => selectHost(addr)} selected={selectedHost()} />
          </div>
          <div class="view" hidden={stage() !== "hosts"}>
            <HostsView
              onInspect={(addr) => { selectHost(addr); setStage("topo"); }}
              selected={selectedHosts} onToggleSelect={selectHost}
              onSelectMany={(addrs) => selectManyHosts(addrs, false)}
              onScan={(target) => openScan("services", target)}
              onLogin={(addrs) => { selectManyHosts(addrs, false); openModal({ kind: "login", hosts: addrs }); }}
              onBrute={(addrs) => openWithHosts("brute", addrs)}
              onHailMary={(addrs) => openWithHosts("hail", addrs)}
              onDeleteMany={(addrs) => void deleteHosts(addrs)}
            />
          </div>
        </div>
      </main>

      <aside class="right card">
        <div class="panelhead">
          <i aria-hidden="true" class="ph ph-target"></i>
          <span class="pt">Inspector</span>
          <Show when={selectedHostList().length > 0}>
            <span class="pc">{selectedHostList().length === 1 ? selectedHostList()[0] : `${selectedHostList().length} hosts`}</span>
          </Show>
          <button class="ibtn" style={selectedHostList().length > 0 ? undefined : "margin-left:auto"}
            onClick={() => setRightOpen(false)} aria-label="Collapse inspector panel" title="Hide inspector (])">
            <i aria-hidden="true" class="ph ph-x"></i>
          </button>
        </div>
        <Inspector
          selectedHosts={selectedHostList}
          onSelectOne={(addr) => selectHost(addr, false)}
          onClearSelection={() => selectHost(undefined, false)}
          onInteract={openInteract}
          onLogin={(h) => openModal({ kind: "login", hosts: h })}
          onPivot={(sid) => openModal({ kind: "pivot", sid })}
          onScan={(target) => openScan("services", target)}
          onFindAttacks={(host) => { selectHost(host); openModal({ kind: "find" }); }}
          onBrute={(addrs) => openWithHosts("brute", addrs)}
          onHailMary={(addrs) => openWithHosts("hail", addrs)}
        />
      </aside>

      <NotebookDock
        tab={tab} onTab={setTab} liveCount={liveCount} jobCount={jobCount} runningOps={runningOps}
        maximized={() => nbMax() && !graphFocus()} onToggleMaximize={() => setNbMax(v => !v)}
        onInteract={openInteract} onScanSubnet={(subnet) => openScan("services", subnet)}
      />

      <footer class="status">
        <i aria-hidden="true" class={`ph ${connected() ? "ph-wifi-high wifi" : "ph-wifi-slash wifi-off"}`} title="RPC link to Metasploit"></i>
        <span class={connected() ? "st-live" : ""}>
          {connected() ? `msfrpcd · metasploit ${conn().msfVersion}` : conn().status === "reconnecting" ? "reconnecting…" : "disconnected"}
        </span>
        <Show when={conn().host}><span class="addr">{conn().host}:{conn().port}</span></Show>
        <span class="spacer"></span>
        <span id="statusflash" role="status"></span>
        <span class="spacer"></span>
        <span class="ver">HAYDUK {serverVersion() || "…"}</span>
      </footer>

      <AppModals ctrl={{
        modal, open: openModal, close: closeModal,
        selectedHost, selectedHosts: selectedHostList, rhostsPrefill,
        switchingOperator, operatorBusy, operatorDraft, setOperatorDraft, commitOperator, cancelOperator,
        onPaletteAction: runPaletteAction,
        onSelectHost: (addr, reveal) => { if (reveal) setNbMax(false); selectHost(addr); if (reveal) setStage("topo"); },
        onInteract: openInteract,
        onSwitchWorkspace: (name) => void switchWorkspace(name),
      }} />

      <Splitter area="lsp" onDelta={(dx) => setPanels(p => ({ ...p, left: clamp(p.left + dx, 200, 560) }))} onEnd={savePanels} />
      <Splitter area="rsp" onDelta={(dx) => setPanels(p => ({ ...p, right: clamp(p.right - dx, 250, 640) }))} onEnd={savePanels} />
      <Splitter area="nsp" onDelta={(_dx, dy) => setPanels(p => ({ ...p, nb: clampNotebook(p.nb - dy, window.innerHeight) }))} onEnd={savePanels} />
      <ContextMenuRoot />
    </div>
  );
}
