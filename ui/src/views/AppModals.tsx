import { Match, Show, Switch, createSignal } from "solid-js";
import { CommandPalette } from "../components/CommandPalette";
import { Modal } from "../components/modal";
import { HaydukMark } from "../components/mark";
import ConnectDialog from "./ConnectDialog";
import { LaunchDialog } from "./LaunchDialog";
import { PivotDialog } from "./PivotDialog";
import { ScanDialog } from "./ScanDialog";
import { LoginDialog } from "./LoginDialog";
import { FindAttacksDialog } from "./FindAttacksDialog";
import { HailMaryDialog } from "./HailMaryDialog";
import { BruteDialog } from "./BruteDialog";
import {
  boundIdentity, connection, protoMismatch, serverVersion, sessions, team, teamJoinError, teamJoining, teamReady, wsStatus,
} from "../stores/store";
import { ws } from "../ws/singleton";
import { flash } from "../statusflash";
import { errorMessage } from "../errors";

export type LaunchRequest = { type: string; path: string; host?: string; port?: number; session?: string };

export type ModalState =
  | { kind: "cmd" }
  | { kind: "hail" }
  | { kind: "brute" }
  | { kind: "find" }
  | { kind: "login"; hosts: string[] }
  | { kind: "pivot"; sid: string }
  | { kind: "scanner"; mode: "discovery" | "services"; target?: string }
  | { kind: "launch"; req: LaunchRequest }
  | { kind: "workspace" }
  | { kind: "about" }
  | { kind: "keys" }
  | { kind: "teamDisconnect" }
  | null;

export interface AppModalController {
  modal: () => ModalState;
  open: (m: Exclude<ModalState, null>) => void;
  close: () => void;
  selectedHost: () => string | undefined;
  selectedHosts: () => string[];
  rhostsPrefill: () => string | undefined;
  switchingOperator: () => boolean;
  operatorBusy: () => boolean;
  operatorDraft: () => string;
  setOperatorDraft: (v: string) => void;
  commitOperator: () => void;
  cancelOperator: () => void;
  onPaletteAction: (action: string) => void;
  onSelectHost: (addr: string, reveal?: boolean) => void;
  onInteract: (sid: string) => void;
  onSwitchWorkspace: (name: string) => void;
}

const KEY_ROWS: [string[], string][] = [
  [["Ctrl", "K"], "Open command palette"],
  [["1", "2", "3"], "Switch between Topology, Services, and Hosts"],
  [["[", "]"], "Toggle Modules and Inspector panels"],
  [["F"], "Fit the graph to the view"],
  [["Esc"], "Close menus and dialogs"],
  [["R-click"], "Context actions on hosts, modules, and table rows"],
  [["Drag"], "Move nodes, or pan the canvas by its background"],
  [["Wheel"], "Zoom the graph"],
  [["Tab"], "Complete console commands"],
];

function WorkspaceCreateDialog(props: { onClose: () => void; onCreated: (name: string) => void }) {
  const [name, setName] = createSignal("");
  const [switchAfter, setSwitchAfter] = createSignal(true);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");

  async function submit() {
    const trimmed = name().trim();
    if (!trimmed) return;
    setBusy(true);
    setError("");
    try {
      await ws.command("workspace.add", { name: trimmed });
      props.onClose();
      if (switchAfter()) props.onCreated(trimmed);
      else flash(`created workspace ${trimmed}`);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="New workspace" onClose={props.onClose} width="420px">
      <p class="mdesc">Create an isolated Metasploit database workspace for a separate target scope or engagement.</p>
      <div class="mform">
        <label class="field">
          <b>Workspace name</b>
          <input value={name()} placeholder="corp-internal" maxlength={64} autocomplete="off" spellcheck={false}
            onInput={(e) => setName(e.currentTarget.value)}
            onKeyDown={(e) => { if (e.key === "Enter" && name().trim()) void submit(); }} />
        </label>
        <label class="checkline">
          <input type="checkbox" checked={switchAfter()} onChange={(e) => setSwitchAfter(e.currentTarget.checked)} />
          switch to this workspace after creating
        </label>
      </div>
      <Show when={error()}><p class="merror">{error()}</p></Show>
      <div class="mbtns">
        <button class="abtn" onClick={props.onClose}>Cancel</button>
        <button class="abtn primary" disabled={busy() || !name().trim()} onClick={() => void submit()}>
          {busy() ? "Creating…" : "Create workspace"}
        </button>
      </div>
    </Modal>
  );
}

export function AppModals(props: { ctrl: AppModalController }) {
  const c = () => props.ctrl;
  const connected = () => connection().status === "connected";
  const matchKind = <K extends NonNullable<ModalState>["kind"]>(k: K) => {
    const m = c().modal();
    return m?.kind === k ? (m as Extract<ModalState, { kind: K }>) : undefined;
  };
  const banner = () =>
    protoMismatch()
      ? { w: 360, title: "Incompatible Hayduk server", body: "This UI speaks protocol v1 but the server answered with a different version. Restart both from the same build." }
      : wsStatus() === "closed"
        ? { w: 340, title: "Connection to Hayduk lost", body: "Reconnecting automatically…" }
        : undefined;

  return (
    <>
      <Switch>
        <Match when={matchKind("cmd")}>
          <CommandPalette
            connected={connected()} onClose={c().close} onAction={c().onPaletteAction}
            onSelectHost={(addr) => c().onSelectHost(addr, true)} onInteract={c().onInteract}
            onLaunchModule={(type, path) => c().open({ kind: "launch", req: { type, path, host: c().rhostsPrefill() } })}
          />
        </Match>
        <Match when={matchKind("hail")}>
          <HailMaryDialog host={c().selectedHost()} hosts={c().selectedHosts()} onClose={c().close} />
        </Match>
        <Match when={matchKind("brute")}>
          <BruteDialog host={c().selectedHost()} hosts={c().selectedHosts()} onClose={c().close} />
        </Match>
        <Match when={matchKind("find")}>
          <FindAttacksDialog host={c().selectedHost()} onClose={c().close}
            onLaunch={(path, host, port) => {
              c().onSelectHost(host);
              c().open({ kind: "launch", req: { type: "exploit", path, host, port } });
            }} />
        </Match>
        <Match when={(() => { const m = matchKind("login"); return m?.hosts.length ? m.hosts.join("\0") : undefined; })()} keyed>
          {(key) => <LoginDialog host={key.split("\0")[0]!} hosts={key.split("\0")} onClose={c().close} />}
        </Match>
        <Match when={matchKind("pivot")?.sid} keyed>
          {(sid) => (
            <PivotDialog sid={sid} meterpreter={sessions()[sid]?.type === "meterpreter"}
              onScan={(target) => c().open({ kind: "scanner", mode: "services", target })} onClose={c().close} />
          )}
        </Match>
        <Match when={matchKind("scanner")} keyed>
          {(m) => (
            <ScanDialog mode={m.mode} target={m.target ?? c().rhostsPrefill()}
              onConfigure={(path, host) => c().open({ kind: "launch", req: { type: "auxiliary", path, host } })} onClose={c().close} />
          )}
        </Match>
        <Match when={matchKind("launch")?.req} keyed>
          {(l) => <LaunchDialog type={l.type} path={l.path} prefillHost={l.host} prefillPort={l.port} prefillSession={l.session} onClose={c().close} />}
        </Match>
        <Match when={matchKind("workspace")}>
          <WorkspaceCreateDialog onClose={c().close} onCreated={c().onSwitchWorkspace} />
        </Match>
        <Match when={matchKind("about")}>
          <Modal title="About hayduk" onClose={c().close}>
            <div class="about-row">
              <HaydukMark size={40} tile />
              <p class="mtext">Graphical attack management console for Metasploit. Runs as a single Go binary with a browser UI. For authorized security testing only.</p>
            </div>
            <p class="mnote" style="margin-top:12px">Hayduk {serverVersion() || ""} · jolovicdev · MIT</p>
            <div class="mbtns"><button class="abtn" onClick={c().close}>Close</button></div>
          </Modal>
        </Match>
        <Match when={matchKind("keys")}>
          <Modal title="Keyboard and mouse" onClose={c().close}>
            <div class="klist">
              {KEY_ROWS.map(([keys, desc]) => <div class="krow"><span class="keys">{keys.map(k => <kbd>{k}</kbd>)}</span>{desc}</div>)}
            </div>
            <div class="mbtns"><button class="abtn" onClick={c().close}>Close</button></div>
          </Modal>
        </Match>
        <Match when={matchKind("teamDisconnect")}>
          <Modal title="Disconnect the whole team?" onClose={c().close}>
            <p class="mdesc">This Hayduk shares one msfrpcd link between all operators. Disconnecting drops it for everyone — live sessions, jobs, and consoles go with it. Campaign data and the event log stay.</p>
            <div class="mbtns">
              <button class="abtn" onClick={c().close}>Keep connected</button>
              <button class="abtn red" onClick={() => { c().close(); void ws.command("disconnect").catch(() => {}); }}>Disconnect team</button>
            </div>
          </Modal>
        </Match>
      </Switch>

      <Show when={connection().status === "disconnected" || connection().status === "connecting"}>
        <ConnectDialog conn={connection()} onConnect={(p) => ws.command("connect", p)} />
      </Show>

      <Show when={team() && !boundIdentity() && !teamJoining() && (!teamReady() || c().switchingOperator())}>
        <Modal title="Who is operating?" onClose={c().cancelOperator}>
          <p class="mdesc">This Hayduk runs as a team server. Your name rides along on every command and lands next to your actions in the shared event log.</p>
          <div class="mform">
            <input value={c().operatorDraft()} placeholder="operator name" maxlength={32}
              disabled={c().operatorBusy()}
              onInput={(e) => c().setOperatorDraft(e.currentTarget.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !c().operatorBusy() && c().operatorDraft().trim()) c().commitOperator(); }}
              autocomplete="off" spellcheck={false} />
          </div>
          <Show when={teamJoinError()}><p role="alert" class="merror">{teamJoinError()}</p></Show>
          <div class="mbtns">
            <Show when={teamReady()}>
              <button class="abtn" disabled={c().operatorBusy()} onClick={c().cancelOperator}>Cancel</button>
            </Show>
            <button class="abtn primary" disabled={c().operatorBusy() || !c().operatorDraft().trim()} onClick={c().commitOperator}>
              {c().operatorBusy() ? "Joining…" : teamReady() ? "Switch" : "Join"}
            </button>
          </div>
        </Modal>
      </Show>

      <Show when={banner()}>{(b) => (
        <div class="modalback show">
          <div class="modal" style={`width:${b().w}px; text-align:center`}>
            <div class="mtitle" style="text-align:center">{b().title}</div>
            <p>{b().body}</p>
          </div>
        </div>
      )}</Show>
    </>
  );
}
