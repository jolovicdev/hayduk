import { For, Show } from "solid-js";
import { ConsoleView } from "./ConsoleView";
import { InteractView } from "../views/InteractView";
import { SessionsView } from "../views/SessionsView";
import { ListenersView } from "../views/ListenersView";
import { JobsView } from "../views/JobsView";
import { OperationsView } from "../views/OperationsView";
import { CredsView } from "../views/CredsView";
import { LootView } from "../views/LootView";
import { EventsView } from "../views/EventsView";
import { consoleBusy, consoleOutput, consolePrompt, tabs as consoleTabs, write } from "../stores/console";
import { unreadChat } from "../stores/events";
import { flash } from "../statusflash";
import { errorMessage } from "../errors";

const TABS: [string, string, string][] = [
  ["console", "terminal-window", "Console"], ["interact", "terminal", "Interact"],
  ["sessions", "broadcast", "Sessions"], ["listeners", "plug", "Listeners"],
  ["jobs", "gear", "Jobs"], ["ops", "pulse", "Operations"],
  ["creds", "key", "Credentials"], ["loot", "archive", "Loot"], ["events", "chat", "Events"],
];

const sendConsole = (cmd: string) => void write(cmd).catch(e => flash(errorMessage(e) || "console write failed"));

export function NotebookDock(props: {
  tab: () => string; onTab: (id: string) => void;
  liveCount: () => number; jobCount: () => number; runningOps: () => number;
  maximized: () => boolean; onToggleMaximize: () => void;
  onInteract: (sid: string) => void; onScanSubnet: (subnet: string) => void;
}) {
  const badge = (id: string) =>
    id === "sessions" && props.liveCount() > 0 ? { cls: "badge", n: props.liveCount() } :
    id === "jobs" && props.jobCount() > 0 ? { cls: "badge jobs", n: props.jobCount() } :
    id === "ops" && props.runningOps() > 0 ? { cls: "badge jobs", n: props.runningOps(), title: "Running operations" } :
    id === "events" && unreadChat() > 0 ? { cls: "badge chat", n: unreadChat(), title: "Unread team chat" } :
    null;

  return (
    <section class="nb card">
      <div class="nbtabs">
        <For each={TABS}>{([id, icon, label]) => (
          <button class="nbtab" aria-pressed={props.tab() === id} classList={{ on: props.tab() === id }} onClick={() => props.onTab(id)}>
            <i aria-hidden="true" class={`ph ph-${icon}`}></i>{label}
            <Show when={badge(id)}>{(b) => <span class={b().cls} title={b().title}>{b().n}</span>}</Show>
          </button>
        )}</For>
        <span class="spacer"></span>
        <button class="ibtn" style="align-self:center; margin-right:4px" aria-pressed={props.maximized()}
          onClick={props.onToggleMaximize}
          aria-label={props.maximized() ? "Restore bottom dock" : "Maximize bottom dock"}
          title={props.maximized() ? "Restore bottom dock" : "Maximize bottom dock"}>
          <i aria-hidden="true" class="ph ph-arrows-out-simple"></i>
        </button>
      </div>
      <div class="nbbody">
        <div class="nbpane" hidden={props.tab() !== "console"}>
          <ConsoleView output={consoleOutput} prompt={consolePrompt()} busy={consoleBusy()}
            write={sendConsole} tabComplete={(line) => consoleTabs(line).catch(() => [])} />
        </div>
        <div class="nbpane" hidden={props.tab() !== "interact"}><InteractView /></div>
        <div class="nbpane" hidden={props.tab() !== "sessions"}><SessionsView onInteract={props.onInteract} active={() => props.tab() === "sessions"} onScanSubnet={props.onScanSubnet} /></div>
        <div class="nbpane" hidden={props.tab() !== "listeners"}><ListenersView onInteract={props.onInteract} active={() => props.tab() === "listeners"} /></div>
        <div class="nbpane" hidden={props.tab() !== "jobs"}><JobsView active={() => props.tab() === "jobs"} onOpenModule={(m) => { props.onTab("console"); sendConsole(`use ${m}`); }} /></div>
        <div class="nbpane" hidden={props.tab() !== "ops"}><OperationsView active={() => props.tab() === "ops"} /></div>
        <div class="nbpane" hidden={props.tab() !== "creds"}><CredsView /></div>
        <div class="nbpane" hidden={props.tab() !== "loot"}><LootView /></div>
        <div class="nbpane" hidden={props.tab() !== "events"}><EventsView /></div>
      </div>
    </section>
  );
}
