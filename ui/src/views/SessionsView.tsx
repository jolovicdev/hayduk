import { Show, createMemo, createSignal } from "solid-js";
import { DataTable } from "../components/DataTable";
import { openContextMenu, openContextMenuFor, type MenuItem } from "../components/contextmenu";
import { sessions } from "../stores/store";
import { createNowSignal } from "../stores/now";
import { ws } from "../ws/singleton";
import { copyWithFeedback } from "../clipboard";
import { PivotDialog } from "./PivotDialog";
import { UpgradeDialog } from "./UpgradeDialog";
import { ageOf } from "./format";
import { runFlash } from "./form";
import type { SessionState } from "../protocol/types";

export function SessionsView(props: { onInteract: (sid: string) => void; onScanSubnet?: (subnet: string) => void; active?: () => boolean }) {
  const [dialog, setDialog] = createSignal<{ kind: "upgrade" | "pivot"; sid: string } | null>(null);
  const now = createNowSignal(30_000, () => props.active?.() ?? true);
  const rows = createMemo(() => Object.values(sessions())
    .filter((s): s is SessionState => !!s).sort((a, b) => Number(a.id) - Number(b.id)));

  const menuItems = (row: SessionState): MenuItem[] => [
    { head: `Session ${row.id}`, sub: row.username || row.info || row.targetHost },
    { icon: "terminal-window", label: "Interact", fn: () => props.onInteract(row.id) },
    ...(row.type === "shell" ? [{ icon: "arrows-clockwise", label: "Upgrade to meterpreter…", fn: () => setDialog({ kind: "upgrade", sid: row.id }) }] : []),
    { icon: "signpost", label: "Pivot network…", fn: () => setDialog({ kind: "pivot", sid: row.id }) },
    { icon: "x", label: "Kill session", danger: true, fn: () => runFlash(ws.command("session.stop", { sid: row.id }), `could not stop session ${row.id}`) },
    { sep: true },
    { icon: "copy", label: "Copy user", fn: () => copyWithFeedback(row.username ?? "") },
  ];

  return (
    <>
      <DataTable
        rows={rows()} rowKey={(r) => r.id} emptyTitle="No sessions" emptyIcon="broadcast"
        empty="Sessions appear here when an exploit or handler opens a connection."
        onRowClick={(r) => props.onInteract(r.id)} onRowContextMenu={(r, e) => openContextMenuFor(e, menuItems(r))}
        columns={[
          { key: "id", label: "ID", mono: true, width: "48px" },
          { key: "type", label: "Type", render: (r) => r.info ? <><b>{r.type}</b> <span class="row-info" title={r.info}>{r.info}</span></> : <b>{r.type}</b> },
          { key: "username", label: "User" }, { key: "targetHost", label: "Host", mono: true },
          { key: "viaExploit", label: "Via", mono: true, render: (r) => <span class="dim">{r.viaExploit}</span> },
          { key: "openedBy", label: "Operator", render: (r) => r.openedBy ? <span class="opchip" title={`opened by ${r.openedBy}`}>{r.openedBy}</span> : <span class="dim">—</span> },
          { key: "openedAt", label: "Opened", mono: true, render: (r) => ageOf(r.openedAt, now()) },
          { key: "actions", label: "", width: "44px", render: (r) => (
            <button class="rowmenu" aria-label={`Actions for session ${r.id}`} title="Session actions" onClick={(e) => {
              e.stopImmediatePropagation();
              const rect = e.currentTarget.getBoundingClientRect();
              openContextMenu(rect.left, rect.bottom + 4, menuItems(r));
            }}><i aria-hidden="true" class="ph ph-dots-three"></i></button>
          ) },
        ]}
      />
      <Show when={dialog()}>{(d) => (
        <Show when={d().kind === "upgrade"} fallback={
          <PivotDialog sid={d().sid} meterpreter={sessions()[d().sid]?.type === "meterpreter"}
            onScan={(subnet) => { setDialog(null); props.onScanSubnet?.(subnet); }} onClose={() => setDialog(null)} />
        }><UpgradeDialog sid={d().sid} onClose={() => setDialog(null)} /></Show>
      )}</Show>
    </>
  );
}
