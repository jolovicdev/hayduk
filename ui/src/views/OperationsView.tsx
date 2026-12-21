import { createMemo } from "solid-js";
import { DataTable } from "../components/DataTable";
import { openContextMenuFor } from "../components/contextmenu";
import { operations } from "../stores/store";
import { createNowSignal } from "../stores/now";
import { ageOf } from "./format";
import { ws } from "../ws/singleton";
import { copyWithFeedback } from "../clipboard";
import { operationProgress, operationsRows } from "./operations";
import { Btn, runFlash } from "./form";

export const cancelOperation = (id: string) => runFlash(ws.command("operations.cancel", { id }), `could not cancel ${id}`);
const statusClass = (s: string) => s === "running" ? "st" : s === "done" ? "amb" : "dim";

export function OperationsView(props: { active?: () => boolean }) {
  const now = createNowSignal(10_000, () => props.active?.() ?? true);
  const rows = createMemo(() => operationsRows(operations()));

  return (
    <DataTable
      rows={rows()} rowKey={(r) => r.id} emptyTitle="No operations" emptyIcon="pulse"
      empty="Volume scans, brute-force runs and Hail Marys started from this campaign appear here, with progress that survives a page reload."
      onRowContextMenu={(r, e) => openContextMenuFor(e, [
        { head: `${r.kind} ${r.id}`, sub: r.target },
        ...(r.status === "running" ? [{ icon: "x", label: "Cancel operation", danger: true, fn: () => cancelOperation(r.id) }] : []),
        { icon: "copy", label: "Copy summary", fn: () => copyWithFeedback(r.summary ?? r.status) },
      ])}
      columns={[
        { key: "kind", label: "Kind", width: "96px", render: (r) => <b>{r.kind}</b> },
        { key: "target", label: "Target", render: (r) => <span class="dim">{r.target || "-"}</span> },
        { key: "status", label: "Status", width: "96px", render: (r) => <span class={statusClass(r.status)}>{r.status}</span> },
        { key: "progress", label: "Progress", mono: true, width: "136px", render: (r) => {
          const pct = r.total && r.total > 0 ? Math.min(100, Math.round((r.done / r.total) * 100)) : 0;
          return (
            <span class="op-prog">
              <span>{operationProgress(r)}</span>
              {r.total && r.total > 0 ? <span class="op-bar"><span class="op-fill" classList={{ running: r.status === "running" }} style={`width:${pct}%`}></span></span> : null}
            </span>
          );
        } },
        { key: "operator", label: "Operator", width: "110px", render: (r) => r.operator || "-" },
        { key: "summary", label: "Result", render: (r) => <span class="dim">{r.summary || ""}</span> },
        { key: "startedAt", label: "Started", mono: true, width: "80px", render: (r) => ageOf(r.startedAt, now()) },
        { key: "actions", label: "", width: "76px", render: (r) => r.status === "running" ? <Btn label="Cancel" onClick={() => cancelOperation(r.id)} /> : null },
      ]}
    />
  );
}
