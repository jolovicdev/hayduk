import { createMemo } from "solid-js";
import { DataTable } from "../components/DataTable";
import { openContextMenuFor } from "../components/contextmenu";
import { copyWithFeedback } from "../clipboard";
import { jobs } from "../stores/store";
import { createNowSignal } from "../stores/now";
import { ageOf } from "./format";
import { jobRows } from "./jobs";
import { ws } from "../ws/singleton";
import { Btn, runFlash } from "./form";

export const stopJob = (id: string) => runFlash(ws.command("job.stop", { id }), `could not stop job ${id}`);

export function JobsView(props: { onOpenModule?: (module: string) => void; active?: () => boolean }) {
  const now = createNowSignal(10_000, () => props.active?.() ?? true);
  const rows = createMemo(() => jobRows(jobs()));

  return (
    <DataTable
      rows={rows()} rowKey={(r) => r.id} emptyTitle="No jobs" emptyIcon="gear"
      empty="No jobs running. Exploit handlers and long-running modules appear here the moment msf starts them."
      onRowContextMenu={(r, e) => openContextMenuFor(e, [
        { head: `Job ${r.id}`, sub: r.module },
        { icon: "copy", label: "Copy module path", fn: () => copyWithFeedback(r.module) }, { sep: true },
        { icon: "terminal-window", label: "Open module in console", hint: "use", fn: () => props.onOpenModule?.(r.module) }, { sep: true },
        { icon: "x", label: "Stop job", danger: true, fn: () => stopJob(r.id) },
      ])}
      columns={[
        { key: "id", label: "ID", mono: true, width: "56px" },
        { key: "kind", label: "Kind", width: "90px", render: (r) => <span class="dim">{r.kind || "-"}</span> },
        { key: "module", label: "Module", mono: true },
        { key: "startedAt", label: "Running", mono: true, width: "90px", render: (r) => ageOf(r.startedAt, now()) },
        { key: "actions", label: "", width: "70px", render: (r) => <Btn label="Stop" onClick={() => stopJob(r.id)} /> },
      ]}
    />
  );
}
