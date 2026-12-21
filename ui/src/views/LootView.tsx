import { Show, createSignal } from "solid-js";
import { DataTable } from "../components/DataTable";
import { Modal } from "../components/modal";
import { openContextMenuFor } from "../components/contextmenu";
import { loot } from "../stores/store";
import { ws } from "../ws/singleton";
import { copyWithFeedback } from "../clipboard";
import { downloadBytes } from "../bytes";
import type { LootState } from "../protocol/types";
import { Btn, runFlash } from "./form";

export function LootView() {
  const rows = () => loot().filter((l): l is LootState => !!l);
  const [viewing, setViewing] = createSignal<{ row: LootState; data: string } | null>(null);
  const view = (row: LootState) => runFlash(
    ws.command<{ data: string }>("loot.download", { host: row.host, type: row.type, name: row.name })
      .then(res => setViewing({ row, data: res.data })),
    "loot lookup failed",
  );

  return (
    <>
      <DataTable
        rows={rows()} rowKey={(r) => `${r.host}:${r.type}:${r.name}`} emptyTitle="No loot" emptyIcon="archive" empty="Captured files and tokens appear here."
        onRowContextMenu={(r, e) => openContextMenuFor(e, [
          { head: r.name, sub: `${r.type} on ${r.host}` },
          { icon: "download-simple", label: "View stored data", fn: () => view(r) },
          { icon: "copy", label: "Copy name", fn: () => copyWithFeedback(r.name) },
        ])}
        columns={[
          { key: "host", label: "Host", mono: true }, { key: "type", label: "Type", mono: true }, { key: "name", label: "Name" },
          { key: "info", label: "Info", render: (r) => <span class="dim">{r.info}</span> },
          { key: "actions", label: "", width: "90px", render: (r) => <Btn label="View data" onClick={() => view(r)} /> },
        ]}
      />
      <Show when={viewing()}>{(v) => (
        <Modal title={v().row.name} onClose={() => setViewing(null)} width="560px">
          <p>{v().row.type} on {v().row.host}. Stored value from the msf database:</p>
          <pre class="toolout" style="margin-top:12px">{v().data || "(empty)"}</pre>
          <div class="mbtns">
            <Btn label="Copy" onClick={() => copyWithFeedback(v().data)} />
            <Btn label="Download" onClick={() => downloadBytes(v().row.name || "loot.txt", new TextEncoder().encode(v().data), "text/plain")} />
          </div>
        </Modal>
      )}</Show>
    </>
  );
}
