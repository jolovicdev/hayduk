import { For, Show, createMemo, createSignal } from "solid-js";
import { DataTable } from "../components/DataTable";
import { Modal } from "../components/modal";
import { openContextMenuFor } from "../components/contextmenu";
import { connection, credsByHostMemo, hosts as storeHosts, servicesByHostMemo, sessionsByHostMemo } from "../stores/store";
import { ws } from "../ws/singleton";
import { MAX_WS_COMMAND_BYTES, encodeCommandFrame } from "../ws/client";
import type { HostState } from "../protocol/types";
import { formatRhosts } from "../components/graph/selection";
import { serviceOpen } from "./serviceState";
import { formatOs } from "./os";
import { errorMessage } from "../errors";
import { Btn, DialogFooter, Field, createSubmit, runFlash } from "./form";

type HostModal = { kind: "add" } | { kind: "import" } | { kind: "host-note"; host: HostState } | null;

export function HostsView(props: {
  onInspect: (addr: string) => void; selected: () => ReadonlySet<string>;
  onToggleSelect: (addr: string, additive: boolean) => void; onSelectMany: (addrs: string[]) => void;
  onScan: (target: string) => void; onLogin: (hosts: string[]) => void;
  onBrute: (hosts: string[]) => void; onHailMary: (hosts: string[]) => void; onDeleteMany: (hosts: string[]) => void;
}) {
  const connected = () => connection().status === "connected";
  const rows = createMemo(() => storeHosts()
    .filter((h): h is HostState => !!h)
    .sort((a, b) => a.address.localeCompare(b.address, undefined, { numeric: true })));
  const serviceCounts = createMemo(() => {
    const counts = new Map<string, number>();
    for (const [addr, list] of servicesByHostMemo()) {
      const n = list.filter(serviceOpen).length;
      if (n > 0) counts.set(addr, n);
    }
    return counts;
  });
  const selectedList = createMemo(() => rows().filter(r => props.selected().has(r.address)).map(r => r.address));
  const allSelected = () => rows().length > 0 && selectedList().length === rows().length;

  const [modal, setModal] = createSignal<HostModal>(null);
  const [address, setAddress] = createSignal("");
  const [name, setName] = createSignal("");
  const [osName, setOsName] = createSignal("");
  const [note, setNote] = createSignal("");
  const [importData, setImportData] = createSignal("");
  const form = createSubmit();
  const noteHost = () => { const m = modal(); return m?.kind === "host-note" ? m.host : undefined; };

  function openModal(next: HostModal) {
    form.clear();
    if (next?.kind === "add") { setAddress(""); setName(""); setOsName(""); }
    else if (next?.kind === "import") setImportData("");
    else if (next?.kind === "host-note") setNote(next.host.comments ?? "");
    setModal(next);
  }
  const closeModal = () => openModal(null);
  const submitCmd = (method: string, params: unknown) =>
    void form.run(async () => { await ws.command(method, params); closeModal(); });

  const bulkActions: [string, string, string, (addrs: string[]) => void, boolean?][] = [
    ["wifi-high", "Scan", "Scan services…", a => props.onScan(formatRhosts(a))],
    ["key", "Lateral", "Login / Pass the Hash…", a => props.onLogin(a)],
    ["password", "Brute", "Brute force logins…", a => props.onBrute(a)],
    ["fire", "Hail Mary", "Hail Mary…", a => props.onHailMary(a)],
    ["x", "Delete", "Delete", a => props.onDeleteMany(a), true],
  ];

  return (
    <div class="svcwrap">
      <div class="pane-bar">
        <Show when={rows().length > 0}>
          <Btn cls="tbtn" icon="check" label={allSelected() ? "Clear selection" : "Select all"}
            onClick={() => props.onSelectMany(allSelected() ? [] : rows().map(r => r.address))} />
        </Show>
        <Show when={selectedList().length > 1}>
          <span class="opchip">{selectedList().length} selected</span>
          <For each={bulkActions}>{([icon, label, , fn]) => (
            <Btn cls="tbtn" icon={icon} label={label} disabled={!connected()} onClick={() => fn(selectedList())} />
          )}</For>
        </Show>
        <span class="spacer" style="flex:1"></span>
        <Btn cls="tbtn" icon="download-simple" label="Import scan" disabled={!connected()} onClick={() => openModal({ kind: "import" })} />
        <Btn cls="tbtn primary" icon="plus" label="Add host" disabled={!connected()} onClick={() => openModal({ kind: "add" })} />
      </div>
      <DataTable
        rows={rows()} rowKey={(r) => r.address} selectedRow={(r) => props.selected().has(r.address)}
        emptyTitle="No hosts" emptyIcon="graph" empty="Discover hosts, import a scan, or add a host by hand."
        onRowClick={(r) => props.onInspect(r.address)}
        onRowContextMenu={(r, e) => {
          const addrs = selectedList();
          if (addrs.length > 1 && props.selected().has(r.address)) {
            return openContextMenuFor(e, [
              { head: `${addrs.length} hosts selected`, sub: formatRhosts(addrs) },
              ...(connected() ? bulkActions.flatMap(([icon, , menuLabel, fn, danger]) => [
                ...(danger ? [{ sep: true }] : []),
                { icon, label: danger ? `Delete ${addrs.length} hosts` : menuLabel, danger, fn: () => fn(addrs) },
              ]) : []),
            ]);
          }
          openContextMenuFor(e, [
            { head: r.name || r.address, sub: r.address },
            { icon: "info", label: "Inspect host", fn: () => props.onInspect(r.address) },
            ...(connected() ? [
              { icon: "file-code", label: "Edit note…", fn: () => openModal({ kind: "host-note", host: r }) },
              { sep: true },
              { icon: "x", label: "Delete host", danger: true, fn: () => runFlash(ws.command("db.host_delete", { address: r.address }), "host delete failed") },
            ] : []),
          ]);
        }}
        columns={[
          { key: "pick", label: "", width: "36px", render: (r) => (
            <input type="checkbox" checked={props.selected().has(r.address)} aria-label={`Select host ${r.address}`}
              onClick={(e) => e.stopPropagation()} onChange={() => props.onToggleSelect(r.address, true)} />
          ) },
          { key: "address", label: "Host", mono: true, render: (r) => <b>{r.address}</b> },
          { key: "name", label: "Name" },
          { key: "osName", label: "OS", render: (r) => <span class="dim">{formatOs(r)}</span> },
          { key: "services", label: "Services", mono: true, render: (r) => String(serviceCounts().get(r.address) ?? 0) },
          { key: "access", label: "Access", render: (r) => {
            const s = sessionsByHostMemo().get(r.address)?.length ?? 0;
            const c = credsByHostMemo().get(r.address)?.length ?? 0;
            return s > 0 ? <span class="st">{s} session{s === 1 ? "" : "s"}</span>
              : c > 0 ? <span class="amb">login found</span> : <span class="dim">none</span>;
          } },
        ]}
      />
      <Show when={modal()}>{(m) => (
        <Modal
          title={m().kind === "add" ? "Add host" : m().kind === "import" ? "Import scan results" : `Note for ${noteHost()?.address ?? ""}`}
          onClose={closeModal} width={m().kind === "import" ? "560px" : m().kind === "host-note" ? "460px" : "440px"}
        >
          <Show when={m().kind === "add"}>
            <div class="mform">
              <Field label="Address"><input value={address()} onInput={(e) => setAddress(e.currentTarget.value)} placeholder="10.0.0.5" autocomplete="off" /></Field>
              <Field label="Name"><input value={name()} onInput={(e) => setName(e.currentTarget.value)} autocomplete="off" /></Field>
              <Field label="Operating system"><input value={osName()} onInput={(e) => setOsName(e.currentTarget.value)} placeholder="Linux" autocomplete="off" /></Field>
            </div>
            <DialogFooter error={form.error()} busy={form.busy()} label="Add host" busyLabel="Adding…" submitClass="abtn"
              disabled={!connected() || !address().trim()}
              onSubmit={() => submitCmd("db.host_add", { address: address().trim(), name: name().trim(), osName: osName().trim() })} />
          </Show>
          <Show when={m().kind === "import"}>
            <p>Paste Nmap XML or a Nessus export. Metasploit imports hosts and services into the active workspace.</p>
            <textarea value={importData()} rows={10} onInput={(e) => setImportData(e.currentTarget.value)} placeholder="<nmaprun>…</nmaprun>" spellcheck={false} />
            <input type="file" accept=".xml,.nessus,.nmap" style="margin-top:10px" onChange={(e) => {
              const file = e.currentTarget.files?.[0];
              e.currentTarget.value = "";
              if (!file) return;
              if (file.size > MAX_WS_COMMAND_BYTES) return form.setError("Scan import file exceeds the 8 MiB WebSocket message limit.");
              form.clear();
              file.text().then(text => {
                if (encodeCommandFrame(Number.MAX_SAFE_INTEGER, "db.import", { data: text }).bytes > MAX_WS_COMMAND_BYTES) {
                  return form.setError("Scan import exceeds the 8 MiB WebSocket message limit after encoding.");
                }
                setImportData(text);
              }).catch(err => form.setError(errorMessage(err) || "Could not read file."));
            }} />
            <DialogFooter error={form.error()} busy={form.busy()} label="Import" busyLabel="Importing…" submitClass="abtn"
              disabled={!connected() || !importData().trim()} onSubmit={() => {
                const data = importData();
                if (encodeCommandFrame(Number.MAX_SAFE_INTEGER, "db.import", { data }).bytes > MAX_WS_COMMAND_BYTES) {
                  return form.setError("Scan import exceeds the 8 MiB WebSocket message limit after encoding.");
                }
                submitCmd("db.import", { data });
              }} />
          </Show>
          <Show when={noteHost()}>{(h) => <>
            <textarea value={note()} rows={5} onInput={(e) => setNote(e.currentTarget.value)} placeholder="What should the next operator know about this host?" />
            <DialogFooter error={form.error()} busy={form.busy()} label="Save note" busyLabel="Saving…" submitClass="abtn"
              disabled={!connected()} onSubmit={() => submitCmd("db.host_note", { address: h().address, comments: note() })} />
          </>}</Show>
        </Modal>
      )}</Show>
    </div>
  );
}
