import { Show, createEffect, createMemo, createSignal } from "solid-js";
import { DataTable } from "../components/DataTable";
import { FilterSelect } from "../components/FilterSelect";
import { Modal } from "../components/modal";
import { openContextMenuFor } from "../components/contextmenu";
import { connection, jobs, listeners, modules, sessions } from "../stores/store";
import { createNowSignal } from "../stores/now";
import { ws } from "../ws/singleton";
import { flash } from "../statusflash";
import { copyWithFeedback } from "../clipboard";
import { ageOf, formatHostPort } from "./format";
import { parsePort } from "./connectForm";
import { jobRows, type JobRow } from "./jobs";
import { PayloadDialog } from "./PayloadDialog";
import { WebDeliveryDialog } from "./WebDeliveryDialog";
import type { ListenerState, SessionState } from "../protocol/types";
import { listenerRows } from "./listeners";
import { Btn, DialogFooter, Field, LhostPortFields, createSubmit, runFlash } from "./form";

const endpointOf = (l: ListenerState | undefined) =>
  !l ? "" : l.lhost && l.lport ? formatHostPort(l.lhost, l.lport) : l.lhost || (l.lport ? `:${l.lport}` : "");

export function ListenersView(props: { onInteract: (sid: string) => void; active?: () => boolean }) {
  const connected = () => connection().status === "connected";
  const now = createNowSignal(10_000, () => props.active?.() ?? true);
  const [modal, setModal] = createSignal<"start" | "generate" | "web" | null>(null);
  const [payload, setPayload] = createSignal("");
  const [lhost, setLhost] = createSignal("");
  const [lport, setLport] = createSignal("4444");
  const form = createSubmit();

  const payloads = createMemo(() => (modules()?.payloads ?? [])
    .filter(p => p.includes("meterpreter") || p.includes("shell")));
  createEffect(() => {
    if (!payload() && payloads().length > 0) {
      setPayload(payloads().find(p => p.includes("linux/x64/meterpreter/reverse_tcp")) ?? payloads()[0]!);
    }
  });

  const rows = createMemo(() => listenerRows(jobRows(jobs()), listeners()));
  const handlerSessions = createMemo(() => Object.values(sessions()).filter((s): s is SessionState =>
    !!s && ((s.viaExploit ?? "").includes("multi/handler") || (s.viaExploit ?? "").includes("multi/script/web_delivery"))));
  const launchFor = (jobId: string) => listeners().find(l => l?.jobId === jobId);
  const sessionsFor = (job: JobRow) => handlerSessions().filter(s => {
    const launch = launchFor(job.id);
    return !launch || !s.viaPayload || s.viaPayload === launch.payload;
  });

  const portNum = () => parsePort(lport());
  const stop = (jobId: string) => runFlash(ws.command("job.stop", { id: jobId }), `could not stop listener ${jobId}`);

  function start() {
    const port = portNum();
    if (port === undefined) return form.setError("LPORT must be between 1 and 65535.");
    void form.run(async () => {
      await ws.command("module.execute", {
        type: "exploit", name: "multi/handler", options: { ExitOnSession: false },
        payload: payload(), payloadOptions: { LHOST: lhost().trim(), LPORT: port },
      });
      setModal(null); flash(`listener starting for ${payload()}`);
    });
  }

  return (
    <>
      <div class="pane-bar end">
        <Btn cls="tbtn" icon="globe" label="Web delivery" disabled={!connected()} onClick={() => setModal("web")} />
        <Btn cls="tbtn" icon="download-simple" label="Generate payload" disabled={!connected()} onClick={() => setModal("generate")} />
        <Btn cls="tbtn primary" icon="plus" label="Start listener" disabled={!connected()} onClick={() => { form.clear(); setModal("start"); }} />
      </div>
      <DataTable
        rows={rows()} rowKey={(r) => r.id} emptyTitle="No listeners running" emptyIcon="plug"
        empty="Start a multi/handler listener, generate a matching payload, and sessions that call back land here and in Sessions."
        onRowContextMenu={(r, e) => {
          const launch = launchFor(r.id), ep = endpointOf(launch);
          openContextMenuFor(e, [
            { head: `Job ${r.id}`, sub: launch ? (ep ? `${launch.payload} on ${ep}` : launch.payload) : r.module },
            { icon: "copy", label: "Copy payload", fn: () => copyWithFeedback(launch?.payload ?? r.module) },
            ...(ep ? [{ icon: "copy", label: "Copy callback address", fn: () => copyWithFeedback(ep) }] : []),
            ...(connected() ? [{ sep: true }, { icon: "x", label: "Stop listener", danger: true, fn: () => stop(r.id) }] : []),
          ]);
        }}
        columns={[
          { key: "id", label: "Job", mono: true, width: "56px" },
          { key: "payload", label: "Payload", mono: true, render: (r) => launchFor(r.id)?.payload ?? <span class="dim">unknown</span> },
          { key: "endpoint", label: "Callback", mono: true, render: (r) => endpointOf(launchFor(r.id)) || <span class="dim">-</span> },
          { key: "sessions", label: "Sessions", width: "88px", render: (r) => {
            const n = sessionsFor(r).length;
            return n > 0 ? <span class="st">{n} caught</span> : <span class="dim">none</span>;
          } },
          { key: "startedAt", label: "Running", mono: true, width: "90px", render: (r) => ageOf(r.startedAt, now()) },
          { key: "actions", label: "", width: "70px", render: (r) => <Btn label="Stop" disabled={!connected()} onClick={() => stop(r.id)} /> },
        ]}
      />
      <Show when={handlerSessions().length > 0}>
        <div class="pane-section"><b>Sessions caught by listeners</b></div>
        <DataTable
          rows={handlerSessions()} rowKey={(s) => s.id} emptyTitle="No sessions" emptyIcon="broadcast"
          onRowClick={(s) => props.onInteract(s.id)}
          columns={[
            { key: "id", label: "Session", mono: true, width: "70px" },
            { key: "type", label: "Type", render: (s) => <b>{s.type}</b> },
            { key: "viaPayload", label: "Payload", mono: true, render: (s) => <span class="dim">{s.viaPayload || "-"}</span> },
            { key: "targetHost", label: "Host", mono: true, render: (s) => s.targetHost || s.sessionHost || "-" },
            { key: "openedAt", label: "Opened", mono: true, width: "90px", render: (s) => ageOf(s.openedAt, now()) },
            { key: "actions", label: "", width: "90px", render: (s) =>
              <Btn label="Interact" onClick={(e) => { e.stopPropagation(); props.onInteract(s.id); }} /> },
          ]}
        />
      </Show>
      <Show when={modal() === "start"}>
        <Modal title="Start listener" onClose={() => { form.clear(); setModal(null); }} width="480px">
          <p class="mdesc">Runs exploit/multi/handler in the background with this payload and callback address. Generate the matching payload first, then run it on the target.</p>
          <div class="mform">
            <Field asDiv label="Payload"><FilterSelect label="payloads" options={payloads().map(p => ({ value: p }))} value={payload()} onChange={setPayload} /></Field>
            <LhostPortFields lhost={lhost()} onLhost={setLhost} lport={lport()} onLport={setLport} lportInvalid={portNum() === undefined} />
          </div>
          <DialogFooter error={portNum() === undefined ? "LPORT must be between 1 and 65535." : form.error()}
            busy={form.busy()} label="Start listener" busyLabel="Starting…" submitClass="abtn"
            disabled={!connected() || !payload() || !lhost().trim() || portNum() === undefined} onSubmit={start} />
        </Modal>
      </Show>
      <Show when={modal() === "generate"}><PayloadDialog onClose={() => setModal(null)} onWebDelivery={() => setModal("web")} /></Show>
      <Show when={modal() === "web"}><WebDeliveryDialog onClose={() => setModal(null)} /></Show>
    </>
  );
}
