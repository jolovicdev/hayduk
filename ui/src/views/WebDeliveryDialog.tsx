import { For, Show, createMemo, createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { FilterSelect } from "../components/FilterSelect";
import { modules } from "../stores/store";
import { ws } from "../ws/singleton";
import { copyWithFeedback } from "../clipboard";
import { WEB_DELIVERY_PLATFORMS, defaultPlatform, webDeliveryReady } from "./webDelivery";
import { parsePort } from "./connectForm";
import type { WebDeliveryPayload } from "../protocol/types";
import { Btn, DialogFooter, Field, LhostPortFields, PortInput, createSubmit } from "./form";

export function WebDeliveryDialog(props: { onClose: () => void }) {
  const payloads = createMemo(() => modules()?.payloads ?? []);
  const [platform, setPlatform] = createSignal("python");
  const [payload, setPayload] = createSignal(defaultPlatform("python").payload);
  const [lhost, setLhost] = createSignal("");
  const [lport, setLport] = createSignal("4444");
  const [srvPort, setSrvPort] = createSignal("8080");
  const [srvHost, setSrvHost] = createSignal("");
  const [result, setResult] = createSignal<WebDeliveryPayload | null>(null);
  const form = createSubmit();
  const lportNum = () => parsePort(lport()), srvPortNum = () => parsePort(srvPort());

  function launch() {
    const lp = lportNum(), sp = srvPortNum();
    if (lp === undefined || sp === undefined) return form.setError("Ports must be between 1 and 65535.");
    setResult(null);
    void form.run(async () => setResult(await ws.command<WebDeliveryPayload>("web.delivery", {
      payload: payload(), target: platform(), lhost: lhost().trim(), lport: lp, srvPort: sp,
      ...(srvHost().trim() ? { srvHost: srvHost().trim() } : {}),
    })));
  }

  return (
    <Modal title="Web delivery" onClose={props.onClose} width="560px">
      <p class="mdesc">Starts exploit/multi/script/web_delivery: a web server that hands the payload to a one-liner you run on the target. Nothing is written to the target's disk by the launcher itself.</p>
      <div class="mform">
        <Field label="Target platform">
          <select value={platform()} onChange={(e) => { setPlatform(e.currentTarget.value); setPayload(defaultPlatform(e.currentTarget.value).payload); }}>
            <For each={WEB_DELIVERY_PLATFORMS}>{(p) => <option value={p.value}>{p.label}</option>}</For>
          </select>
        </Field>
        <Field asDiv label="Payload"><FilterSelect label="payloads" options={payloads().map(p => ({ value: p }))} value={payload()} onChange={setPayload} /></Field>
        <LhostPortFields lhostDesc="callback address" lhost={lhost()} onLhost={setLhost} lport={lport()} onLport={setLport} lportInvalid={lportNum() === undefined} />
        <div class="frow">
          <Field label="Web host" desc="optional; default LHOST">
            <input value={srvHost()} onInput={(e) => setSrvHost(e.currentTarget.value)} placeholder="same as LHOST" autocomplete="off" spellcheck={false} />
          </Field>
          <Field label="Web port"><PortInput value={srvPort()} invalid={srvPortNum() === undefined} onInput={setSrvPort} /></Field>
        </div>
      </div>
      <Show when={result()}>{(r) => (
        <div class="msec">
          <p class="mtext">Serving <b>{r().url}</b>{r().jobId >= 0 ? ` as job ${r().jobId}` : ""}. Run this on the target:</p>
          <pre class="toolout" style="max-height:160px">{r().command}</pre>
          <div class="mbtns" style="margin-top:8px">
            <Btn icon="copy" label="Copy one-liner" onClick={() => copyWithFeedback(r().command)} />
            <Btn label="Copy URL" onClick={() => copyWithFeedback(r().url)} />
          </div>
        </div>
      )}</Show>
      <DialogFooter error={form.error()} busy={form.busy()} label={result() ? "Start another" : "Start web delivery"} busyLabel="Starting…"
        disabled={!webDeliveryReady({ payload: payload(), lhost: lhost(), lport: lport(), srvPort: srvPort() })} onSubmit={launch} />
    </Modal>
  );
}
