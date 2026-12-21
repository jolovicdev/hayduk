import { Show, createEffect, createMemo, createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { modules } from "../stores/store";
import { ws } from "../ws/singleton";
import { FilterSelect } from "../components/FilterSelect";
import { copyWithFeedback } from "../clipboard";
import { base64ToBytes, downloadBytes } from "../bytes";
import { parsePort } from "./connectForm";
import type { PayloadGeneratePayload } from "../protocol/types";
import { Btn, DialogFooter, Field, LhostPortFields, createSubmit } from "./form";

const FORMATS = ["exe", "elf", "macho", "msi", "apk", "war", "jar", "raw",
  "base64", "hex", "c", "csharp", "java", "python", "powershell", "ps1", "ruby", "sh"];

export function PayloadDialog(props: { onClose: () => void; onWebDelivery?: () => void }) {
  const payloads = createMemo(() => modules()?.payloads ?? []);
  const [payload, setPayload] = createSignal("");
  createEffect(() => {
    if (!payload() && payloads().length > 0) setPayload(payloads().find(p => p.includes("linux/x64/meterpreter/reverse_tcp")) ?? payloads()[0]!);
  });
  const [lhost, setLhost] = createSignal("");
  const [lport, setLport] = createSignal("4444");
  const [format, setFormat] = createSignal("elf");
  const [result, setResult] = createSignal<PayloadGeneratePayload | null>(null);
  const form = createSubmit();
  const lportNum = () => parsePort(lport());

  function generate() {
    const port = lportNum();
    if (port === undefined) return form.setError("LPORT must be between 1 and 65535.");
    setResult(null);
    void form.run(async () => setResult(await ws.command<PayloadGeneratePayload>("payload.generate", {
      payload: payload(), format: format(), options: { LHOST: lhost().trim(), LPORT: port },
    })));
  }

  return (
    <Modal title="Generate payload" onClose={props.onClose} width="520px">
      <p class="mdesc">Generates with the framework payload engine and returns the artifact straight to your browser, even when msfrpcd runs on another machine. Start a matching listener before it runs.</p>
      <div class="mform">
        <Field asDiv label="Payload"><FilterSelect label="payloads" options={payloads().map(p => ({ value: p }))} value={payload()} onChange={setPayload} /></Field>
        <LhostPortFields lhost={lhost()} onLhost={setLhost} lport={lport()} onLport={setLport} lportInvalid={lportNum() === undefined} />
        <Field label="Format">
          <select value={format()} onChange={(e) => setFormat(e.currentTarget.value)}>{FORMATS.map(f => <option value={f}>{f}</option>)}</select>
        </Field>
      </div>
      <Show when={result()}>{(r) => (
        <div class="msec">
          <Show when={r().text}><pre class="toolout" style="max-height:160px">{r().text}</pre></Show>
          <div class="mbtns" style="margin-top:8px">
            <Show when={r().dataBase64}>
              <Btn cls="abtn primary" icon="download-simple" label={`Download ${r().filename} (${r().size} bytes)`}
                onClick={() => downloadBytes(r().filename, base64ToBytes(r().dataBase64!))} />
            </Show>
            <Show when={r().text}><Btn icon="copy" label="Copy text" onClick={() => copyWithFeedback(r().text!)} /></Show>
          </div>
        </div>
      )}</Show>
      <DialogFooter error={form.error()} busy={form.busy()} label="Generate" busyLabel="Generating…" submitClass="abtn"
        disabled={!payload() || !lhost().trim() || lportNum() === undefined} onSubmit={generate}
        extra={<Show when={props.onWebDelivery}><Btn icon="globe" label="Web delivery…" onClick={props.onWebDelivery} /></Show>} />
    </Modal>
  );
}
