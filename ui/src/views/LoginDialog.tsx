import { For, Show, createMemo, createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { FilterSelect } from "../components/FilterSelect";
import { ws } from "../ws/singleton";
import { creds as storeCreds, credsByHostMemo, services } from "../stores/store";
import type { ServiceState } from "../protocol/types";
import { collectTargetCreds, loginOptions, looksLikeNtlmHash, selectLoginPayload } from "./login";
import { parsePort } from "./connectForm";
import { formatRhosts } from "../components/graph/selection";
import { DialogFooter, Field, LhostPortFields, createSubmit } from "./form";

export function LoginDialog(props: {
  host: string; hosts?: string[]; initialCred?: { user?: string; pass?: string }; onClose: () => void;
}) {
  const targets = () => (props.hosts?.length ? props.hosts : [props.host]);
  const rhosts = () => formatRhosts(targets());
  const modules = createMemo(() => {
    const set = new Set(targets());
    return loginOptions(services().filter((s): s is ServiceState => !!s && set.has(s.host)));
  });
  const creds = createMemo(() => collectTargetCreds(targets(), credsByHostMemo(), storeCreds()));

  const [mod, setMod] = createSignal("");
  const chosenMod = () => modules().find(m => m.module === mod()) ?? modules()[0];
  const isSession = () => chosenMod()?.kind === "session";
  const seed = props.initialCred ?? creds()[0];
  const [credIdx, setCredIdx] = createSignal(props.initialCred ? -1 : creds().length > 0 ? 0 : -1);
  const [user, setUser] = createSignal(seed?.user ?? "");
  const [pass, setPass] = createSignal(seed?.pass ?? "");
  const [domain, setDomain] = createSignal("");
  const [payload, setPayload] = createSignal("");
  const [lhost, setLhost] = createSignal("");
  const [lport, setLport] = createSignal("4444");
  const form = createSubmit();
  const chosenPayload = () => selectLoginPayload(payload(), chosenMod()?.payloads);
  const lportNum = () => parsePort(lport());
  const sessionReady = () => !isSession() || (lhost().trim() !== "" && lportNum() !== undefined && !!chosenPayload());

  function launch() {
    const m = chosenMod(), port = lportNum();
    if (!m) return;
    if (m.kind === "session" && port === undefined) return form.setError("LPORT must be between 1 and 65535.");
    const opts: Record<string, unknown> = { RHOSTS: rhosts() };
    if (m.port !== undefined) opts.RPORT = m.port;
    if (user().trim()) opts[m.userKey] = user().trim();
    if (pass()) opts[m.passKey] = pass();
    if (m.domainKey && domain().trim()) opts[m.domainKey] = domain().trim();
    void form.run(async () => {
      await ws.command("module.execute", {
        type: m.moduleType, name: m.module, options: opts,
        ...(m.kind === "session" ? { payload: chosenPayload(), payloadOptions: { LHOST: lhost().trim(), LPORT: port! } } : {}),
      });
      props.onClose();
    });
  }

  return (
    <Modal title={`Login / Lateral · ${targets().length === 1 ? props.host : `${targets().length} hosts`}`} onClose={props.onClose} width="500px">
      <Show when={modules().length > 0} fallback={
        <p class="merror">No SMB, SSH, or WinRM service known on {targets().length === 1 ? "this host" : "these hosts"}. Scan first, or pick a login module from the tree.</p>
      }>
        <Show when={targets().length > 1}><p class="mnote">RHOSTS prefilled with {targets().length} selected hosts: {rhosts()}</p></Show>
        <Field label="Module" style="margin-top:4px">
          <select value={chosenMod()?.module ?? ""} onChange={(e) => { setMod(e.currentTarget.value); setPayload(""); }}>
            <For each={modules()}>{(m) => <option value={m.module}>{m.label}{m.port ? ` · port ${m.port}` : ""}</option>}</For>
          </select>
          <Show when={chosenMod()?.port}><span class="fdesc">targets the port this host's scan found</span></Show>
        </Field>
        <Show when={creds().length > 0}>
          <Field label="Recovered credentials" desc="from the creds table" style="margin-top:10px">
            <select value={String(credIdx())} onChange={(e) => {
              const i = Number(e.currentTarget.value), c = creds()[i];
              setCredIdx(i); setUser(c?.user ?? ""); setPass(c?.pass ?? "");
            }}>
              <option value="-1">Manual entry</option>
              <For each={creds()}>{(c, i) => <option value={i()}>{`${c.user || "?"} / ${c.pass ? "•".repeat(Math.min(c.pass.length, 12)) : "no password"}`}</option>}</For>
            </select>
          </Field>
        </Show>
        <div class="frow even" style="margin-top:10px">
          <Field label="User"><input value={user()} onInput={(e) => setUser(e.currentTarget.value)} autocomplete="off" spellcheck={false} /></Field>
          <Field label="Password or NTLM hash"><input type="password" value={pass()} onInput={(e) => setPass(e.currentTarget.value)} autocomplete="off" /></Field>
        </div>
        <Show when={chosenMod()?.domainKey}>
          <Field label="Domain" desc="optional, e.g. CORP" style="margin-top:10px">
            <input value={domain()} onInput={(e) => setDomain(e.currentTarget.value)} autocomplete="off" spellcheck={false} />
          </Field>
        </Show>
        <Show when={looksLikeNtlmHash(pass()) && !!chosenMod()?.domainKey}><p class="mnote">NTLM hash detected: this launches as Pass the Hash.</p></Show>
        <Show when={isSession()}>
          <div class="field" style="margin-top:10px">
            <b>Payload</b>
            <FilterSelect label="payloads" options={(chosenMod()?.payloads ?? []).map(p => ({ value: p }))} value={chosenPayload()} onChange={setPayload} />
          </div>
          <LhostPortFields even style="margin-top:10px" lhostDesc="callback to you" lhost={lhost()} onLhost={setLhost}
            lport={lport()} onLport={setLport} lportInvalid={lportNum() === undefined} />
          <p class="mnote" style="margin-top:8px">Start a matching listener first; the session lands in Sessions when it calls back.</p>
        </Show>
        <DialogFooter error={form.error()} busy={form.busy()} label={isSession() ? "Launch session attack" : "Launch login attack"}
          busyLabel="Launching…" disabled={!sessionReady()} onSubmit={launch} />
      </Show>
    </Modal>
  );
}
