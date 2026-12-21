import { For, Show, createMemo, createResource, createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { FilterSelect } from "../components/FilterSelect";
import { services } from "../stores/store";
import { ws } from "../ws/singleton";
import { Btn, CheckLine, DialogFooter, Field, Skeleton, createSubmit } from "./form";
import {
  collectOptions, compatiblePayloadsParams, defaultText, inferServicePort, launchDisabled,
  missingLaunchOptions, missingRequired, optionKind, payloadGroup,
} from "./launchOptions";
import type { ModuleCheckPayload, ModuleInfoPayload, ModuleOptionPayload } from "../protocol/types";
import { errorMessage } from "../errors";

type OptionsMap = Record<string, ModuleOptionPayload>;

function defaultsFor(map: OptionsMap): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [name, def] of Object.entries(map)) {
    if (def) out[name] = optionKind(def) === "bool" ? def.default === true : defaultText(def.default);
  }
  return out;
}

function OptionList(props: {
  map: OptionsMap; keys: string[]; values: () => Record<string, unknown>;
  tight?: boolean; disableSession?: boolean; onEdit: (name: string, v: unknown) => void;
}) {
  return (
    <div class={props.tight ? "optlist tight" : "optlist"}>
      <For each={props.keys}>{(name) => (
        <Show when={props.map[name]}>{(def) => {
          const kind = () => optionKind(def());
          const disabled = () => !!props.disableSession && name === "SESSION";
          const label = () => <>{name}<Show when={def().required}><span class="req"> *</span></Show><span class="fdesc"> ({def().desc})</span></>;
          return (
            <Show when={kind() !== "bool"} fallback={
              <CheckLine disabled={disabled()} checked={props.values()[name] === true || props.values()[name] === "true"}
                onChange={(v) => { if (!disabled()) props.onEdit(name, v); }}><span>{label()}</span></CheckLine>
            }>
              <label class="field">
                <b>{label()}</b>
                <Show when={kind() === "enum"} fallback={
                  <input value={String(props.values()[name] ?? "")} disabled={disabled()}
                    inputMode={kind() === "number" ? "numeric" : undefined}
                    onInput={(e) => { if (!disabled()) props.onEdit(name, e.currentTarget.value); }} />
                }>
                  <select value={String(props.values()[name] ?? "")} disabled={disabled()}
                    onChange={(e) => { if (!disabled()) props.onEdit(name, e.currentTarget.value); }}>
                    <Show when={!(def().enums ?? []).includes(String(props.values()[name] ?? ""))}>
                      <option value="">(select…)</option>
                    </Show>
                    <For each={def().enums ?? []}>{(en) => <option value={en}>{en}</option>}</For>
                  </select>
                </Show>
              </label>
            </Show>
          );
        }}</Show>
      )}</For>
    </div>
  );
}

const badgeOf = (s: string) => s === "vulnerable" || s === "appears" ? "bdg grn" : s === "detected" ? "bdg amb" : "bdg gry";
const resErr = (label: string, err: unknown) => <p class="merror">Could not load {label}: {errorMessage(err)}</p>;

export function LaunchDialog(props: {
  type: string; path: string; prefillHost?: string; prefillPort?: number; prefillSession?: string; onClose: () => void;
}) {
  const [info] = createResource(() => ws.command<ModuleInfoPayload>("module.info", { type: props.type, name: props.path }));
  const [options] = createResource(() => ws.command<OptionsMap>("module.options", { type: props.type, name: props.path }));
  const [payloads] = createResource(async () => {
    const p = compatiblePayloadsParams(props.type, props.path);
    return p ? ws.command<string[]>("module.compatible_payloads", p) : [];
  });
  const [payload, setPayload] = createSignal("");
  const [target, setTarget] = createSignal("0");
  const [payloadOptions] = createResource(payload, async (p) => p ? ws.command<OptionsMap>("module.options", { type: "payload", name: p }) : null);
  const [values, setValues] = createSignal<Record<string, unknown>>({});
  const [payloadValues, setPayloadValues] = createSignal<Record<string, unknown>>({});
  const [checkResult, setCheckResult] = createSignal<ModuleCheckPayload | null>(null);
  const submit = createSubmit(), check = createSubmit();

  const optsMap = () => (options.error ? {} : (options.latest ?? {})) as OptionsMap;
  const payMap = () => (payloadOptions.error ? {} : (payloadOptions.latest ?? {})) as OptionsMap;
  const targets = () => (info.error ? [] : (info.latest?.targets ?? []));
  const payloadList = () => (payloads.error ? [] : (payloads.latest ?? []));
  const sessionBound = () => props.type === "post" && !!props.prefillSession;
  const canCheck = () => props.type === "exploit" || props.type === "auxiliary";

  const ordered = createMemo(() => {
    const req: string[] = [], opt: string[] = [];
    for (const [k, o] of Object.entries(optsMap())) if (o) (o.required ? req : opt).push(k);
    return [...req, ...opt];
  });

  const scannedPort = createMemo(() => props.prefillPort
    ?? inferServicePort(props.path, props.prefillHost?.trim().split(/\s+/)[0], services()));

  function resolved(): Record<string, unknown> {
    const map = optsMap(), base = defaultsFor(map);
    if (props.prefillHost && !base.RHOSTS && map.RHOSTS) base.RHOSTS = props.prefillHost;
    if (props.prefillSession && map.SESSION) base.SESSION = props.prefillSession;
    if (scannedPort() && map.RPORT) base.RPORT = String(scannedPort());
    return { ...base, ...values() };
  }
  const resolvedPayload = () => ({ ...defaultsFor(payMap()), ...payloadValues() });
  const buildOpts = () => {
    const o = collectOptions(optsMap(), resolved());
    if (targets().length > 1) o.TARGET = Number(target());
    return o;
  };

  const checkBlockers = () => (options.loading || !!options.error) ? [] : missingRequired(optsMap(), resolved());
  const blockers = () => missingLaunchOptions({
    optionsLoading: options.loading, optionsError: !!options.error,
    payloadChosen: !!payload(), payloadLoading: payloadOptions.loading,
    optsDefs: optsMap(), optsValues: resolved(), payDefs: payMap(), payValues: resolvedPayload(),
  });

  const runCheck = () => {
    submit.clear(); setCheckResult(null);
    return check.run(async () => setCheckResult(await ws.command<ModuleCheckPayload>("module.check", {
      type: props.type, name: props.path, options: buildOpts(),
    })));
  };

  const launch = () => {
    check.clear();
    return submit.run(async () => {
      const o = buildOpts();
      if (sessionBound()) {
        delete o.SESSION;
        await ws.command("session.post", { sid: props.prefillSession, module: props.path, options: o });
      } else {
        await ws.command("module.execute", {
          type: props.type, name: props.path, options: o,
          ...(payload() ? { payload: payload(), payloadOptions: collectOptions(payMap(), resolvedPayload()) } : {}),
        });
      }
      props.onClose();
    });
  };

  return (
    <Modal title={`Launch ${props.path}`} onClose={props.onClose} width="560px">
      <Show when={!info.loading && !info.error && info()} fallback={
        <Show when={info.error} fallback={<Skeleton rows={2} tight />}>{resErr("module info", info.error)}</Show>
      }>{(i) => <>
        <Show when={i().name || i().rank}>
          <div class="launch-meta">
            <Show when={i().name}><span>{i().name}</span></Show>
            <Show when={i().rank}><span class="bdg red">{i().rank}</span></Show>
          </div>
        </Show>
        <Show when={i().description}><p class="mtext" style="margin-top:8px; max-height:84px; overflow:auto">{i().description}</p></Show>
      </>}</Show>
      <Show when={targets().length > 1}>
        <Field label="Target" desc="exploit target, not an option" style="margin-top:12px">
          <select value={target()} onChange={(e) => setTarget(e.currentTarget.value)}>
            <For each={targets()}>{(t, i) => <option value={String(i())}>{i()} · {t}</option>}</For>
          </select>
        </Field>
      </Show>
      <Show when={!props.prefillPort && !!optsMap().RPORT && scannedPort()}>
        <p class="mnote">RPORT prefilled to {scannedPort()} from the scanned service; edit it below if needed.</p>
      </Show>
      <Show when={sessionBound()}>
        <p class="mnote">Runs in session {props.prefillSession}'s console; output streams into the Interact transcript.</p>
      </Show>
      <Show when={!options.loading && !options.error && options.latest} fallback={<Show when={options.loading}><Skeleton rows={3} /></Show>}>
        <Show when={ordered().length > 0} fallback={<p class="mdesc" style="margin-top:12px">No configurable options for this module.</p>}>
          <OptionList map={optsMap()} keys={ordered()} values={resolved} disableSession={sessionBound()}
            onEdit={(k, v) => setValues(prev => ({ ...prev, [k]: v }))} />
        </Show>
      </Show>
      <Show when={options.error}>{resErr("module options", options.error)}</Show>
      <Show when={payload() && payloadOptions.error}>{resErr("payload options", payloadOptions.error)}</Show>
      <Show when={payloads.loading}><Skeleton rows={2} tight /></Show>
      <Show when={!payloads.loading && !payloads.error && payloadList().length > 0}>
        <div class="field" style="margin-top:12px">
          <b>Payload</b>
          <FilterSelect options={payloadList().map(p => ({ value: p, group: payloadGroup(p) }))}
            value={payload()} label="payloads" blankLabel="(default)" onChange={(p) => { setPayload(p); setPayloadValues({}); }} />
        </div>
        <Show when={payload() && payloadOptions.loading}><Skeleton rows={1} tight /></Show>
        <Show when={payload() && !payloadOptions.loading && !payloadOptions.error && Object.keys(payMap()).length > 0}>
          <OptionList tight map={payMap()} keys={Object.keys(payMap())} values={resolvedPayload}
            onEdit={(k, v) => setPayloadValues(prev => ({ ...prev, [k]: v }))} />
        </Show>
      </Show>
      <Show when={blockers().length > 0}>
        <p class="mwarn">Required option{blockers().length > 1 ? "s" : ""} {blockers().join(", ")} need{blockers().length === 1 ? "s" : ""} a value.</p>
      </Show>
      <Show when={checkResult()}>{(res) => (
        <div class="msec">
          <div style="display:flex; align-items:center; gap:8px">
            <span class={badgeOf(res().status)}>{res().status}</span><span class="mtext">{res().message}</span>
          </div>
          <Show when={res().output && res().output !== res().message}><pre class="toolout" style="max-height:120px">{res().output}</pre></Show>
        </div>
      )}</Show>
      <DialogFooter
        error={submit.error() || check.error()} busy={submit.busy()} label="Launch" busyLabel="Launching…"
        disabled={launchDisabled({
          busy: submit.busy() || check.busy(), optionsLoading: options.loading, optionsError: !!options.error,
          payloadChosen: !!payload(), payloadLoading: payloadOptions.loading, payloadError: !!payloadOptions.error,
          missing: blockers(),
        })}
        onSubmit={() => void launch()}
        extra={<Show when={canCheck()}>
          <Btn icon="check" label={check.busy() ? "Checking…" : "Check target"}
            disabled={submit.busy() || check.busy() || options.loading || !!options.error || checkBlockers().length > 0}
            onClick={() => void runCheck()} />
        </Show>}
      />
    </Modal>
  );
}
