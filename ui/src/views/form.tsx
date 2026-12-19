import { For, JSX, Show, createSignal } from "solid-js";
import { errorMessage } from "../errors";
import { flash } from "../statusflash";

export const runFlash = (p: Promise<unknown>, fallback: string) =>
  void p.catch((e: unknown) => flash(errorMessage(e) || fallback));

export function createSubmit() {
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  async function run<T>(fn: () => Promise<T>): Promise<T | undefined> {
    setBusy(true); setError("");
    try { return await fn(); }
    catch (e) { setError(errorMessage(e)); return undefined; }
    finally { setBusy(false); }
  }
  return { busy, error, setError, clear: () => setError(""), run };
}

export const Btn = (props: {
  icon?: string; label?: string; cls?: string; title?: string; disabled?: boolean;
  type?: "button" | "submit"; onClick?: (e: MouseEvent) => void;
}) => (
  <button class={props.cls ?? "abtn"} type={props.type ?? "button"} title={props.title}
    disabled={props.disabled} onClick={props.onClick}>
    <Show when={props.icon}><i aria-hidden="true" class={`ph ph-${props.icon}`}></i></Show>
    {props.label}
  </button>
);

export const DialogFooter = (props: {
  error?: string; busy?: boolean; label?: string; busyLabel?: string;
  submitClass?: string; type?: "button" | "submit"; disabled?: boolean;
  onSubmit?: () => void; onCancel?: () => void; cancelLabel?: string; extra?: JSX.Element;
}) => (
  <>
    <Show when={props.error}><p class="merror">{props.error}</p></Show>
    <div class="mbtns">
      {props.extra}
      <Show when={props.onCancel}><Btn label={props.cancelLabel ?? "Close"} onClick={props.onCancel} /></Show>
      <Show when={props.label}>
        <Btn cls={props.submitClass ?? "abtn primary"} type={props.type} disabled={props.disabled || props.busy}
          label={props.busy ? (props.busyLabel ?? props.label) : props.label} onClick={props.onSubmit} />
      </Show>
    </div>
  </>
);

export const Field = (props: { label: string; desc?: string; style?: string; asDiv?: boolean; children: JSX.Element }) => {
  const inner = () => <><b>{props.label}<Show when={props.desc}> <span class="fdesc">({props.desc})</span></Show></b>{props.children}</>;
  return props.asDiv
    ? <div class="field" style={props.style}>{inner()}</div>
    : <label class="field" style={props.style}>{inner()}</label>;
};

export const PortInput = (props: {
  value: string; onInput: (v: string) => void; invalid?: boolean; placeholder?: string; style?: string; ariaLabel?: string;
}) => (
  <input value={props.value} inputMode="numeric" classList={{ invalid: props.invalid }}
    placeholder={props.placeholder} style={props.style} aria-label={props.ariaLabel}
    autocomplete="off" onInput={(e) => props.onInput(e.currentTarget.value)} />
);

export const LhostPortFields = (props: {
  lhost: string; onLhost: (v: string) => void; lport: string; onLport: (v: string) => void;
  lportInvalid: boolean; lhostDesc?: string; placeholder?: string; even?: boolean; style?: string;
}) => (
  <div class={props.even ? "frow even" : "frow"} style={props.style}>
    <Field label="LHOST" desc={props.lhostDesc}>
      <input value={props.lhost} placeholder={props.placeholder ?? "192.168.1.10"}
        autocomplete="off" spellcheck={false} onInput={(e) => props.onLhost(e.currentTarget.value)} />
    </Field>
    <Field label="LPORT"><PortInput value={props.lport} invalid={props.lportInvalid} onInput={props.onLport} /></Field>
  </div>
);

export const CheckLine = (props: {
  checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; children: JSX.Element;
}) => (
  <label class="checkline">
    <input type="checkbox" checked={props.checked} disabled={props.disabled}
      onChange={(e) => props.onChange(e.currentTarget.checked)} />
    {props.children}
  </label>
);

export const Skeleton = (props: { rows?: number; tight?: boolean }) => {
  const n = () => Math.max(1, props.rows ?? 3);
  return (
    <div class={props.tight ? "opt-skeleton tight" : "opt-skeleton"} aria-hidden="true">
      <For each={Array.from({ length: n() })}>{(_, i) => (
        <div class={i() === n() - 1 && n() > 1 ? "skel short" : "skel"}></div>
      )}</For>
    </div>
  );
};

export const HostChecklist = (props: { hosts: string[]; picked: ReadonlySet<string>; onToggle: (addr: string) => void }) => (
  <div class="picklist">
    <For each={props.hosts}>{(addr) => (
      <label class="pickrow">
        <input type="checkbox" checked={props.picked.has(addr)} onChange={() => props.onToggle(addr)} />
        <span class="addr">{addr}</span>
      </label>
    )}</For>
  </div>
);
