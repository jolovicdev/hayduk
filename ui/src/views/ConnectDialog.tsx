import { For, Show, createEffect, createSignal, onCleanup } from "solid-js";
import type { ConnectionState, ProfilePayload } from "../protocol/types";
import { HaydukMark } from "../components/mark";
import { events } from "../stores/events";
import { teamReady, wsStatus } from "../stores/store";
import { ws } from "../ws/singleton";
import { CONNECT_DEFAULTS, friendlyConnectError, loadConnectDefaults, parsePort } from "./connectForm";
import { formatHostPort } from "./format";
import { Btn, CheckLine, Field, PortInput, createSubmit } from "./form";

export default function ConnectDialog(props: {
  conn: ConnectionState;
  onConnect: (p: { host: string; port: number; ssl: boolean; username: string; password: string }) => Promise<unknown>;
}) {
  const loaded = loadConnectDefaults();
  const [d, setD] = createSignal({ ...loaded, port: String(loaded.port) });
  const [password, setPassword] = createSignal("");
  const [profiles, setProfiles] = createSignal<ProfilePayload[]>([]);
  const [profileIdx, setProfileIdx] = createSignal(-1);
  const form = createSubmit();

  createEffect(() => {
    if (wsStatus() !== "open" || !teamReady()) return;
    let active = true;
    ws.command<ProfilePayload[]>("profile.list")
      .then(list => { if (active) setProfiles(Array.isArray(list) ? list : []); })
      .catch(() => { if (active) setProfiles([]); });
    onCleanup(() => { active = false; });
  });

  const connecting = () => props.conn.status === "connecting";
  const portValid = () => parsePort(d().port) !== undefined;
  const valid = () => d().host.trim() !== "" && portValid() && password() !== "";

  function connect(e: Event) {
    e.preventDefault();
    const port = parsePort(d().port);
    if (connecting() || form.busy() || !valid() || port === undefined) return;
    const p = { ...d(), host: d().host.trim(), port, password: password() };
    try {
      for (const k of Object.keys(CONNECT_DEFAULTS) as (keyof typeof CONNECT_DEFAULTS)[]) {
        localStorage.setItem("hayduk." + k, String((p as any)[k]));
      }
    } catch { /* ignore storage errors */ }
    void form.run(async () => {
      let timer: number | undefined;
      try {
        await Promise.race([
          props.onConnect(p),
          new Promise((_, reject) => { timer = window.setTimeout(() => reject(new Error("timeout")), 120_000); }),
        ]);
      } finally { if (timer !== undefined) window.clearTimeout(timer); }
    });
  }

  return (
    <div class="modalback show">
      <form class="modal connect-modal" role="dialog" aria-modal="true" aria-labelledby="connect-title" onSubmit={connect}>
        <div class="mhead">
          <HaydukMark size={30} />
          <div><div class="eyebrow">Metasploit connection</div><div class="mtitle" id="connect-title">Connect to msfrpcd</div></div>
        </div>
        <p>Enter the host, port, and credentials for your Metasploit RPC server.</p>
        <Show when={connecting()} fallback={<>
          <div class="mform">
            <Show when={profiles().length > 0}>
              <Field label="Saved connections" desc="no passwords stored">
                <select value={String(profileIdx())} onChange={(e) => {
                  const i = Number(e.currentTarget.value), p = profiles()[i];
                  setProfileIdx(i);
                  if (p) setD({ host: p.host, port: String(p.port), ssl: p.ssl, username: p.username });
                }}>
                  <option value="-1">(new connection)</option>
                  <For each={profiles()}>{(p, i) => (
                    <option value={String(i())}>{p.username}@{formatHostPort(p.host, p.port)}{p.ssl ? " · ssl" : ""}</option>
                  )}</For>
                </select>
              </Field>
            </Show>
            <Field label="Host"><input value={d().host} onInput={(e) => setD({ ...d(), host: e.currentTarget.value })} /></Field>
            <div class="frow even">
              <Field label="Port"><PortInput value={d().port} invalid={!portValid()} onInput={(port) => setD({ ...d(), port })} /></Field>
              <Field label="User"><input value={d().username} onInput={(e) => setD({ ...d(), username: e.currentTarget.value })} /></Field>
            </div>
            <Field label="Password"><input type="password" value={password()} onInput={(e) => setPassword(e.currentTarget.value)} /></Field>
            <CheckLine checked={d().ssl} onChange={(ssl) => setD({ ...d(), ssl })}>use SSL (msfrpcd without -S)</CheckLine>
          </div>
          <Show when={props.conn.error || form.error()}>{(msg) => {
            const mapped = () => friendlyConnectError(msg());
            return <>
              <p role="alert" class="merror">{mapped().primary}</p>
              <Show when={mapped().detail}><p class="mnote" style="margin-top:2px">{mapped().detail}</p></Show>
            </>;
          }}</Show>
          <div class="mbtns"><Btn cls="abtn primary" type="submit" disabled={form.busy() || !valid()} label={form.busy() ? "Connecting…" : "Connect"} /></div>
        </>}>
          <div style="margin-top:16px; display:grid; gap:8px; text-align:center">
            <p style="margin:0; color:var(--tx0)">Connecting to <b>{formatHostPort(props.conn.host, props.conn.port)}</b>…</p>
            <p class="mnote" style="margin:0">{events().at(0)?.text ?? "reaching msfrpcd"}</p>
            <p class="mdesc" style="margin:6px 0 0">a cold msfrpcd can take half a minute to answer; the link state is always in the status bar</p>
          </div>
        </Show>
      </form>
    </div>
  );
}
