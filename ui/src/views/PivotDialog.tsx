import { For, Show, createEffect, createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { jobs, routes } from "../stores/store";
import { ws } from "../ws/singleton";
import { Btn, DialogFooter, Field, PortInput, createSubmit } from "./form";
import { autorouteAdd, autorouteAutoadd, autorouteRemove, isIPv4, parsePrefix, parseRouteTarget, prefixToNetmask, runAutoroute } from "./pivot";
import { isValidForwardHost, parsePortForwards, type PortForwardRow } from "./sessionTools";
import { parsePort } from "./connectForm";
import { stopJob } from "./JobsView";
import { errorMessage } from "../errors";

export function PivotDialog(props: {
  sid: string; meterpreter: boolean; onClose: () => void; onScan?: (subnet: string) => void;
}) {
  const [section, setSection] = createSignal<"routes" | "socks" | "portfwd">("routes");
  const [mode, setMode] = createSignal<"auto" | "manual">(props.meterpreter ? "auto" : "manual");
  const [address, setAddress] = createSignal("");
  const [prefix, setPrefix] = createSignal("24");
  const [removing, setRemoving] = createSignal("");
  const [socksPort, setSocksPort] = createSignal("1080");
  const [forwards, setForwards] = createSignal<PortForwardRow[]>([]);
  const [fwdBusy, setFwdBusy] = createSignal(false);
  const [fwdLocal, setFwdLocal] = createSignal("3389");
  const [fwdHost, setFwdHost] = createSignal("");
  const [fwdRemote, setFwdRemote] = createSignal("3389");
  const form = createSubmit();

  createEffect(() => {
    if (!props.meterpreter && section() === "portfwd") setSection("routes");
    if (!props.meterpreter && mode() === "auto") setMode("manual");
  });

  const ownRoutes = () => routes().filter(r => !!r && r.sessionId === props.sid);
  const socksJobs = () => Object.values(jobs()).filter(j => !!j && j.name.includes("socks_proxy"));
  const socksPortNum = () => parsePort(socksPort());
  const fwdLocalNum = () => parsePort(fwdLocal());
  const fwdRemoteNum = () => parsePort(fwdRemote());
  const fwdHostValid = () => isValidForwardHost(fwdHost());
  const fwdValid = () => fwdLocalNum() !== undefined && fwdRemoteNum() !== undefined && fwdHostValid();
  const prefixBits = () => parsePrefix(prefix());
  const valid = () => mode() === "auto" ? props.meterpreter : isIPv4(address()) && prefixBits() !== undefined;

  async function runSession(command: string): Promise<{ ok: boolean; output: string }> {
    form.clear();
    try {
      const res = await ws.command<{ output: string }>("session.run", { sid: props.sid, command });
      return { ok: true, output: res.output ?? "" };
    } catch (e) { form.setError(errorMessage(e)); return { ok: false, output: "" }; }
  }

  const errLine = (out: string) => /^\[-\]\s*(.+)/m.exec(out)?.[1]?.trim();

  async function withForwardBusy(fn: () => Promise<unknown>) {
    if (fwdBusy()) return;
    setFwdBusy(true);
    try { await fn(); }
    finally { setFwdBusy(false); }
  }

  async function fetchForwards() {
    const res = await runSession("portfwd list");
    if (!res.ok) return;
    const msg = errLine(res.output);
    if (msg) form.setError(msg);
    setForwards(parsePortForwards(res.output));
  }

  const listForwards = () => withForwardBusy(fetchForwards);

  const addForward = () => withForwardBusy(async () => {
    const local = fwdLocalNum(), remote = fwdRemoteNum(), host = fwdHost().trim();
    if (local === undefined || remote === undefined) return form.setError("Local and remote ports must be between 1 and 65535.");
    if (!isValidForwardHost(host)) return form.setError("Enter a valid remote host without leading '-', quotes, whitespace, or control characters.");
    const res = await runSession(`portfwd add -l ${local} -p ${remote} -r ${host}`);
    if (!res.ok) return;
    const msg = errLine(res.output);
    if (msg) return form.setError(msg);
    await fetchForwards();
  });

  const deleteForward = (f: PortForwardRow) => withForwardBusy(async () => {
    const local = parsePort(f.local.split(":").at(-1) ?? "");
    if (local === undefined) return form.setError(`Could not parse local port from ${f.local}`);
    const flag = f.reverse ? "-R " : "";
    const res = await runSession(`portfwd delete ${flag}-l ${local}`);
    if (!res.ok) return;
    const msg = errLine(res.output);
    if (msg) return form.setError(msg);
    await fetchForwards();
  });

  function startSocks() {
    const port = socksPortNum();
    if (form.busy()) return;
    if (port === undefined) return form.setError("SOCKS port must be between 1 and 65535.");
    void form.run(() => ws.command("module.execute", {
      type: "auxiliary", name: "server/socks_proxy", options: { SRVHOST: "127.0.0.1", SRVPORT: port },
    }));
  }

  function splitCIDR(value: string) {
    const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(value.trim());
    if (cidr && isIPv4(cidr[1]!) && parsePrefix(cidr[2]!) !== undefined) { setAddress(cidr[1]!); setPrefix(cidr[2]!); }
  }

  async function removeRoute(subnet: string) {
    setRemoving(subnet); form.clear();
    try { await runAutoroute(autorouteRemove(props.sid, parseRouteTarget(subnet))); }
    catch (e) { form.setError(errorMessage(e)); }
    finally { setRemoving(""); }
  }

  const pivot = () => form.run(async () => {
    await runAutoroute(mode() === "auto" ? autorouteAutoadd(props.sid) : autorouteAdd(props.sid, address().trim(), prefixBits()!));
    props.onClose();
  });

  return (
    <Modal title={`Pivot via session ${props.sid}`} onClose={props.onClose} width="500px">
      <div class="seg" style="margin-top:12px">
        <button classList={{ on: section() === "routes" }} onClick={() => setSection("routes")}>
          <i aria-hidden="true" class="ph ph-signpost"></i>Routes{ownRoutes().length > 0 ? ` (${ownRoutes().length})` : ""}
        </button>
        <button classList={{ on: section() === "socks" }} onClick={() => setSection("socks")}>
          <i aria-hidden="true" class="ph ph-plug"></i>SOCKS{socksJobs().length > 0 ? ` (${socksJobs().length})` : ""}
        </button>
        <Show when={props.meterpreter}>
          <button classList={{ on: section() === "portfwd" }} onClick={() => { setSection("portfwd"); void listForwards(); }}>
            <i aria-hidden="true" class="ph ph-arrows-clockwise"></i>Port forwards
          </button>
        </Show>
      </div>

      <Show when={section() === "routes"}>
        <p class="mdesc">Route Metasploit traffic to an internal subnet through session {props.sid}. Added routes appear on the topology map as dashed pivot edges.</p>
        <Show when={ownRoutes().length > 0}>
          <div class="field" style="margin-top:12px; gap:6px">
            <b>Active routes on session {props.sid}</b>
            <For each={ownRoutes()}>{(r) => (
              <div class="fmatch">
                <div class="fminfo"><span class="fmname">{r!.subnet}</span><span class="fmreason">routed through session {r!.sessionId}</span></div>
                <Show when={props.onScan}><Btn cls="abtn primary" icon="wifi-high" label="Scan" onClick={() => props.onScan!(r!.subnet)} /></Show>
                <Btn label={removing() === r!.subnet ? "Removing…" : "Remove"} disabled={removing() === r!.subnet} onClick={() => void removeRoute(r!.subnet)} />
              </div>
            )}</For>
          </div>
        </Show>
        <div class="msec">
          <b>Add route</b>
          <div class="seg" style="justify-self:start">
            <button classList={{ on: mode() === "auto" }} disabled={!props.meterpreter} onClick={() => setMode("auto")}>Auto-detect</button>
            <button classList={{ on: mode() === "manual" }} onClick={() => setMode("manual")}>Manual subnet</button>
          </div>
          <Show when={!props.meterpreter}><p class="mnote">Auto-detect requires Meterpreter; enter the target subnet manually for shell sessions.</p></Show>
          <Show when={mode() === "manual"}>
            <div class="frow">
              <Field label="Subnet" desc="or paste CIDR">
                <input value={address()} placeholder="10.24.16.0" autocomplete="off" spellcheck={false}
                  onInput={(e) => { setAddress(e.currentTarget.value); if (e.inputType === "insertFromPaste") splitCIDR(e.currentTarget.value); }}
                  onBlur={(e) => splitCIDR(e.currentTarget.value)} />
              </Field>
              <Field label="Prefix"><PortInput value={prefix()} placeholder="24" onInput={setPrefix} /></Field>
            </div>
            <Show when={address().trim() !== "" && !valid()}>
              <p class="mwarn" style="margin-top:4px">Enter an IPv4 network like 10.24.16.0 and prefix like 24 (pasting 10.24.16.0/24 splits automatically).</p>
            </Show>
            <Show when={valid() && address().trim() !== ""}>
              <p class="mnote" style="color:var(--tx1)">{address().trim()}/{prefixBits()} · netmask {prefixToNetmask(prefixBits()!)}</p>
            </Show>
          </Show>
        </div>
      </Show>

      <Show when={section() === "socks"}>
        <p class="mdesc">Starts a SOCKS proxy on the msfrpcd host forwarding through the workspace routing table (covers every active pivot route across sessions).</p>
        <div class="mform">
          <div style="display:flex; gap:8px; align-items:center">
            <span class="fdesc" style="font-family:var(--mono)">127.0.0.1:</span>
            <PortInput value={socksPort()} style="width:96px" ariaLabel="SOCKS port" invalid={socksPortNum() === undefined} onInput={setSocksPort} />
            <Btn cls="abtn primary" label={form.busy() ? "Starting…" : "Start SOCKS"} disabled={form.busy() || socksPortNum() === undefined} onClick={startSocks} />
          </div>
          <For each={socksJobs()}>{(j) => (
            <div class="tools-row">
              <span class="m">job {j!.id}</span><span>socks_proxy</span><span class="dim">on msfrpcd host</span>
              <Btn label="Stop" onClick={() => stopJob(j!.id)} />
            </div>
          )}</For>
        </div>
      </Show>

      <Show when={section() === "portfwd" && props.meterpreter}>
        <p class="mdesc">Forward a local port on the msfrpcd host to a host/port reachable from session {props.sid}.</p>
        <div class="mform">
          <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap">
            <PortInput value={fwdLocal()} style="width:78px" ariaLabel="Local port" placeholder="local" invalid={fwdLocalNum() === undefined} onInput={setFwdLocal} />
            <input value={fwdHost()} style="flex:1; min-width:130px" aria-label="Remote host" placeholder="remote host"
              classList={{ invalid: fwdHost().trim() !== "" && !fwdHostValid() }} onInput={(e) => setFwdHost(e.currentTarget.value)} />
            <PortInput value={fwdRemote()} style="width:78px" ariaLabel="Remote port" placeholder="remote" invalid={fwdRemoteNum() === undefined} onInput={setFwdRemote} />
          </div>
          <div style="display:flex; gap:6px">
            <Btn cls="abtn primary" label={fwdBusy() ? "Working…" : "Add forward"} disabled={fwdBusy() || !fwdValid()} onClick={() => void addForward()} />
            <Btn label="Refresh list" disabled={fwdBusy()} onClick={() => void listForwards()} />
          </div>
          <For each={forwards()}>{(f) => (
            <div class="tools-row">
              <span class="m">{f.local}</span>
              <span>{f.reverse ? "←" : "→"} {f.remote}</span>
              <Btn label="Delete" disabled={fwdBusy()} onClick={() => void deleteForward(f)} />
            </div>
          )}</For>
        </div>
      </Show>

      <DialogFooter
        error={form.error()} busy={form.busy()} onCancel={props.onClose}
        label={section() === "routes" ? "Add pivot route" : undefined} busyLabel="Routing…"
        disabled={!valid()} onSubmit={() => void pivot()}
      />
    </Modal>
  );
}
