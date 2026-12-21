import { For, Show, createEffect, createMemo, createSignal, on } from "solid-js";
import { Modal } from "../components/modal";
import { modules as storeModules } from "../stores/store";
import { ws } from "../ws/singleton";
import { flash } from "../statusflash";
import { DISCOVERY_MODULES, SERVICE_MODULES, pickModules } from "./scan";
import { CheckLine, DialogFooter, Field, createSubmit } from "./form";

export function ScanDialog(props: { mode: "discovery" | "services"; target?: string; onConfigure: (module: string, target: string) => void; onClose: () => void }) {
  const discovery = () => props.mode === "discovery";
  const modules = createMemo(() => pickModules(storeModules()?.auxiliary, discovery() ? DISCOVERY_MODULES : SERVICE_MODULES));
  const [target, setTarget] = createSignal(props.target ?? ""), [mod, setMod] = createSignal("");
  createEffect(on(() => props.mode, () => setMod(""), { defer: true }));
  const [version, setVersion] = createSignal(true), [ports, setPorts] = createSignal(""), [skipDiscovery, setSkipDiscovery] = createSignal(false);
  const form = createSubmit();
  const chosen = () => mod() || modules()[0] || "", versionScan = () => !discovery() && version();

  function start() {
    if (!versionScan()) return props.onConfigure(chosen(), target().trim());
    void form.run(async () => {
      await ws.command("services.scan", { target: target().trim(), ports: ports().trim(), skipDiscovery: skipDiscovery() });
      flash("service scan started — follow it in Operations; results land in Services and Events");
      props.onClose();
    });
  }

  return (
    <Modal title={discovery() ? "Discover hosts" : "Scan services"} onClose={props.onClose} width="520px">
      <p class="mdesc">
        {discovery() ? "Sweep a range for live hosts. Anything that answers lands in the workspace database and on the graph."
          : versionScan() ? "Fingerprint a host or range with nmap -sV. Names, versions, and open ports are imported into the workspace."
          : "Port-scan a host or range. Discovered services fill the services table and the host inspector."}
      </p>
      <div class="mform">
        <Field label="Target" desc="a host, CIDR range, or several space-separated targets">
          <input value={target()} placeholder="10.0.0.0/24" onInput={(e) => setTarget(e.currentTarget.value)} autocomplete="off" spellcheck={false} />
        </Field>
        <Show when={!discovery()}><CheckLine checked={version()} onChange={setVersion}>detect service versions (nmap -sV)</CheckLine></Show>
        <Show when={versionScan()}>
          <Field label="Ports" desc="blank: nmap's top 1000 TCP ports">
            <input value={ports()} placeholder="top 1000" onInput={(e) => setPorts(e.currentTarget.value)} autocomplete="off" spellcheck={false} />
          </Field>
          <CheckLine checked={skipDiscovery()} onChange={setSkipDiscovery}>skip host discovery (-Pn); use when the target blocks ping</CheckLine>
          <p class="mnote">Runs through Metasploit's db_nmap on the framework host. A range can take several minutes; progress and the result appear in Events.</p>
        </Show>
        <Show when={!versionScan()}>
          <Field label="Scanner module">
            <select value={chosen()} onChange={(e) => setMod(e.currentTarget.value)}>
              <For each={modules()}>{(m) => <option value={m}>{m}</option>}</For>
            </select>
          </Field>
        </Show>
      </div>
      <Show when={!versionScan() && modules().length === 0}>
        <p class="merror">No scanner modules from this build's catalogue; pick one from the module tree instead.</p>
      </Show>
      <DialogFooter error={form.error()} busy={form.busy()} label={versionScan() ? "Start version scan" : "Launch…"}
        busyLabel="Starting…" disabled={!target().trim() || (!versionScan() && !chosen())} onSubmit={start} />
    </Modal>
  );
}
