import { For, Show, createMemo, createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { services } from "../stores/store";
import { ws } from "../ws/singleton";
import { flash } from "../statusflash";
import { BRUTE_CAP, LOGIN_SCANNERS, buildBrutePlan, defaultScannerForHost, parseLines, servicePortForHost } from "./brute";
import { parsePort } from "./connectForm";
import { formatHostPort } from "./format";
import { CheckLine, DialogFooter, Field, PortInput, createSubmit } from "./form";

export function BruteDialog(props: { host?: string; hosts?: string[]; onClose: () => void }) {
  const [hosts, setHosts] = createSignal(props.hosts?.length ? props.hosts.join("\n") : (props.host ?? ""));
  const [service, setService] = createSignal(
    defaultScannerForHost(props.hosts?.[0] ?? props.host, services())?.service ?? LOGIN_SCANNERS[0]!.service,
  );
  const [manualPort, setManualPort] = createSignal("");
  const [users, setUsers] = createSignal("Administrator\nadmin\nuser");
  const [passes, setPasses] = createSignal("password\n123456\nadmin\nuser\ntest");
  const [addBlank, setAddBlank] = createSignal(true);
  const [addUserAsPass, setAddUserAsPass] = createSignal(false);
  const form = createSubmit();

  const scanner = createMemo(() => LOGIN_SCANNERS.find(s => s.service === service()) ?? LOGIN_SCANNERS[0]!);
  const hostList = createMemo(() => parseLines(hosts()));
  const userList = createMemo(() => (scanner().userless ? [] : parseLines(users())));
  const passList = createMemo(() => parseLines(passes()));
  const scannedPorts = createMemo(() => {
    const out: Record<string, number> = {};
    for (const h of hostList()) { const p = servicePortForHost(h, scanner(), services()); if (p) out[h] = p; }
    return out;
  });
  const portOverride = () => manualPort().trim() ? parsePort(manualPort()) : undefined;
  const portInvalid = () => manualPort().trim() !== "" && portOverride() === undefined;

  const plan = createMemo(() => buildBrutePlan({
    hosts: hostList(), users: userList(), passes: passList(), module: scanner().module, userless: scanner().userless,
    addBlank: addBlank(), addUserAsPass: addUserAsPass(), port: portOverride(), ports: scannedPorts(), cap: BRUTE_CAP,
  }));
  const hasPass = () => passList().length > 0 || addBlank() || (!scanner().userless && userList().length > 0 && addUserAsPass());
  const valid = () => hostList().length > 0 && hasPass() && (scanner().userless || userList().length > 0) && !portInvalid();

  function start() {
    if (plan().attempts.length === 0 || portInvalid()) return;
    void form.run(async () => {
      const res = await ws.command<{ operationId: string; planned: number; capped: number }>("brute.start", {
        hosts: hostList(), module: scanner().module, users: userList(), passwords: passList(),
        ports: scannedPorts(), port: portOverride() ?? 0, addBlank: addBlank(), addUserAsPass: addUserAsPass(), userless: !!scanner().userless,
      });
      props.onClose();
      flash(`brute force started: ${res.planned} attempt(s)${res.capped > 0 ? `; ${res.capped} beyond the cap skipped` : ""} — follow or cancel it in Operations`);
    });
  }

  return (
    <Modal title="Brute force logins" onClose={props.onClose} width="560px">
      <p class="mdesc">Sprays credential pairs at a login service and stores anything that works in the workspace. The run continues if you close this dialog; watch it in Operations. Verify authorization before pointing this at a host.</p>
      <div class="mform">
        <Field label="Hosts" desc="one per line">
          <textarea rows={3} value={hosts()} spellcheck={false} placeholder="10.0.0.5" onInput={(e) => setHosts(e.currentTarget.value)} />
        </Field>
        <div class="frow even">
          <Field label="Service">
            <select value={service()} onChange={(e) => setService(e.currentTarget.value)}>
              <For each={LOGIN_SCANNERS}>{(s) => <option value={s.service}>{s.label}</option>}</For>
            </select>
          </Field>
          <Field label="Port" desc="blank: use the scanned port">
            <PortInput value={manualPort()} placeholder="auto" invalid={portInvalid()} onInput={setManualPort} />
          </Field>
        </div>
        <Show when={portInvalid()}><p class="merror">Port must be between 1 and 65535.</p></Show>
        <Show when={!manualPort().trim() && Object.keys(scannedPorts()).length > 0}>
          <p class="mnote">
            Using scanned port{Object.keys(scannedPorts()).length === 1 ? "" : "s"}:{" "}
            {Object.entries(scannedPorts()).map(([h, p]) => formatHostPort(h, p)).join(" · ")}
          </p>
        </Show>
        <div class="frow even">
          <Field label="Users" desc="one per line">
            <textarea rows={5} value={users()} spellcheck={false} disabled={scanner().userless} onInput={(e) => setUsers(e.currentTarget.value)} />
          </Field>
          <Field label="Passwords" desc="one per line">
            <textarea rows={5} value={passes()} spellcheck={false} onInput={(e) => setPasses(e.currentTarget.value)} />
          </Field>
        </div>
        <CheckLine checked={addBlank()} onChange={setAddBlank}>also try a blank password</CheckLine>
        <Show when={!scanner().userless}><CheckLine checked={addUserAsPass()} onChange={setAddUserAsPass}>also try each username as its own password</CheckLine></Show>
      </div>
      <Show when={plan().capped > 0 && !form.busy()}>
        <p class="mwarn" style="margin-top:12px">{plan().capped} combination{plan().capped === 1 ? "" : "s"} beyond the {BRUTE_CAP} run cap will not be tried.</p>
      </Show>
      <DialogFooter error={form.error()} busy={form.busy()}
        label={`Launch ${plan().attempts.length} attempt${plan().attempts.length === 1 ? "" : "s"}`}
        busyLabel="Starting…" disabled={!valid()} onSubmit={start} />
    </Modal>
  );
}
