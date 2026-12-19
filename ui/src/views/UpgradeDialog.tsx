import { createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { ws } from "../ws/singleton";
import { parsePort } from "./connectForm";
import { DialogFooter, LhostPortFields, createSubmit } from "./form";

export function UpgradeDialog(props: { sid: string; onClose: () => void }) {
  const [lhost, setLhost] = createSignal(""), [lport, setLport] = createSignal("4444");
  const form = createSubmit();
  const lportNum = () => parsePort(lport());

  function upgrade() {
    const port = lportNum();
    if (port === undefined) return form.setError("LPORT must be between 1 and 65535.");
    void form.run(async () => { await ws.command("session.upgrade", { sid: props.sid, lhost: lhost().trim(), lport: port }); props.onClose(); });
  }

  return (
    <Modal title={`Upgrade session ${props.sid} to meterpreter`} onClose={props.onClose} width="440px">
      <p class="mdesc">The framework spawns a meterpreter handler on this callback address and moves the shell over. A new session appears when it checks in.</p>
      <LhostPortFields style="margin-top:14px" placeholder="10.0.0.99"
        lhost={lhost()} onLhost={setLhost} lport={lport()} onLport={setLport} lportInvalid={lportNum() === undefined} />
      <DialogFooter error={form.error()} busy={form.busy()} label="Upgrade" busyLabel="Upgrading…" submitClass="abtn"
        disabled={!lhost().trim() || lportNum() === undefined} onSubmit={upgrade} />
    </Modal>
  );
}
