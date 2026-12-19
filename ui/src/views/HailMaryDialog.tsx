import { createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { ws } from "../ws/singleton";
import { hosts as storeHosts } from "../stores/store";
import { flash } from "../statusflash";
import { parseMaxPerHost } from "./format";
import { Btn, DialogFooter, Field, HostChecklist, PortInput, createSubmit } from "./form";

export { parseMaxPerHost };

export function HailMaryDialog(props: { host?: string; hosts?: string[]; onClose: () => void }) {
  const hosts = () => storeHosts().filter(h => !!h).map(h => h!.address);
  const pre = (props.hosts?.length ? props.hosts : props.host ? [props.host] : []).filter(h => hosts().includes(h));
  const [picked, setPicked] = createSignal<Set<string>>(new Set(pre.length > 0 ? pre : hosts()));
  const [maxPerHost, setMaxPerHost] = createSignal("10");
  const form = createSubmit();
  const livePicked = () => { const live = new Set(hosts()); return [...picked()].filter(addr => live.has(addr)); };
  const maxNum = () => parseMaxPerHost(maxPerHost());
  const allPicked = () => hosts().length > 0 && livePicked().length === hosts().length;

  const toggle = (addr: string) => setPicked(prev => {
    const live = new Set(hosts()), next = new Set([...prev].filter(h => live.has(h)));
    if (next.has(addr)) next.delete(addr); else if (live.has(addr)) next.add(addr);
    return next;
  });

  function launch() {
    const targets = livePicked(), max = maxNum();
    if (targets.length === 0) return;
    if (max === undefined) return form.setError("Max per host must be an integer between 1 and 50.");
    void form.run(async () => {
      const res = await ws.command<{ planned: number }>("campaign.hail_mary", { hosts: targets, maxPerHost: max });
      props.onClose();
      flash(`hail mary under way: ${res.planned} launches planned — follow or cancel it in Operations`);
    });
  }

  return (
    <Modal title="Hail Mary" onClose={props.onClose} width="520px">
      <p class="mdesc">Run every matching exploit against the selected hosts in sequence. This can disrupt target services. Matches use the same service names and OS family as Find attacks; versions and patch levels are not checked.</p>
      <div style="margin-top:14px; display:flex; align-items:center; gap:8px">
        <Btn label={livePicked().length > 0 && allPicked() ? "clear all" : "select all"}
          onClick={() => setPicked(allPicked() ? new Set<string>() : new Set<string>(hosts()))} />
        <Field label="Max per host" style="width:110px">
          <PortInput value={maxPerHost()} invalid={maxNum() === undefined} onInput={setMaxPerHost} />
        </Field>
      </div>
      <HostChecklist hosts={hosts()} picked={picked()} onToggle={toggle} />
      <DialogFooter error={maxNum() === undefined ? "Max per host must be between 1 and 50." : form.error()}
        busy={form.busy()} submitClass="abtn red" label={`Launch at ${livePicked().length} host${livePicked().length === 1 ? "" : "s"}`}
        busyLabel="Launching…" disabled={livePicked().length === 0 || maxNum() === undefined} onSubmit={launch} />
    </Modal>
  );
}
