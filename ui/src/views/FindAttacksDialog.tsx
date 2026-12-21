import { For, Show, createEffect, createResource, createSignal } from "solid-js";
import { Modal } from "../components/modal";
import { FilterSelect } from "../components/FilterSelect";
import { rankChip } from "../components/rank";
import { ws } from "../ws/singleton";
import { hosts as storeHosts } from "../stores/store";
import type { AttacksPayload } from "../protocol/types";
import { errorMessage } from "../errors";
import { Btn, Skeleton } from "./form";

export function FindAttacksDialog(props: { host?: string; onLaunch: (path: string, host: string, port: number) => void; onClose: () => void }) {
  const hosts = () => storeHosts().filter(h => !!h).map(h => h!.address);
  const pickHost = () => (props.host && hosts().includes(props.host) ? props.host : hosts()[0]);
  const [host, setHost] = createSignal(pickHost());
  createEffect(() => {
    const list = hosts();
    const cur = host();
    if (list.length === 0) { if (cur !== undefined) setHost(undefined); return; }
    if (!cur || !list.includes(cur)) setHost(pickHost());
  });
  const [result] = createResource(host, (h) => h ? ws.command<AttacksPayload>("attacks.find", { host: h }) : null);
  const errorText = () => (hosts().length > 0 && !result.loading && result.error ? errorMessage(result.error) : "");

  return (
    <Modal title="Find attacks" onClose={props.onClose} width="600px">
      <p class="mdesc">Matches use service names in module paths and the host's OS family. Versions and patch levels are not checked. Verify compatibility before launching.</p>
      <Show when={hosts().length > 0} fallback={<p class="merror">No hosts in the workspace yet; discover hosts first.</p>}>
        <div class="field" style="margin-top:14px">
          <b>Host</b>
          <FilterSelect options={hosts().map(h => ({ value: h }))} value={host() ?? ""} label="hosts" onChange={setHost} />
        </div>
        <Show when={result.loading}><Skeleton rows={3} /></Show>
        <Show when={!result.loading && !result.error && result.latest}>{(r) => (
          <div class="picklist">
            <For each={r().matches} fallback={<p style="color:var(--tx2); text-align:center; padding:12px 0">No exploits matched this host's services.</p>}>{(m) => {
              const chip = rankChip(m.rank);
              return (
                <div class="fmatch">
                  <div class="fminfo">
                    <span class="fmname">{m.name}<Show when={chip}>{(c) => <span class={`rankchip${c().hot ? " hot" : ""}`} style="margin-left:8px">{c().label}</span>}</Show></span>
                    <span class="fmreason">{m.reason}</span>
                  </div>
                  <Btn icon="rocket-launch" label="Launch" onClick={() => props.onLaunch(m.name, r().host, m.port)} />
                </div>
              );
            }}</For>
          </div>
        )}</Show>
        <Show when={errorText()}><p class="merror">{errorText()}</p></Show>
      </Show>
    </Modal>
  );
}
