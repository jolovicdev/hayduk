import { For, Show, createMemo } from "solid-js";
import { credsByHostMemo, hosts as storeHosts, servicesByHostMemo, sessionsByHostMemo } from "../stores/store";
import { copyWithFeedback } from "../clipboard";
import { OsIconBadge, detectOsFamily } from "../components/OsIcon";
import { formatRhosts } from "../components/graph/selection";
import { serviceOpen } from "./serviceState";
import { formatOs } from "./os";
import { Btn } from "./form";

export function Inspector(props: {
  selectedHosts: () => string[]; onSelectOne: (addr: string) => void; onClearSelection: () => void;
  onInteract: (sid: string) => void; onLogin: (hosts: string[]) => void; onPivot: (sid: string) => void;
  onScan?: (target: string) => void; onFindAttacks?: (host: string) => void;
  onBrute?: (hosts: string[]) => void; onHailMary?: (hosts: string[]) => void;
}) {
  const multiHosts = createMemo(() => {
    const picked = new Set(props.selectedHosts());
    return picked.size <= 1 ? [] : storeHosts().filter((h): h is NonNullable<typeof h> => !!h && picked.has(h.address));
  });
  const host = createMemo(() => {
    const addr = props.selectedHosts().length === 1 ? props.selectedHosts()[0] : undefined;
    return addr ? storeHosts().find(h => h?.address === addr) : undefined;
  });
  const sessions = createMemo(() => host() ? (sessionsByHostMemo().get(host()!.address) ?? []) : []);
  const creds = createMemo(() => host() ? (credsByHostMemo().get(host()!.address) ?? []) : []);
  const services = createMemo(() => host() ? (servicesByHostMemo().get(host()!.address) ?? []).filter(serviceOpen) : []);
  const multiStats = createMemo(() => {
    let liveSessions = 0, withCreds = 0, openPorts = 0;
    const sessMap = sessionsByHostMemo(), credMap = credsByHostMemo(), svcMap = servicesByHostMemo();
    for (const h of multiHosts()) {
      liveSessions += sessMap.get(h.address)?.length ?? 0;
      if ((credMap.get(h.address)?.length ?? 0) > 0) withCreds++;
      openPorts += (svcMap.get(h.address) ?? []).filter(serviceOpen).length;
    }
    return { liveSessions, withCreds, openPorts };
  });

  return (
    <div class="ins">
      <Show when={multiHosts().length > 1} fallback={
        <Show when={host()} fallback={
          <div class="ins-empty">
            <div class="empty-symbol"><i aria-hidden="true" class="ph ph-target"></i></div>
            <h2>No host selected</h2>
            <p>Click a host to inspect it, or Shift-click / Shift-drag on the map to select a group.</p>
          </div>
        }>{(h) => <>
          <div class="ihost">
            <OsIconBadge family={detectOsFamily(h())} state={sessions().length > 0 ? "access" : creds().length > 0 ? "login" : "idle"} size={40} />
            <div class="ihost-meta"><div class="iname">{h().name || h().address}</div><div class="ios">{formatOs(h(), "unknown os")}</div></div>
            <button class="ibtn" title={`Copy ${h().address}`} aria-label="Copy host address" onClick={() => copyWithFeedback(h().address)}>
              <i aria-hidden="true" class="ph ph-copy"></i>
            </button>
          </div>
          <div class="badges">
            <Show when={sessions().length > 0} fallback={
              creds().length > 0
                ? <span class="bdg amb"><i aria-hidden="true" class="ph ph-key"></i>login available</span>
                : <span class="bdg gry"><i aria-hidden="true" class="ph ph-x"></i>no access</span>
            }>
              <span class="bdg grn"><i aria-hidden="true" class="ph-fill ph-lightning"></i>access obtained</span>
              <span class="bdg grn"><i aria-hidden="true" class="ph ph-pulse"></i>{sessions().length} live</span>
            </Show>
          </div>
          <div class="ins-actions">
            <Show when={props.onScan}><Btn icon="wifi-high" label="Scan" title="Scan services on this host" onClick={() => props.onScan!(h().address)} /></Show>
            <Show when={props.onFindAttacks}><Btn icon="lightning" label="Attacks" title="Find matching exploits for this host" onClick={() => props.onFindAttacks!(h().address)} /></Show>
          </div>
          <Show when={h().comments}><div class="inote">{h().comments}</div></Show>
          <div class="isec">
            <div class="ilabel">Host</div>
            <div class="kv"><b>Address</b><span>{h().address}</span></div>
            <Show when={h().mac}><div class="kv"><b>MAC</b><span>{h().mac}</span></div></Show>
            <div class="kv"><b>Open services</b><span>{services().length}</span></div>
          </div>
          <div class="isec">
            <div class="ilabel">Open services</div>
            <Show when={services().length > 0} fallback={<div class="ios" style="margin-top:0">No open ports recorded</div>}>
              <For each={services()}>{(s) => (
                <div class="portrow"><span class="pchip">{s!.port}/{s!.proto}</span><span class="pn">{s!.name}</span><span class="pi" title={s!.info}>{s!.info}</span></div>
              )}</For>
            </Show>
          </div>
          <div class="isec">
            <div class="ilabel">Access</div>
            <div class="acc-list">
              <Show when={sessions().length > 0} fallback={
                <div class="acc">
                  <div class="aline"><b>{creds().length > 0 ? "Valid credentials found" : "No active session"}</b></div>
                  <div class="abtns"><Btn icon="key" label="Login / Lateral…" onClick={() => props.onLogin([h().address])} /></div>
                </div>
              }>
                <For each={sessions()}>{(s) => (
                  <div class="acc live-acc">
                    <div class="aline"><b>Session {s!.id}</b> · {s!.type}</div>
                    <div class="aline">{s!.username || "unknown user"}</div>
                    <Show when={s!.viaExploit}><div class="aline" style="color:var(--tx2)">via {s!.viaExploit}</div></Show>
                    <div class="abtns">
                      <Btn cls="abtn primary" icon="terminal-window" label="Interact" onClick={() => props.onInteract(s!.id)} />
                      <Btn icon="signpost" label="Pivot" onClick={() => props.onPivot(s!.id)} />
                    </div>
                  </div>
                )}</For>
              </Show>
            </div>
          </div>
        </>}</Show>
      }>
        {(() => {
          const addrs = () => multiHosts().map(h => h.address), targets = () => formatRhosts(addrs()), st = multiStats;
          return <>
            <div class="ihost">
              <div class="ihost-meta"><div class="iname">{multiHosts().length} hosts selected</div><div class="ios">Bulk actions prefill RHOSTS with this group</div></div>
              <button class="ibtn" title="Copy RHOSTS list" aria-label="Copy selected addresses" onClick={() => copyWithFeedback(targets())}><i aria-hidden="true" class="ph ph-copy"></i></button>
              <button class="ibtn" title="Clear selection" aria-label="Clear selection" onClick={props.onClearSelection}><i aria-hidden="true" class="ph ph-x"></i></button>
            </div>
            <div class="badges">
              <span class="bdg gry">{st().openPorts} open port{st().openPorts === 1 ? "" : "s"}</span>
              <Show when={st().liveSessions > 0}><span class="bdg grn">{st().liveSessions} live session{st().liveSessions === 1 ? "" : "s"}</span></Show>
              <Show when={st().withCreds > 0}><span class="bdg amb">{st().withCreds} with creds</span></Show>
            </div>
            <div class="ins-actions">
              <Show when={props.onScan}><Btn icon="wifi-high" label="Scan" onClick={() => props.onScan!(targets())} /></Show>
              <Btn icon="key" label="Lateral" onClick={() => props.onLogin(addrs())} />
            </div>
            <div class="ins-actions" style="margin-top:6px">
              <Show when={props.onBrute}><Btn icon="password" label="Brute" onClick={() => props.onBrute!(addrs())} /></Show>
              <Show when={props.onHailMary}><Btn icon="fire" label="Hail Mary" onClick={() => props.onHailMary!(addrs())} /></Show>
            </div>
            <div class="isec">
              <div class="ilabel">Selected targets</div>
              <div class="picklist" style="max-height:320px; margin-top:6px">
                <For each={multiHosts()}>{(h) => (
                  <button class="pickrow" style="text-align:left; width:100%" onClick={() => props.onSelectOne(h.address)}>
                    <span class="addr">{h.address}</span><span class="fdesc" style="margin-left:auto">{h.name || h.osName || ""}</span>
                  </button>
                )}</For>
              </div>
            </div>
          </>;
        })()}
      </Show>
    </div>
  );
}
