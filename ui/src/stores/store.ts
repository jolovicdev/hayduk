import { batch, createMemo, createRoot, createSignal } from "solid-js";
import type { CampaignState } from "../protocol/types";
import { emptyState, indexBy, normalizeState } from "./campaign";
import { currentOperator, setOperator } from "../ws/client";
import { forgetOperator, restoreOperator } from "../ws/operator";
import { errorMessage } from "../errors";
import { ws } from "../ws/singleton";

const base = emptyState();
const [connection, setConnection] = createSignal<CampaignState["connection"]>(base.connection);
const [hosts, setHosts] = createSignal<CampaignState["hosts"]>(base.hosts);
const [services, setServices] = createSignal<CampaignState["services"]>(base.services);
const [sessions, setSessions] = createSignal<CampaignState["sessions"]>(base.sessions);
const [jobs, setJobs] = createSignal<CampaignState["jobs"]>(base.jobs);
const [routes, setRoutes] = createSignal<CampaignState["routes"]>(base.routes);
const [creds, setCreds] = createSignal<CampaignState["creds"]>(base.creds);
const [loot, setLoot] = createSignal<CampaignState["loot"]>(base.loot);
const [modules, setModules] = createSignal<CampaignState["modules"]>(base.modules);
const [moduleRanks, setModuleRanks] = createSignal<NonNullable<CampaignState["moduleRanks"]>>(base.moduleRanks ?? {});
const [operators, setOperators] = createSignal<NonNullable<CampaignState["operators"]>>(base.operators ?? []);
const [operations, setOperations] = createSignal<NonNullable<CampaignState["operations"]>>(base.operations ?? []);
const [listeners, setListeners] = createSignal<NonNullable<CampaignState["listeners"]>>(base.listeners ?? []);
const [events, setEvents] = createSignal<CampaignState["events"]>(base.events);

const [wsStatus, setWsStatus] = createSignal<"connecting" | "open" | "closed">("connecting");
const [team, setTeam] = createSignal(false);
const [boundIdentity, setBoundIdentity] = createSignal("");
const [teamReady, setTeamReady] = createSignal(false);
const [teamJoining, setTeamJoining] = createSignal(false);
const [teamJoinError, setTeamJoinError] = createSignal("");
const [serverVersion, setServerVersion] = createSignal("");
const [protoMismatch, setProtoMismatch] = createSignal(false);

const resourceSetters: Record<string, (m: any) => void> = {
  connection: m => setConnection(m.connection),
  hosts: m => setHosts(m.hosts ?? []),
  services: m => setServices(m.services ?? []),
  sessions: m => setSessions(m.sessions ?? {}),
  jobs: m => setJobs(m.jobs ?? {}),
  routes: m => setRoutes(m.routes ?? []),
  creds: m => setCreds(m.creds ?? []),
  loot: m => setLoot(m.loot ?? []),
  modules: m => setModules(m.modules),
  moduleRanks: m => setModuleRanks(prev => ({ ...prev, ...(m.moduleRanks ?? {}) })),
  operators: m => setOperators(m.operators ?? []),
  operations: m => setOperations(m.operations ?? []),
  listeners: m => setListeners(m.listeners ?? []),
};

createRoot(() => {
  let helloSeq = 0;
  ws.on("hello", (m) => {
    const seq = ++helloSeq;
    setTeam(!!m.team);
    setServerVersion(typeof m.version === "string" ? m.version : "");
    const identity = typeof m.identity === "string" ? m.identity : "";
    setBoundIdentity(identity);
    setTeamJoinError("");
    if (!m.team) {
      setOperator("");
      setTeamJoining(false);
      setTeamReady(true);
    } else if (identity) {
      setOperator(identity);
      setTeamJoining(false);
      setTeamReady(true);
    } else {
      setTeamReady(false);
      const op = currentOperator() || restoreOperator();
      if (op) {
        setTeamJoining(true);
        void ws.command("operator.join").then(
          () => { if (helloSeq === seq) { setTeamJoining(false); setTeamReady(true); setTeamJoinError(""); } },
          (err) => {
            if (helloSeq !== seq) return;
            forgetOperator();
            setTeamJoining(false);
            setTeamReady(false);
            setTeamJoinError(errorMessage(err) || `could not join as ${op}`);
          },
        );
      } else {
        setTeamJoining(false);
      }
    }
  });
  ws.on("snapshot", (m) => {
    const s = normalizeState(m.state);
    batch(() => {
      setConnection(s.connection);
      setHosts(s.hosts);
      setServices(s.services);
      setSessions(s.sessions);
      setJobs(s.jobs);
      setRoutes(s.routes);
      setCreds(s.creds);
      setLoot(s.loot);
      setModules(s.modules);
      setModuleRanks(s.moduleRanks ?? {});
      setOperators(s.operators ?? []);
      setOperations(s.operations ?? []);
      setListeners(s.listeners ?? []);
      setEvents(s.events);
    });
  });
  ws.on("resource", (m) => {
    const r = m?.resource;
    if (!r || r === "console" || r === "interact") return;
    const set = resourceSetters[r];
    if (set) set(m);
    else console.warn("unknown resource", r);
  });
  ws.on("open", () => setWsStatus("open"));
  ws.on("closed", () => { helloSeq++; setWsStatus("closed"); setTeamReady(false); setTeamJoining(false); });
  ws.on("proto_mismatch", () => setProtoMismatch(true));
});

const campaignState = createRoot(() => createMemo<CampaignState>(() => ({
  connection: connection(), hosts: hosts(), services: services(), sessions: sessions(),
  jobs: jobs(), routes: routes(), creds: creds(), loot: loot(), modules: modules(),
  moduleRanks: moduleRanks(), operators: operators(), operations: operations(),
  listeners: listeners(), events: events(),
})));

const sessionsByHostMemo = createRoot(() => createMemo(() => indexBy(Object.values(sessions()), s => s.targetHost || s.sessionHost)));
const credsByHostMemo = createRoot(() => createMemo(() => indexBy(creds(), c => c.host)));
const servicesByHostMemo = createRoot(() => createMemo(() => indexBy(services(), s => s.host)));

export {
  campaignState, connection, hosts, services, sessions, jobs, routes, creds, loot,
  modules, operators, operations, listeners, moduleRanks as moduleRanksMemo,
  wsStatus, team, boundIdentity, teamReady, setTeamReady, teamJoining, teamJoinError, setTeamJoinError,
  serverVersion, protoMismatch,
  sessionsByHostMemo, credsByHostMemo, servicesByHostMemo,
};
