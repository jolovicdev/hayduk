import type { CampaignState, CredState, SessionState } from "../protocol/types";

const ARRAY_KEYS = ["hosts", "services", "routes", "creds", "loot", "operators", "operations", "listeners", "events"] as const;
const MAP_KEYS = ["sessions", "jobs", "moduleRanks"] as const;

export function emptyState(): CampaignState {
  return {
    connection: { status: "disconnected", host: "", port: 0, ssl: false, username: "", msfVersion: "", workspace: "" },
    hosts: [], services: [], sessions: {}, jobs: {}, routes: [], creds: [], loot: [],
    moduleRanks: {}, operators: [], operations: [], listeners: [], events: [],
  };
}

export function normalizeState(raw: any): CampaignState {
  const s = { ...emptyState(), ...raw } as any;
  for (const k of ARRAY_KEYS) s[k] = raw?.[k] ?? [];
  for (const k of MAP_KEYS) s[k] = raw?.[k] ?? {};
  return s as CampaignState;
}

export function applyResource(s: CampaignState, msg: any) {
  const r = msg.resource as string;
  if (r === "console" || r === "interact") return;
  if (r === "connection") s.connection = msg.connection;
  else if (r === "modules") s.modules = msg.modules;
  else if (r === "moduleRanks") s.moduleRanks = { ...(s.moduleRanks ?? {}), ...(msg.moduleRanks ?? {}) };
  else if ((ARRAY_KEYS as readonly string[]).includes(r)) (s as any)[r] = msg[r] ?? [];
  else if ((MAP_KEYS as readonly string[]).includes(r)) (s as any)[r] = msg[r] ?? {};
  else console.warn("unknown resource", r);
}

function indexBy<T>(items: Iterable<T | undefined>, keyOf: (item: T) => string | undefined): Map<string, T[]> {
  const m = new Map<string, T[]>();
  for (const item of items) {
    if (!item) continue;
    const k = keyOf(item);
    if (!k) continue;
    const list = m.get(k);
    if (list) list.push(item);
    else m.set(k, [item]);
  }
  return m;
}

export const sessionsByHost = (s: CampaignState): Map<string, SessionState[]> =>
  indexBy(Object.values(s.sessions), sess => sess.targetHost || sess.sessionHost);

export const credsByHost = (s: CampaignState): Map<string, CredState[]> =>
  indexBy(s.creds, c => c.host);

export { indexBy };
