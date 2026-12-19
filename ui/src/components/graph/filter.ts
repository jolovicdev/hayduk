import type { CredState, HostState, ServiceState, SessionState } from "../../protocol/types";
import { detectOsFamily, type OsFamily } from "../OsIcon";
import { serviceOpen } from "../../views/serviceState";

export type AccessFilter = "all" | "sessions" | "creds" | "none";
export type OsFilter = "all" | OsFamily;
export interface TopologyFilter { query: string; access: AccessFilter; os: OsFilter }

export const EMPTY_TOPOLOGY_FILTER: TopologyFilter = { query: "", access: "all", os: "all" };
export const isTopologyFilterActive = (f: TopologyFilter) => f.query.trim() !== "" || f.access !== "all" || f.os !== "all";

function hostMatchesTerm(host: HostState, services: readonly ServiceState[], term: string): boolean {
  const portTerm = term.startsWith("port:") ? term.slice(5) : term;
  if (/^\d+$/.test(portTerm)) {
    const port = Number(portTerm);
    if (services.some(s => serviceOpen(s) && s.port === port)) return true;
  }
  for (const field of [host.address, host.name, host.osName, host.osFlavor, host.osVersion, host.comments]) {
    if (field?.toLowerCase().includes(term)) return true;
  }
  return services.some(s =>
    serviceOpen(s) && (
      s.name.toLowerCase().includes(term) ||
      s.info.toLowerCase().includes(term) ||
      `${s.port}/${s.proto}`.toLowerCase().includes(term)
    ),
  );
}

export function filterTopologyHosts(
  hosts: readonly HostState[],
  servicesByHost: ReadonlyMap<string, readonly ServiceState[]>,
  sessionsByHost: ReadonlyMap<string, readonly SessionState[]>,
  credsByHost: ReadonlyMap<string, readonly CredState[]>,
  filter: TopologyFilter,
): HostState[] {
  if (!isTopologyFilterActive(filter)) return [...hosts];
  const terms = filter.query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return hosts.filter(host => {
    const hasSession = (sessionsByHost.get(host.address)?.length ?? 0) > 0;
    const hasCreds = (credsByHost.get(host.address)?.length ?? 0) > 0;
    if (filter.access === "sessions" && !hasSession) return false;
    if (filter.access === "creds" && !hasCreds) return false;
    if (filter.access === "none" && (hasSession || hasCreds)) return false;
    if (filter.os !== "all" && detectOsFamily(host) !== filter.os) return false;
    if (terms.length > 0) {
      const svcs = servicesByHost.get(host.address) ?? [];
      if (!terms.every(t => hostMatchesTerm(host, svcs, t))) return false;
    }
    return true;
  });
}
