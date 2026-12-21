import type { MenuItem } from "../components/contextmenu";

export const AUTOROUTE_MODULE = "multi/manage/autoroute";
export interface RouteTarget { subnet: string; netmask?: string; }

export function prefixToNetmask(bits: number): string | undefined {
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return undefined;
  const octet = (filled: number) => filled >= 8 ? 255 : filled <= 0 ? 0 : 256 - 2 ** (8 - filled);
  return [0, 8, 16, 24].map(o => octet(bits - o)).join(".");
}

export function parseRouteTarget(subnet: string): RouteTarget {
  const slash = subnet.lastIndexOf("/");
  if (slash < 0) return { subnet };
  const netmask = prefixToNetmask(Number(subnet.slice(slash + 1)));
  return netmask === undefined ? { subnet } : { subnet: subnet.slice(0, slash), netmask };
}

// Blank must not coerce via Number("") to 0; explicit "0" stays valid.
export function parsePrefix(value: string): number | undefined {
  const text = value.trim();
  if (!text) return undefined;
  const bits = Number(text);
  return prefixToNetmask(bits) === undefined ? undefined : bits;
}

export function isIPv4(value: string): boolean {
  const parts = value.trim().split(".");
  return parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

export const autorouteAutoadd = (sid: string): Record<string, string> => ({ SESSION: sid, CMD: "autoadd" });
export const autorouteAdd = (sid: string, address: string, prefix: number): Record<string, string> => ({
  SESSION: sid, CMD: "add", SUBNET: address, NETMASK: prefixToNetmask(prefix) ?? "255.255.255.0",
});
export const autorouteRemove = (sid: string, target: RouteTarget): Record<string, string> => ({
  SESSION: sid, CMD: "delete", SUBNET: target.subnet, ...(target.netmask ? { NETMASK: target.netmask } : {}),
});

export function removeRouteItems(
  routes: readonly { subnet: string; sessionId: string }[],
  onRemove: (route: { subnet: string; sessionId: string }) => void,
  includeHead = true,
): MenuItem[] {
  const live = routes.filter(r => r.subnet && r.sessionId);
  if (!live.length) return [];
  return [
    ...(includeHead ? [{ head: live[0]!.subnet, sub: "pivot route" }] : []),
    ...live.map(route => ({
      icon: "signpost", label: `Remove route via session ${route.sessionId}`, danger: true, fn: () => onRemove(route),
    })),
  ];
}

// Lazy import avoids opening a websocket at module load during unit tests.
export async function runAutoroute(options: Record<string, string>): Promise<void> {
  const { ws } = await import("../ws/singleton");
  await ws.command("module.execute", { type: "post", name: AUTOROUTE_MODULE, options });
}
