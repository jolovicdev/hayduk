// msf option values must keep their types: rpc_execute rejects "443" or "true".
import { SERVICE_NAMES, SERVICE_PORTS, matchingServicePort } from "./serviceCatalog";

export interface LaunchService { host: string; port: number; name?: string; state?: string; }
export interface OptionDef { type: string; required: boolean; enums?: string[]; default?: unknown; }
export type OptionKind = "text" | "number" | "bool" | "enum";

export function moduleServiceToken(name: string): string | undefined {
  const segments = name.toLowerCase().split("/");
  return Object.keys(SERVICE_NAMES).find(token => segments.includes(token));
}

export function inferServicePort(
  name: string, host: string | undefined, services: readonly (LaunchService | undefined)[],
): number | undefined {
  const token = host ? moduleServiceToken(name) : undefined;
  return token ? matchingServicePort(host!, SERVICE_NAMES[token] ?? [], SERVICE_PORTS[token] ?? [], services) : undefined;
}

export function optionKind(o: OptionDef): OptionKind {
  if (o.enums?.length) return "enum";
  if (o.type === "bool" || o.type === "boolean") return "bool";
  return ["integer", "int", "port", "numeric"].includes(o.type) ? "number" : "text";
}

export const defaultText = (v: unknown) => v === undefined || v === null ? "" : String(v);
const numberValue = (text: string) => { const n = Number(text); return Number.isFinite(n) ? n : undefined; };

export function collectOptions(defs: Record<string, OptionDef>, values: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [name, def] of Object.entries(defs)) {
    const kind = optionKind(def), raw = values[name];
    if (kind === "bool") {
      if (typeof raw === "boolean") out[name] = raw;
      else if (raw === "true" || raw === "false") out[name] = raw === "true";
      continue;
    }
    if (typeof raw !== "string") continue;
    const text = raw.trim();
    if (!text) continue;
    if (kind === "number") { const n = numberValue(text); if (n !== undefined) out[name] = n; }
    else out[name] = text;
  }
  return out;
}

export function missingRequired(defs: Record<string, OptionDef>, values: Record<string, unknown>): string[] {
  const missing: string[] = [];
  for (const [name, def] of Object.entries(defs)) {
    if (!def.required) continue;
    const raw = values[name];
    const hasDefault = def.default !== undefined && def.default !== null && def.default !== "";
    if (optionKind(def) === "bool") {
      if (typeof raw !== "boolean" && raw !== "true" && raw !== "false" && !hasDefault) missing.push(name);
      continue;
    }
    const text = typeof raw === "string" ? raw.trim() : "";
    if (text) { if (optionKind(def) === "number" && numberValue(text) === undefined) missing.push(name); }
    else if (!hasDefault) missing.push(name);
  }
  return missing;
}

export const compatiblePayloadsParams = (type: string, name: string): Record<string, string> | null =>
  type === "exploit" ? { type, name } : null;

export const payloadGroup = (payload: string) => {
  const slash = payload.indexOf("/");
  return slash > 0 ? payload.slice(0, slash) : "";
};

export function missingLaunchOptions(o: {
  optionsLoading: boolean; optionsError: boolean; payloadChosen: boolean; payloadLoading: boolean;
  optsDefs: Record<string, OptionDef>; optsValues: Record<string, unknown>;
  payDefs: Record<string, OptionDef>; payValues: Record<string, unknown>;
}): string[] {
  if (o.optionsLoading || o.optionsError) return [];
  const missing = missingRequired(o.optsDefs, o.optsValues);
  if (o.payloadChosen && !o.payloadLoading) missing.push(...missingRequired(o.payDefs, o.payValues));
  return missing;
}

export const launchDisabled = (o: {
  busy: boolean; optionsLoading: boolean; optionsError: boolean;
  payloadChosen: boolean; payloadLoading: boolean; payloadError: boolean; missing: string[];
}): boolean =>
  o.busy || o.optionsLoading || o.optionsError
  || (o.payloadChosen && (o.payloadLoading || o.payloadError))
  || o.missing.length > 0;
