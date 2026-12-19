import type { ModuleIndex } from "../protocol/types";

export interface IndexedModule { type: string; path: string; haystack: string; leaf: string }

const BUCKETS: readonly [keyof ModuleIndex, string][] = [
  ["exploits", "exploit"], ["auxiliary", "auxiliary"], ["post", "post"],
  ["payloads", "payload"], ["encoders", "encoder"], ["evasion", "evasion"], ["nops", "nop"],
];

export function buildModuleIndex(catalog: ModuleIndex | null | undefined): IndexedModule[] {
  if (!catalog) return [];
  const out: IndexedModule[] = [];
  for (const [prop, type] of BUCKETS) {
    for (const path of catalog[prop] ?? []) {
      const lower = path.toLowerCase();
      const slash = lower.lastIndexOf("/");
      out.push({ type, path, haystack: `${type}/${lower}`, leaf: slash >= 0 ? lower.slice(slash + 1) : lower });
    }
  }
  return out;
}

export function searchModuleIndex(index: readonly IndexedModule[], terms: readonly string[], limit = 24): IndexedModule[] {
  if (!terms.length || !index.length) return [];
  const primary: IndexedModule[] = [];
  const secondary: IndexedModule[] = [];
  const first = terms[0]!;
  for (const item of index) {
    if (!terms.every(t => item.haystack.includes(t))) continue;
    if (item.leaf.includes(first)) {
      primary.push(item);
      if (primary.length >= limit) return primary;
    } else if (secondary.length < limit) {
      secondary.push(item);
    }
  }
  return [...primary, ...secondary.slice(0, limit - primary.length)];
}
