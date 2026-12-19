import type { JobState } from "../protocol/types";

export interface JobRow { id: string; kind: string; module: string; startedAt?: string; }

export function parseJobName(name: string): { kind: string; module: string } {
  const idx = name.indexOf(": ");
  return idx === -1 ? { kind: "", module: name } : { kind: name.slice(0, idx), module: name.slice(idx + 2) };
}

export const jobRows = (jobs: Record<string, JobState | undefined>): JobRow[] =>
  Object.values(jobs)
    .filter((j): j is JobState => !!j)
    .map(j => ({ id: j.id, startedAt: j.startedAt, ...parseJobName(j.name) }))
    .sort((a, b) => {
      const an = /^\d+$/.test(a.id) ? Number(a.id) : Infinity;
      const bn = /^\d+$/.test(b.id) ? Number(b.id) : Infinity;
      return an !== bn ? an - bn : a.id.localeCompare(b.id);
    });
