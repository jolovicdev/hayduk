import type { JobRow } from "./jobs";
import type { ListenerState } from "../protocol/types";

const LISTENER_MODULES = ["multi/handler", "multi/script/web_delivery"];

export function listenerRows(jobs: JobRow[], listeners: readonly (ListenerState | undefined)[]): (JobRow & { listener?: ListenerState })[] {
  const byJob = new Map<string, ListenerState>();
  for (const l of listeners) if (l) byJob.set(l.jobId, l);
  const seen = new Set<string>();
  const rows: (JobRow & { listener?: ListenerState })[] = [];
  for (const job of jobs) {
    if (!LISTENER_MODULES.some(m => job.module.includes(m))) continue;
    seen.add(job.id);
    rows.push({ ...job, listener: byJob.get(job.id) });
  }
  for (const [id, listener] of byJob) {
    if (!seen.has(id)) rows.push({ id, kind: "Exploit", module: "multi/handler", startedAt: listener.startedAt, listener });
  }
  return rows;
}
