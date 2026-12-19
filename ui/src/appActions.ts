export const MAX_BULK_CONCURRENCY = 4;

export function deleteHostsAction(opts: {
  command: (method: string, params?: unknown) => Promise<unknown>;
  workspace: () => string;
  onDeleted: (succeeded: string[]) => void;
  flash: (msg: string) => void;
  concurrency?: number;
}): (addrs: string[]) => Promise<void> {
  return async (addrs: string[]) => {
    const unique = [...new Set(addrs)];
    if (!unique.length) return;
    const originWorkspace = opts.workspace();
    const succeeded: string[] = [];
    let aborted = false;
    let cursor = 0;
    const workers = Math.min(Math.max(1, opts.concurrency ?? MAX_BULK_CONCURRENCY), unique.length);
    await Promise.all(Array.from({ length: workers }, async () => {
      while (cursor < unique.length) {
        if (opts.workspace() !== originWorkspace) {
          aborted = true;
          return;
        }
        const address = unique[cursor++]!;
        try {
          await opts.command("db.host_delete", originWorkspace ? { address, workspace: originWorkspace } : { address });
          succeeded.push(address);
        } catch {
          if (opts.workspace() !== originWorkspace) {
            aborted = true;
            return;
          }
        }
      }
    }));
    const workspaceChanged = aborted || opts.workspace() !== originWorkspace;
    if (!workspaceChanged && succeeded.length > 0) opts.onDeleted(succeeded);
    if (workspaceChanged) {
      opts.flash(`deleted ${succeeded.length} of ${unique.length} hosts (stopped after workspace switch)`);
      return;
    }
    const failed = unique.length - succeeded.length;
    opts.flash(failed > 0
      ? `deleted ${succeeded.length} of ${unique.length} hosts (${failed} failed)`
      : `deleted ${unique.length} host${unique.length === 1 ? "" : "s"}`);
  };
}

// switchWorkspaceAction builds the workspace.set flow. The old workspace's
// hosts do not exist in the new one, so a successful switch must drop the
// host selection before anything can target a stale host.
export function switchWorkspaceAction(opts: {
  command: (method: string, params?: unknown) => Promise<unknown>;
  onSwitched: () => void;
  flash: (msg: string) => void;
}): (name: string) => Promise<void> {
  return async (name: string) => {
    try {
      await opts.command("workspace.set", { name });
      opts.onSwitched();
      opts.flash(`switched to workspace ${name}`);
    } catch (e: any) {
      opts.flash(e?.message ?? "workspace switch failed");
    }
  };
}
