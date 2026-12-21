import { describe, expect, it } from "vitest";
import { deleteHostsAction, switchWorkspaceAction } from "./appActions";

describe("switchWorkspaceAction", () => {
  it("drops the host selection after a successful switch", async () => {
    const events: string[] = [];
    const sw = switchWorkspaceAction({
      command: async () => [],
      onSwitched: () => events.push("selection-dropped"),
      flash: m => events.push(m),
    });
    await sw("lab");
    expect(events).toEqual(["selection-dropped", "switched to workspace lab"]);
  });

  it("keeps the selection and flashes when the switch fails", async () => {
    const events: string[] = [];
    const sw = switchWorkspaceAction({
      command: async () => { throw new Error("no workspace"); },
      onSwitched: () => events.push("selection-dropped"),
      flash: m => events.push(m),
    });
    await sw("gone");
    expect(events).toEqual(["no workspace"]);
  });
});

describe("deleteHostsAction", () => {
  it("bounds concurrent db.host_delete commands and retains failed addresses", async () => {
    let inFlight = 0;
    let peak = 0;
    const deleted: string[] = [];
    const flashes: string[] = [];
    const selected = new Set(Array.from({ length: 12 }, (_, i) => `10.0.0.${i + 1}`));
    const del = deleteHostsAction({
      concurrency: 4,
      workspace: () => "alpha",
      command: async (_method, params: any) => {
        expect(params.workspace).toBe("alpha");
        inFlight++;
        peak = Math.max(peak, inFlight);
        await new Promise(r => setTimeout(r, 5));
        inFlight--;
        if (params.address === "10.0.0.3" || params.address === "10.0.0.10") {
          throw new Error("db error");
        }
      },
      onDeleted: (succeeded) => {
        deleted.push(...succeeded);
        succeeded.forEach(a => selected.delete(a));
      },
      flash: (m) => flashes.push(m),
    });

    await del([...selected]);
    expect(peak).toBeLessThanOrEqual(4);
    expect(deleted).toHaveLength(10);
    expect([...selected].sort()).toEqual(["10.0.0.10", "10.0.0.3"]);
    expect(flashes).toEqual(["deleted 10 of 12 hosts (2 failed)"]);
  });

  it("aborts queued host deletions when the active workspace changes mid-batch", async () => {
    let wsName = "alpha";
    const sent: Array<{ address: string; workspace?: string }> = [];
    const onDeletedCalls: string[][] = [];
    const flashes: string[] = [];
    const del = deleteHostsAction({
      concurrency: 2,
      workspace: () => wsName,
      command: async (_method, params: any) => {
        sent.push(params);
        await new Promise(r => setTimeout(r, 5));
        wsName = "beta";
      },
      onDeleted: (succeeded) => onDeletedCalls.push(succeeded),
      flash: (m) => flashes.push(m),
    });

    await del(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]);
    expect(sent).toHaveLength(2);
    expect(sent.every(p => p.workspace === "alpha")).toBe(true);
    expect(onDeletedCalls).toEqual([]);
    expect(flashes).toEqual(["deleted 2 of 5 hosts (stopped after workspace switch)"]);
  });
});
