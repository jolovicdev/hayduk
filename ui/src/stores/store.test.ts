import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

class FakeSocket {
  static instances: FakeSocket[] = [];
  readyState = 0;
  sent: any[] = [];
  onSend?: (m: any, sock: FakeSocket) => void;
  handlers: Record<string, ((ev: any) => void)[]> = {};
  send(data: string) {
    const m = JSON.parse(data);
    this.sent.push(m);
    this.onSend?.(m, this);
  }
  close() {}
  open() {
    this.readyState = 1;
    this.handlers["open"]?.forEach(h => h({}));
  }
  message(data: any) {
    this.handlers["message"]?.forEach(h => h({ data: JSON.stringify(data) }));
  }
  addEventListener(kind: string, h: (ev: any) => void) {
    (this.handlers[kind] ??= []).push(h);
  }
  constructor() {
    FakeSocket.instances.push(this);
  }
}

const flush = () => new Promise(r => setTimeout(r, 0));

describe("campaign store", () => {
  beforeEach(() => {
    vi.stubGlobal("WebSocket", FakeSocket as any);
    vi.stubGlobal("location", { protocol: "http:", host: "localhost" });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("clears stale operator identity when hello.team is false", async () => {
    const { currentOperator, setOperator } = await import("../ws/client");
    const { teamReady } = await import("./store");
    const sock = FakeSocket.instances[0]!;
    sock.open();
    setOperator("stale-team-name");
    expect(currentOperator()).toBe("stale-team-name");
    sock.message({ type: "hello", proto: 1, version: "1.5.0", team: false });
    expect(currentOperator()).toBe("");
    expect(teamReady()).toBe(true);
  });

  it("does not replace campaignState on console or interact resource updates", async () => {
    const { campaignState } = await import("./store");
    const sock = FakeSocket.instances[0]!;
    sock.open();
    const before = campaignState();
    sock.message({ type: "resource", resource: "console", console: { output: "msf6 > " } });
    sock.message({ type: "resource", resource: "interact", interact: { sid: "1", output: "hi" } });
    expect(campaignState()).toBe(before);
  });

  it("auto-joins saved operator in shared-token team mode and handles rejection", async () => {
    const storage = new Map<string, string>([["hayduk.operator", "milo"]]);
    vi.stubGlobal("localStorage", {
      getItem: (k: string) => storage.get(k) ?? null,
      setItem: (k: string, v: string) => { storage.set(k, v); },
      removeItem: (k: string) => { storage.delete(k); },
    });
    const { currentOperator, setOperator } = await import("../ws/client");
    const { teamJoinError, teamJoining, teamReady } = await import("./store");
    const sock = FakeSocket.instances[0]!;
    sock.open();
    setOperator("");
    sock.sent.length = 0;

    sock.onSend = (m, s) => {
      if (m.method === "operator.join") {
        queueMicrotask(() => s.message({ type: "response", id: m.id, ok: true }));
      }
    };
    sock.message({ type: "hello", proto: 1, version: "1.5.0", team: true });
    expect(teamJoining()).toBe(true);
    expect(teamReady()).toBe(false);
    await flush();
    expect(currentOperator()).toBe("milo");
    expect(teamJoining()).toBe(false);
    expect(teamReady()).toBe(true);
    expect(teamJoinError()).toBe("");

    sock.onSend = (m, s) => {
      if (m.method === "operator.join") {
        queueMicrotask(() => s.message({
          type: "response", id: m.id, ok: false, error: { code: "bad_params", message: "invalid name" },
        }));
      }
    };
    sock.message({ type: "hello", proto: 1, version: "1.5.0", team: true });
    await flush();
    expect(currentOperator()).toBe("");
    expect(storage.has("hayduk.operator")).toBe(false);
    expect(teamReady()).toBe(false);
    expect(teamJoinError()).toContain("invalid name");
    sock.onSend = undefined;
  });
});
