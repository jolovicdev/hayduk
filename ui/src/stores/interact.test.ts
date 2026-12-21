import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// a socket that answers every command ok, so store flows relying on
// command resolution (attach, detach) run to completion
class FakeSocket {
  static instances: FakeSocket[] = [];
  readyState = 0;
  sent: any[] = [];
  handlers: Record<string, ((ev: any) => void)[]> = {};
  send(data: string) {
    const m = JSON.parse(data);
    this.sent.push(m);
    queueMicrotask(() =>
      this.handlers["message"]?.forEach(h =>
        h({ data: JSON.stringify({ type: "response", id: m.id, ok: true }) })));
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

async function loadInteract() {
  return await import("./interact");
}

describe("interact store team views", () => {
  beforeEach(() => {
    vi.stubGlobal("WebSocket", FakeSocket as any);
    vi.stubGlobal("location", { protocol: "http:", host: "localhost" });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("scopes the active session to this operator's interact updates", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    sock.message({ type: "resource", resource: "interact", operator: "dana", interact: { sid: "1", output: "one" } });
    sock.message({ type: "resource", resource: "interact", operator: "dana", interact: { sid: "2", output: "two" } });
    expect(store.interactSID()).toBe("2");
    expect(store.interactTabs()).toEqual(["1", "2"]);
    expect(store.interactOutputFor("1")).toBe("one");
    expect(store.interactOutput()).toBe("two");
  });

  it("detach falls back to the last tab and re-attaches it", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    sock.message({ type: "resource", resource: "interact", interact: { sid: "1", output: "one" } });
    sock.message({ type: "resource", resource: "interact", interact: { sid: "2", output: "two" } });
    sock.sent.length = 0;

    await store.detach("2"); // close the active tab
    await flush();
    expect(store.interactSID()).toBe("1"); // fell back to the remaining tab
    expect(store.interactTabs()).toEqual(["1"]);
    const methods = sock.sent.map(m => `${m.method}:${m.params?.sid ?? ""}`);
    expect(methods).toContain("session.detach:2");
    expect(methods).toContain("session.attach:1"); // engine follows the visible tab
  });

  it("resetInteract clears every local view on an identity switch", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    sock.message({ type: "resource", resource: "interact", interact: { sid: "1", output: "one" } });
    expect(store.interactTabs()).toHaveLength(1);
    store.resetInteract();
    expect(store.interactSID()).toBe("");
    expect(store.interactTabs()).toEqual([]);
    expect(store.interactOutputFor("1")).toBe("");
  });

  it("ignores sessionOutput for sessions not open in tabs", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    sock.message({ type: "resource", resource: "interact", interact: { sid: "1", output: "one:" } });
    sock.message({ type: "sessionOutput", sid: "99", data: "other operator secret" });
    sock.message({ type: "sessionOutput", sid: "1", data: "ok" });
    expect(store.interactOutputFor("99")).toBe("");
    expect(store.interactOutputFor("1")).toBe("one:ok");
  });

  it("clears active sid on empty interact resource or snapshot", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    sock.message({ type: "resource", resource: "interact", interact: { sid: "1", output: "one" } });
    expect(store.interactSID()).toBe("1");
    sock.message({ type: "resource", resource: "interact", interact: { sid: "", output: "" } });
    expect(store.interactSID()).toBe("");
    sock.message({ type: "snapshot", state: { interact: { sid: "2", output: "two" } } });
    expect(store.interactSID()).toBe("2");
    sock.message({ type: "snapshot", state: {} });
    expect(store.interactSID()).toBe("");
  });

  it("allows closing a stale local tab when session.detach returns not_connected", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    sock.message({ type: "resource", resource: "interact", interact: { sid: "7", output: "stale" } });
    const origSend = sock.send.bind(sock);
    sock.send = (data: string) => {
      const m = JSON.parse(data);
      if (m.method === "session.detach") {
        queueMicrotask(() =>
          sock.handlers["message"]?.forEach(h =>
            h({
              data: JSON.stringify({
                type: "response",
                id: m.id,
                ok: false,
                error: { code: "not_connected", message: "disconnected" },
              }),
            })));
        return;
      }
      origSend(data);
    };
    try {
      await store.detach("7");
      expect(store.interactTabs()).not.toContain("7");
      expect(store.interactOutputFor("7")).toBe("");
    } finally {
      sock.send = origSend;
    }
  });

  it("falls back to remaining tab even when server broadcasts empty InteractUpdate before detach resolves", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    store.resetInteract();
    sock.message({ type: "resource", resource: "interact", interact: { sid: "1", output: "one" } });
    sock.message({ type: "resource", resource: "interact", interact: { sid: "2", output: "two" } });
    sock.sent.length = 0;

    const origSend = sock.send.bind(sock);
    sock.send = (data: string) => {
      const m = JSON.parse(data);
      sock.sent.push(m);
      if (m.method === "session.detach") {
        // Real server pushes InteractUpdate{sid: ""} BEFORE the CommandResponse arrives.
        queueMicrotask(() => {
          sock.message({ type: "resource", resource: "interact", interact: { sid: "", output: "" } });
          sock.message({ type: "response", id: m.id, ok: true });
        });
        return;
      }
      queueMicrotask(() => sock.message({ type: "response", id: m.id, ok: true }));
    };
    try {
      await store.detach("2");
      await flush();
      expect(store.interactSID()).toBe("1");
      expect(store.interactTabs()).toEqual(["1"]);
      const methods = sock.sent.map(m => `${m.method}:${m.params?.sid ?? ""}`);
      expect(methods).toContain("session.attach:1");
    } finally {
      sock.send = origSend;
    }
  });

  it("preserves restored interaction state arriving during operator switch and rolls back on failure", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    store.resetInteract();
    sock.message({ type: "resource", resource: "interact", operator: "alice", interact: { sid: "1", output: "a1" } });
    sock.message({ type: "resource", resource: "interact", operator: "alice", interact: { sid: "2", output: "a2" } });

    const failed = store.beginInteractSwitch("bad");
    sock.message({ type: "resource", resource: "interact", operator: "alice", interact: { sid: "1", output: "stale" } });
    failed.rollback();
    expect(store.interactSID()).toBe("2");
    expect(store.interactTabs()).toEqual(["1", "2"]);
    expect(store.interactOutputFor("2")).toBe("a2");

    const sw = store.beginInteractSwitch("bob");
    sock.message({ type: "resource", resource: "interact", operator: "alice", interact: { sid: "2", output: "stale-alice" } });
    sock.message({ type: "resource", resource: "interact", operator: "bob", interact: { sid: "5", output: "bob-out" } });
    sw.commit();
    expect(store.interactSID()).toBe("5");
    expect(store.interactTabs()).toEqual(["5"]);
    expect(store.interactOutput()).toBe("bob-out");
    expect(store.interactOutputFor("1")).toBe("");
  });

  it("ignores delayed attach and detach responses from the previous operator after switching", async () => {
    const store = await loadInteract();
    const sock = FakeSocket.instances[0]!;
    sock.open();
    store.resetInteract();
    sock.message({ type: "resource", resource: "interact", operator: "alice", interact: { sid: "1", output: "a1" } });
    sock.message({ type: "resource", resource: "interact", operator: "alice", interact: { sid: "2", output: "a2" } });

    const pendingResponses: Array<() => void> = [];
    const origSend = sock.send.bind(sock);
    sock.send = (data: string) => {
      const m = JSON.parse(data);
      sock.sent.push(m);
      pendingResponses.push(() => sock.message({ type: "response", id: m.id, ok: true }));
    };
    try {
      const pAttach = store.attach("9");
      const pDetach = store.detach("2");
      sock.sent.length = 0;

      const sw = store.beginInteractSwitch("bob");
      sock.message({ type: "resource", resource: "interact", operator: "bob", interact: { sid: "5", output: "bob-out" } });
      sw.commit();

      while (pendingResponses.length) pendingResponses.shift()!();
      await Promise.all([pAttach, pDetach]);
      await flush();

      expect(store.interactSID()).toBe("5");
      expect(store.interactTabs()).toEqual(["5"]);
      expect(store.interactOutput()).toBe("bob-out");
      expect(sock.sent).toEqual([]);
    } finally {
      sock.send = origSend;
    }
  });
});
