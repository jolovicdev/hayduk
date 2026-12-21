import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

class FakeSocket {
  static instances: FakeSocket[] = [];
  readyState = 0;
  handlers: Record<string, ((ev: any) => void)[]> = {};
  send() {}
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

describe("console store", () => {
  beforeEach(() => {
    vi.stubGlobal("WebSocket", FakeSocket as any);
    vi.stubGlobal("location", { protocol: "http:", host: "localhost" });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("clears output and resets prompt when a console resource update has missing or null console", async () => {
    const { consoleOutput, consolePrompt } = await import("./console");
    const sock = FakeSocket.instances[0]!;
    sock.open();
    sock.message({ type: "resource", resource: "console", console: { output: "banner\nmsf6 exploit(ssh) > " } });
    expect(consoleOutput()).toBe("banner\n");
    expect(consolePrompt()).toBe("msf6 exploit(ssh) > ");
    sock.message({ type: "resource", resource: "console", console: null });
    expect(consoleOutput()).toBe("");
    expect(consolePrompt()).toBe("msf > ");
    sock.message({ type: "resource", resource: "console", console: { output: "again\nmsf6 > " } });
    expect(consoleOutput()).toBe("again\n");
    sock.message({ type: "resource", resource: "console" });
    expect(consoleOutput()).toBe("");
    expect(consolePrompt()).toBe("msf > ");
  });
});
