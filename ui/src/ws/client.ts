import { createSignal } from "solid-js";

type Handler = (msg: any) => void;

export interface WSClient {
  status(): "connecting" | "open" | "closed";
  command<T = unknown>(method: string, params?: unknown): Promise<T>;
  on(type: string, h: Handler): () => void;
}

export class CommandError extends Error {
  constructor(public code: string, message: string) { super(message); }
}

const PROTO_VERSION = 1;
export const MAX_WS_COMMAND_BYTES = 8 * 1024 * 1024;
const utf8Encoder = new TextEncoder();

export const wsURL = (loc: { protocol: string; host: string } = location): string =>
  `${loc.protocol === "https:" ? "wss" : "ws"}://${loc.host}/ws`;

const [operatorSignal, setOperatorSignal] = createSignal("");
export const setOperator = (name: string) => setOperatorSignal(name);
export const currentOperator = () => operatorSignal();

export function encodeCommandFrame(id: number, method: string, params?: unknown, operator = operatorSignal()): { frame: string; bytes: number } {
  const frame = JSON.stringify({ type: "command", id, method, params, ...(operator ? { operator } : {}) });
  return { frame, bytes: utf8Encoder.encode(frame).length };
}

export function createWS(): WSClient {
  let sock: WebSocket | null = null;
  let nextId = 1;
  let backoff = 500;
  const pending = new Map<number, { resolve: (v: any) => void; reject: (e: any) => void }>();
  const handlers = new Map<string, Set<Handler>>();
  const state = { status: "connecting" as "connecting" | "open" | "closed" };

  function dispatch(type: string, msg: any) {
    handlers.get(type)?.forEach(h => {
      try { h(msg); } catch (err) { console.error(`ws handler for "${type}" failed`, err); }
    });
  }

  function connect() {
    state.status = "connecting";
    sock = new WebSocket(wsURL());
    let fatal = false;
    sock.addEventListener("open", () => {
      state.status = "open";
      backoff = 500;
      dispatch("open", {});
    });
    sock.addEventListener("message", (ev) => {
      let msg: any;
      try { msg = JSON.parse(ev.data); } catch { console.warn("unparseable ws message", ev.data); return; }
      if (msg?.type === "hello") {
        if (typeof msg.proto === "number" && msg.proto !== PROTO_VERSION) {
          fatal = true;
          dispatch("proto_mismatch", { proto: msg.proto, version: msg.version });
          try { sock?.close(); } catch { /* closing */ }
          return;
        }
        dispatch("hello", msg);
      } else if (msg?.type === "response") {
        const p = pending.get(msg.id);
        pending.delete(msg.id);
        if (!p) return;
        if (msg.ok) p.resolve(msg.data);
        else p.reject(new CommandError(msg.error?.code ?? "internal", msg.error?.message ?? ""));
      } else if (msg?.type) {
        dispatch(msg.type, msg);
      } else {
        console.warn("ws message without type", msg);
      }
    });
    sock.addEventListener("close", () => {
      state.status = "closed";
      const err = new CommandError("disconnected", "connection to hayduk lost");
      pending.forEach(p => p.reject(err));
      pending.clear();
      dispatch("closed", {});
      if (!fatal) {
        setTimeout(connect, backoff);
        backoff = Math.min(backoff * 2, 8000);
      }
    });
  }
  connect();

  return {
    status: () => state.status,
    command<T>(method: string, params?: unknown): Promise<T> {
      const id = nextId++;
      return new Promise<T>((resolve, reject) => {
        if (!sock || sock.readyState !== 1) {
          reject(new CommandError("disconnected", "connection to hayduk is not open"));
          return;
        }
        let encoded: { frame: string; bytes: number };
        try {
          encoded = encodeCommandFrame(id, method, params);
        } catch (err: any) {
          reject(new CommandError("bad_params", `failed to encode command: ${err?.message ?? err}`));
          return;
        }
        if (encoded.bytes > MAX_WS_COMMAND_BYTES) {
          reject(new CommandError("bad_params", "command exceeds the 8 MiB WebSocket message limit"));
          return;
        }
        pending.set(id, { resolve, reject });
        try {
          sock.send(encoded.frame);
        } catch (err: any) {
          pending.delete(id);
          reject(new CommandError("disconnected", `send failed: ${err?.message ?? err}`));
        }
      });
    },
    on(type: string, h: Handler) {
      let set = handlers.get(type);
      if (!set) handlers.set(type, (set = new Set()));
      set.add(h);
      return () => set.delete(h);
    },
  };
}
