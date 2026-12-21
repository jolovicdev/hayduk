import { createSignal } from "solid-js";
import { CommandError } from "../ws/client";
import { ws } from "../ws/singleton";

const CAP = 128_000;
const KEY = "hayduk.session-tabs";

const [sid, setSid] = createSignal("");
const [tabs, setTabs] = createSignal<string[]>(loadTabs());
const [outputs, setOutputs] = createSignal<Record<string, string>>({});
const detaching = new Set<string>();
let pendingAttach = "";
let switchingTarget = "";
let epoch = 0;

function loadTabs(): string[] {
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(KEY) ?? "[]");
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === "string") : [];
  } catch { return []; }
}

function saveTabs() {
  try { localStorage.setItem(KEY, JSON.stringify(tabs())); } catch { /* unavailable */ }
}

function ensureTab(id: string) {
  if (tabs().includes(id)) return;
  setTabs(prev => [...prev, id]);
  if (!switchingTarget) saveTabs();
}

function syncInteract(nextSid: string, output: string) {
  if (!nextSid) {
    if (detaching.size > 0 || pendingAttach !== "") return;
    setSid("");
    return;
  }
  if (pendingAttach === nextSid) pendingAttach = "";
  setOutputs(prev => ({ ...prev, [nextSid]: output }));
  ensureTab(nextSid);
  setSid(nextSid);
}

ws.on("sessionOutput", (m) => {
  if (!m?.sid || !tabs().includes(m.sid)) return;
  const target: string = m.sid;
  setOutputs(prev => {
    const next = (prev[target] ?? "") + (m.data ?? "");
    return { ...prev, [target]: next.length > CAP ? next.slice(next.length - CAP) : next };
  });
});
ws.on("resource", (m) => {
  if (m.resource !== "interact") return;
  if (switchingTarget && m.operator && m.operator !== switchingTarget) return;
  syncInteract(m.interact?.sid ?? "", m.interact?.output ?? "");
});
ws.on("snapshot", (m) => {
  if (switchingTarget && m.operator && m.operator !== switchingTarget) return;
  syncInteract(m.state?.interact?.sid ?? "", m.state?.interact?.output ?? "");
});

export async function attach(sessionId: string) {
  const opEpoch = epoch;
  pendingAttach = sessionId;
  try {
    await ws.command("session.attach", { sid: sessionId });
    if (epoch !== opEpoch) return;
    ensureTab(sessionId);
    setSid(sessionId);
  } finally {
    if (epoch === opEpoch && pendingAttach === sessionId) pendingAttach = "";
  }
}

export async function detach(targetSid?: string) {
  const target = targetSid ?? sid();
  if (!target) return;
  const opEpoch = epoch;
  const wasActive = sid() === target;
  detaching.add(target);
  try {
    await ws.command("session.detach", { sid: target });
  } catch (err) {
    if (epoch !== opEpoch) return;
    if (!(err instanceof CommandError) || err.code !== "not_connected") throw err;
  } finally {
    if (epoch === opEpoch) detaching.delete(target);
  }
  if (epoch !== opEpoch) return;
  setTabs(prev => prev.filter(t => t !== target));
  saveTabs();
  setOutputs(prev => { const next = { ...prev }; delete next[target]; return next; });
  if (wasActive && (sid() === target || sid() === "")) {
    const fallback = tabs().at(-1) ?? "";
    setSid(fallback);
    if (fallback) void attach(fallback).catch(() => {});
  }
}

export function beginInteractSwitch(targetOperator: string): { commit(): void; rollback(): void } {
  const prev = { sid: sid(), tabs: [...tabs()], outputs: { ...outputs() } };
  const switchEpoch = ++epoch;
  switchingTarget = targetOperator;
  detaching.clear();
  pendingAttach = "";
  setTabs([]);
  setOutputs({});
  setSid("");
  return {
    commit() {
      if (epoch === switchEpoch && switchingTarget === targetOperator) switchingTarget = "";
      saveTabs();
    },
    rollback() {
      epoch++;
      if (switchingTarget === targetOperator) switchingTarget = "";
      detaching.clear();
      pendingAttach = "";
      setTabs(prev.tabs);
      setOutputs(prev.outputs);
      setSid(prev.sid);
      saveTabs();
    },
  };
}

export function resetInteract() {
  epoch++;
  switchingTarget = "";
  detaching.clear();
  pendingAttach = "";
  setTabs([]);
  saveTabs();
  setOutputs({});
  setSid("");
}

export function activateTab(sessionId: string) {
  if (!tabs().includes(sessionId)) return;
  const opEpoch = epoch;
  void attach(sessionId).catch(() => {
    if (epoch === opEpoch && tabs().includes(sessionId)) setSid(sessionId);
  });
}

export function write(data: string, targetSid?: string) {
  return ws.command("session.write", { sid: targetSid ?? sid(), data });
}

export const interactSID = sid;
export const interactTabs = tabs;
export const interactOutput = () => outputs()[sid()] ?? "";
export const interactOutputFor = (sessionId: string) => outputs()[sessionId] ?? "";
