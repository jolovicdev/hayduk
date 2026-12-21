import { createSignal } from "solid-js";
import type { EventEntry, EventMsg } from "../protocol/types";
import { ws } from "../ws/singleton";

const [list, setList] = createSignal<EventEntry[]>([]);
const [gap, setGap] = createSignal(false);
const [unreadChat, setUnreadChat] = createSignal(0);
let lastSeq = 0;
const CAP = 2000;

export function appendEvent(m: EventMsg) {
  if (lastSeq && m.seq !== lastSeq + 1) setGap(true);
  lastSeq = m.seq;
  if (m.level === "chat") setUnreadChat(n => n + 1);
  const entry: EventEntry = {
    seq: m.seq,
    time: m.time || new Date().toISOString(),
    level: m.level,
    text: m.text,
    ...(m.operator ? { operator: m.operator } : {}),
    ...(m.workspace ? { workspace: m.workspace } : {}),
  };
  setList(prev => {
    const next = [entry, ...prev];
    return next.length > CAP ? next.slice(0, CAP) : next;
  });
}

export function syncEvents(entries: EventEntry[] | undefined) {
  lastSeq = entries?.at(-1)?.seq ?? 0;
  setGap(false);
  setList((entries ?? []).slice().reverse());
}

export const markChatRead = () => setUnreadChat(0);

ws.on("event", appendEvent);
ws.on("snapshot", (m) => syncEvents(m.state?.events));

export { list as events, gap as eventGap, unreadChat };
