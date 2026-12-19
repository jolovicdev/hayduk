import { Show, createEffect, createSignal, on } from "solid-js";
import { applyCompletion, pushHistory, recallHistory } from "./consoleInput";

export function ConsoleView(props: {
  output: () => string;
  prompt: string;
  busy: boolean;
  write: (cmd: string, target?: string) => void;
  tabComplete: (line: string) => Promise<string[]>;
  target?: () => string;
  placeholder?: string;
}) {
  const [input, setInput] = createSignal("");
  const [history, setHistory] = createSignal<string[]>([]);
  const [histIdx, setHistIdx] = createSignal(-1);
  let scrollEl: HTMLDivElement | undefined;
  let inputEl: HTMLInputElement | undefined;
  let stick = true;
  let restoreFocus = false;

  const onScroll = () => {
    if (scrollEl) stick = scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight <= 48;
  };

  createEffect(() => { props.output(); if (scrollEl && stick) scrollEl.scrollTop = scrollEl.scrollHeight; });

  createEffect(on(() => props.busy, (busy, prevBusy) => {
    if (busy) { if (document.activeElement === inputEl) restoreFocus = true; }
    else if (prevBusy && restoreFocus) {
      restoreFocus = false;
      const a = document.activeElement;
      if (a === document.body || a === null || scrollEl?.contains(a)) inputEl?.focus();
    }
  }));

  createEffect(on(() => props.target?.() ?? "", () => {
    setInput(""); setHistory([]); setHistIdx(-1); stick = true;
    if (scrollEl) scrollEl.scrollTop = scrollEl.scrollHeight;
  }, { defer: true }));

  function submit() {
    if (props.busy) return;
    const cmd = input();
    if (!cmd.trim()) { setInput(""); return; }
    if (document.activeElement === inputEl) restoreFocus = true;
    stick = true;
    props.write(cmd, props.target?.());
    setHistory(h => pushHistory(h, cmd));
    setHistIdx(-1);
    setInput("");
  }

  async function onKey(e: KeyboardEvent) {
    if (props.busy) return;
    if (e.key === "Enter") { e.preventDefault(); submit(); }
    else if (e.key === "Tab") {
      e.preventDefault();
      const line = input();
      if (!(line.split(/\s+/).at(-1) ?? "")) return;
      try {
        const opts = await props.tabComplete(line);
        if (input() !== line) return;
        const done = applyCompletion(line, opts);
        if (done !== null) setInput(done);
      } catch { /* best-effort */ }
    } else if (e.key === "ArrowUp" || e.key === "ArrowDown") {
      e.preventDefault();
      const h = history();
      if (!h.length) return;
      const r = recallHistory(h, histIdx(), e.key === "ArrowUp" ? "up" : "down");
      setHistIdx(r.idx);
      setInput(r.text);
    }
  }

  return (
    <div class="console" ref={scrollEl} onScroll={onScroll} onClick={(e) => {
      if (!window.getSelection()?.toString() && !props.busy && e.target !== inputEl) inputEl?.focus();
    }}>
      <Show when={props.output()}><pre class="console-out">{props.output()}</pre></Show>
      <div class="inputline">
        <span class="pr">{props.prompt}</span>
        <input ref={inputEl} value={input()} disabled={props.busy}
          onInput={(e) => setInput(e.currentTarget.value)} onKeyDown={(e) => void onKey(e)}
          placeholder={props.busy ? "framework is busy" : (props.placeholder ?? "type a framework command")}
          autocomplete="off" spellcheck={false} />
        <Show when={props.busy}><span class="cl dim" aria-live="polite">busy</span></Show>
      </div>
    </div>
  );
}
