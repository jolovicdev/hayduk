import { JSX, createUniqueId, onCleanup, onMount } from "solid-js";
import { contextMenuOpen } from "./contextmenu";
import { escapeCloser } from "./escape";

const FOCUS_SEL = 'button, input, select, textarea, a[href], [tabindex]:not([tabindex="-1"])';

export function Modal(props: { title: string; onClose: () => void; children: JSX.Element; width?: string }) {
  let card: HTMLDivElement | undefined;
  const titleId = createUniqueId();
  onMount(() => {
    const prev = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    card?.focus();
    const onKey = escapeCloser({ onClose: props.onClose, overlayOpen: contextMenuOpen });
    const trapTab = (e: KeyboardEvent) => {
      if (e.key !== "Tab" || !card) return;
      const els = [...card.querySelectorAll<HTMLElement>(FOCUS_SEL)].filter(el =>
        !el.hasAttribute("disabled") && !el.hasAttribute("hidden") &&
        el.getAttribute("type") !== "hidden" && !el.closest("[hidden]") && el.offsetParent !== null,
      );
      if (!els.length) return;
      const first = els[0]!, last = els[els.length - 1]!, active = document.activeElement;
      if (e.shiftKey && (active === first || active === card || !card.contains(active))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (active === last || active === card || !card.contains(active))) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("keydown", trapTab, true);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("keydown", trapTab, true);
      prev?.focus();
    });
  });
  return (
    <div class="modalback show" onClick={(e) => { if (e.target === e.currentTarget) props.onClose(); }}>
      <div class="modal" role="dialog" aria-modal="true" aria-labelledby={titleId} ref={card} tabIndex={-1}
        style={props.width ? `width:${props.width}` : undefined}>
        <div class="mhead">
          <div><div class="mtitle" id={titleId}>{props.title}</div></div>
          <button class="zbtn" onClick={props.onClose} aria-label="Close"><i class="ph ph-x"></i></button>
        </div>
        {props.children}
      </div>
    </div>
  );
}
