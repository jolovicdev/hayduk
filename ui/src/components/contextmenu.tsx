import { onCleanup, onMount } from "solid-js";

export type MenuItem = {
  head?: string; sub?: string; icon?: string; label?: string; hint?: string;
  danger?: boolean; sep?: boolean; fn?: () => void;
};

const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));

export const buildMenuHTML = (items: MenuItem[]): string => items.map(it => {
  if (it.sep) return '<div class="csep"></div>';
  if (it.head) return `<div class="chead"><div class="chn">${esc(it.head)}</div>${it.sub ? `<div class="chi">${esc(it.sub)}</div>` : ""}</div>`;
  return `<button class="citem${it.danger ? " danger" : ""}" role="menuitem">` +
    (it.icon ? `<i class="ph ph-${esc(it.icon)}"></i>` : "<i></i>") +
    `<span>${esc(it.label ?? "")}</span>` +
    (it.hint ? `<span class="hint">${esc(it.hint)}</span>` : "") + "</button>";
}).join("");

let menuEl: HTMLDivElement | null = null;
let menuOpener: HTMLElement | null = null;

export function closeContextMenu() {
  if (menuEl) {
    menuEl.classList.remove("show");
    if (menuEl.contains(document.activeElement)) menuOpener?.focus();
    menuEl.innerHTML = "";
  }
  menuOpener = null;
}

export const contextMenuOpen = () => menuEl?.classList.contains("show") ?? false;
export const placeMenu = (x: number, y: number, w: number, h: number, vw: number, vh: number) => ({
  x: Math.max(0, Math.min(x, vw - w - 8)),
  y: Math.max(0, Math.min(y, vh - h - 8)),
});
export const actionableItems = (items: MenuItem[]) => items.filter(it => !it.sep && !it.head);

export function openContextMenuFor(e: MouseEvent, items: MenuItem[]) {
  e.preventDefault();
  e.stopImmediatePropagation();
  openContextMenu(e.clientX, e.clientY, items);
}

export function openContextMenu(x: number, y: number, items: MenuItem[]) {
  if (!menuEl) return;
  menuOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  menuEl.innerHTML = buildMenuHTML(items);
  const list = actionableItems(items);
  menuEl.querySelectorAll<HTMLButtonElement>("button.citem").forEach((btn, i) => {
    const it = list[i];
    if (it?.fn) btn.addEventListener("click", () => { closeContextMenu(); it.fn!(); });
  });
  menuEl.classList.add("show");
  const pos = placeMenu(x, y, menuEl.offsetWidth, menuEl.offsetHeight, window.innerWidth, window.innerHeight);
  menuEl.style.left = `${pos.x}px`;
  menuEl.style.top = `${pos.y}px`;
}

export function ContextMenuRoot() {
  let el!: HTMLDivElement;
  onMount(() => {
    menuEl = el;
    const closeIfOutside = (e: Event) => {
      if (!(e.target instanceof Element) || !e.target.closest("#ctx")) closeContextMenu();
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (!contextMenuOpen()) return;
      if (e.key === "Escape") { e.preventDefault(); e.stopImmediatePropagation(); closeContextMenu(); return; }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        e.stopImmediatePropagation();
        const btns = [...el.querySelectorAll<HTMLButtonElement>("button.citem:not([disabled])")];
        if (!btns.length) return;
        const cur = btns.indexOf(document.activeElement as HTMLButtonElement);
        const next = e.key === "ArrowDown" ? (cur < 0 ? 0 : (cur + 1) % btns.length) : (cur <= 0 ? btns.length - 1 : cur - 1);
        btns[next]?.focus();
      }
    };
    document.addEventListener("click", closeIfOutside);
    document.addEventListener("contextmenu", closeIfOutside);
    document.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("blur", closeContextMenu);
    window.addEventListener("resize", closeContextMenu);
    onCleanup(() => {
      document.removeEventListener("click", closeIfOutside);
      document.removeEventListener("contextmenu", closeIfOutside);
      document.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("blur", closeContextMenu);
      window.removeEventListener("resize", closeContextMenu);
      if (menuEl === el) menuEl = null;
    });
  });
  return <div class="ctx" ref={el} id="ctx" role="menu"></div>;
}
