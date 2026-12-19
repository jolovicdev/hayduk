import { createSignal, onCleanup } from "solid-js";

export function Splitter(props: { area: "lsp" | "rsp" | "nsp"; onDelta: (dx: number, dy: number) => void; onEnd?: () => void }) {
  let el!: HTMLDivElement;
  const [active, setActive] = createSignal(false);
  let last: { x: number; y: number } | null = null;
  let accX = 0, accY = 0, frame = 0;

  function flush() {
    frame = 0;
    if (!accX && !accY) return;
    const dx = accX, dy = accY;
    accX = accY = 0;
    props.onDelta(dx, dy);
  }
  function endDrag() {
    if (!last) return;
    if (frame) { cancelAnimationFrame(frame); flush(); }
    last = null;
    setActive(false);
    props.onEnd?.();
  }
  onCleanup(() => { if (frame) cancelAnimationFrame(frame); });

  return (
    <div ref={el} class={`splitter ${props.area}`} classList={{ active: active() }}
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        last = { x: e.clientX, y: e.clientY };
        el.setPointerCapture(e.pointerId);
        setActive(true);
      }}
      onPointerMove={(e) => {
        if (!last) return;
        accX += e.clientX - last.x;
        accY += e.clientY - last.y;
        last = { x: e.clientX, y: e.clientY };
        if (!frame) frame = requestAnimationFrame(flush);
      }}
      onPointerUp={endDrag} onPointerCancel={endDrag} />
  );
}
