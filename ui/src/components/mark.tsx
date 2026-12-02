import { Show } from "solid-js";

// Stepped-bridge H monogram: carbon tile with crisp pillars and signal-orange pivot bridge.
export function HaydukMark(props: { size?: number; tile?: boolean; title?: string }) {
  const size = () => props.size ?? 24;
  return (
    <svg width={size()} height={size()} viewBox="0 0 64 64" fill="none"
      aria-hidden={props.title ? undefined : "true"} role={props.title ? "img" : undefined}
      classList={{ mark: !props.tile }}>
      <Show when={props.title}>
        <title>{props.title}</title>
      </Show>
      <rect x="2" y="2" width="60" height="60" rx="14" fill="#111110" stroke="#2a2a28" stroke-width="1.5" />
      <g transform="translate(32 32) scale(0.84) translate(-32 -32)">
        <rect x="9" y="9" width="10" height="22" rx="2" fill="#fafafa" />
        <path d="M11 35 H19 V53 A2 2 0 0 1 17 55 H11 A2 2 0 0 1 9 53 V37 A2 2 0 0 1 11 35 Z" fill="#fafafa" />
        <path d="M47 9 H53 A2 2 0 0 1 55 11 V27 A2 2 0 0 1 53 29 H45 V11 A2 2 0 0 1 47 9 Z" fill="#fafafa" />
        <rect x="45" y="33" width="10" height="22" rx="2" fill="#fafafa" />
        <path d="M19 35 H26.5 A1.5 1.5 0 0 0 28 33.5 V26 A5 5 0 0 1 33 21 H45 V29 H37.5 A1.5 1.5 0 0 0 36 30.5 V38 A5 5 0 0 1 31 43 H19 Z" fill="#f97316" />
      </g>
    </svg>
  );
}
