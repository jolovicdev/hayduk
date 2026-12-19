export type OsFamily = "win" | "linux" | "apple" | "android" | "other";

const PH_CLASS: Record<OsFamily, string> = {
  win: "ph-fill ph-windows-logo",
  linux: "ph-fill ph-linux-logo",
  apple: "ph-fill ph-apple-logo",
  android: "ph-fill ph-android-logo",
  other: "ph ph-hard-drives",
};
const PH_MONITOR_CLASS = "ph ph-monitor";
const PH_OS_CHAR: Record<OsFamily, string> = {
  win: "\ue692", linux: "\ueb02", apple: "\ue516", android: "\ue008", other: "\ue2a0",
};
const LINUX_KEYS = ["linux", "ubuntu", "debian", "centos", "fedora", "alpine", "rocky", "rhel", "kali", "arch", "bsd", "unix"];

export function detectOsFamily(host: { osName?: string; osFlavor?: string } | undefined): OsFamily {
  const s = `${host?.osName ?? ""} ${host?.osFlavor ?? ""}`.toLowerCase();
  if (s.includes("win")) return "win";
  if (s.includes("android")) return "android";
  if (s.includes("mac") || s.includes("darwin") || s.includes("apple") || s.includes("ios")) return "apple";
  if (LINUX_KEYS.some(k => s.includes(k))) return "linux";
  return "other";
}

export function OsHardwareGlyph(props: { family: OsFamily; state?: "access" | "login" | "idle" }) {
  const glyphClass = () => (props.family === "other" ? "hw-os-glyph ph" : "hw-os-glyph ph-fill");
  return (
    <g class={`hw-tile ${props.family} ${props.state ?? "idle"}`}
      data-monitor-icon={PH_MONITOR_CLASS} data-os-icon={PH_CLASS[props.family]}>
      <rect class="hw-bg" width="42" height="42" rx="7" />
      <text class={`hw-monitor ${PH_MONITOR_CLASS}`} x="21" y="22" text-anchor="middle" dominant-baseline="central">{"\ue32e"}</text>
      <text class={`${glyphClass()} ${props.family}`} x="21" y="19.3" text-anchor="middle" dominant-baseline="central">{PH_OS_CHAR[props.family]}</text>
      {(props.state === "access" || props.state === "login") && <circle class={`hw-led ${props.state}`} cx="36.5" cy="5.5" r="4" />}
    </g>
  );
}

export const OsIconBadge = (props: { family: OsFamily; state?: "access" | "login" | "idle"; size?: number }) => (
  <svg class="os-hw-svg" width={props.size ?? 38} height={props.size ?? 38} viewBox="0 0 42 42" aria-hidden="true">
    <OsHardwareGlyph family={props.family} state={props.state} />
  </svg>
);
