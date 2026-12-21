export const formatOs = (h: { osName?: string; osFlavor?: string; osVersion?: string }, fallback = "unknown") =>
  [h.osName, h.osFlavor, h.osVersion].filter(Boolean).join(" ") || fallback;

export function osBadge(h: { osName?: string }): { key: "win" | "linux" | "other"; label: string } {
  const n = (h.osName || "").toLowerCase();
  if (n.includes("windows")) {
    return {
      key: "win",
      label: (h.osName || "windows").replace("Microsoft Windows", "WIN").replace("Windows Server", "SRV").replace("Windows", "WIN").toUpperCase(),
    };
  }
  const key = ["linux", "ubuntu", "debian", "centos", "red hat", "redhat", "fedora", "suse"].some(k => n.includes(k)) ? "linux" : "other";
  return { key, label: (h.osName || (key === "linux" ? "linux" : "unknown")).toUpperCase().slice(0, 14) };
}
