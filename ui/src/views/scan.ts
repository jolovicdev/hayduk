export const DISCOVERY_MODULES = [
  "scanner/discovery/udp_sweep", "scanner/discovery/udp_probe",
  "scanner/discovery/arp_sweep", "scanner/portscan/tcp",
];
export const SERVICE_MODULES = [
  "scanner/portscan/tcp", "scanner/portscan/syn", "scanner/portscan/ack",
  "scanner/portscan/xmas", "scanner/portscan/ftpbounce",
];
export function pickModules(available: readonly string[] | undefined, curated: readonly string[]): string[] {
  if (!available) return [];
  const have = new Set(available);
  return curated.filter(m => have.has(m));
}
