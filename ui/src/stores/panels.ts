export type PanelSizes = { left: number; right: number; nb: number };

export const DEFAULT_PANELS: PanelSizes = { left: 248, right: 292, nb: 190 };
export const NOTEBOOK_MIN = 140;

export const clamp = (v: number, min: number, max: number) => Math.min(Math.max(v, min), max);
export const clampNotebook = (v: number, viewportHeight: number) =>
  clamp(v, NOTEBOOK_MIN, Math.max(NOTEBOOK_MIN, viewportHeight - 300));

export const clampPanels = (p: Partial<PanelSizes>, viewportHeight: number): PanelSizes => ({
  left: Number.isFinite(p.left) ? clamp(p.left as number, 200, 560) : DEFAULT_PANELS.left,
  right: Number.isFinite(p.right) ? clamp(p.right as number, 250, 640) : DEFAULT_PANELS.right,
  nb: Number.isFinite(p.nb) ? clampNotebook(p.nb as number, viewportHeight) : DEFAULT_PANELS.nb,
});
