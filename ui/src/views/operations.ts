import type { OperationState } from "../protocol/types";

export const operationsRows = (list: readonly (OperationState | undefined)[]) =>
  list.filter((op): op is OperationState => !!op);

export function operationProgress(op: OperationState): string {
  const done = Number.isFinite(op.done) ? op.done : 0;
  return op.total > 0 ? `${done}/${op.total}` : done > 0 ? String(done) : "-";
}

export const runningCount = (list: readonly (OperationState | undefined)[]) =>
  list.filter(op => op?.status === "running").length;
