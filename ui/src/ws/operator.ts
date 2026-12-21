import { setOperator } from "./client";

const OPERATOR_KEY = "hayduk.operator";

export function restoreOperator(storage?: Pick<Storage, "getItem">): string {
  let name = "";
  try { name = (storage ?? localStorage).getItem(OPERATOR_KEY) ?? ""; } catch { /* unavailable */ }
  if (name) setOperator(name);
  return name;
}

export function saveOperator(name: string, storage?: Pick<Storage, "setItem">) {
  try { (storage ?? localStorage).setItem(OPERATOR_KEY, name); } catch { /* unavailable */ }
  setOperator(name);
}

export function forgetOperator(storage?: Pick<Storage, "getItem" | "removeItem">) {
  try { (storage ?? localStorage).removeItem(OPERATOR_KEY); } catch { /* unavailable */ }
  setOperator("");
}
