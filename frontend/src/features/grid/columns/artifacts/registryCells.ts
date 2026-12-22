import { flatValue } from "../../../../utils/flatValue";
import { registryCellKindLabel } from "../artifactSummary";
import { str } from "../common";

const REG_VALUE_TYPES: Record<number, string> = {
  0: "REG_NONE",
  1: "REG_SZ",
  2: "REG_EXPAND_SZ",
  3: "REG_BINARY",
  4: "REG_DWORD",
  5: "REG_DWORD_BIG_ENDIAN",
  6: "REG_LINK",
  7: "REG_MULTI_SZ",
  8: "REG_RESOURCE_LIST",
  9: "REG_FULL_RESOURCE_DESCRIPTOR",
  10: "REG_RESOURCE_REQUIREMENTS_LIST",
  11: "REG_QWORD",
};

/** 세부: value cells "REG_SZ · 24 B", key cells "하위키 2 · 값 5". */
export function registryCellDetail(details: Record<string, unknown>): string {
  const kind = registryCellKindLabel(details.cell_kind);
  if (kind === "값") {
    const t = details.value_type;
    const type = typeof t === "number" ? (REG_VALUE_TYPES[t] ?? `유형 ${t}`) : str(t);
    const size = details.value_data_size;
    return [type, typeof size === "number" ? `${size.toLocaleString("ko-KR")} B` : ""]
      .filter(Boolean)
      .join(" · ");
  }
  if (kind === "키") {
    const sub = details.subkey_count;
    const values = details.value_count;
    return [typeof sub === "number" ? `하위키 ${sub}` : "", typeof values === "number" ? `값 ${values}` : ""]
      .filter(Boolean)
      .join(" · ");
  }
  return str(details.value_type);
}

/** "REG_SZ · 24 B" for value cells, else the value type / cell kind as written. */
export function registryValueKind(details: Record<string, unknown>): string {
  const detail = registryCellDetail(details);
  if (detail) return detail;
  const t = details.value_type;
  return typeof t === "number" ? (REG_VALUE_TYPES[t] ?? `유형 ${t}`) : flatValue(t);
}
