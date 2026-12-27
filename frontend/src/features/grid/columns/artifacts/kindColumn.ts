import { createElement } from "react";
import { shownValue } from "../../../../state/evidenceView";
import { clipValue } from "../../../../utils/flatValue";
import { exactEvidenceTime, formatGridTime } from "../../../../utils/time";
import { riskFlagsText } from "../../../filters/riskFlagLabels";
import type { ColumnSpec } from "../../types";
import {
  cellTime,
  currentTimezone,
  detailTimeZone,
  exactBytes,
  formatBytes,
  isCopyFileTime,
  isRecord,
  TIME_MIN_WIDTH,
} from "../common";
import { copyTimeCell, markCopyTime } from "../FileCells";

/** An ISO 8601 date-time as the parsers write it ("2026-10-13T01:51:39.506937+00:00"). */
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/;

/** Reason on headers of list-valued columns (the server sorts scalars only). */
export const SORT_LIST_REASON = "목록 값은 전체 정렬을 지원하지 않습니다";

// ---- kind columns (plan artifact-columns §4.3) ---------------------------------

export interface KindColumnDef {
  header: string;
  /**
   * details keys; the first non-empty one is shown. The server sorts on the first key (several keys:
   * the sort button names it, "실행 파일 정렬 (executable_hint 기준)").
   */
  keys: string[];
  width?: number;
  /** Custom value (e.g. width×height); still sorted on the first key unless `unsortable`. */
  get?: (details: Record<string, unknown>) => unknown;
  /** Truly computed (a list element, several keys combined): no server sort. */
  unsortable?: boolean;
  /** The value is a list in live data: no server sort (reason SORT_LIST_REASON). */
  list?: boolean;
  /** Display text from the read value (default: flat text / bytes). */
  display?: (value: unknown, details: Record<string, unknown>) => string;
  /** Cell tooltip (default: the display text). */
  tooltip?: (details: Record<string, unknown>) => string;
  bytes?: boolean;
  mono?: boolean;
  number?: boolean;
  /** ISO timestamp: shown in the display timezone, filtered from/to. */
  time?: boolean;
  /** Presets the column is visible in (default analysis + axiom). */
  presets?: ColumnSpec["presets"];
}

export function detailsOf(row: { fields: Record<string, unknown> }): Record<string, unknown> {
  return isRecord(row.fields.details) ? row.fields.details : {};
}

export function firstValue(details: Record<string, unknown>, keys: string[]): unknown {
  for (const key of keys) {
    const v = details[key];
    if (v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && v.length === 0)) return v;
  }
  return undefined;
}

/** Column over one (or the first present of several) `details` keys; server-sorted on the first key. */
export function kindColumn(def: KindColumnDef): ColumnSpec {
  const read = (row: { fields: Record<string, unknown> }) =>
    def.get ? def.get(detailsOf(row)) : firstValue(detailsOf(row), def.keys);
  const sortable = !def.unsortable && !def.list;
  const first = def.keys[0] as string;
  const named = sortable && (def.keys.length > 1 || def.get !== undefined);
  const zoneOf = (row: { fields: Record<string, unknown> }, value: unknown) => {
    const details = detailsOf(row);
    return detailTimeZone(details, def.keys.find((key) => details[key] === value) ?? first, value);
  };
  const isCopy = (row: { fields: Record<string, unknown> }) => isCopyFileTime(detailsOf(row), first);
  const timeText = (row: { fields: Record<string, unknown> }, v: string | number) =>
    formatGridTime(v, currentTimezone(), zoneOf(row, v));
  return {
    id: `d:${def.keys[0]}`,
    header: def.header,
    width: def.width ?? 150,
    minWidth: def.time ? TIME_MIN_WIDTH : 60,
    presets: def.presets ?? ["analysis", "axiom"],
    ...(def.mono ? { mono: true } : {}),
    ...(def.time
      ? {
          filterKind: "time" as const,
          ...(def.display ? {} : { zoneInHeader: true }),
          sourceZone: (row) => zoneOf(row, read(row)),
        }
      : def.number || def.bytes
        ? { filterKind: "number" as const }
        : {}),
    ...(def.number || def.bytes ? { align: "right" as const } : {}),
    ...(sortable ? { sortKey: `details.${first}` } : {}),
    ...(named ? { sortHint: `${def.header} 정렬 (${first} 기준)` } : {}),
    ...(def.list ? { unsortableReason: SORT_LIST_REASON } : {}),
    fieldKeys: def.keys,
    value: (row) => {
      const v = read(row);
      // 계열 열과 같은 처리: 위험 표시는 읽을 수 있는 이름으로.
      if (first === "risk_flags" && Array.isArray(v)) {
        return riskFlagsText(v.map((item) => String(item)));
      }
      return typeof v === "number" ? v : shownValue(v);
    },
    format: (row) => {
      const v = read(row);
      if (def.display) return def.display(v, detailsOf(row));
      if (def.bytes && typeof v === "number") return formatBytes(v);
      // Time columns — and any ISO date-time value — read in the display zone (viewer redesign §2).
      if (
        (def.time && (typeof v === "string" || typeof v === "number")) ||
        (typeof v === "string" && ISO_DATETIME.test(v))
      ) {
        return isCopy(row) ? markCopyTime(timeText(row, v)) : timeText(row, v);
      }
      return clipValue(shownValue(v), 300);
    },
    // WHY: a cell rounds sizes, drops fraction digits and cuts text at 300 characters; the selection CSV is an evidence record and writes the whole value.
    ...(def.display
      ? {}
      : {
          exportFormat: (row) => {
            const v = read(row);
            if (def.bytes && typeof v === "number") return exactBytes(v);
            if (
              (def.time && (typeof v === "string" || typeof v === "number")) ||
              (typeof v === "string" && ISO_DATETIME.test(v))
            ) {
              const text =
                exactEvidenceTime(v, currentTimezone(), { sourceZone: zoneOf(row, v) })?.display ??
                shownValue(v);
              return isCopy(row) ? markCopyTime(text) : text;
            }
            return shownValue(v);
          },
        }),
    ...(first === "source_file_mtime"
      ? {
          render: (row) => {
            const v = read(row);
            if (typeof v !== "string" || !v)
              return createElement("span", { className: "grid-cell-empty", "aria-hidden": true }, "—");
            const text = timeText(row, v);
            return isCopy(row)
              ? copyTimeCell(text)
              : createElement("span", { className: "grid-cell-text" }, cellTime(text));
          },
        }
      : {}),
    ...(def.tooltip
      ? { tooltip: (row) => (def.tooltip as (d: Record<string, unknown>) => string)(detailsOf(row)) }
      : {}),
  };
}

export const firstOfList = (key: string) => (details: Record<string, unknown>) => {
  const list = details[key];
  return Array.isArray(list) ? list[0] : list;
};
