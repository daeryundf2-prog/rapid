/**
 * WHY: timestamp bounds follow the zone the column header names, so a filter picks the rows the examiner sees.
 * Column header filters (plan analysis-workbench-p1 §4, U-P1-4): pure predicates and
 * helpers. The URL grammar (`cf=`) lives in router.ts; which filters the API applies is
 * decided in filterModel.partitionFilters. Everything here runs on loaded rows only.
 *
 *  - text   (`col:foo`)          → the cell's display text contains "foo" (case-insensitive);
 *                                  a `filterExact` column (and 유형) matches the whole value only
 *  - number (`col>10`, `col<20`) → numeric cell value ≥ 10 / ≤ 20 (both may be set)
 *  - time   (`col:a..b`)         → the cell instant lies in [a, b], read in the display zone; either
 *                                  side may be empty; `to` covers the whole day / minute / second written
 */

import type { ColumnFilter, GridRow } from "../../contracts/collection";
import { type EvidenceNumber, evidenceNumberOf, isEvidenceNumber } from "../../utils/exactNumber";
import {
  dateOnlyOf,
  parseInstant,
  type TimezoneChoice,
  tzOffsetMinutes,
  wallClockOf,
  withSourceOffset,
} from "../../utils/time";
import { displayText } from "../grid/gridUtils";
import type { ColumnSpec } from "../grid/types";
import { boundUnitMs } from "./rowConditions";

export type ColumnFilterKind = "text" | "time" | "number" | "none";

export function filterKindOf(spec: Pick<ColumnSpec, "id" | "align" | "filterKind">): ColumnFilterKind {
  if (spec.filterKind) return spec.filterKind;
  if (spec.id === "timestamp") return "time";
  if (spec.align === "right") return "number";
  return "text";
}

const NAIVE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?)?$/;

export interface TimeBounds {
  from: number | null;
  to: number | null;
  valid: boolean;
  localFrom: boolean;
  localTo: boolean;
}

function boundTexts(value: string): [string, string] {
  const [from = "", to = ""] = value.includes("..") ? value.split("..", 2) : [value, value];
  return [from.trim(), to.trim()];
}

/** WHY: Timestamp bounds without offsets compare calendar digits, including both occurrences of a repeated minute. */
export function timeBounds(value: string): TimeBounds {
  const [start, end] = boundTexts(value);
  const from = start ? (parseInstant(start)?.getTime() ?? Number.NaN) : null;
  const to = end ? (parseInstant(end)?.getTime() ?? Number.NaN) + boundUnitMs(end) - 1 : null;
  const valid = !Number.isNaN(from) && !Number.isNaN(to) && (from !== null || to !== null);
  return { from, to, valid, localFrom: NAIVE.test(start), localTo: NAIVE.test(end) };
}

const DAY_MS = 86_400_000;
const boundsOf = new WeakMap<ColumnFilter, TimeBounds>();

export function isValidBound(kind: ColumnFilterKind, op: ColumnFilter["op"], value: string): boolean {
  const v = value.trim();
  if (!v) return true;
  if (kind === "number" && op !== ":") return Number.isFinite(Number(v));
  if (kind === "time") return parseInstant(v) !== null;
  return true;
}

function numericValue(raw: unknown): EvidenceNumber | null {
  if (isEvidenceNumber(raw)) return raw;
  return typeof raw === "string" ? evidenceNumberOf(raw) : null;
}

/** True when the row passes one column filter of `spec`. */
export function matchesColumnFilter(
  spec: ColumnSpec,
  row: GridRow,
  filter: ColumnFilter,
  tz: TimezoneChoice = "utc",
): boolean {
  const kind = filterKindOf(spec);
  if (kind === "none") return true;
  if (kind === "number" && filter.op !== ":") {
    const limit = evidenceNumberOf(filter.value);
    if (limit === null) return true; // malformed bound: ignored (the input shows why)
    const value = numericValue(spec.value(row));
    if (value === null) return spec.filterKeepsUnknown === true;
    return filter.op === ">" ? value >= limit : value <= limit;
  }
  if (kind === "time" && filter.op === ":" && filter.value.includes("..")) {
    const raw = spec.value(row);
    const written = dateOnlyOf(raw) !== null || wallClockOf(raw, spec.sourceZone?.(row)) !== null;
    let bounds = boundsOf.get(filter);
    if (!bounds) {
      bounds = timeBounds(filter.value);
      boundsOf.set(filter, bounds);
    }
    if (!bounds.valid) return true;
    const { from, to, localFrom, localTo } = bounds;
    if (written && ((from !== null && !localFrom) || (to !== null && !localTo))) return false;
    const date = parseInstant(
      withSourceOffset(
        typeof raw === "number" || typeof raw === "string" ? raw : null,
        spec.sourceZone?.(row),
      ),
    );
    if (!date) return false;
    const past = (bound: number, local: boolean): number => {
      const gap = date.getTime() - bound;
      // WHY: no UTC offset reaches a day, so only timestamps near the bound need the slow zone lookup.
      if (written || !local || tz === "utc" || Math.abs(gap) > DAY_MS) return gap;
      return gap + tzOffsetMinutes(tz, date) * 60_000;
    };
    return (
      (from === null || past(from, localFrom) >= 0) &&
      (to === null || past(to, localTo) + (dateOnlyOf(raw) ? DAY_MS - 1 : 0) <= 0)
    );
  }
  const needle = filter.value.toLowerCase();
  if (!needle) return true;
  // 유형(정확히) and `filterExact` columns: the exact (case-insensitive) value, never a substring.
  if (spec.id === "type" || spec.filterExact) return String(spec.value(row) ?? "").toLowerCase() === needle;
  const shown = displayText(spec, row).toLowerCase();
  if (shown.includes(needle)) return true;
  const raw = spec.value(row);
  return raw !== null && raw !== undefined && String(raw).toLowerCase().includes(needle);
}

/** Rows passing every column filter; filters on unknown columns are ignored. */
export function applyColumnFilters(
  rows: GridRow[],
  filters: readonly ColumnFilter[],
  resolve: (col: string) => ColumnSpec | undefined,
  tz: TimezoneChoice = "utc",
): GridRow[] {
  const active = filters
    .map((filter) => ({ filter, spec: resolve(filter.col) }))
    .filter((entry): entry is { filter: ColumnFilter; spec: ColumnSpec } => entry.spec !== undefined);
  if (active.length === 0) return rows;
  return rows.filter((row) => active.every(({ filter, spec }) => matchesColumnFilter(spec, row, filter, tz)));
}

/** Replace the filters of one column (by op) with `next` (empty values removed). */
export function setColumnFilter(
  filters: readonly ColumnFilter[],
  col: string,
  op: ColumnFilter["op"],
  value: string,
): ColumnFilter[] {
  const rest = filters.filter((f) => !(f.col === col && f.op === op));
  return value.trim() ? [...rest, { col, op, value: value.trim() }] : rest;
}

export function columnFilterValue(
  filters: readonly ColumnFilter[] | undefined,
  col: string,
  op: ColumnFilter["op"],
): string {
  return filters?.find((f) => f.col === col && f.op === op)?.value ?? "";
}

/** `from..to` time filter text from its two inputs (empty when both are empty). */
export function joinTimeRange(from: string, to: string): string {
  const a = from.trim();
  const b = to.trim();
  return a || b ? `${a}..${b}` : "";
}

export function splitTimeRange(value: string): [string, string] {
  if (!value) return ["", ""];
  if (!value.includes("..")) return [value, ""];
  const [from = "", to = ""] = value.split("..", 2);
  return [from, to];
}
