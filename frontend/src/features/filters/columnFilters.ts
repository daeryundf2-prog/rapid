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
import {
  DAY_MS,
  dateOnlyOf,
  parseInstant,
  type TimezoneChoice,
  tzOffsetMinutes,
  wallClockOf,
  wallClockToMs,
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
}

function boundTexts(value: string): [string, string] {
  const [from = "", to = ""] = value.includes("..") ? value.split("..", 2) : [value, value];
  return [from.trim(), to.trim()];
}

/** WHY: a bound without a UTC offset is a clock in `tz`, the zone the column header names; `to` covers the whole day, minute or second it writes. */
export function timeBounds(value: string, tz: TimezoneChoice = "utc"): TimeBounds {
  const bound = (text: string, covered: number): number | null => {
    if (!text) return null;
    const read = parseInstant(text)?.getTime() ?? Number.NaN;
    if (Number.isNaN(read)) return read;
    if (tz === "utc" || !NAIVE.test(text)) return read + covered - 1;
    const digits = new Date(read + covered);
    const ms = wallClockToMs(
      tz,
      digits.getUTCFullYear(),
      digits.getUTCMonth() + 1,
      digits.getUTCDate(),
      digits.getUTCHours(),
      digits.getUTCMinutes(),
      digits.getUTCSeconds(),
    );
    // WHY: a clock a daylight-saving change skips names no evidence instant; the UTC offset in force there places it.
    const start = ms ?? Math.floor(digits.getTime() / 1000) * 1000 - tzOffsetMinutes(tz, digits) * 60_000;
    return start + digits.getUTCMilliseconds() - 1;
  };
  const [rawFrom, rawTo] = boundTexts(value);
  const from = bound(rawFrom, 1);
  const to = bound(rawTo, boundUnitMs(rawTo));
  const valid = !Number.isNaN(from ?? 0) && !Number.isNaN(to ?? 0) && (from !== null || to !== null);
  return { from: valid ? from : null, to: valid ? to : null, valid };
}

const boundsOf = new WeakMap<ColumnFilter, Map<TimezoneChoice, TimeBounds>>();

function zonedBounds(filter: ColumnFilter, tz: TimezoneChoice): TimeBounds {
  const known = boundsOf.get(filter) ?? new Map<TimezoneChoice, TimeBounds>();
  boundsOf.set(filter, known);
  let bounds = known.get(tz);
  if (!bounds) {
    bounds = timeBounds(filter.value, tz);
    known.set(tz, bounds);
  }
  return bounds;
}

/** WHY: a wall clock of undetermined zone, or a recorded day, is shown as written, so its digits meet the digits of a bound; a bound that names a UTC offset is an instant and decides nothing about them. */
function digitsMeet(filter: ColumnFilter): boolean {
  return boundTexts(filter.value).every((text) => !text || NAIVE.test(text));
}

export function isValidBound(kind: ColumnFilterKind, op: ColumnFilter["op"], value: string): boolean {
  const v = value.trim();
  if (!v) return true;
  if (kind === "number" && op !== ":") return Number.isFinite(Number(v));
  if (kind === "time") return parseInstant(v) !== null;
  return true;
}

function numericValue(raw: unknown): number | null {
  if (typeof raw === "number") return Number.isFinite(raw) ? raw : null;
  if (typeof raw === "string" && raw.trim() !== "") {
    const text = raw.trim();
    const n = /^0x[0-9a-f]+$/i.test(text) ? Number.parseInt(text, 16) : Number(text);
    return Number.isFinite(n) ? n : null;
  }
  return null;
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
    const limit = Number(filter.value);
    if (!Number.isFinite(limit)) return true; // malformed bound: ignored (the input shows why)
    const value = numericValue(spec.value(row));
    if (value === null) return spec.filterKeepsUnknown === true;
    return filter.op === ">" ? value >= limit : value <= limit;
  }
  if (kind === "time" && filter.op === ":" && filter.value.includes("..")) {
    const raw = spec.value(row);
    const day = dateOnlyOf(raw) !== null;
    const written = day || wallClockOf(raw, spec.sourceZone?.(row)) !== null;
    const bounds = zonedBounds(filter, written ? "utc" : tz);
    if (!bounds.valid) return true;
    if (written && !digitsMeet(filter)) return false;
    const at = parseInstant(typeof raw === "number" || typeof raw === "string" ? raw : null)?.getTime();
    if (at === undefined) return false;
    if (bounds.from !== null && (day ? at + DAY_MS - 1 : at) < bounds.from) return false;
    if (bounds.to !== null && at > bounds.to) return false;
    return true;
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
