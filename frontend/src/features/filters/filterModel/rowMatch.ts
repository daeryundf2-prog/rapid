import type { GridRow } from "../../../contracts/collection";
import { shownPath } from "../../../state/evidenceView";
import { dateOnlyOf, parseInstant, withSourceOffset } from "../../../utils/time";
import { rowMatchesFlagFilter } from "../../flags/flags";
import {
  documentTimeUnknown,
  rowMatchesConditions,
  rowWallClock,
  rowZoneLabel,
  timeWindow,
  wallClockInWindow,
} from "../rowConditions";
import { type FilterState, hasActiveFilters, normalizeExt } from "./state";

// --- client predicate --------------------------------------------------------

export function rowExtension(row: GridRow): string {
  const field = row.fields.extension;
  if (typeof field === "string" && field) return normalizeExt(field);
  const name = row.sourcePath ?? row.title;
  const match = /\.([^./\\]+)$/.exec(name);
  return normalizeExt(match?.[1] ?? "");
}

function pathHolds(path: string, text: string): boolean {
  const wanted = text.toLowerCase();
  return path.toLowerCase().includes(wanted) || shownPath(path).toLowerCase().includes(wanted);
}

function rowKind(row: GridRow): string {
  const kind = row.fields.kind;
  return typeof kind === "string" ? kind : "";
}

/**
 * True when the row passes every active filter. Pass `clientOnlyFilters(…)` for a listing whose
 * API applied some of them (the row conditions are evaluated in `tz`, the display timezone).
 */
export function rowMatchesFilters(row: GridRow, filters: FilterState, tz = "utc"): boolean {
  // `[from, until)`: in order, `to` covering the whole minute / second / day it names (server rule).
  const window = timeWindow(filters.from, filters.to);
  const { from, until } = window;
  if ((from !== null || until !== null) && !documentTimeUnknown(row)) {
    const day = dateOnlyOf(row.timestamp);
    const text = day ? `${day}T00:00:00` : row.timestamp;
    const at = parseInstant(withSourceOffset(text, rowZoneLabel(row)))?.getTime();
    if (at === undefined || !wallClockInWindow(at, !!day, window, !!rowWallClock(row))) return false;
  }
  if (filters.statuses.length) {
    const ok = filters.statuses.some((s) =>
      s === "include-in-report" ? row.fields.includeInReport === true : row.reviewStatus === s,
    );
    if (!ok) return false;
  }
  if (filters.types.length) {
    const type = (row.artifactType ?? "").toLowerCase();
    const kind = rowKind(row).toLowerCase();
    if (!filters.types.some((t) => t.toLowerCase() === type || t.toLowerCase() === kind)) return false;
  }
  if (filters.tags.length && !filters.tags.some((t) => row.tags.includes(t))) return false;
  if (filters.notes && !(typeof row.fields.note === "string" && row.fields.note.trim() !== "")) return false;
  if (filters.ext.length) {
    const extension = rowExtension(row);
    if (!filters.ext.some((value) => normalizeExt(value) === extension)) return false;
  }
  if (filters.path && !pathHolds(row.sourcePath ?? "", filters.path)) return false;
  if (!rowMatchesFlagFilter(row, filters.flags ?? [], filters.flagGrade)) return false;
  return rowMatchesConditions(row, filters, tz);
}

export function needsReview(filters: FilterState): boolean {
  return (
    filters.notes ||
    filters.tags.length > 0 ||
    filters.statuses.length > 0 ||
    filters.columns.some(({ col }) => ["review", "note", "tags", "report"].includes(col))
  );
}

export function applyClientFilters(rows: GridRow[], filters: FilterState, tz = "utc"): GridRow[] {
  return hasActiveFilters(filters) ? rows.filter((row) => rowMatchesFilters(row, filters, tz)) : rows;
}
