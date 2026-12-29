/**
 * 조건 기억 (viewer-families U-F8, AXIOM 필터 바): the three most recent time ranges and saved
 * condition sets, per browser profile. Storage may be unavailable (private mode): every access is
 * wrapped and the UI simply shows nothing to recall.
 */

import { hasRecordFields, RECORD_FIELD_KEYS, type RecordFieldFilters } from "../../contracts/collection";
import { dateOnlyOf } from "../../utils/time";
import { normalizeContent, normalizeHours, normalizeWeekdays, parseGeo } from "./conditionValues";
import { EMPTY_FILTERS, type FilterState, filtersEqual } from "./filterModel";

export const RECENT_RANGES_KEY = "rapidtriage.v2.conditions.recentRanges";
export const SAVED_CONDITIONS_KEY = "rapidtriage.v2.conditions.saved";
export const RECENT_RANGES_MAX = 3;
export const SAVED_CONDITIONS_MAX = 10;

export interface TimeRange {
  from?: string;
  to?: string;
}

export interface SavedCondition {
  name: string;
  filters: FilterState;
  savedAt: string;
  columnScope?: string;
}

function read<T>(key: string, guard: (value: unknown) => value is T): T | null {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    return guard(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function write(key: string, value: unknown): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Not remembered; nothing else depends on it.
  }
}

function isRangeList(value: unknown): value is TimeRange[] {
  return (
    Array.isArray(value) &&
    value.every(
      (r) =>
        r &&
        typeof r === "object" &&
        (r.from === undefined || typeof r.from === "string") &&
        (r.to === undefined || typeof r.to === "string"),
    )
  );
}

function isRecordValue(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringList<T extends string = string>(value: unknown): T[] {
  return Array.isArray(value) ? (value.filter((v) => typeof v === "string" && v !== "") as T[]) : [];
}

const STATUSES: ReadonlySet<string> = new Set(["relevant", "needs-review", "excluded", "include-in-report"]);

/** WHY: evidence: earlier versions searched a stored date as a UTC day, so it stays that day; a new range is stored as instants. */
function storedRange(from: string | undefined, to: string | undefined): TimeRange {
  const first = dateOnlyOf(from) ? `${from}T00:00Z` : from;
  const last = dateOnlyOf(to) ? `${to}T23:59Z` : to;
  return { ...(first ? { from: first } : {}), ...(last ? { to: last } : {}) };
}

/**
 * A stored condition set rebuilt field by field on top of EMPTY_FILTERS: a hand-edited or older
 * entry can never hand the panel a non-array (`.includes` on undefined) or an unknown status.
 */
export function normalizeFilters(raw: unknown): FilterState {
  const src = isRecordValue(raw) ? raw : {};
  const text = (value: unknown) => (typeof value === "string" && value ? value : undefined);
  const columns = (Array.isArray(src.columns) ? src.columns : []).filter(
    (c): c is FilterState["columns"][number] =>
      isRecordValue(c) &&
      typeof c.col === "string" &&
      typeof c.op === "string" &&
      typeof c.value === "string",
  );
  const fields: RecordFieldFilters = {};
  if (isRecordValue(src.fields))
    for (const key of RECORD_FIELD_KEYS) {
      const values = stringList(src.fields[key]);
      if (values.length) fields[key] = values;
    }
  const grade =
    src.flagGrade === "A" || src.flagGrade === "B" || src.flagGrade === "C" ? src.flagGrade : undefined;
  const flags = stringList(src.flags);
  const weekdays = normalizeWeekdays(stringList(src.weekdays));
  const hours = normalizeHours(src.hours);
  const content = normalizeContent(stringList(src.content));
  const geo = text(src.geo);
  // WHY: Saved timeline sets must retain their artifact-family filter within the server schema's MAX_FAMILIES limit.
  const family = stringList(src.family).slice(0, 512);
  return {
    ...EMPTY_FILTERS,
    ...storedRange(text(src.from), text(src.to)),
    statuses: stringList<FilterState["statuses"][number]>(src.statuses).filter((s) => STATUSES.has(s)),
    types: stringList(src.types),
    tags: stringList(src.tags),
    ext: stringList(src.ext),
    path: text(src.path) ?? "",
    ...(src.notes === true ? { notes: true } : {}),
    columns,
    ...(hasRecordFields(fields) ? { fields } : {}),
    ...(flags.length ? { flags } : {}),
    ...(grade ? { flagGrade: grade } : {}),
    // Row conditions (r4 §2.3): saved condition sets carry them too.
    // Unknown weekday / content ids, empty hour windows and out-of-range boxes are dropped.
    ...(weekdays.length ? { weekdays } : {}),
    ...(hours ? { hours } : {}),
    ...(src.offhours === true ? { offhours: true } : {}),
    ...(src.partial === true ? { partial: true } : {}),
    ...(content.length ? { content } : {}),
    ...(geo && parseGeo(geo) ? { geo } : {}),
    ...(family.length ? { family } : {}),
  };
}

function columnName(filters: FilterState): string {
  return filters.columns
    .map((c) => `${c.col} ${c.op} ${c.value}`)
    .join(" · ")
    .slice(0, 80);
}

function uniqueName(base: string, saved: SavedCondition[]): string {
  const taken = new Set(saved.map((entry) => entry.name));
  let name = base;
  for (let n = 2; taken.has(name); n++) name = `${base} (${n})`;
  return name;
}

function savedList(value: unknown): SavedCondition[] {
  if (!Array.isArray(value)) return [];
  const out: SavedCondition[] = [];
  for (const entry of value) {
    if (!isRecordValue(entry) || typeof entry.name !== "string") continue;
    const filters = normalizeFilters(entry.filters);
    // WHY: The older profile format stored column conditions with an empty chip label.
    const base = entry.name || columnName(filters);
    const scope = typeof entry.columnScope === "string" ? entry.columnScope : undefined;
    if (!base || out.some((s) => s.columnScope === scope && filtersEqual(s.filters, filters))) continue;
    out.push({
      name: uniqueName(base, out),
      filters,
      ...(scope ? { columnScope: scope } : {}),
      savedAt: typeof entry.savedAt === "string" ? entry.savedAt : "",
    });
  }
  return out;
}

export function recentRanges(): TimeRange[] {
  return (read(RECENT_RANGES_KEY, isRangeList) ?? [])
    .slice(0, RECENT_RANGES_MAX)
    .map((range) => storedRange(range.from, range.to));
}

/** Remember an applied range (most recent first, no duplicates, at most three). */
export function rememberRange(range: TimeRange): TimeRange[] {
  if (!range.from && !range.to) return recentRanges();
  const next = [
    { ...(range.from ? { from: range.from } : {}), ...(range.to ? { to: range.to } : {}) },
    ...recentRanges().filter((r) => r.from !== range.from || r.to !== range.to),
  ].slice(0, RECENT_RANGES_MAX);
  write(RECENT_RANGES_KEY, next);
  return next;
}

export function savedConditions(): SavedCondition[] {
  try {
    const raw = window.localStorage.getItem(SAVED_CONDITIONS_KEY);
    return raw ? savedList(JSON.parse(raw)) : [];
  } catch {
    return [];
  }
}

/**
 * Save a condition set. The same conditions replace their older entry; another set with the same
 * name gets " (2)", " (3)" … so names (the list keys, the delete target) stay unique.
 */
export function saveCondition(name: string, filters: FilterState, columnScope?: string): SavedCondition[] {
  if (!filters.columns.length) columnScope = undefined;
  const rest = savedConditions().filter(
    (s) => s.columnScope !== columnScope || !filtersEqual(s.filters, filters),
  );
  const entry: SavedCondition = {
    name: uniqueName(name || columnName(filters), rest),
    ...(columnScope ? { columnScope } : {}),
    filters: normalizeFilters(filters),
    savedAt: new Date().toISOString(),
  };
  const next = [entry, ...rest].slice(0, SAVED_CONDITIONS_MAX);
  write(SAVED_CONDITIONS_KEY, next);
  return next;
}

export function removeSavedCondition(name: string): SavedCondition[] {
  const next = savedConditions().filter((s) => s.name !== name);
  write(SAVED_CONDITIONS_KEY, next);
  return next;
}
