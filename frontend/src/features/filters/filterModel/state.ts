import {
  type ColumnFilter,
  hasRecordFields,
  type RecordFieldFilters,
  type ReviewStatus,
  recordFieldsKey,
} from "../../../contracts/collection";
import type { Route } from "../../../router";
import { type Grade, isGrade } from "../../flags/catalog";
import { parseGeo } from "../rowConditions";

export interface FilterState {
  /** Inclusive lower bound (ISO or `YYYY-MM-DDTHH:mm`). */
  from?: string;
  to?: string;
  statuses: ReviewStatus[];
  types: string[];
  tags: string[];
  /** Extensions, lower-case, no leading dot. */
  ext: string[];
  path: string;
  /** Only rows with a review note (URL `note=1`). */
  notes?: boolean;
  /** Column header filters (URL `cf=`). */
  columns: ColumnFilter[];
  /** 특이사항 rules (URL `flag=`, repeated; any of them). */
  flags?: string[];
  /** 특이사항 grade at least (URL `flag_grade=A|B|C`). */
  flagGrade?: Grade;
  /** Exact record fields (URL `browser=` / `service=`; artifacts server-side). */
  fields?: RecordFieldFilters;
  /** Weekdays of the row time, `mon`..`sun` (URL `wd=`). */
  weekdays?: string[];
  /** Hour-of-day window `HH-HH` (URL `hours=`). */
  hours?: string;
  /** 업무 외 시간: hours OR weekdays, defaults 18-09 · sat,sun (URL `offhours=1`). */
  offhours?: boolean;
  /** 부분 결과 rows only (URL `partial=1`). */
  partial?: boolean;
  /** 콘텐츠 유형 ids (URL `content=`). */
  content?: string[];
  /** Map cluster box `lat0,lon0,lat1,lon1` (URL `geo=`). */
  geo?: string;
  /** WHY: The listing schema accepts repeated `family=` only for timeline event rows. */
  family?: string[];
}

export const EMPTY_FILTERS: FilterState = Object.freeze({
  statuses: [],
  types: [],
  tags: [],
  ext: [],
  path: "",
  columns: [],
}) as FilterState;

export function normalizeExt(value: string): string {
  return value.trim().replace(/^\.+/, "").normalize("NFC").toLowerCase();
}

export function filtersFromRoute(route: Route): FilterState {
  return {
    ...(route.from ? { from: route.from } : {}),
    ...(route.to ? { to: route.to } : {}),
    statuses: route.statuses ?? [],
    types: route.types ?? [],
    tags: route.tags ?? [],
    ext: (route.ext ?? []).map(normalizeExt).filter(Boolean),
    path: route.path ?? "",
    ...(route.notes ? { notes: true } : {}),
    columns: route.cf ?? [],
    ...(route.flags?.length ? { flags: route.flags } : {}),
    ...(route.flagGrade ? { flagGrade: route.flagGrade } : {}),
    ...(hasRecordFields(route.fields) ? { fields: route.fields } : {}),
    ...(route.weekdays?.length ? { weekdays: route.weekdays } : {}),
    ...(route.hours ? { hours: route.hours } : {}),
    ...(route.offhours ? { offhours: true } : {}),
    ...(route.partial ? { partial: true } : {}),
    ...(route.content?.length ? { content: route.content } : {}),
    ...(route.geo ? { geo: route.geo } : {}),
    ...(route.family?.length ? { family: route.family } : {}),
  };
}

/** Route patch for a filter state; empty parts are `undefined` so `patchRoute` clears them. */
export function filtersToRoutePatch(filters: FilterState): Partial<Route> {
  return {
    from: filters.from || undefined,
    to: filters.to || undefined,
    statuses: filters.statuses.length ? filters.statuses : undefined,
    types: filters.types.length ? filters.types : undefined,
    tags: filters.tags.length ? filters.tags : undefined,
    ext: filters.ext.length ? filters.ext : undefined,
    path: filters.path || undefined,
    notes: filters.notes ? true : undefined,
    cf: filters.columns?.length ? filters.columns : undefined,
    flags: filters.flags?.length ? filters.flags : undefined,
    flagGrade: filters.flagGrade && isGrade(filters.flagGrade) ? filters.flagGrade : undefined,
    fields: hasRecordFields(filters.fields) ? filters.fields : undefined,
    weekdays: filters.weekdays?.length ? filters.weekdays : undefined,
    hours: filters.hours || undefined,
    offhours: filters.offhours ? true : undefined,
    partial: filters.partial ? true : undefined,
    content: filters.content?.length ? filters.content : undefined,
    geo: filters.geo && parseGeo(filters.geo) ? filters.geo : undefined,
    family: filters.family?.length ? filters.family : undefined,
  };
}

function sameList(a: readonly string[] = [], b: readonly string[] = []): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

function columnsKey(columns: readonly ColumnFilter[] | undefined): string {
  return JSON.stringify((columns ?? []).map((f) => [f.col, f.op, f.value]));
}

export function filtersEqual(a: FilterState, b: FilterState): boolean {
  return (
    (a.from ?? "") === (b.from ?? "") &&
    (a.to ?? "") === (b.to ?? "") &&
    a.path === b.path &&
    Boolean(a.notes) === Boolean(b.notes) &&
    sameList(a.statuses, b.statuses) &&
    sameList(a.types, b.types) &&
    sameList(a.tags, b.tags) &&
    sameList(a.ext, b.ext) &&
    sameList(a.flags, b.flags) &&
    (a.flagGrade ?? "") === (b.flagGrade ?? "") &&
    recordFieldsKey(a.fields) === recordFieldsKey(b.fields) &&
    columnsKey(a.columns) === columnsKey(b.columns) &&
    sameList(a.weekdays, b.weekdays) &&
    (a.hours ?? "") === (b.hours ?? "") &&
    Boolean(a.offhours) === Boolean(b.offhours) &&
    Boolean(a.partial) === Boolean(b.partial) &&
    sameList(a.content, b.content) &&
    (a.geo ?? "") === (b.geo ?? "") &&
    sameList(a.family, b.family)
  );
}

export function hasActiveFilters(filters: FilterState): boolean {
  return !filtersEqual(filters, EMPTY_FILTERS);
}
