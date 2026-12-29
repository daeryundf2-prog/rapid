/**
 * Filter store (X19). The URL route is the source of truth (`from`, `to`,
 * `status`, `types`, `tags`, `ext`, `path`); this zustand mirror gives hooks a
 * cheap subscription and lets non-React callers (S9's histogram) set a range.
 *
 *  - `setFilters`/`setTimeRange` write the route (replace, so filtering does not
 *    fill history) and the mirror follows the route subscription.
 *  - `rapidtriage:filter` CustomEvent `{from, to}` (S9 histogram drag) sets the
 *    time range; a detail without both bounds clears it.
 *  - `report` is published by useCollectionQuery for the status line.
 */

import { create } from "zustand";
import type { Route } from "../../router";
import { displayTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { emit, type FilterKind, filterApplied } from "../../telemetry/telemetry";
import { dateOnlyOf, dayBounds } from "../../utils/time";
import {
  EMPTY_FILTERS,
  type FilterState,
  filtersEqual,
  filtersFromRoute,
  filtersToRoutePatch,
  normalizeExt,
} from "./filterModel";

export interface FilterReport {
  serverLabels: string[];
  clientLabels: string[];
  /** Rows loaded from the server before client filters. */
  loaded: number;
  /** Rows after client filters. */
  shown: number;
  /** More rows exist on the server than were loaded/scanned for client filtering. */
  capped: boolean;
  /** The API flagged the result as truncated. */
  truncated: boolean;
  countNotice?: string;
  /** Navigation scope line (category nodes: "범주: 운영 체제 (5 유형)"). */
  scope?: string;
  /** Server-filtered count (`matched`); null = not known yet ("n건 이상"). */
  matched?: number | null;
}

interface FilterStoreState {
  filters: FilterState;
  report: FilterReport | null;
  /** Artifact types / tags present in the loaded rows (filter bar choices). */
  typeOptions: string[];
  tagOptions: string[];
  /** Loaded (unfiltered) rows per artifact type: the 유형 list's right-aligned counts. */
  typeCounts: Record<string, number>;
  setOptions: (types: string[], tags: string[], counts?: Record<string, number>) => void;
  setFilters: (next: FilterState) => void;
  patchFilters: (patch: Partial<FilterState>) => void;
  clearFilters: () => void;
  setReport: (report: FilterReport | null) => void;
}

const LIST_TYPES_KEY = "rapidtriage.listTypes";

const listKey = (types: readonly string[]) => [...types].sort().join(",");

function openedLists(): Set<string> {
  try {
    return new Set(JSON.parse(sessionStorage.getItem(LIST_TYPES_KEY) ?? "[]") as string[]);
  } catch {
    return new Set();
  }
}

function rememberList(types: readonly string[], opened: boolean): void {
  const lists = openedLists();
  if (opened) lists.add(listKey(types));
  else lists.delete(listKey(types));
  try {
    sessionStorage.setItem(LIST_TYPES_KEY, JSON.stringify([...lists]));
  } catch {}
}

export function openList(route: Route): void {
  if (route.types?.length) rememberList(route.types, true);
  useAppStore.getState().navigate(route);
}

export function userFilters(filters: FilterState): FilterState {
  return filters.types.length && openedLists().has(listKey(filters.types))
    ? { ...filters, types: [] }
    : filters;
}

function writeRoute(next: FilterState): void {
  useAppStore.getState().patchRoute(filtersToRoutePatch(next), { replace: true });
}

export const useFilterStore = create<FilterStoreState>((set, get) => ({
  filters: filtersFromRoute(useAppStore.getState().route),
  report: null,
  typeOptions: [],
  tagOptions: [],
  typeCounts: {},
  setOptions: (types, tags, counts = {}) => {
    const s = get();
    if (
      s.typeOptions.join("\u0000") === types.join("\u0000") &&
      s.tagOptions.join("\u0000") === tags.join("\u0000") &&
      JSON.stringify(s.typeCounts) === JSON.stringify(counts)
    )
      return;
    set({ typeOptions: types, tagOptions: tags, typeCounts: counts });
  },
  setFilters: (next) => {
    const clean: FilterState = { ...next, ext: next.ext.map(normalizeExt).filter(Boolean) };
    if (filtersEqual(clean, get().filters)) return;
    if (listKey(clean.types) !== listKey(get().filters.types)) rememberList(clean.types, false);
    set({ filters: clean }); // immediate; the route subscription re-confirms it
    writeRoute(clean);
  },
  patchFilters: (patch) => get().setFilters({ ...get().filters, ...patch }),
  clearFilters: () => {
    const { filters } = get();
    const types = userFilters(filters).types.length ? [] : filters.types;
    get().setFilters({ ...EMPTY_FILTERS, types });
  },
  setReport: (report) => {
    const prev = get().report;
    if (prev === report || (prev && report && JSON.stringify(prev) === JSON.stringify(report))) return;
    set({ report });
  },
}));

// WHY: event:filter.applied's schema (approved-p0.json) wants server/loaded scope, not this report's own serverLabels/clientLabels/shown shape, so any client-filtered label makes the scope "loaded" (H1's full_scope_share).
export function emitFilterApplied(kind: FilterKind, count?: number): void {
  const { report } = useFilterStore.getState();
  emit(filterApplied(kind, report?.clientLabels.length ? "loaded" : "server", count ?? report?.shown ?? 0));
}

/** Store-level range setter for other streams (histogram brush, timeline view). */
export function setTimeRange(from: string | undefined, to: string | undefined): void {
  useFilterStore.getState().patchFilters({ from: from || undefined, to: to || undefined });
}

let lastRoute: Route | null = null;
useAppStore.subscribe((state) => {
  const { from, to } = state.route;
  if (dateOnlyOf(from) || dateOnlyOf(to)) {
    const tz = displayTimezone(state);
    const first = tz && dayBounds(from, tz);
    const last = tz && dayBounds(to, tz);
    if (first || last) {
      // WHY: evidence: the examiner's date is the day of the zone on the screen; as instants it keeps that meaning in every list and export.
      state.patchRoute({ from: first ? first.from : from, to: last ? last.to : to }, { replace: true });
      return;
    }
  }
  if (state.route === lastRoute) return;
  lastRoute = state.route;
  const next = filtersFromRoute(state.route);
  if (!filtersEqual(next, useFilterStore.getState().filters)) useFilterStore.setState({ filters: next });
});

export const FILTER_EVENT = "rapidtriage:filter";

export interface FilterEventDetail {
  from?: string | null;
  to?: string | null;
}

/** Handle a `rapidtriage:filter` event: both bounds set a range, anything else clears it. */
export function handleFilterEvent(event: Event): void {
  const detail = (event as CustomEvent<FilterEventDetail | undefined>).detail;
  const from = typeof detail?.from === "string" && detail.from ? detail.from : undefined;
  const to = typeof detail?.to === "string" && detail.to ? detail.to : undefined;
  setTimeRange(from, to);
}

if (typeof window !== "undefined") window.addEventListener(FILTER_EVENT, handleFilterEvent);
