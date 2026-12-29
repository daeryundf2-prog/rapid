/**
 * WHY: This pure model keeps URL and client/server predicates aligned with the evidence listing schema.
 * It has no React or store dependencies.
 *
 * Server-capable filters (checked against the API, console-redesign S8 and
 * analysis-workbench-p1 §4):
 *  - artifacts: `path_contains` (path text / 경로 column filter), `artifact_type=`
 *               (types / 유형 column filter, repeated), `browser=` / `service=`
 *               (exact record fields of a tree node, repeated), `channel=` / `channel_group=`
 *               (`evt_channel` / `evt_channel_group` column filters: exact names or group ids
 *               joined by "|"; the 이벤트 로그 channel nodes use the group filter)
 *  - analysis:  `path_contains` (path text / 경로 column filter)
 *  - search:    `extension` (repeated param; 확장자 column filter too)
 *  - artifacts/files/timeline (r4 §2.3 row conditions): time range (`from`/`to`), 요일·시간대·업무
 *               외 시간 (`weekday`/`hours`/`offhours` + `tz`), 부분 결과 (`partial`), 콘텐츠 유형
 *               (`content`); artifacts also the map cluster box (`geo`), timeline the event
 *               families of the 계열 개요 (`family`)
 *  - docs/indicators/search/analysis: those row conditions run on the loaded rows
 * Everything else (review status, tags, other column filters) runs on the rows already
 * loaded; the filter status line says so.
 */

import { ANALYSIS_DETAIL_FILTER_KEYS } from "../../../api/analyses";
import {
  type CollectionQuery,
  type CollectionRef,
  type ColumnFilter,
  hasRecordFields,
  RECORD_FIELD_KEYS,
  RECORD_FIELD_LABELS,
  type RecordFieldFilters,
} from "../../../contracts/collection";
import { storedText } from "../../../state/evidenceView";
import { zoneName } from "../../../utils/time";
import type { Grade } from "../../flags/catalog";
import { FAMILY_FILTER_COLUMN } from "../../views/artifactFamilyRows";
import {
  hasClock,
  orderedRange,
  parseGeo,
  type ServerConditionParams,
  serverConditionParams,
} from "../rowConditions";
import { type FilterState, normalizeExt } from "./state";

// --- partitioning -----------------------------------------------------------

export const CONDITION_SERVER_COLLECTIONS: ReadonlySet<string> = new Set(["artifacts", "files", "timeline"]);

export const FLAG_SERVER_COLLECTIONS: ReadonlySet<string> = new Set(["artifacts", "files", "analysis"]);

export const TYPE_SERVER_COLLECTIONS: ReadonlySet<string> = new Set([
  "artifacts",
  "files",
  "timeline",
  "docs",
  "indicators",
  "analysis",
]);

export const TEXT_SERVER_COLLECTIONS: ReadonlySet<string> = new Set([
  "artifacts",
  "files",
  "timeline",
  "docs",
  "indicators",
  "analysis",
]);

export interface FilterPlan {
  server: {
    path?: string;
    extension?: string[];
    artifactTypes?: string[];
    channels?: string[];
    channelGroups?: string[];
    flags?: string[];
    flagGrade?: Grade;
    fields?: RecordFieldFilters;
    /** Analysis rows: exact `details` filters (`f:source` / `f:signature_kind` / `f:recovery_method` / `f:in_use`). */
    details?: Record<string, string[]>;
    /** Row-condition query params (`from`, `to`, `weekday`, `hours`, `offhours`, `tz`, `partial`, `content`, `geo`). */
    conditions?: ServerConditionParams;
  };
  /** Column filters the client applies to loaded rows (the rest went to the API). */
  clientColumns: ColumnFilter[];
  /** Column filters the API applies (경로 → path_contains, 유형 → artifact_type, 확장자 → extension). */
  serverColumns: ColumnFilter[];
  /** Korean names of filters the API applies. */
  serverLabels: string[];
  /** Korean names of filters applied only to loaded rows. */
  clientLabels: string[];
}

/**
 * Column id of the event-log channel filter (`cf=evt_channel:<names>`, not the 채널 grid column whose
 * header filter stays a substring match on loaded rows): exact channel names joined by
 * "|", applied server-side only (`channel=`, repeated) — never a substring match on loaded rows.
 */
export const CHANNEL_FILTER_COLUMN = "evt_channel";

/** Column id of the event-log channel *group* filter (`cf=evt_channel_group:security`): server `channel_group=`. */
export const CHANNEL_GROUP_FILTER_COLUMN = "evt_channel_group";

/** `Security|System` → ["Security", "System"] (trimmed, empty parts dropped). */
export function parseChannelFilterValue(value: string): string[] {
  return value
    .split("|")
    .map((part) => part.trim())
    .filter(Boolean);
}

/** `f:<key>` column of an analysis `details` key the rows API filters exactly, else null. */
export function analysisDetailKey(col: string): string | null {
  const key = col.startsWith("f:") ? col.slice(2) : "";
  return ANALYSIS_DETAIL_FILTER_KEYS.includes(key) ? key : null;
}

/**
 * Server artifact types a 유형 column text selects: an exact known type as-is, else every
 * known type containing the text (case-insensitive) — the server filter is exact
 * (`artifact_type=`), so "wer" is sent as the run's matching types, never as "wer". Without
 * known types (no `/tree` counts) the text is sent as typed.
 */
export function typeMatches(text: string, knownTypes: readonly string[]): string[] {
  const value = text.trim();
  if (!value || knownTypes.length === 0 || knownTypes.includes(value)) return [value];
  const needle = value.toLowerCase();
  const hits = knownTypes.filter((type) => type.toLowerCase().includes(needle));
  return hits.length ? [...hits].sort() : [value];
}

function placeColumnFilters(
  ref: CollectionRef,
  filters: FilterState,
  knownTypes: readonly string[],
  server: FilterPlan["server"],
): Pick<FilterPlan, "clientColumns" | "serverColumns"> & { typeColumn: "exact" | "contains" | null } {
  const clientColumns: ColumnFilter[] = [];
  const serverColumns: ColumnFilter[] = [];
  const pathOnServer = ref.id === "artifacts" || ref.id === "analysis";
  let typeColumn: "exact" | "contains" | null = null;
  for (const filter of filters.columns ?? []) {
    const contains = filter.op === ":";
    if (contains && filter.col === "path" && pathOnServer && !server.path) {
      server.path = storedText(filter.value);
      serverColumns.push(filter);
    } else if (
      contains &&
      filter.col === "type" &&
      TYPE_SERVER_COLLECTIONS.has(ref.id) &&
      !(ref.id === "files" && filters.ext.length > 0)
    ) {
      // 유형: the known types containing the text (or the exact type), AND-ed with the
      // filter-bar types (intersection).
      const bar = filters.types;
      const matched = typeMatches(filter.value, knownTypes);
      const kept = bar.length ? matched.filter((type) => bar.includes(type)) : matched;
      if (kept.length === 0) {
        // Empty intersection: the bar types stay on the server, the column match empties the rows.
        clientColumns.push(filter);
      } else {
        server.artifactTypes = kept;
        serverColumns.push(filter);
        typeColumn = kept.length === 1 && kept[0] === filter.value.trim() ? "exact" : "contains";
      }
    } else if (contains && filter.col === FAMILY_FILTER_COLUMN && ref.id === "artifacts") {
      const ids = parseChannelFilterValue(filter.value);
      if (ids.length) {
        const existing = server.conditions?.catalog_family ?? [];
        server.conditions = {
          ...server.conditions,
          catalog_family: [...new Set([...existing, ...ids])],
        };
        serverColumns.push(filter);
      } else clientColumns.push(filter);
    } else if (contains && filter.col === CHANNEL_FILTER_COLUMN && ref.id === "artifacts") {
      // 이벤트 로그 채널 노드: exact channel names, sent as repeated `channel=`.
      const channels = parseChannelFilterValue(filter.value);
      if (channels.length) {
        server.channels = [...new Set([...(server.channels ?? []), ...channels])];
        serverColumns.push(filter);
      } else clientColumns.push(filter);
    } else if (contains && filter.col === CHANNEL_GROUP_FILTER_COLUMN && ref.id === "artifacts") {
      const groups = parseChannelFilterValue(filter.value);
      if (groups.length) {
        server.channelGroups = [...new Set([...(server.channelGroups ?? []), ...groups])];
        serverColumns.push(filter);
      } else clientColumns.push(filter);
    } else if (contains && ref.id === "analysis" && analysisDetailKey(filter.col)) {
      // R3 §3.3: exact server filter on the rows' `details` (comma = any of).
      const key = analysisDetailKey(filter.col) as string;
      const values = filter.value
        .split(",")
        .map((value) => value.trim())
        .filter(Boolean);
      if (values.length) {
        server.details = { ...(server.details ?? {}), [key]: values };
        serverColumns.push(filter);
      } else clientColumns.push(filter);
    } else if (
      contains &&
      filter.col === "extension" &&
      (ref.id === "search" ||
        (ref.id === "files" && filters.types.length === 0 && !server.artifactTypes?.length))
    ) {
      const ext = normalizeExt(filter.value);
      // WHY: files.py reads repeated `extension=` as any-of, so narrow the bar as 유형 narrows artifact types.
      if (server.extension && !server.extension.includes(ext)) clientColumns.push(filter);
      else {
        server.extension = [ext];
        serverColumns.push(filter);
      }
    } else clientColumns.push(filter);
  }
  return { clientColumns, serverColumns, typeColumn };
}

/** Decide which active filters go to the API for this collection and which stay on the client. */
export function partitionFilters(
  ref: CollectionRef,
  filters: FilterState,
  knownTypes: readonly string[] = [],
  tz = "utc",
): FilterPlan {
  const server: FilterPlan["server"] = {};
  const serverLabels: string[] = [];
  const clientLabels: string[] = [];
  const pathOnServer = ref.id === "artifacts" || ref.id === "analysis";

  const conditionLabels: string[] = [];
  if (filters.from || filters.to) conditionLabels.push("시간 범위");
  if (hasClock(filters)) conditionLabels.push(filters.offhours ? "업무 외 시간" : "요일·시간대");
  if (filters.partial) conditionLabels.push("부분 결과");
  if (filters.content?.length) conditionLabels.push("콘텐츠 유형");
  const geoOnServer = ref.id === "artifacts";
  const familyOnServer = ref.id === "timeline";
  if (CONDITION_SERVER_COLLECTIONS.has(ref.id)) {
    const params = serverConditionParams(filters, tz, {
      time: true,
      geo: geoOnServer,
      timeline: familyOnServer,
    });
    if (Object.keys(params).length) server.conditions = params;
    serverLabels.push(...conditionLabels);
    if (parseGeo(filters.geo)) (geoOnServer ? serverLabels : clientLabels).push("위치");
    // WHY: Only the timeline evidence endpoint applies the `family` predicate.
    if (filters.family?.length && familyOnServer) serverLabels.push("계열");
  } else {
    clientLabels.push(...conditionLabels);
    if (parseGeo(filters.geo)) clientLabels.push("위치");
  }
  if (filters.statuses.length) clientLabels.push("상태");
  if (filters.tags.length) clientLabels.push("태그");
  if (filters.notes) clientLabels.push("메모 있음");
  if (filters.flags?.length || filters.flagGrade) {
    if (FLAG_SERVER_COLLECTIONS.has(ref.id)) {
      if (filters.flags?.length) server.flags = [...filters.flags];
      if (filters.flagGrade) server.flagGrade = filters.flagGrade;
      serverLabels.push("특이사항");
    } else clientLabels.push("특이사항");
  }

  if (hasRecordFields(filters.fields)) {
    const names = RECORD_FIELD_KEYS.filter((key) => filters.fields?.[key]?.length).map(
      (key) => RECORD_FIELD_LABELS[key],
    );
    if (ref.id === "artifacts") {
      server.fields = filters.fields;
      serverLabels.push(...names);
    } else clientLabels.push(...names);
  }
  if (filters.types.length) {
    if (TYPE_SERVER_COLLECTIONS.has(ref.id)) {
      server.artifactTypes = [...filters.types];
      serverLabels.push("유형");
    } else clientLabels.push("유형");
  }
  if (filters.ext.length) {
    if (ref.id === "search" || (ref.id === "files" && filters.types.length === 0)) {
      server.extension = [...filters.ext];
      serverLabels.push("확장자");
    } else clientLabels.push("확장자");
  }
  if (filters.path) {
    if (pathOnServer) {
      server.path = storedText(filters.path);
      serverLabels.push("경로");
    } else clientLabels.push("경로");
  }

  const { clientColumns, serverColumns, typeColumn } = placeColumnFilters(ref, filters, knownTypes, server);
  if (typeColumn === "exact") serverLabels.push("유형(정확히)");
  else if (typeColumn === "contains")
    serverLabels.push(`유형(포함: ${(server.artifactTypes ?? []).length}개 유형)`);
  if (server.conditions?.catalog_family) serverLabels.push("계열");
  if (server.channels?.length || server.channelGroups?.length) serverLabels.push("채널");
  if (
    serverColumns.some(
      (f) =>
        !["type", FAMILY_FILTER_COLUMN, CHANNEL_FILTER_COLUMN, CHANNEL_GROUP_FILTER_COLUMN].includes(f.col),
    )
  )
    serverLabels.push("열 필터");
  if (clientColumns.length) clientLabels.push("열 필터");
  return { server, serverLabels, clientLabels, clientColumns, serverColumns };
}

/** The filters the client must still apply: those the API already handled are blanked out. */
export function clientOnlyFilters(filters: FilterState, plan: FilterPlan): FilterState {
  return {
    ...filters,
    types: plan.server.artifactTypes ? [] : filters.types,
    ext: plan.server.extension ? [] : filters.ext,
    path: plan.server.path === storedText(filters.path) ? "" : filters.path,
    columns: plan.clientColumns,
    flags: plan.server.flags ? [] : filters.flags,
    flagGrade: plan.server.flagGrade || plan.server.flags ? undefined : filters.flagGrade,
    fields: plan.server.fields ? undefined : filters.fields,
    ...(plan.server.conditions
      ? {
          from: undefined,
          to: undefined,
          weekdays: undefined,
          hours: undefined,
          offhours: undefined,
          partial: undefined,
          content: undefined,
          geo: plan.server.conditions.geo ? undefined : filters.geo,
          family: plan.server.conditions.family ? undefined : filters.family,
        }
      : {}),
  };
}

/** Fold the filters into a query (server fields; paging untouched). */
export function applyFiltersToQuery(
  query: CollectionQuery,
  filters: FilterState,
  knownTypes: readonly string[] = [],
  tz = "utc",
): CollectionQuery {
  const plan = partitionFilters(query.ref, filters, knownTypes, tz);
  const next: CollectionQuery = { ...query };
  if (filters.from || filters.to) {
    // Never a reversed range (시작 > 종료): the pair is applied in order.
    const range = orderedRange(filters.from, filters.to);
    next.timeRange = { from: range.from, to: range.to };
  }
  if (next.search) next.search = { ...next.search, tz: zoneName(tz) };
  if (filters.statuses.length) next.reviewStatus = filters.statuses;
  if (filters.tags.length) next.tags = filters.tags;
  if (plan.server.artifactTypes) next.artifactTypes = plan.server.artifactTypes;
  if (plan.server.channels) next.channels = plan.server.channels;
  if (plan.server.channelGroups) next.channelGroups = plan.server.channelGroups;
  if (plan.server.path) next.pathContains = plan.server.path;
  if (plan.server.extension) next.extension = plan.server.extension;
  if (plan.server.flags) next.flags = plan.server.flags;
  if (plan.server.flagGrade) next.flagGrade = plan.server.flagGrade;
  if (plan.server.fields) next.fields = plan.server.fields;
  if (plan.server.details) next.detailFilters = plan.server.details;
  // A view may ask for its own row condition (지도: every located row, `geo=` world box); the bar wins.
  if (plan.server.conditions) next.rowConditions = { ...query.rowConditions, ...plan.server.conditions };
  return next;
}
