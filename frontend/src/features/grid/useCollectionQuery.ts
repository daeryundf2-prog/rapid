import { useQueries, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError } from "../../api/client";
import type { RawPage } from "../../api/collections";
import type { TreeNode } from "../../api/runs";
import type { CollectionQuery, GridRow, ReviewStatus, ServerSortState } from "../../contracts/collection";
import { loadEvidenceView } from "../../state/evidenceView";
import { useArtifactRunRevision, useTimezone } from "../../state/hooks";
import { emit, gridLoaded, surfaceOf } from "../../telemetry/telemetry";
import { applyColumnFilters } from "../filters/columnFilters";
import {
  applyClientFilters,
  applyFiltersToQuery,
  clientOnlyFilters,
  EMPTY_FILTERS,
  hasActiveFilters,
  partitionFilters,
  TEXT_SERVER_COLLECTIONS,
} from "../filters/filterModel";
import { needsReview } from "../filters/filterModel/rowMatch";
import { useFilterStore } from "../filters/filterStore";
import { documentTimeUnknown, hasClock } from "../filters/rowConditions";
import { useSearchTotal } from "../search/counts";
import { categoryLabel } from "../tree/categories";
import { useRoute } from "./adapter";
import { collectionQueryKey, serverSortOf } from "./collectionQueryKey";
import { collectionDef } from "./columns";
import { artifactColumnTypes } from "./columns/artifacts";
import { promotedColumn } from "./columns/fieldColumns";
import { overlayReview, useReviewMap } from "./reviewMap";
import type { CollectionDef, ColumnSpec } from "./types";
import { filteredCount, type GridCount, resolveGridCount } from "./useGridAnnouncement";
import { useRowOverlay } from "./useRowOverlay";

/** Server page size (plan: 250). */
export const PAGE_SIZE = 250;

export interface CollectionQueryOptions {
  /** Defaults to the route's run id (adapter useRoute). */
  runId?: string | null;
  /**
   * Side-collection read: ignores the shared filter bar and never publishes
   * filter options / the filter report (so it cannot clobber the main query's).
   */
  passive?: boolean;
  /**
   * Server-known artifact types (exact `artifact_type` values from `/tree`
   * artifact_type_counts) offered by the 유형 menu besides the loaded rows' types. The
   * server's `artifact_type=` match is exact (case-sensitive), so options are never re-cased.
   */
  typeOptions?: readonly string[];
}

const NO_TYPES: readonly string[] = [];

/** Exact artifact types of the run tree's artifact kind nodes (one kind when `kind` is set). */
export function artifactTypesOfTree(nodes: readonly TreeNode[] | undefined, kind?: string): string[] {
  const found = new Set<string>();
  const visit = (list: readonly TreeNode[] | undefined) => {
    for (const node of list ?? []) {
      if (node.collection === "artifacts" && node.kind && (!kind || node.kind === kind)) {
        for (const type of Object.keys(node.artifact_type_counts ?? {})) if (type) found.add(type);
        if (node.artifact_type) found.add(node.artifact_type);
      }
      visit(node.children);
    }
  };
  visit(nodes);
  return [...found].sort();
}

export interface CollectionQueryResult {
  def: CollectionDef;
  pageSize: number;
  /** Total rows after server filters; null while unknown. */
  total: number | null;
  /** Total counted by a separate request (search): shown, never used to size or page the list. */
  countedTotal: number | null;
  result: GridCount;
  fetchingFirstPage: boolean;
  /** Number of server pages (1 for whole collections); null while total is unknown. */
  pageCount: number | null;
  /** Pages currently loaded. */
  pagesLoaded: number;
  loadedCount: number;
  /** Row at an index of the unfiltered collection; undefined while its page is not loaded. */
  getRow: (index: number) => GridRow | undefined;
  artifactKindStarts: ReadonlyMap<string, number> | undefined;
  /** Every loaded row in collection order (client filter/sort run over this). */
  loadedRows: GridRow[];
  /** Ask for the pages covering [start, end] (+ the next page, prefetched). */
  ensureRange: (start: number, end: number) => void;
  /** Ask for the first not-yet-loaded page after the loaded ones (compact/filter mode scrolling). */
  loadMore: () => void;
  isLoading: boolean;
  isFetching: boolean;
  error: Error | null;
  refetch: () => void;
  reviewMapError: Error | null;
  reviewMapLimited: boolean;
  refetchReviewMap: () => void;
  backend: string;
  truncated: boolean;
  countNotice?: string;
  /** Lost output only: the rows found are matches, so their number is a floor for the real count. */
  countIsLowerBound: boolean;
  documentTimeUnknown?: number;
  /** Most recorded rows one loaded page reports as unreadable. */
  unreadableRows: number;
  missingOutput: boolean;
  timeUndecidedRows: number;
  elapsedMs: number;
  /** True when no page has total info for server-side text filtering: text is applied to loaded rows. */
  textFilterIsClientSide: boolean;
  /** Another page exists (works when total is unknown, e.g. server-side path filter). */
  canLoadMore: boolean;
  /** Rows scanned by the server-side filter, when reported. */
  scanned: number | undefined;
  /** Optimistic patch of loaded rows (review marks); returns a rollback function. */
  patchRows: (keys: string[], patch: (row: GridRow) => GridRow) => () => void;
  /** Category node scope (artifacts `?category=`): label + the run's kinds in it (null while unknown). */
  category: { id: string; label: string; kindCount: number | null } | null;
  /** Server sort state of page 0 (artifacts of one kind with `query.sort`); null when not server-sorted. */
  sortState: ServerSortState | null;
  /** Page-level facts of page 0 (files: `ntfs_join`). */
  pageMeta: Record<string, unknown> | undefined;
  /** Column header filters applied to loaded rows only (status line "열 필터: n건 / 불러온 m행 기준"). */
  clientColumnFilters: boolean;
  /** Column header filters the API applied (경로 / 유형 / 확장자 columns). */
  serverColumnFilters: boolean;
  /**
   * Server-filtered match count (`matched`): a number once the server scanned to the end,
   * null while unknown (more pages / scan cap), undefined when the server did not filter.
   */
  serverMatched: number | null | undefined;
  /** WHY: With unloaded source records, the client-filtered total is only a lower bound. */
  capped: boolean;
}

/** Grid column by id for column filters: the collection's columns, else a promoted `f:<key>` column. */
export function columnResolver(
  def: CollectionDef,
  ref: CollectionQuery["ref"],
  types?: readonly string[],
): (col: string) => ColumnSpec | undefined {
  const columns = def.columnsFor?.(ref, types) ?? def.columns;
  const byId = new Map(columns.map((c) => [c.id, c]));
  return (col) =>
    byId.get(col) ?? (col.startsWith("f:") && col.length > 2 ? promotedColumn(col.slice(2)) : undefined);
}

/** Re-request interval while the server builds a sort index (plan artifact-columns §4.2). */
export const SORT_POLL_MS = 1000;

/** Footer/filter status text for a category scope: "범주: 운영 체제 (5 유형)". */
export function categoryScopeText(category: NonNullable<CollectionQueryResult["category"]>): string {
  return `범주: ${category.label} (${category.kindCount ?? "-"} 유형)`;
}

/** Row mapping is memoised per raw page object (pages are immutable in the query cache). */
const mappedPages = new WeakMap<RawPage, GridRow[]>();

function mapPage(def: CollectionDef, page: RawPage, ref: CollectionQuery["ref"]): GridRow[] {
  const cached = mappedPages.get(page);
  if (cached) return cached;
  const rows = page.rows.map((raw, i) => def.mapRow(raw, page.offset + i, { ref, page }));
  mappedPages.set(page, rows);
  return rows;
}

function statusFilter(rows: GridRow[], status: ReviewStatus | undefined): GridRow[] {
  if (!status) return rows;
  return rows.filter((row) =>
    status === "include-in-report" ? row.fields.includeInReport === true : row.reviewStatus === status,
  );
}

/** Collections whose rows carry run-output locators the review map can match. */
const REVIEW_OVERLAY_COLLECTIONS: ReadonlySet<string> = new Set([
  "files",
  "docs",
  "artifacts",
  "timeline",
  "indicators",
  "search",
  "analysis",
]);

/** Query keys whose first page was reported to local telemetry (once per key and page load). */
export const MAX_REPORTED_LOADS = 500;
const reportedLoads = new Set<string>();

export function markReportedLoad(key: string): boolean {
  if (reportedLoads.has(key)) return false;
  if (reportedLoads.size >= MAX_REPORTED_LOADS) {
    const oldest = reportedLoads.values().next().value;
    if (oldest !== undefined) reportedLoads.delete(oldest);
  }
  reportedLoads.add(key);
  return true;
}

export function reportedLoadsSize(): number {
  return reportedLoads.size;
}

export function resetReportedLoads(): void {
  reportedLoads.clear();
}

/** Pages auto-loaded while client-side filters are active (they only see loaded rows). */
export const FILTER_AUTOLOAD_PAGES = 8;

export function useCollectionQuery(
  rawQuery: CollectionQuery,
  options: CollectionQueryOptions = {},
): CollectionQueryResult {
  const storeFilters = useFilterStore((s) => s.filters);
  const passive = options.passive === true;
  const filters = passive ? EMPTY_FILTERS : storeFilters;
  const setReport = useFilterStore((s) => s.setReport);
  // Timestamp cells format in the display timezone (re-render rows when it changes); the 요일·시간대
  // conditions are evaluated in it too (server `tz=` and the client predicate).
  const { timezone } = useTimezone();
  const setOptions = useFilterStore((s) => s.setOptions);
  // The run's known artifact types (`/tree`): a 유형 column text selects those containing it.
  const serverTypes = options.typeOptions ?? NO_TYPES;
  // Server-capable filters (path_contains, kind=, extension) fold into the query; the rest stay client-side.
  const query = applyFiltersToQuery(rawQuery, filters, serverTypes, timezone);
  const plan = useMemo(
    () => partitionFilters(rawQuery.ref, filters, serverTypes, timezone),
    [rawQuery.ref, filters, serverTypes, timezone],
  );
  const clientFiltering = plan.clientLabels.length > 0;
  const route = useRoute();
  const runId = options.runId !== undefined ? options.runId : route.runId;
  const queryClient = useQueryClient();
  const def = collectionDef(query.ref.id);
  const pageSize = query.limit > 0 ? query.limit : PAGE_SIZE;
  // WHY: timeline events name their artifact by record index, so both listings follow the imported revision.
  const revision = useArtifactRunRevision(
    query.ref.id === "artifacts" || query.ref.id === "timeline" ? runId : null,
  );
  const baseKey = collectionQueryKey(runId, query, pageSize, revision);
  const keyString = JSON.stringify(baseKey);

  const [wantedState, setWantedState] = useState<{ key: string; pages: number[] }>({
    key: keyString,
    pages: [0],
  });
  const wanted = wantedState.key === keyString ? wantedState.pages : [0];

  // Page 0 always loads first; its `total` gates every later page (no speculative requests).
  const firstPass = def.source === "whole" ? [0] : wanted;
  const page0 = queryClient.getQueryData<RawPage>([...baseKey, "page", 0]);
  // While the server builds a sort index, page 0 is polled and no later page is requested.
  const gateTotal = page0?.sort?.status === "building" ? null : (page0?.total ?? null);
  const sortBuilding = page0?.sort?.status === "building";

  const results = useQueries({
    queries: firstPass.map((p) => ({
      queryKey: [...baseKey, "page", p] as const,
      queryFn: async ({ signal }: { signal: AbortSignal }) => {
        const started = performance.now();
        const [page] = await Promise.all([
          def.fetch(runId as string, { ...query, offset: p * pageSize, limit: pageSize }, signal),
          // WHY: rows are named once per page, so the original names of recovered evidence files come with the first one.
          loadEvidenceView(runId as string),
        ]);
        if (p === 0 && !passive && runId && markReportedLoad(keyString)) {
          emit(
            gridLoaded({
              runId,
              surface: surfaceOf(query.ref.id),
              artifactType: query.ref.kind ?? query.ref.id,
              total: page.total,
              latencyMs: performance.now() - started,
              serverMs: Number.isFinite(page.elapsedMs) ? page.elapsedMs : null,
              truncated: page.truncated,
            }),
          );
        }
        return page;
      },
      enabled:
        runId !== null &&
        (p === 0 ||
          (!sortBuilding &&
            (gateTotal !== null
              ? p * pageSize < gateTotal
              : queryClient.getQueryData<RawPage>([...baseKey, "page", p - 1])?.hasMore === true))),
      staleTime: 30_000,
      refetchInterval: (q: { state: { data?: RawPage } }) =>
        q.state.data?.sort?.status === "building" ? SORT_POLL_MS : false,
      // Client errors (4xx) will not fix themselves; server errors get one quick retry.
      retry: (count: number, error: Error) => count < 1 && !(error instanceof ApiError && error.status < 500),
      retryDelay: 300,
    })),
  });

  const pageData: (RawPage | undefined)[] = results.map((r) => r.data);
  const firstData = pageData[0];
  const searchCount = useSearchTotal(runId, query, firstData);
  const currentPages =
    firstData?.backend === "index"
      ? pageData.filter(
          (page) =>
            page?.backend === "index" &&
            page.indexBuild === firstData.indexBuild &&
            (page.indexRequestedAt ?? 0) >= (firstData.indexRequestedAt ?? 0),
        )
      : pageData;
  const missingOutput = currentPages.some((page) => page?.missingOutput);
  const total0 = missingOutput ? null : (currentPages.find((d) => d && d.total !== null)?.total ?? gateTotal);
  const signature = `${firstPass.join(",")}|${results.map((r) => r.dataUpdatedAt).join(",")}`;

  // Stored review state (case DB) overlays rows by run-output locator; the review board is the map itself.
  const {
    map: reviewMap,
    error: reviewMapError,
    limited: reviewMapLimited,
    refetch: refetchReviewMap,
  } = useReviewMap(runId, REVIEW_OVERLAY_COLLECTIONS.has(query.ref.id));

  // biome-ignore lint/correctness/useExhaustiveDependencies: `signature` tracks every page update
  const mappedByPage = useMemo(() => {
    const map = new Map<number, GridRow[]>();
    firstPass.forEach((p, i) => {
      const data = pageData[i];
      if (!data) return;
      const mapped = mapPage(def, data, rawQuery.ref);
      const rows = reviewMap ? mapped.map((row) => overlayReview(row, reviewMap)) : mapped;
      map.set(p, def.source === "whole" ? statusFilter(rows, rawQuery.ref.status) : rows);
    });
    return map;
  }, [def, rawQuery.ref, signature, reviewMap]);

  const { overlay, applyOverlay, patchRows, clearOverlay } = useRowOverlay(
    runId,
    reviewMap,
    def.id,
    signature,
  );

  const unfilteredRows = useMemo(() => {
    const pages = [...mappedByPage.keys()].sort((a, b) => a - b);
    const rows = pages.flatMap((p) => mappedByPage.get(p) ?? []);
    if (overlay.size === 0) return rows;
    return rows.map((row) => applyOverlay(row));
  }, [mappedByPage, overlay, applyOverlay]);

  // Client-side filters see loaded rows only; the grid then treats the result like a whole collection.
  const clientFilters = useMemo(() => clientOnlyFilters(filters, plan), [filters, plan]);
  const resolveColumn = useMemo(
    // WHY: a family column picked through the 유형 filter must resolve too, or a filter on that evidence column is ignored.
    () => {
      const types = rawQuery.artifactTypes?.length ? rawQuery.artifactTypes : filters.types;
      return columnResolver(
        def,
        rawQuery.ref,
        def.id === "artifacts" ? artifactColumnTypes(rawQuery.ref.kind, types, filters.flags) : types,
      );
    },
    [def, rawQuery.ref, rawQuery.artifactTypes, filters.types, filters.flags],
  );
  const loadedRows = useMemo(() => {
    if (!clientFiltering) return unfilteredRows;
    const rows = applyClientFilters(unfilteredRows, clientFilters, timezone);
    return clientFilters.columns.length
      ? applyColumnFilters(rows, clientFilters.columns, resolveColumn, timezone)
      : rows;
  }, [clientFiltering, unfilteredRows, clientFilters, resolveColumn, timezone]);

  const serverTotal =
    def.source === "whole" ? (firstData ? (mappedByPage.get(0)?.length ?? 0) : null) : total0;
  const total = clientFiltering ? (firstData ? loadedRows.length : null) : serverTotal;
  const pageCount = serverTotal === null ? null : Math.max(1, Math.ceil(serverTotal / pageSize));

  const getRow = useCallback(
    (index: number): GridRow | undefined => {
      // Without a total the grid displays loadedCount slots. Unreadable records can
      // shorten a page, so use dense positions while keeping each original locator.
      if (def.source === "whole" || clientFiltering || serverTotal === null) return loadedRows[index];
      const page = Math.floor(index / pageSize);
      const row = mappedByPage.get(page)?.[index - page * pageSize];
      if (row && overlay.size > 0) return applyOverlay(row);
      return row;
    },
    [def.source, clientFiltering, serverTotal, loadedRows, mappedByPage, overlay, pageSize, applyOverlay],
  );

  const requestPages = useCallback(
    (start: number, end: number) => {
      if (def.source === "whole") return;
      const first = Math.max(0, Math.floor(start / pageSize));
      const lastWanted = Math.floor(Math.max(start, end) / pageSize) + 1; // +1 = prefetch the next page
      const limit = pageCount === null ? lastWanted : Math.min(lastWanted, pageCount - 1);
      setWantedState((prev) => {
        const base = prev.key === keyString ? prev.pages : [0];
        const next = new Set(base);
        for (let p = first; p <= limit; p += 1) next.add(p);
        if (next.size === base.length) return prev.key === keyString ? prev : { key: keyString, pages: base };
        return { key: keyString, pages: [...next].sort((a, b) => a - b) };
      });
    },
    [def.source, keyString, pageCount, pageSize],
  );
  // Filtered indices are not page indices: while client filters are active the hook pulls pages itself.
  const ensureRange = useCallback(
    (start: number, end: number) => {
      if (!clientFiltering) requestPages(start, end);
    },
    [clientFiltering, requestPages],
  );
  useEffect(() => {
    if (clientFiltering) requestPages(0, (FILTER_AUTOLOAD_PAGES - 1) * pageSize);
  }, [clientFiltering, requestPages, pageSize]);

  const lastData = pageData.filter((d): d is RawPage => !!d).at(-1);
  const canLoadMore =
    def.source === "paged" &&
    (pageCount !== null ? mappedByPage.size < pageCount : lastData?.hasMore === true);
  // WHY: after a jump (End) the loaded evidence pages have a gap; the page after the highest one is past the end, so "load more" fills the lowest page not loaded yet.
  let firstMissing = 0;
  while (mappedByPage.has(firstMissing)) firstMissing += 1;
  const loadMore = useCallback(() => {
    if (def.source === "whole") return;
    requestPages(firstMissing * pageSize, firstMissing * pageSize);
  }, [def.source, requestPages, firstMissing, pageSize]);

  useEffect(() => {
    if (passive) return;
    // Server-known types first: a 유형 filter narrows the loaded rows to the picked types,
    // and the menu must still offer the others.
    const types = new Set<string>(serverTypes);
    const tags = new Set<string>();
    const counts: Record<string, number> = {};
    for (const row of unfilteredRows) {
      if (row.artifactType) {
        types.add(row.artifactType);
        counts[row.artifactType] = (counts[row.artifactType] ?? 0) + 1;
      }
      for (const tag of row.tags) tags.add(tag);
    }
    setOptions([...types].sort().slice(0, 200), [...tags].sort().slice(0, 200), counts);
  }, [unfilteredRows, serverTypes, setOptions, passive]);

  const categoryId = query.ref.id === "artifacts" && !query.ref.kind ? query.ref.category : undefined;
  const categoryKinds = firstData?.kinds?.length ?? null;
  const category = useMemo(
    () =>
      categoryId
        ? {
            id: categoryId,
            label: categoryLabel(categoryId),
            kindCount: categoryKinds,
          }
        : null,
    [categoryId, categoryKinds],
  );

  const truncatedFlag = pageData.some((d) => d?.truncated === true);
  // `matched` of the latest loaded page (cross-kind / filtered pages report it; the count is
  // final only once a page reached the end).
  const metaMatched = [...pageData].reverse().find((d) => d?.meta && "matched" in d.meta)?.meta?.matched;
  const serverMatched: number | null | undefined =
    metaMatched === undefined
      ? plan.serverLabels.length && firstData
        ? (serverTotal ?? null)
        : undefined
      : typeof metaMatched === "number"
        ? metaMatched
        : null;
  const confirmed = currentPages.find((page) => page?.confirmedTotal != null)?.confirmedTotal;
  // A terminal cursor measures the rows returned, not whether all evidence was indexed.
  const provisional =
    firstData?.backend === "index" &&
    (firstData.indexStale || (searchCount?.count != null && !searchCount.exact));
  const pageTotal =
    confirmed ?? (provisional || currentPages.some((page) => page?.truncated) ? null : serverTotal);
  const reviewLimited =
    currentPages.some((page) => page?.reviewMarksTruncated) ||
    (REVIEW_OVERLAY_COLLECTIONS.has(def.id) &&
      needsReview(clientFilters) &&
      (!reviewMap || !!reviewMapError || reviewMapLimited));
  const unknownTimes =
    def.id === "docs" && (clientFilters.from || clientFilters.to || hasClock(clientFilters))
      ? loadedRows.filter(documentTimeUnknown).length
      : undefined;
  const serverCount = resolveGridCount(pageTotal, serverTotal, searchCount, reviewLimited || !!unknownTimes);
  const result = clientFiltering
    ? filteredCount(serverCount, unfilteredRows.length, loadedRows.length)
    : serverCount;
  const unreadableRows = Math.max(0, ...currentPages.map((page) => page?.unreadableRows ?? 0));
  // Every row read is a match unless a review or time condition is still undecided for it.
  const countIsLowerBound = (missingOutput || unreadableRows > 0) && !reviewLimited && !unknownTimes;
  const countNotice = reviewLimited
    ? !reviewMap && !reviewMapError
      ? "검토 정보를 확인하고 있습니다."
      : "검토 정보를 모두 확인할 수 없어 일치 건수가 미확정입니다."
    : unknownTimes
      ? "수정 시각이 없는 행을 포함해 일치 건수가 미확정입니다."
      : countIsLowerBound
        ? "일부 결과를 읽지 못해 일치 건수가 미확정입니다."
        : provisional && !result.exact
          ? "색인에서 전체 일치 건수를 확인할 수 없습니다."
          : undefined;
  const capped = clientFiltering && def.source === "paged" && canLoadMore;
  const filtering = hasActiveFilters(filters);
  useEffect(() => {
    if (passive) return;
    if (!filtering) {
      setReport(null);
      return;
    }
    setReport({
      serverLabels: plan.serverLabels,
      clientLabels: plan.clientLabels,
      loaded: unfilteredRows.length,
      shown: loadedRows.length,
      capped,
      truncated: truncatedFlag,
      countNotice,
      ...(serverMatched !== undefined ? { matched: serverMatched } : {}),
      ...(category ? { scope: categoryScopeText(category) } : {}),
    });
  }, [
    category,
    filtering,
    plan,
    unfilteredRows.length,
    loadedRows.length,
    capped,
    truncatedFlag,
    countNotice,
    serverMatched,
    setReport,
    passive,
  ]);

  const firstError = results.find((r) => r.error)?.error ?? null;

  return {
    def,
    pageSize,
    total,
    countedTotal: reviewLimited ? null : (searchCount?.count ?? null),
    result,
    fetchingFirstPage: results[0]?.isFetching ?? false,
    pageCount,
    pagesLoaded: mappedByPage.size,
    loadedCount: unfilteredRows.length,
    getRow,
    loadedRows,
    ensureRange,
    loadMore,
    isLoading: results[0]?.isLoading ?? false,
    isFetching: results.some((r) => r.isFetching),
    error: firstError instanceof Error ? firstError : firstError ? new Error(String(firstError)) : null,
    refetch: () => {
      clearOverlay();
      for (const r of results) void r.refetch();
    },
    reviewMapError,
    reviewMapLimited,
    refetchReviewMap,
    backend: firstData?.backend ?? "",
    truncated: truncatedFlag,
    documentTimeUnknown: unknownTimes,
    missingOutput,
    unreadableRows,
    countNotice,
    countIsLowerBound,
    timeUndecidedRows: Math.max(0, ...pageData.map((page) => page?.timeUndecidedRows ?? 0)),
    elapsedMs: firstData?.elapsedMs ?? 0,
    textFilterIsClientSide: !TEXT_SERVER_COLLECTIONS.has(query.ref.id),
    canLoadMore,
    scanned: lastData?.scanned,
    patchRows,
    category,
    sortState: serverSortOf(query) ? (firstData?.sort ?? null) : null,
    pageMeta: firstData?.meta,
    artifactKindStarts: firstData?.artifactKindStarts,
    clientColumnFilters: plan.clientColumns.length > 0,
    serverColumnFilters: plan.serverColumns.length > 0,
    serverMatched,
    capped,
  };
}
