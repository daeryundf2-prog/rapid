/**
 * Pages of the search grid. A search runs on the run's index when it can (first rows without
 * waiting for totals, then cursor pages); a run without a usable index, or an option only the
 * scan has, gets the bounded scan of the run outputs, one response cut into grid pages.
 */

import { ApiError, api } from "../../api/client";
import type { RawPage, RawRow } from "../../api/collections";
import type { SearchAnswer } from "../../api/collections/page";
import type { CollectionQuery } from "../../contracts/collection";
import { useSearchActivity } from "./activity";
import { querySearchIndex } from "./api";
import { type SearchPlan, scanLimitation, scanNote, searchPlan } from "./queryModel";

type SearchPageQuery = Pick<CollectionQuery, "search" | "extension" | "offset" | "limit">;
type SearchSpec = NonNullable<CollectionQuery["search"]>;
type IndexPlan = Extract<SearchPlan, { kind: "index" }>;

const enc = encodeURIComponent;
/** Rows one scan response may hold (API limit). */
const SCAN_LIMIT = 1000;
/** Rows one index request may hold (API limit). */
const INDEX_LIMIT = 1000;

function isRecord(value: unknown): value is RawRow {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** WHY: cursors resume an index search at a row offset, and only the index build that issued them reads them right. */
interface CursorTrail {
  build: string | undefined;
  readonly offsets: Map<number, string>;
}

const cursors = new Map<string, CursorTrail>();

type Backend = "index" | "scan";
const firstBackends = new Map<string, Promise<Backend | null>>();

/** Forget every cursor: a rebuilt index does not accept the old ones. */
export function resetSearchCursors(): void {
  cursors.clear();
  firstBackends.clear();
  lastScan = null;
}

/** One index page and the server's notes on the query. */
async function cursorPage(
  runId: string,
  { q, hideHashLists }: IndexPlan,
  query: SearchPageQuery,
  signal: AbortSignal | undefined,
): Promise<{ readonly page: RawPage; readonly warnings: readonly string[] }> {
  const indexRequestedAt = Date.now();
  const key = JSON.stringify([runId, q, hideHashLists ?? []]);
  // WHY: only a first page restarts the search; until then a refused cursor offset stays refused.
  const trail = cursors.get(key) ?? { build: undefined, offsets: new Map<number, string>() };
  if (!cursors.has(key)) cursors.set(key, trail);
  const known = trail.offsets;
  let position = 0;
  let cursor: string | undefined;
  for (const [offset, value] of known) {
    if (offset <= query.offset && offset > position) {
      position = offset;
      cursor = value;
    }
  }
  // Pages load in order, so the cursor is normally known; after a reset, walk up to the offset.
  while (position < query.offset) {
    const skipped = await querySearchIndex(
      runId,
      { q, limit: Math.min(INDEX_LIMIT, query.offset - position), cursor, hideHashLists },
      signal,
    );
    if (!skipped.nextCursor || skipped.rows.length === 0) {
      const total = skipped.nextCursor || skipped.truncated ? null : position + skipped.rows.length;
      const { truncated, elapsedMs, warnings } = skipped;
      return {
        page: {
          rows: [],
          total,
          confirmedTotal: skipped.reviewMarksTruncated ? null : skipped.confirmedTotal,
          reviewMarksTruncated: skipped.reviewMarksTruncated,
          indexBuild: skipped.indexBuild,
          indexRequestedAt,
          offset: query.offset,
          backend: "index",
          truncated,
          elapsedMs,
        },
        warnings,
      };
    }
    position += skipped.rows.length;
    cursor = skipped.nextCursor;
    known.set(position, cursor);
  }
  const page = await querySearchIndex(runId, { q, limit: query.limit, cursor, hideHashLists }, signal);
  if (query.offset === 0) {
    // WHY: a refetched first page of the same build keeps the offset cursors; the pages below would walk up again.
    if (page.indexBuild === undefined || page.indexBuild !== trail.build) known.clear();
    trail.build = page.indexBuild;
  }
  const end = query.offset + page.rows.length;
  const hasMore = page.nextCursor !== null && page.rows.length === query.limit;
  if (page.nextCursor) known.set(end, page.nextCursor);
  return {
    page: {
      rows: page.rows,
      // The last page fixes the total; before that it comes from the count request.
      total: page.nextCursor || page.truncated ? null : end,
      confirmedTotal: page.reviewMarksTruncated ? null : page.confirmedTotal,
      reviewMarksTruncated: page.reviewMarksTruncated,
      indexBuild: page.indexBuild,
      indexRequestedAt,
      offset: query.offset,
      backend: "index",
      truncated: page.truncated,
      elapsedMs: page.elapsedMs,
      hasMore,
    },
    warnings: page.warnings,
  };
}

const INDEX_CHANGED = "검색 색인이 바뀌었습니다. 처음부터 다시 검색하세요.";

async function indexPage(
  runId: string,
  plan: IndexPlan,
  query: SearchPageQuery,
  signal: AbortSignal | undefined,
): Promise<{ readonly page: RawPage; readonly warnings: readonly string[] }> {
  try {
    return await cursorPage(runId, plan, query, signal);
  } catch (error) {
    const refused =
      error instanceof ApiError &&
      error.status === 400 &&
      error.message.startsWith("커서가 이 질의에 맞지 않습니다");
    if (!refused) throw error;
    throw new Error(INDEX_CHANGED);
  }
}

interface ScanResult {
  readonly page: RawPage;
  readonly warnings: readonly string[];
  readonly outOfTime?: boolean;
}

/** The last scan response: one scan answers every grid page of its search. */
let lastScan: { readonly url: string; readonly response: Promise<ScanResult> } | null = null;

function scanUrl(runId: string, spec: SearchSpec, extensions: readonly string[]): string {
  const params = new URLSearchParams();
  for (const keyword of spec.keywords) params.append("keyword", keyword);
  params.set("limit", String(SCAN_LIMIT));
  params.set("search_mode", spec.mode);
  for (const source of spec.sources ?? []) params.append("source", source);
  for (const extension of extensions) params.append("extension", extension);
  if (spec.mode === "fuzzy" && spec.fuzzyDistance !== undefined) {
    params.set("fuzzy_distance", String(spec.fuzzyDistance));
  }
  if (spec.pathContains) params.set("path_contains", spec.pathContains);
  if (spec.proximityWindow) params.set("proximity_window", String(spec.proximityWindow));
  if (spec.ocr === false) params.set("ocr", "false");
  for (const pack of spec.keywordPacks ?? []) params.append("keyword_pack", pack);
  if (spec.hideKnownGood) params.set("hide_known_good", "true");
  return `/api/runs/${enc(runId)}/search?${params}`;
}

async function scanAll(url: string, signal: AbortSignal | undefined): Promise<ScanResult> {
  const payload = await api<Record<string, unknown>>(url, { signal });
  const rows = Array.isArray(payload.matches) ? payload.matches.filter(isRecord) : [];
  const scanned = isRecord(payload.scanned) ? Object.values(payload.scanned).filter(isRecord) : [];
  const incompleteSource = scanned.some((source) => source.complete === false);
  return {
    page: {
      rows,
      total: rows.length,
      offset: 0,
      backend: typeof payload.backend === "string" ? payload.backend : "scan",
      truncated: payload.truncated === true || incompleteSource || rows.length >= SCAN_LIMIT,
      elapsedMs: typeof payload.elapsed_ms === "number" ? payload.elapsed_ms : 0,
    },
    warnings: Array.isArray(payload.warnings) ? payload.warnings.map(String) : [],
    ...(scanned.some((source) => source.stopped === "budget" || Number(source.unchecked_rows) > 0)
      ? { outOfTime: true }
      : {}),
  };
}

async function scanPage(
  runId: string,
  spec: SearchSpec,
  query: SearchPageQuery,
  signal: AbortSignal | undefined,
): Promise<ScanResult> {
  const limitation = scanLimitation(spec);
  if (limitation) throw new Error(limitation);
  const bare = (extension: string) => extension.trim().replace(/^\./, "").toLowerCase();
  const option = spec.extensions ?? [];
  const grid = query.extension ?? [];
  const allowed = new Set(option.map(bare));
  const extensions =
    grid.length && option.length ? grid.filter((ext) => allowed.has(bare(ext))) : [...grid, ...option];
  if (grid.length && option.length && extensions.length === 0) {
    return {
      page: { rows: [], total: 0, offset: query.offset, backend: "scan", truncated: false, elapsedMs: 0 },
      warnings: [],
    };
  }
  const url = scanUrl(runId, spec, extensions);
  // The first page asks the server; the later ones cut the same response.
  if (query.offset === 0 || lastScan?.url !== url) lastScan = { url, response: scanAll(url, signal) };
  const { page, warnings, outOfTime } = await lastScan.response;
  const rows = page.rows.slice(query.offset, query.offset + query.limit);
  const note = scanNote(spec);
  return {
    page: { ...page, rows, offset: query.offset },
    warnings: note ? [note, ...warnings] : warnings,
    ...(outOfTime ? { outOfTime } : {}),
  };
}

function isMissingIndex(error: unknown): error is ApiError {
  // WHY: search/query also answers 404 / 409 for a missing hash set or an unfinished run; only NO_INDEX and CORRUPT_INDEX (rapidtriage/api/app/search_index_service.py) leave the artifacts to the scan.
  return (
    error instanceof ApiError &&
    ((error.status === 404 && error.message.startsWith("검색 색인이 없습니다")) ||
      (error.status === 409 && error.message.startsWith("검색 색인을 읽을 수 없습니다")))
  );
}

async function searchPage(
  runId: string,
  spec: SearchSpec,
  query: SearchPageQuery,
  first: Backend | null,
  signal: AbortSignal | undefined,
): Promise<{ readonly page: RawPage; readonly backend: Backend }> {
  const plan = searchPlan(spec, query.extension);
  const indexPlan = plan.kind === "index" && first !== "scan" ? plan : null;
  const activity = query.offset === 0 ? useSearchActivity.getState() : null;
  const scanReason = plan.kind === "scan" ? plan.reason : null;
  const search = activity?.begin(runId, indexPlan === null ? "scan" : "index", scanReason) ?? 0;
  let indexFailure: SearchAnswer["indexFailure"] = null;
  const answer = (searchAnswer: SearchAnswer, page: RawPage) => {
    activity?.arrive(search, searchAnswer);
    return { page: { ...page, searchAnswer }, backend: searchAnswer.backend };
  };
  try {
    if (indexPlan !== null) {
      try {
        const { page, warnings } = await indexPage(runId, indexPlan, query, signal);
        return answer({ backend: "index", warnings, scanReason, indexFailure }, page);
      } catch (error) {
        // No usable index (none yet, or unreadable): the bounded scan still answers.
        if (!isMissingIndex(error)) throw error;
        if (first === "index") {
          throw new Error(INDEX_CHANGED);
        }
        indexFailure = error.status === 409 ? "corrupt" : "none";
        activity?.fallBack(search, indexFailure);
      }
    }
    const { page, ...notes } = await scanPage(runId, spec, query, signal);
    return answer({ backend: "scan", ...notes, scanReason, indexFailure }, page);
  } catch (error) {
    activity?.settle(search);
    throw error;
  }
}

/** One grid page of the search collection. */
export async function fetchSearchPage(
  runId: string,
  query: SearchPageQuery,
  signal?: AbortSignal,
): Promise<RawPage> {
  const spec = query.search;
  if (!spec || spec.keywords.length === 0) {
    return { rows: [], total: 0, offset: 0, backend: "none", truncated: false, elapsedMs: 0 };
  }
  // WHY: the index and the scan order evidence rows differently, so an offset only continues the list of the backend that answered the first page.
  const key = JSON.stringify([runId, spec, query.extension ?? []]);
  if (query.offset > 0) {
    const first = (await firstBackends.get(key)) ?? null;
    return (await searchPage(runId, spec, query, first, signal)).page;
  }
  const answer = searchPage(runId, spec, query, null, signal);
  firstBackends.set(
    key,
    answer.then(
      ({ backend }) => backend,
      () => null,
    ),
  );
  return (await answer).page;
}
