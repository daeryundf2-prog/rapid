/**
 * Pages of the search grid. A search runs on the run's index when it can (first rows without
 * waiting for totals, then cursor pages); a run without a usable index, or an option only the
 * scan has, gets the bounded scan of the run outputs, one response cut into grid pages.
 */

import { ApiError } from "../../api/client";
import { fetchSearchRows, type RawPage } from "../../api/collections";
import type { CollectionQuery } from "../../contracts/collection";
import { useSearchActivity } from "./activity";
import { querySearchIndex } from "./api";
import { searchPlan } from "./queryModel";

type SearchPageQuery = Pick<CollectionQuery, "search" | "extension" | "offset" | "limit">;
type SearchSpec = NonNullable<CollectionQuery["search"]>;

/** Rows one scan response may hold (API limit). */
const SCAN_LIMIT = 1000;
/** Rows one index request may hold (API limit). */
const INDEX_LIMIT = 1000;

/** Cursor that resumes an index search at a row offset, per run and query. */
const cursors = new Map<string, Map<number, string>>();

/** Forget every cursor: a rebuilt index does not accept the old ones. */
export function resetSearchCursors(): void {
  cursors.clear();
  lastScan = null;
}

/** One index page and the server's notes on the query. */
async function indexPage(
  runId: string,
  q: string,
  query: SearchPageQuery,
  signal: AbortSignal | undefined,
): Promise<{ readonly page: RawPage; readonly warnings: readonly string[] } | null> {
  const key = `${runId}\u0000${q}`;
  const known = (query.offset > 0 && cursors.get(key)) || new Map<number, string>();
  cursors.set(key, known);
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
      { q, limit: Math.min(INDEX_LIMIT, query.offset - position), cursor },
      signal,
    );
    if (!skipped) return null;
    if (!skipped.nextCursor || skipped.rows.length === 0) {
      const total = position + skipped.rows.length;
      const { truncated, elapsedMs, warnings } = skipped;
      return {
        page: { rows: [], total, offset: query.offset, backend: "index", truncated, elapsedMs },
        warnings,
      };
    }
    position += skipped.rows.length;
    cursor = skipped.nextCursor;
    known.set(position, cursor);
  }
  const page = await querySearchIndex(runId, { q, limit: query.limit, cursor }, signal);
  if (!page) return null;
  const end = query.offset + page.rows.length;
  const hasMore = page.nextCursor !== null && page.rows.length === query.limit;
  if (page.nextCursor) known.set(end, page.nextCursor);
  return {
    page: {
      rows: page.rows,
      // The last page fixes the total; before that it comes from the count request.
      total: hasMore ? null : end,
      offset: query.offset,
      backend: "index",
      truncated: page.truncated,
      elapsedMs: page.elapsedMs,
      hasMore,
    },
    warnings: page.warnings,
  };
}

/** The last scan response: one scan answers every grid page of its search. */
let lastScan: { readonly key: string; readonly response: Promise<RawPage> } | null = null;

function supportsScan(spec: SearchSpec): boolean {
  if (spec.combine === "all" && spec.keywords.length > 1) return false;
  if (spec.mode !== "exact") return true;
  // WHY: The scan treats each keyword as a literal. Passing index syntax would change which evidence rows match.
  return spec.keywords.every(
    (word) => /^[\p{L}\p{N}_][\p{L}\p{M}\p{N}_.-]*$/u.test(word) && !/^(AND|OR|NOT)$/.test(word),
  );
}

async function scanPage(
  runId: string,
  key: string,
  query: SearchPageQuery,
  indexLiterals: boolean,
  signal: AbortSignal | undefined,
): Promise<RawPage> {
  if (query.offset === 0 || lastScan?.key !== key) {
    lastScan = { key, response: fetchSearchRows(runId, query, SCAN_LIMIT, signal, indexLiterals) };
  }
  const all = await lastScan.response;
  return {
    ...all,
    scanRows: query.offset === 0 ? all.rows : undefined,
    rows: all.rows.slice(query.offset, query.offset + query.limit),
    offset: query.offset,
  };
}

function isMissingIndex(error: unknown): boolean {
  if (!(error instanceof ApiError) || typeof error.detail !== "string") return false;
  return (
    (error.status === 404 && error.detail === "검색 색인이 없습니다. 처리 단계에서 색인을 만드세요") ||
    (error.status === 409 &&
      error.detail.startsWith("검색 색인을 읽을 수 없습니다(") &&
      error.detail.endsWith("). 처리 단계에서 색인을 다시 만드세요"))
  );
}

/** One grid page of the search collection. */
export async function fetchSearchPage(
  runId: string,
  query: SearchPageQuery,
  signal?: AbortSignal,
  firstPage?: RawPage,
): Promise<RawPage> {
  const spec = query.search;
  if (!spec || spec.keywords.length === 0) {
    return { rows: [], total: 0, offset: 0, backend: "none", truncated: false, elapsedMs: 0 };
  }
  const plan = searchPlan(spec, query.extension);
  const activity = query.offset === 0 ? useSearchActivity.getState() : null;
  try {
    if (firstPage?.scanRows) {
      const { scanRows, ...page } = firstPage;
      return {
        ...page,
        rows: scanRows.slice(query.offset, query.offset + query.limit),
        offset: query.offset,
      };
    }
    const key = JSON.stringify([runId, spec, query.extension ?? []]);
    if (query.offset === 0 && lastScan?.key === key) lastScan = null;
    const continuingScan = query.offset > 0 && !firstPage && lastScan?.key === key;
    if (plan.kind === "index" && !continuingScan) {
      activity?.begin("index", null);
      try {
        const result = await indexPage(runId, plan.q, query, signal);
        if (result) {
          activity?.arrive("index", result.warnings);
          return result.page;
        }
      } catch (error) {
        // No usable index (none yet, or unreadable): the bounded scan still answers.
        if (!isMissingIndex(error)) throw error;
      }
      if (query.offset > 0) throw new Error("검색 색인이 바뀌었습니다. 처음부터 다시 검색하세요.");
    }
    if (!supportsScan(spec)) {
      throw new Error("원본 스캔에서는 이 검색 조건을 적용할 수 없습니다. 검색 색인을 사용하세요.");
    }
    activity?.begin("scan", plan.kind === "scan" ? plan.reason : null);
    const page = await scanPage(runId, key, query, plan.kind === "index", signal);
    activity?.arrive("scan", []);
    return page;
  } catch (error) {
    activity?.settle();
    throw error;
  }
}
