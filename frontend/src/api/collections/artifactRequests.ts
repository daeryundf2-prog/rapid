import type { ServerSort, ServerSortState } from "../../contracts/collection";
import { ApiError, api } from "../client";
import { type ArtifactsQuery, artifactsQueryString } from "../runs";
import { asNumber, asRows, enc, type RawRow, timeUndecided } from "./page";

export interface ArtifactKindPage {
  artifacts?: unknown;
  records_status?: unknown;
  total?: unknown;
  record_count?: unknown;
  has_more?: unknown;
  pagination?: {
    has_more?: unknown;
    scanned?: unknown;
    truncated?: unknown;
    filtered?: unknown;
    matched?: unknown;
    unreadable_rows?: unknown;
    time_undecided_rows?: unknown;
  };
  sort?: unknown;
  sort_supported?: unknown;
  /** Filtered count of the kind (null while the filter scan stopped early). */
  matched?: unknown;
}

/** Row locator index: the server's original JSONL `record_index` when present, else the page position. */
export function withLocator(row: RawRow, kind: string, fallback: number): RawRow {
  const index =
    typeof row.record_index === "number" && Number.isInteger(row.record_index) && row.record_index >= 0
      ? row.record_index
      : fallback;
  return { ...row, _kind: kind, _index: index };
}

export const SORT_UNSUPPORTED_REASON = "서버가 이 열의 전체 정렬을 지원하지 않습니다.";

/** Normalise a kind's `sort` object; a missing one with `sort_supported: false` means unsupported. */
export function sortStateOf(page: ArtifactKindPage, requested: ServerSort): ServerSortState {
  const raw = page.sort;
  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    const status =
      obj.status === "building" || obj.status === "unsupported" || obj.status === "ready"
        ? obj.status
        : "ready";
    const progress = asNumber(obj.progress);
    return {
      key: typeof obj.key === "string" ? obj.key : requested.key,
      order: obj.order === "desc" || obj.order === "asc" ? obj.order : requested.order,
      status,
      progress: progress === null ? (status === "ready" ? 1 : 0) : Math.max(0, Math.min(1, progress)),
      ...(typeof obj.reason === "string" && obj.reason ? { reason: obj.reason } : {}),
    };
  }
  if (page.sort_supported === false) {
    return { ...requested, status: "unsupported", progress: 0, reason: SORT_UNSUPPORTED_REASON };
  }
  return { ...requested, status: "ready", progress: 1 };
}

/** Delay before the one automatic retry of a 409 (stale sort index: the file changed under it). */
export const STALE_RETRY_MS = 500;

function wait(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        reject(signal.reason);
      },
      { once: true },
    );
  });
}

export async function artifactWindow(
  runId: string,
  query: ArtifactsQuery,
  signal?: AbortSignal,
): Promise<Record<string, ArtifactKindPage>> {
  const url = `/api/runs/${enc(runId)}/artifacts?${artifactsQueryString({ ...query, offset: query.offset || undefined, view: "list" })}`;
  let payload: { artifacts?: Record<string, ArtifactKindPage> };
  try {
    payload = await api<{ artifacts?: Record<string, ArtifactKindPage> }>(url, { signal });
  } catch (error) {
    // 409 = the server's sort index went stale (file changed / rebuilt): retry once, then surface it.
    if (!(error instanceof ApiError) || error.status !== 409) throw error;
    await wait(STALE_RETRY_MS, signal);
    payload = await api<{ artifacts?: Record<string, ArtifactKindPage> }>(url, { signal });
  }
  return payload.artifacts ?? {};
}

/**
 * The full row of one artifact record (`details` with every nested block): the grid's list
 * pages are `view=list` (rows report the dropped keys in `details_omitted`). Unfiltered
 * `kind=&offset=<record_index>&limit=1` pages by JSONL record, so the row is that record.
 */
export async function fetchArtifactRecord(
  runId: string,
  kind: string,
  recordIndex: number,
  signal?: AbortSignal,
): Promise<RawRow | null> {
  const query = artifactsQueryString({ kind: [kind], offset: recordIndex, limit: 1 });
  const payload = await api<{ artifacts?: Record<string, ArtifactKindPage> }>(
    `/api/runs/${enc(runId)}/artifacts?${query}`,
    { signal },
  );
  const row = asRows(payload.artifacts?.[kind]?.artifacts)[0];
  return row && row.record_index === recordIndex ? row : null;
}

/** The kind's result file, or the record stream it names, is gone: any count it still records is not a total. */
export function missingOutput(page: ArtifactKindPage): boolean {
  return page.records_status === "missing-output" || page.records_status === "missing-record-stream";
}

export function kindTotal(page: ArtifactKindPage): number | null {
  if (missingOutput(page)) return null;
  // A filtered page counts its matches (`matched`; null while the scan stopped early).
  if (page.pagination?.filtered === true) return asNumber(page.matched ?? page.pagination.matched);
  const direct = asNumber(page.total) ?? asNumber(page.record_count);
  if (direct !== null) return direct;
  return page.pagination?.filtered === true ? null : asRows(page.artifacts).length;
}

export function pageFlags(pages: ArtifactKindPage[]) {
  const missing = pages.some(missingOutput);
  const unreadable = pages.reduce((sum, p) => sum + (asNumber(p.pagination?.unreadable_rows) ?? 0), 0);
  return {
    ...(missing ? { missingOutput: true } : {}),
    ...(unreadable ? { unreadableRows: unreadable } : {}),
    ...timeUndecided(...pages.map((p) => p.pagination)),
    hasMore: pages.some((p) => p.pagination?.has_more === true || p.has_more === true),
    truncated: missing || unreadable > 0 || pages.some((p) => p.pagination?.truncated === true),
    scanned: pages.reduce((sum, p) => sum + (asNumber(p.pagination?.scanned) ?? 0), 0) || undefined,
  };
}

/**
 * Sorted position (0-based) of one record (`record_index`) of a server-sorted kind:
 * `GET /artifacts?kind=&sort=&order=&locate=` → `sort.position`. Null while the index
 * is building, when the record is out of range / filtered out, or the server cannot tell.
 */
export async function locateArtifactRow(
  runId: string,
  kind: string,
  sort: ServerSort,
  recordIndex: number,
  signal?: AbortSignal,
  pathContains?: string,
): Promise<{ status: ServerSortState["status"]; position: number | null }> {
  const window = await artifactWindow(
    runId,
    {
      kind: [kind],
      offset: 0,
      limit: 1,
      path_contains: pathContains?.trim() || undefined,
      sort: sort.key,
      order: sort.order,
      locate: recordIndex,
    },
    signal,
  );
  const page = window[kind];
  if (!page) return { status: "ready", position: null };
  const state = sortStateOf(page, sort);
  const raw =
    page.sort && typeof page.sort === "object" ? (page.sort as Record<string, unknown>).position : null;
  const position = typeof raw === "number" && Number.isInteger(raw) && raw >= 0 ? raw : null;
  return { status: state.status, position: state.status === "ready" ? position : null };
}
