import type { ServerSort } from "../../contracts/collection";
import { api } from "../client";
import { type ArtifactsQuery, artifactsQueryString } from "../runs";
import { listingCursors, rememberCursor } from "./artifactPagingCache";
import {
  type ArtifactKindPage,
  artifactWindow,
  kindTotal,
  missingOutput,
  pageFlags,
  sortStateOf,
  withLocator,
} from "./artifactRequests";
import { type ChannelQuery, channelParams, type FlagFilter, flagQuery } from "./listingFilters";
import { asNumber, asRows, enc, now, type RawPage, type RawRow, timeUndecided } from "./page";

/** `cross_kind` block of a typed request over 0 / 2+ kinds (cursor paging, `after=`). */
interface CrossKindBlock {
  kinds?: unknown;
  order?: unknown;
  record_count?: unknown;
  matched?: unknown;
  has_more?: unknown;
  next_offset?: unknown;
  next_after?: unknown;
  scanned?: unknown;
  truncated?: unknown;
  sort?: unknown;
  /** WHY: recorded evidence rows the result files no longer give, counted from the first page on. */
  unreadable_rows?: unknown;
  missing_kinds?: unknown;
  time_undecided_rows?: unknown;
}

function hasMissingOutput(cross: CrossKindBlock, pages?: Record<string, ArtifactKindPage>): boolean {
  return (
    (Array.isArray(cross.missing_kinds) && cross.missing_kinds.length > 0) ||
    Object.values(pages ?? {}).some(missingOutput)
  );
}

async function crossKindRequest(
  runId: string,
  query: ArtifactsQuery & { after?: string },
  signal?: AbortSignal,
): Promise<{ artifacts?: Record<string, ArtifactKindPage>; cross_kind?: CrossKindBlock }> {
  const params = new URLSearchParams(
    artifactsQueryString({
      ...query,
      offset: query.after ? undefined : query.offset || undefined,
      view: "list",
    }),
  );
  if (query.after) params.set("after", query.after);
  return api(`/api/runs/${enc(runId)}/artifacts?${params}`, { signal });
}

/** Requests per page while short / truncated windows are followed (scan cap per request). */
export const CROSS_KIND_MAX_REQUESTS = 200;

const CROSS_KIND_MAX_LIMIT = 1000;

/** Matches consumed before the cursor: the `<matched>` of `<kind>:<record_index>:<matched>`. */
function cursorPosition(after: string): number | null {
  const tail = after.slice(after.lastIndexOf(":") + 1);
  return /^\d+$/.test(tail) ? Number(tail) : null;
}

function rowsByRecordIndex(window: Record<string, ArtifactKindPage>): Map<string, Map<number, RawRow>> {
  const byKind = new Map<string, Map<number, RawRow>>();
  for (const [k, page] of Object.entries(window)) {
    const index = new Map<number, RawRow>();
    for (const row of asRows(page.artifacts)) {
      if (typeof row.record_index === "number") index.set(row.record_index, row);
    }
    byKind.set(k, index);
  }
  return byKind;
}

async function sortedCrossKindPage(
  runId: string,
  kinds: string[] | undefined,
  offset: number,
  limit: number,
  signal: AbortSignal | undefined,
  filter: string | undefined,
  types: string[],
  started: number,
  sort: ServerSort,
  filters: Partial<ArtifactsQuery>,
): Promise<RawPage> {
  const payload = await crossKindRequest(
    runId,
    {
      kind: kinds,
      offset,
      limit,
      path_contains: filter,
      artifact_type: types,
      sort: sort.key,
      order: sort.order,
      ...filters,
    },
    signal,
  );
  const cross = payload.cross_kind ?? {};
  const byKind = rowsByRecordIndex(payload.artifacts ?? {});
  const rows = (Array.isArray(cross.order) ? cross.order : []).flatMap((entry) => {
    const [kind, index] = Array.isArray(entry) ? (entry as [unknown, unknown]) : [];
    if (typeof kind !== "string" || typeof index !== "number") return [];
    const row = byKind.get(kind)?.get(index);
    return row ? [withLocator(row, kind, index)] : [];
  });
  const missing = hasMissingOutput(cross, payload.artifacts);
  const total = missing ? null : asNumber(cross.matched);
  const unreadable = asNumber(cross.unreadable_rows) ?? 0;
  return {
    rows,
    total,
    offset,
    backend: "file",
    hasMore: cross.has_more === true,
    ...(missing ? { missingOutput: true } : {}),
    truncated: missing || unreadable > 0 || cross.truncated === true,
    elapsedMs: Math.round(now() - started),
    meta: { matched: total, crossKind: true },
    sort: sortStateOf({ sort: cross.sort }, sort),
    ...(unreadable ? { unreadableRows: unreadable } : {}),
    ...timeUndecided(cross),
    ...(kinds ? { kinds } : {}),
  };
}

/**
 * One page of a type-filtered listing across kinds (all kinds, or a category's kinds): the
 * server pages the matches as one collection (`cross_kind`). The page starts at the nearest
 * stored cursor at or before `offset` and follows `next_after` — never an offset rescan —
 * through short or truncated windows (a scan-capped window may return 0 rows) until it holds
 * `limit` rows or the scan is exhausted. Rows are exactly the matches at positions
 * [offset, offset + rows.length).
 */
export async function fetchCrossKindPage(
  runId: string,
  kinds: string[] | undefined,
  offset: number,
  limit: number,
  signal: AbortSignal | undefined,
  filter: string | undefined,
  types: string[],
  started: number,
  flags?: FlagFilter,
  channels?: ChannelQuery,
  textQuery?: string,
  sort?: ServerSort,
): Promise<RawPage> {
  const q = textQuery?.trim() || undefined;
  const fl = { ...flagQuery(flags), ...channelParams(channels), ...(q ? { q } : {}) };
  if (kinds?.length === 1) {
    // One kind: the ordinary kind page (offset paging, `matched`).
    const kind = kinds[0] as string;
    const window = await artifactWindow(
      runId,
      {
        kind: [kind],
        offset,
        limit,
        path_contains: filter,
        artifact_type: types,
        sort: sort?.key,
        order: sort?.order,
        ...fl,
      },
      signal,
    );
    const page = window[kind] ?? {};
    const sortState = sort ? sortStateOf(page, sort) : undefined;
    return {
      ...(sortState ? { sort: sortState } : {}),
      rows:
        sortState?.status === "building"
          ? []
          : asRows(page.artifacts).map((row, i) => withLocator(row, kind, offset + i)),
      total: kindTotal(page),
      offset,
      backend: "file",
      ...pageFlags([page]),
      elapsedMs: Math.round(now() - started),
      kinds,
    };
  }
  if (sort) return sortedCrossKindPage(runId, kinds, offset, limit, signal, filter, types, started, sort, fl);
  const cursors = listingCursors(runId, JSON.stringify([kinds ?? null, filter ?? "", [...types].sort(), fl]));
  let pos = 0;
  let after: string | undefined;
  for (const [known, cursor] of cursors) {
    if (known <= offset && known >= pos) {
      pos = known;
      after = cursor;
    }
  }
  const rows: RawRow[] = [];
  let scanned = 0;
  let truncated = false;
  let missing = false;
  let unreadable = 0;
  let undecided = {};
  let exhausted = false;
  let matched: number | null = null;
  for (let request = 0; request < CROSS_KIND_MAX_REQUESTS; request += 1) {
    const want = Math.min(CROSS_KIND_MAX_LIMIT, Math.max(1, offset - pos + (limit - rows.length)));
    const payload = await crossKindRequest(
      runId,
      { kind: kinds, offset: 0, limit: want, path_contains: filter, artifact_type: types, after, ...fl },
      signal,
    );
    const cross = payload.cross_kind ?? {};
    const byKind = rowsByRecordIndex(payload.artifacts ?? {});
    const order = Array.isArray(cross.order) ? cross.order : [];
    order.forEach((entry, i) => {
      if (!Array.isArray(entry)) return;
      const [k, recordIndex] = entry as [unknown, unknown];
      if (typeof k !== "string" || typeof recordIndex !== "number") return;
      const position = pos + i;
      const row = byKind.get(k)?.get(recordIndex);
      if (row && position >= offset && rows.length < limit) rows.push(withLocator(row, k, recordIndex));
    });
    scanned += asNumber(cross.scanned) ?? 0;
    missing ||= hasMissingOutput(cross, payload.artifacts);
    truncated = cross.truncated === true;
    unreadable = Math.max(unreadable, asNumber(cross.unreadable_rows) ?? 0);
    undecided = timeUndecided(cross);
    const nextAfter = typeof cross.next_after === "string" && cross.next_after ? cross.next_after : null;
    const nextPos = (nextAfter ? cursorPosition(nextAfter) : null) ?? pos + order.length;
    if (nextAfter) rememberCursor(cursors, nextPos, nextAfter);
    pos = nextPos;
    after = nextAfter ?? undefined;
    if (!nextAfter) {
      exhausted = true;
      // WHY: what unreadable evidence rows held is unknown, so the rows found are no exact count.
      matched = missing || unreadable || truncated ? null : (asNumber(cross.matched) ?? pos);
      break;
    }
    if (rows.length >= limit) break;
  }
  return {
    rows,
    // The filtered count once the scan reached the end; otherwise unknown (paging continues).
    total: exhausted ? matched : null,
    offset,
    backend: "file",
    hasMore: !exhausted,
    ...(missing ? { missingOutput: true } : {}),
    truncated: missing || (exhausted && truncated) || unreadable > 0 || (!exhausted && rows.length < limit),
    scanned: scanned || undefined,
    elapsedMs: Math.round(now() - started),
    meta: {
      matched: exhausted ? matched : null,
      crossKind: true,
      ...(truncated ? { lastWindowTruncated: true } : {}),
    },
    ...(unreadable ? { unreadableRows: unreadable } : {}),
    ...undecided,
    ...(kinds ? { kinds } : {}),
  };
}
