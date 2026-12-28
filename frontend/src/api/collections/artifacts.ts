import type { ServerSort } from "../../contracts/collection";
import { artifactPagingCache } from "./artifactPagingCache";
import {
  type ArtifactKindPage,
  artifactWindow,
  kindTotal,
  pageFlags,
  sortStateOf,
  withLocator,
} from "./artifactRequests";
import { fetchCrossKindPage } from "./crossKind";
import {
  type ChannelQuery,
  channelParams,
  type FlagFilter,
  flagQuery,
  hasChannelQuery,
  hasFlagFilter,
} from "./listingFilters";
import { asRows, now, type RawPage, type RawRow } from "./page";

const COUNTS_TTL_MS = 30_000;

/** Per-kind record counts (sorted by kind), via a limit=1 probe; cached briefly. */
async function artifactKindCounts(runId: string, signal?: AbortSignal): Promise<[string, number | null][]> {
  const cache = artifactPagingCache(runId);
  const cached = cache.counts;
  if (cached && Date.now() - cached.at < COUNTS_TTL_MS) return cached.counts;
  const window = await artifactWindow(runId, { limit: 1 }, signal);
  const counts = Object.keys(window)
    .sort()
    .map((kind): [string, number | null] => [kind, kindTotal(window[kind] as ArtifactKindPage)]);
  if (counts.every(([, n]) => n !== null)) cache.counts = { at: Date.now(), counts };
  return counts;
}

/**
 * One window of the artifacts collection. A single kind = one `kind=` request
 * (server pages only that kind). `pathContains` is the server-side path filter:
 * offset then counts matches and `total` is null unless the kind was fully scanned.
 * Rows carry `_kind` and `_index`: the server's `record_index` (original JSONL index)
 * when present, so locators survive sorting and filtering; older servers without it
 * fall back to the page position (with a filter that is only the match ordinal).
 * `sort` (one kind only) asks the server for a whole-kind sort; the page carries the
 * sort state and has no rows while the server index is `building`.
 *
 * `restrictKinds` (category nodes, no `kind`) narrows the run's kinds — it gets
 * the run's kind list and returns the kinds to page; the page reports them in `kinds`.
 */
export async function fetchArtifactsPage(
  runId: string,
  kind: string | undefined,
  offset: number,
  limit: number,
  signal?: AbortSignal,
  pathContains?: string,
  restrictKinds?: (available: readonly string[]) => string[],
  sort?: ServerSort,
  artifactTypes?: readonly string[],
  flags?: FlagFilter,
  channelQuery?: ChannelQuery,
  textQuery?: string,
): Promise<RawPage> {
  const started = now();
  const filter = pathContains?.trim() || undefined;
  const q = textQuery?.trim() || undefined;
  const types = artifactTypes?.length ? [...artifactTypes] : undefined;
  const channels = hasChannelQuery(channelQuery) ? channelQuery : undefined;
  const fl = { ...flagQuery(flags), ...channelParams(channels), ...(q ? { q } : {}) };
  if (!kind && restrictKinds) {
    return fetchArtifactKindsPage(
      runId,
      restrictKinds,
      offset,
      limit,
      signal,
      filter,
      started,
      types,
      flags,
      channels,
      q,
      sort,
    );
  }
  if (kind) {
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
    const page = window[kind];
    if (!page) return { rows: [], total: 0, offset, backend: "file", truncated: false, elapsedMs: 0 };
    const sortState = sort ? sortStateOf(page, sort) : undefined;
    const rows =
      sortState?.status === "building"
        ? []
        : asRows(page.artifacts).map((row, i) => withLocator(row, kind, offset + i));
    return {
      rows,
      total: kindTotal(page),
      offset,
      backend: "file",
      ...pageFlags([page]),
      elapsedMs: Math.round(now() - started),
      ...(sortState ? { sort: sortState } : {}),
    };
  }
  // WHY: routes_runs/artifacts.py pages filtered artifacts over 0 / 2+ kinds as one cross-kind listing.
  if (filter || types || channels || hasFlagFilter(flags) || q) {
    return fetchCrossKindPage(
      runId,
      undefined,
      offset,
      limit,
      signal,
      filter,
      types ?? [],
      started,
      flags,
      channels,
      q,
    );
  }
  const counts = await artifactKindCounts(runId, signal);
  const page = await pageAcrossKinds(runId, counts, offset, limit, signal);
  return { ...page, offset, backend: "file", elapsedMs: Math.round(now() - started) };
}

/** Concatenate kinds in `counts` order and fetch the [offset, offset+limit) window (one `kind=` request per kind touched). */
async function pageAcrossKinds(
  runId: string,
  counts: [string, number | null][],
  offset: number,
  limit: number,
  signal?: AbortSignal,
): Promise<Omit<RawPage, "offset" | "backend" | "elapsedMs">> {
  const pages: ArtifactKindPage[] = [];
  const artifactKindStarts = new Map<string, number>();
  const rows: RawRow[] = [];
  let total = 0;
  for (const [k, n] of counts) {
    // Page only readable kinds. Their combined length is a lower bound.
    if (n === null) {
      pages.push({ records_status: "missing-output" });
      continue;
    }
    const base = total;
    artifactKindStarts.set(k, base);
    total += n;
    const start = Math.max(offset, base);
    const end = Math.min(offset + limit, total);
    if (end > start) {
      const local = start - base;
      const window = await artifactWindow(runId, { kind: [k], offset: local, limit: end - start }, signal);
      pages.push(window[k] ?? { records_status: "missing-output" });
      for (const [i, row] of asRows(window[k]?.artifacts).entries()) {
        rows.push(withLocator(row, k, local + i));
      }
    }
  }
  const flags = pageFlags(pages);
  return {
    rows,
    total: flags.truncated ? null : total,
    artifactKindStarts,
    ...flags,
    hasMore: offset + limit < total,
  };
}

/** Category window: page across the kinds `restrict` keeps (one `kind=` per kind, or repeated `kind=` with a path filter). */
async function fetchArtifactKindsPage(
  runId: string,
  restrict: (available: readonly string[]) => string[],
  offset: number,
  limit: number,
  signal: AbortSignal | undefined,
  filter: string | undefined,
  started: number,
  types?: string[],
  flags?: FlagFilter,
  channels?: ChannelQuery,
  textQuery?: string,
  sort?: ServerSort,
): Promise<RawPage> {
  const all = await artifactKindCounts(runId, signal);
  const allowed = new Set(restrict(all.map(([k]) => k)));
  const counts = all.filter(([k]) => allowed.has(k));
  const kinds = counts.map(([k]) => k);
  if (kinds.length === 1 && counts[0]?.[1] === null) {
    return {
      rows: [],
      total: null,
      offset,
      backend: "file",
      truncated: true,
      missingOutput: true,
      hasMore: false,
      elapsedMs: Math.round(now() - started),
      kinds,
    };
  }
  if (kinds.length === 0) {
    return { rows: [], total: 0, offset, backend: "file", truncated: false, elapsedMs: 0, kinds };
  }
  if (filter || types || channels || hasFlagFilter(flags) || textQuery) {
    return fetchCrossKindPage(
      runId,
      kinds,
      offset,
      limit,
      signal,
      filter,
      types ?? [],
      started,
      flags,
      channels,
      textQuery,
      sort,
    );
  }
  const page = await pageAcrossKinds(runId, counts, offset, limit, signal);
  return {
    ...page,
    offset,
    backend: "file",
    elapsedMs: Math.round(now() - started),
    kinds,
  };
}
