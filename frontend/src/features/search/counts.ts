/**
 * Search counts, asked apart from the result pages (plan search-2026-10-13 §7: the first page
 * never waits for totals). One request per search, cached by its text, so adding a chip or
 * switching between chips never recounts the others.
 */

import { useQueries, useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import type { RawPage } from "../../api/collections";
import type { CollectionQuery } from "../../contracts/collection";
import { useTimezone } from "../../state/hooks";
import { zoneName } from "../../utils/time";
import { countSearch, getSearchIndexStatus, type SearchCount, type SearchIndexStatus } from "./api";
import { readsClock, searchPlan } from "./queryModel";

/** Counts running at once: the server gives a run four query slots and the grid's pages need theirs. */
const MAX_COUNTS = 2;
let running = 0;
const waiting: Array<() => void> = [];
const NOTHING_HIDDEN: readonly string[] = [];

async function limited<T>(work: () => Promise<T>): Promise<T> {
  if (running < MAX_COUNTS) running += 1;
  // A finishing count hands its slot to the oldest waiter.
  else await new Promise<void>((resolve) => waiting.push(resolve));
  try {
    return await work();
  } finally {
    const next = waiting.shift();
    if (next) next();
    else running -= 1;
  }
}

export const SEARCH_COUNT_KEY = "search-count";
export const SEARCH_INDEX_KEY = "search-index";
const INDEX_POLL_MS = 1500;

/** The run's index state (one request shared by the workspace and the grid), polled while a build runs. */
export function searchIndexQuery(runId: string | null) {
  return {
    queryKey: [SEARCH_INDEX_KEY, runId] as const,
    queryFn: ({ signal }: { signal: AbortSignal }) => getSearchIndexStatus(runId ?? "", signal),
    enabled: runId !== null,
    refetchInterval: (query: { state: { data?: SearchIndexStatus } }) =>
      query.state.data?.state === "building" ? INDEX_POLL_MS : false,
    staleTime: 15_000,
    retry: false,
  };
}

/** The run to count on: null until its index can answer (a stale one, or the one a build replaces, does). */
function useCountableRun(runId: string | null): string | null {
  const index = useQuery(searchIndexQuery(runId)).data;
  const answers =
    index?.state === "ready" ||
    index?.state === "stale" ||
    index?.state === "build-failed-swap" ||
    (index?.state === "building" && index.docCount > 0);
  return answers ? runId : null;
}

function countQuery(
  runId: string | null,
  q: string | null,
  hideHashLists: readonly string[],
  tz: string | undefined,
) {
  return {
    queryKey: [SEARCH_COUNT_KEY, runId, q ?? "", hideHashLists, tz ?? ""] as const,
    queryFn: ({ signal }: { signal: AbortSignal }) =>
      limited(() => countSearch(runId ?? "", q ?? "", hideHashLists, tz, signal)),
    enabled: runId !== null && q !== null && q !== "",
    staleTime: 60_000,
    // A run without an index answers 404; asking again changes nothing.
    retry: false,
  };
}

export interface SearchCountState {
  /** The count once it arrived. */
  readonly result: SearchCount | undefined;
  readonly counting: boolean;
}

/** Counts of several index queries, in the given order. */
export function useSearchCounts(
  runId: string | null,
  queries: readonly string[],
  hideHashLists: readonly string[],
): SearchCountState[] {
  const countable = useCountableRun(runId);
  const { timezone } = useTimezone();
  return useQueries({
    queries: queries.map((q) =>
      countQuery(countable, q, hideHashLists, readsClock(q) ? zoneName(timezone) : undefined),
    ),
    combine: (results) => results.map((r) => ({ result: r.data, counting: r.isFetching })),
  });
}

/** WHY: the search/count response schema distinguishes an exact total from a count stopped at its cap. */
export function useSearchTotal(
  runId: string | null,
  query: Pick<CollectionQuery, "ref" | "search" | "extension">,
  firstPage: RawPage | undefined,
): SearchCount | undefined {
  const spec = query.ref.id === "search" && query.search?.keywords.length ? query.search : undefined;
  const plan = spec ? searchPlan(spec, query.extension) : null;
  const countable = useCountableRun(plan?.kind === "index" ? runId : null);
  const counted = useQuery(
    plan?.kind === "index"
      ? countQuery(countable, plan.q, plan.hideHashLists ?? NOTHING_HIDDEN, plan.tz)
      : countQuery(null, null, NOTHING_HIDDEN, undefined),
  );
  const requested = useRef<RawPage | undefined>(undefined);
  const current =
    firstPage?.backend === "index" &&
    counted.data &&
    firstPage.indexBuild === counted.data.indexBuild &&
    counted.dataUpdatedAt >= (firstPage.indexRequestedAt ?? 0);
  const needsCount =
    firstPage?.backend === "index" &&
    (firstPage.total === null || firstPage.indexStale === true) &&
    firstPage.confirmedTotal == null;
  const { refetch } = counted;
  useEffect(() => {
    if (!needsCount || current || !counted.data || counted.isFetching || requested.current === firstPage)
      return;
    requested.current = firstPage;
    void refetch();
  }, [needsCount, current, counted.data, counted.isFetching, firstPage, refetch]);
  return current && !counted.isFetching && !counted.isError ? counted.data : undefined;
}
