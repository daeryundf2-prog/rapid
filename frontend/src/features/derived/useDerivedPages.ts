import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef } from "react";
import { announce } from "../../a11y";
import {
  type DerivedSort,
  type DerivedTableId,
  derivedMetaKey,
  fetchDerivedMeta,
  fetchDerivedPage,
} from "./api";
import { useDerivedStore } from "./store";

/** The table's summary and its loaded value pages; announces each finished query and serves the load-more command. */
export function useDerivedPages({
  runId,
  table,
  label,
  q,
  kind,
  sort,
}: {
  runId: string;
  table: DerivedTableId;
  label: string;
  q: string;
  kind: string | undefined;
  sort: DerivedSort;
}) {
  const meta = useQuery({
    queryKey: derivedMetaKey(runId),
    queryFn: ({ signal }) => fetchDerivedMeta(runId, signal),
    enabled: Boolean(runId),
    retry: false,
  });
  const source = meta.data?.source ?? null;
  const summary = meta.data?.tables.find((entry) => entry.table === table);

  const client = useQueryClient();
  const pageKey = useMemo(
    () => ["derived-page", runId, source?.analysis_id ?? "", table, q, kind ?? "", sort],
    [runId, source?.analysis_id, table, q, kind, sort],
  );
  const pages = useInfiniteQuery({
    queryKey: pageKey,
    queryFn: ({ pageParam, signal }) =>
      fetchDerivedPage(runId, table, { q, kind, sort, after: pageParam }, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: Boolean(runId && source),
    retry: false,
  });
  const rows = useMemo(() => pages.data?.pages.flatMap((page) => page.rows) ?? [], [pages.data]);
  const first = pages.data?.pages[0];
  const matched = first?.matched ?? null;
  const total = first?.total ?? summary?.rows ?? null;

  // Results are announced once per finished query (not per page).
  const announced = useRef<string>("");
  useEffect(() => {
    if (!first) return;
    const key = `${table}|${q}|${kind ?? ""}|${sort}|${first.matched}`;
    if (announced.current === key) return;
    announced.current = key;
    const filtered = q || kind;
    announce(
      filtered
        ? `${label}: ${first.matched.toLocaleString("ko-KR")}개 값이 조건에 맞습니다`
        : `${label}: 값 ${first.total.toLocaleString("ko-KR")}개`,
    );
  }, [first, table, q, kind, sort, label]);

  const { fetchNextPage, hasNextPage, isFetching } = pages;
  const setLoadMore = useDerivedStore((s) => s.setLoadMore);
  const loadMore = useCallback(() => {
    if (hasNextPage && !isFetching) void fetchNextPage({ cancelRefetch: false });
  }, [hasNextPage, isFetching, fetchNextPage]);
  useEffect(() => {
    let active = true;
    const loadPageForCommand = async () => {
      const query = client.getQueryCache().find({ queryKey: pageKey });
      // WHY: Refreshing source records can replace the cursor, so follow the cursor from the completed refresh.
      while (query?.promise && query.state.fetchStatus !== "idle" && !query.state.fetchMeta?.fetchMore) {
        await query.promise;
        if (!active) return;
      }
      await fetchNextPage({ cancelRefetch: false, throwOnError: true });
    };
    setLoadMore(hasNextPage ? loadPageForCommand : null);
    return () => {
      active = false;
      setLoadMore(null);
    };
  }, [client, pageKey, hasNextPage, fetchNextPage, setLoadMore]);
  return { meta, source, summary, pages, rows, matched, total, loadMore };
}
