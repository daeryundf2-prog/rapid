/** WHY: the activity and installed-program endpoints answer one page of the artifact rows (at most 2,000) with the total. */

import { type QueryKey, useInfiniteQuery } from "@tanstack/react-query";
import { useMemo } from "react";

export function usePagedRows<Row>(
  queryKey: QueryKey,
  enabled: boolean,
  fetchPage: (offset: number, signal: AbortSignal) => Promise<{ total: number; rows: Row[] }>,
) {
  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => fetchPage(pageParam, signal),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((sum, page) => sum + page.rows.length, 0);
      return last.rows.length && loaded < last.total ? loaded : undefined;
    },
    enabled,
    retry: false,
  });
  const rows = useMemo(() => query.data?.pages.flatMap((page) => page.rows) ?? [], [query.data]);
  return { query, rows, total: query.data?.pages.at(-1)?.total ?? rows.length };
}

export function PagedRowsNote({ paged }: { paged: ReturnType<typeof usePagedRows> }) {
  const { query, rows, total } = paged;
  if (!rows.length) return null;
  const all = `전체 ${total.toLocaleString("ko-KR")}건`;
  return (
    <p className="derived-hint">
      <span>{rows.length < total ? `${all} 중 ${rows.length.toLocaleString("ko-KR")}건 표시` : all}</span>
      {query.hasNextPage ? (
        <>
          {" "}
          <button
            type="button"
            className="button"
            aria-disabled={query.isFetching || undefined}
            onClick={() => {
              if (!query.isFetching) void query.fetchNextPage();
            }}
          >
            {query.isFetchingNextPage ? "불러오는 중…" : "더 불러오기"}
          </button>
        </>
      ) : null}
    </p>
  );
}
