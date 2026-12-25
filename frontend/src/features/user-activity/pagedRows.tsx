/** WHY: the activity and installed-program endpoints answer one page of the artifact rows (at most 2,000) with the total. */

import {
  type InfiniteData,
  type QueryKey,
  type UseInfiniteQueryResult,
  useInfiniteQuery,
} from "@tanstack/react-query";
import { useMemo } from "react";
import { kindLabel } from "../derived/tables";
import { EmptyState } from "../views/ViewState";

/** WHY: an artifact output of the run that is gone or damaged; its rows are unknown, not absent. */
export interface UnreadableOutput {
  kind: string;
  reason: string;
}

interface RowsPage<Row> {
  total: number;
  rows: Row[];
  unreadable_outputs?: UnreadableOutput[];
}

export interface PagedRows<Row = unknown> {
  query: UseInfiniteQueryResult<InfiniteData<RowsPage<Row>>, Error>;
  rows: Row[];
  total: number;
  unreadable: UnreadableOutput[];
}

export function usePagedRows<Row>(
  queryKey: QueryKey,
  enabled: boolean,
  fetchPage: (offset: number, signal: AbortSignal) => Promise<RowsPage<Row>>,
): PagedRows<Row> {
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
  const last = query.data?.pages.at(-1);
  return { query, rows, total: last?.total ?? rows.length, unreadable: last?.unreadable_outputs ?? [] };
}

/** WHY: a table without artifact rows means there are none, unless an output could not be read. */
export function EmptyRowsNote({ paged, text }: { paged: PagedRows; text: string }) {
  const { query, rows, unreadable } = paged;
  if (query.isPending || query.isError || rows.length || unreadable.length) return null;
  return <EmptyState title={text} />;
}

export function UnreadableOutputsNote({ paged }: { paged: PagedRows }) {
  const { unreadable } = paged;
  if (!unreadable.length) return null;
  return (
    <div className="derived-hint" role="note">
      결과 파일 {unreadable.length.toLocaleString("ko-KR")}개를 읽지 못해 이 표에서 빠졌습니다.
      <ul>
        {unreadable.map((item) => (
          <li key={item.kind}>
            {kindLabel(item.kind)}: {item.reason}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function PagedRowsNote({ paged }: { paged: PagedRows }) {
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
