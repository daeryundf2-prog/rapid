import { useEffect, useRef } from "react";
import { announce } from "../../a11y";
import type { ServerSort, ServerSortState } from "../../contracts/collection";
import { formatCount, resultSentence } from "./gridUtils";

export interface GridCount {
  count: number | null;
  exact: boolean;
  origin: "page" | "count" | "filter";
}

export function resolveGridCount(
  exactPage: number | null,
  pageCount: number | null,
  aggregate: { count: number | null; exact: boolean } | undefined,
  reviewLimited: boolean,
): GridCount {
  if (reviewLimited) return { count: pageCount, exact: false, origin: "page" };
  if (exactPage !== null) return { count: exactPage, exact: true, origin: "page" };
  if (aggregate?.count != null) return { count: aggregate.count, exact: aggregate.exact, origin: "count" };
  return { count: pageCount, exact: false, origin: "page" };
}

export function filteredCount(source: GridCount, loaded: number, shown: number): GridCount {
  return { count: shown, exact: source.exact && loaded === source.count, origin: "filter" };
}

interface GridFacts {
  identity: string | null;
  result: GridCount;
  backend: string;
  elapsedMs: number;
  fetchingFirstPage: boolean;
  sort?: ServerSort;
  sortState: ServerSortState | null;
  sortLabel?: string;
  refusal: { identity: string | null; reason: string } | null;
  listingIdentity: string;
  staleDetail: string;
}

export function useGridAnnouncement(facts: GridFacts) {
  const { identity, result, sort, sortState, sortLabel, refusal, staleDetail } = facts;
  const exactTotal = result.exact ? result.count : null;
  const suffix = exactTotal === null ? "" : ` (전체 ${formatCount(exactTotal)}건)`;
  const refusalText = refusal ? `전체 정렬을 할 수 없습니다: ${refusal.reason}` : "";
  let status = "";
  let message: string | null = null;
  if (staleDetail) {
    status = message = `정렬 인덱스를 다시 만들어야 합니다: ${staleDetail}`;
  } else if (refusal && refusal.identity === facts.listingIdentity) {
    status = message = refusalText;
  } else if (sort) {
    if (sortState?.status === "building") {
      status = `전체 정렬 인덱스 생성 중 … ${Math.round(sortState.progress * 100)}%`;
      message = "전체 정렬 인덱스 생성을 시작했습니다.";
    } else if (sortState?.status === "ready") {
      status = `정렬: ${sortLabel ?? sort.key} ${sort.order === "desc" ? "내림차순" : "오름차순"}${suffix}`;
      if (!facts.fetchingFirstPage) message = status;
    } else {
      status = "전체 정렬 준비 중 …";
    }
  } else if (!facts.fetchingFirstPage && exactTotal !== null) {
    message = resultSentence(exactTotal, facts.backend, facts.elapsedMs);
  }

  const last = useRef<{ text: string; withdraw: ReturnType<typeof announce> } | null>(null);
  useEffect(() => {
    if (identity !== null) {
      return () => {
        last.current?.withdraw?.();
        last.current = null;
      };
    }
  }, [identity]);
  const sortFeedback = Boolean(status && message);
  useEffect(() => {
    if (identity === null) return;
    const previous = last.current;
    if (previous?.text === message) return;
    if (previous && !previous.withdraw?.isPending() && !sortFeedback) return;
    previous?.withdraw?.();
    last.current = message ? { text: message, withdraw: announce(message) } : null;
  }, [identity, message, sortFeedback]);
  return { exactTotal, sortStatusText: status || (!sort ? refusalText : "") };
}
