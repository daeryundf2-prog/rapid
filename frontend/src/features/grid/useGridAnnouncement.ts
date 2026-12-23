import { useEffect, useRef } from "react";
import { announce } from "../../a11y";
import type { ServerSort, ServerSortState } from "../../contracts/collection";
import { formatCount } from "./gridUtils";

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
  error: Error | null;
  fetchingFirstPage: boolean;
  sort?: ServerSort;
  quietSort?: boolean;
  sortState: ServerSortState | null;
  sortLabel?: string;
  refusal: { identity: string | null; reason: string } | null;
  listingIdentity: string;
  staleDetail: string;
}

export function useGridAnnouncement(facts: GridFacts) {
  const { result, sort, sortState, sortLabel, refusal, staleDetail } = facts;
  const identity = facts.error && !staleDetail ? null : facts.identity;
  const exactTotal = result.exact && !facts.error ? result.count : null;
  const suffix = exactTotal === null ? "" : ` (전체 ${formatCount(exactTotal)}건)`;
  const refusalText = refusal ? `전체 정렬을 할 수 없습니다: ${refusal.reason}` : "";
  let transition: "result" | "building" | "ready" | "failure" = "result";
  let status = "";
  let message: string | null = null;
  if (staleDetail) {
    transition = "failure";
    status = message = `정렬 인덱스를 다시 만들어야 합니다: ${staleDetail}`;
  } else if (refusal && refusal.identity === facts.listingIdentity) {
    transition = "failure";
    status = message = refusalText;
  } else if (sort) {
    if (sortState?.status === "building") {
      transition = "building";
      status = `전체 정렬 인덱스 생성 중 … ${Math.round(sortState.progress * 100)}%`;
      message = "전체 정렬 인덱스 생성을 시작했습니다.";
    } else if (sortState?.status === "ready") {
      transition = "ready";
      const count = exactTotal === null ? null : `${formatCount(exactTotal)}건`;
      status = facts.quietSort
        ? ""
        : `정렬: ${sortLabel ?? sort.key} ${sort.order === "desc" ? "내림차순" : "오름차순"}${suffix}`;
      if (!facts.fetchingFirstPage) message = facts.quietSort ? count : status;
    } else {
      status = facts.quietSort ? "" : "전체 정렬 준비 중 …";
    }
  } else if (!facts.fetchingFirstPage && exactTotal !== null) {
    message = `${formatCount(exactTotal)}건`;
  }

  const last = useRef<{
    text: string;
    transition: typeof transition;
    withdraw: ReturnType<typeof announce>;
  } | null>(null);
  useEffect(() => {
    if (identity !== null) {
      return () => {
        last.current?.withdraw?.();
        last.current = null;
      };
    }
  }, [identity]);
  useEffect(() => {
    if (identity === null) return;
    const previous = last.current;
    if (previous?.text === message) return;
    const delivered = previous && (previous.withdraw?.wasPublished() ?? true);
    if (delivered && (!message || previous.transition === transition)) return;
    previous?.withdraw?.();
    last.current = message ? { text: message, transition, withdraw: announce(message) } : null;
  }, [identity, message, transition]);
  return { exactTotal, sortStatusText: status || (!sort ? refusalText : "") };
}
