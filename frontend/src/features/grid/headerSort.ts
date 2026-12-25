import type { Dispatch, RefObject, SetStateAction } from "react";
import { type CollectionRef, type ServerSort, sortsAcrossKinds } from "../../contracts/collection";
import { emit, gridSorted, surfaceOf } from "../../telemetry/telemetry";
import type { SortingState } from "./gridMetrics";
import type { ColumnSpec } from "./types";
import type { CollectionQueryResult } from "./useCollectionQuery";

/** Header-sort reasons on the artifacts grid (server sort only; no silent "loaded rows only" sort). */
export const SORT_COLUMN_REASON = "이 열은 전체 정렬을 지원하지 않습니다";
export const SORT_KIND_REASON = "유형을 하나 선택하면 전체 정렬할 수 있습니다";
export const SORT_ANALYSIS_REASON = "분석 결과를 선택하면 전체 정렬할 수 있습니다";

export function headerSorting({
  cq,
  runId,
  ref,
  reporting,
  serverSorted,
  artifactKind,
  routeSort,
  setSort,
  clearSortNotice,
  sorting,
  setSorting,
  setFocusIdx,
  scrollRef,
}: {
  cq: CollectionQueryResult;
  runId: string | null;
  ref: CollectionRef;
  reporting: boolean;
  serverSorted: boolean;
  artifactKind: string | undefined;
  routeSort: ServerSort | undefined;
  setSort: (sort: ServerSort | undefined) => void;
  clearSortNotice: () => void;
  sorting: SortingState;
  setSorting: Dispatch<SetStateAction<SortingState>>;
  setFocusIdx: (index: number) => void;
  scrollRef: RefObject<HTMLDivElement | null>;
}) {
  const sortOf = (spec: ColumnSpec): "ascending" | "descending" | "none" => {
    if (serverSorted) {
      if (!routeSort || !spec.sortKey || spec.sortKey !== routeSort.key) return "none";
      return routeSort.order === "desc" ? "descending" : "ascending";
    }
    const s = sorting.find((item) => item.id === spec.id);
    return s ? (s.desc ? "descending" : "ascending") : "none";
  };
  const sortReason = (spec: ColumnSpec): string | null => {
    if (reporting) return "원시 목록에서 정렬 순서를 바꿀 수 있습니다";
    if (!serverSorted) return null;
    if (sortsAcrossKinds(ref)) return spec.sortKey === "timestamp" ? null : SORT_KIND_REASON;
    if (!artifactKind && ref.id !== "timeline")
      return ref.id === "analysis" ? SORT_ANALYSIS_REASON : SORT_KIND_REASON;
    return spec.sortKey ? null : (spec.unsortableReason ?? SORT_COLUMN_REASON);
  };
  const reportSort = (spec: ColumnSpec, direction: "asc" | "desc") => {
    if (!runId) return;
    emit(
      gridSorted({
        runId,
        surface: surfaceOf(ref.id),
        columnKind:
          spec.compare || /time|date/i.test(spec.id) ? "time" : spec.align === "right" ? "number" : "text",
        direction,
        scope: serverSorted ? "server" : "loaded",
        loadedRows: cq.loadedCount,
        totalRows: cq.total,
      }),
    );
  };
  const cycleSort = (spec: ColumnSpec) => {
    if (reporting) return;
    const current = sortOf(spec);
    if (serverSorted && (sortReason(spec) || !spec.sortKey)) return;
    // The third click clears the sort: only an applied order is reported.
    if (current !== "descending") reportSort(spec, current === "none" ? "asc" : "desc");
    if (serverSorted) {
      if (!spec.sortKey) return;
      clearSortNotice();
      setSort(
        current === "none"
          ? { key: spec.sortKey, order: "asc" }
          : current === "ascending"
            ? { key: spec.sortKey, order: "desc" }
            : undefined,
      );
      setFocusIdx(0);
      scrollRef.current?.scrollTo?.({ top: 0 });
      return;
    }
    const id = spec.id;
    setSorting(
      current === "none" ? [{ id, desc: false }] : current === "ascending" ? [{ id, desc: true }] : [],
    );
    setFocusIdx(0);
  };
  return { sortOf, sortReason, cycleSort };
}
