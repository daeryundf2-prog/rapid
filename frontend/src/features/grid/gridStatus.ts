import type { CollectionRef } from "../../contracts/collection";
import { runCommandId } from "../analysis/commands";
import type { HiddenColumnNote } from "./ColumnNote";
import type { ntfsJoinOf } from "./columns/files";
import type { GridEmptyState } from "./GridEmpty";
import type { VisibilityState } from "./gridMetrics";
import { type AutoHideReason, formatCount } from "./gridUtils";
import type { ColumnSpec } from "./types";
import type { CollectionQueryResult } from "./useCollectionQuery";

export function hiddenColumnNotes(
  autoHidden: ReadonlyMap<string, AutoHideReason>,
  specById: ReadonlyMap<string, ColumnSpec>,
  visibility: VisibilityState,
  uniformValues: ReadonlyMap<string, string>,
): HiddenColumnNote[] {
  const columnNotes: HiddenColumnNote[] = [];
  for (const [id, reason] of autoHidden) {
    const spec = specById.get(id);
    if (!spec || reason === "width" || visibility[id] === false) continue;
    columnNotes.push(
      reason === "uniform"
        ? { id, header: spec.header, kind: "uniform", value: uniformValues.get(id) ?? "" }
        : { id, header: spec.header, kind: "empty" },
    );
  }
  return columnNotes;
}

export function gridStatusLines(
  cq: CollectionQueryResult,
  ntfsJoin: ReturnType<typeof ntfsJoinOf>,
  shownCount: number | null,
): { id: string; text: string }[] {
  const statusLines: { id: string; text: string }[] = [];
  if (cq.reviewMapLimited)
    statusLines.push({
      id: "review-limit",
      text: "검토 표시가 조회 한도를 넘어 일부 행의 판정과 메모는 보이지 않습니다.",
    });
  if (cq.documentTimeUnknown !== undefined)
    statusLines.push({
      id: "docs-time",
      text:
        "문서 수정 시각 기준" +
        (cq.documentTimeUnknown
          ? ` · 수정 시각을 확인할 수 없는 ${formatCount(cq.documentTimeUnknown)}행도 남겼습니다. 시간 조건의 일치 건수는 미확정입니다.`
          : ""),
    });
  if (cq.countNotice) return statusLines;
  if (cq.clientColumnFilters) {
    statusLines.push({
      id: "colfilter",
      text: `열 필터: ${formatCount(cq.total ?? 0)}건 / 불러온 ${formatCount(cq.loadedCount)}행 기준`,
    });
  } else if (
    cq.serverColumnFilters &&
    cq.serverMatched !== undefined &&
    (cq.serverMatched === null || cq.serverMatched !== shownCount)
  ) {
    statusLines.push({
      id: "colfilter",
      text:
        cq.serverMatched === null
          ? `열 필터: ${formatCount(cq.loadedCount)}건 이상 (서버 필터, 계속 불러오는 중)`
          : `열 필터: ${formatCount(cq.serverMatched)}건 (서버 필터)`,
    });
  }
  if (ntfsJoin) {
    const analysis = (ntfsJoin.analysis_id ?? "").slice(0, 8);
    statusLines.push({
      id: "ntfs",
      // The join counts the current page only (backend `ntfs_join`): say so. A not-joined
      // status (too_large / no_volume_prefix / skipped) says why instead of "0행 일치".
      text: ntfsJoin.joined
        ? `NTFS 메타: 이 페이지 ${formatCount(ntfsJoin.matched)}/${formatCount(ntfsJoin.total)}행 일치 (분석 ${analysis})`
        : `NTFS 메타: 조인하지 않음: ${ntfsJoin.reason} (분석 ${analysis})`,
    });
  }
  return statusLines;
}

export function gridEmptyState({
  runId,
  ref,
  hasKeywords,
  sortBuilding,
  filteredListing,
  clientTextFilter,
  compactMode,
  emptyText,
  folderOnly,
}: {
  runId: string | null;
  ref: CollectionRef;
  hasKeywords: boolean;
  sortBuilding: boolean;
  filteredListing: boolean;
  clientTextFilter: boolean;
  compactMode: boolean;
  emptyText: string | undefined;
  folderOnly: boolean;
}): GridEmptyState {
  if (!runId) {
    return {
      icon: "folder",
      text: "케이스를 먼저 선택하세요.",
      action: { command: "case.switch", label: "케이스 열기" },
    };
  }
  if (ref.id === "intake") {
    return { icon: "inbox", text: "접수 요약은 그리드가 아닌 요약 화면에서 확인합니다." };
  }
  if (ref.id === "search" && !hasKeywords) {
    return { icon: "search", text: "검색어를 입력하면 결과가 여기에 표시됩니다." };
  }
  if (sortBuilding) {
    return { icon: "clock", text: "전체 정렬 인덱스를 만드는 중입니다. 끝나면 정렬된 순서로 표시합니다." };
  }
  const isAnalysis = ref.id === "analysis";
  if (filteredListing && (!isAnalysis || ref.analysisId)) {
    return {
      icon: "filter",
      text: clientTextFilter
        ? "조건에 맞는 행이 없습니다. 불러온 행 안에서만 필터합니다."
        : "조건에 맞는 행이 없습니다.",
      filtered: true,
    };
  }
  if (isAnalysis && ref.kind) {
    return {
      icon: "inbox",
      text: "이 노드에는 결과가 없습니다.",
      action: { command: runCommandId(ref.kind), label: "분석 실행" },
    };
  }
  if (compactMode) {
    return { icon: "filter", text: "조건에 맞는 행이 없습니다. 불러온 행 안에서만 필터합니다." };
  }
  if (folderOnly) {
    return {
      icon: "folder",
      text: "이 폴더에 바로 든 파일이 없습니다. '하위 폴더 포함'을 켜면 아래 폴더의 파일도 보입니다.",
    };
  }
  return { icon: "inbox", text: emptyText ?? "이 노드에는 표시할 행이 없습니다." };
}
