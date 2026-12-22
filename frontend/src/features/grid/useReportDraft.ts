import { useQuery } from "@tanstack/react-query";
import { type RefObject, useMemo } from "react";
import { getExportContext, requireCsvExport } from "../../api/reviewTools";
import type { CollectionRef, GridRow } from "../../contracts/collection";
import type { useCatalog } from "../flags/catalog";
import { downloadCsv } from "../review/csv";
import { csvFileName } from "../review/gridTools";
import { draftColumns, draftCsv, draftSelection } from "./reportDraft";
import type { ColumnSpec } from "./types";
import type { CollectionQueryResult } from "./useCollectionQuery";

/** 보고서용 보기: whether this list offers it, whether it is on, and its CSV columns. */
export function useReportColumns(
  runId: string | null,
  ref: CollectionRef,
  catalog: ReturnType<typeof useCatalog>,
  report: boolean | undefined,
) {
  const reportable =
    runId && ["artifacts", "analysis", "files", "timeline", "docs", "indicators", "review"].includes(ref.id);
  const reporting = Boolean(reportable && report);
  const draftContext = useQuery({
    queryKey: ["export-context", runId, ref.id === "review"],
    queryFn: () => getExportContext(runId as string, ref.id === "review"),
    enabled: reporting,
    retry: false,
  });
  const exportContext = draftContext.isError ? undefined : draftContext.data;
  const reportColumns = useMemo(
    () => (reporting && runId ? draftColumns(runId, exportContext, catalog) : []),
    [reporting, runId, exportContext, catalog],
  );
  return { reportable, reporting, reportColumns, draftContext };
}

/** The draft of the selected rows, why it cannot be saved yet, and its CSV download. */
export function useDraftExport({
  cq,
  runId,
  ref,
  reporting,
  reportColumns,
  draftContext,
  sortBuilding,
  rows,
  selectedKeys,
  pendingRange,
}: {
  cq: CollectionQueryResult;
  runId: string | null;
  ref: CollectionRef;
  reporting: boolean;
  reportColumns: ColumnSpec[];
  /** The export-context query the columns come from. */
  draftContext: { isFetching: boolean };
  sortBuilding: boolean;
  /** Rows on screen (compact list) or every loaded row. */
  rows: GridRow[];
  selectedKeys: ReadonlySet<string>;
  pendingRange: RefObject<{ complete: boolean } | null>;
}) {
  const draft = useMemo(
    () => (reporting || ref.id === "review" ? draftSelection(rows, selectedKeys) : null),
    [reporting, ref.id, rows, selectedKeys],
  );
  const draftReason = cq.error
    ? "목록 오류 · 다시 불러오세요"
    : cq.isLoading || (ref.id === "review" && cq.isFetching) || sortBuilding || draftContext.isFetching
      ? "불러오는 중"
      : (draft?.reason ?? "");
  const exportDraft = async () => {
    if (!runId || !draft || draftReason) return draftReason || "선택을 확인하세요";
    if (pendingRange.current && !pendingRange.current.complete) return "범위 선택을 마친 뒤 다시 시도하세요";
    const name = csvFileName(runId, "report-draft", draft.rows.length);
    await requireCsvExport(runId);
    downloadCsv(name, draftCsv(draft.rows, reportColumns));
    return `초안 CSV 다운로드 요청: ${name}`;
  };
  return { draft, draftReason, exportDraft };
}
