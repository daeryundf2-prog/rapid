import { useMemo } from "react";
import type { CollectionRef, ColumnFilter, GridRow } from "../../contracts/collection";
import { analysisFamily } from "./columns/analysis";
import { resolveArtifactFamily } from "./columns/artifacts";
import { isRecord } from "./columns/common";
import { listKeysIn, promotedColumn } from "./columns/fieldColumns";
import type { CollectionDef } from "./types";

/** The grid's columns: the family layout the rows and filters pick, sort keys resolved, promoted fields last. */
export function useGridColumnModel({
  def,
  ref,
  columnTypes,
  typeFamily,
  catalogVersion,
  kindCountsRev,
  routeColumnFilters,
  loadedRows,
  promotedKeys,
}: {
  def: CollectionDef;
  ref: CollectionRef;
  columnTypes: readonly string[] | undefined;
  typeFamily: string;
  catalogVersion: string | number;
  kindCountsRev: number;
  routeColumnFilters: ColumnFilter[] | undefined;
  loadedRows: GridRow[];
  promotedKeys: string[];
}) {
  const analysisRowTypesSig =
    ref.id === "analysis" && ref.analysisId
      ? [...new Set(loadedRows.map((row) => row.artifactType ?? ""))].sort().join(",")
      : "";
  const analysisRowTypes = useMemo(
    () => (analysisRowTypesSig ? analysisRowTypesSig.split(",") : []),
    [analysisRowTypesSig],
  );
  const family =
    ref.id === "artifacts"
      ? resolveArtifactFamily(ref.kind, columnTypes)
      : ref.id === "analysis" && ref.analysisId
        ? analysisFamily(ref.kind, routeColumnFilters, analysisRowTypes)
        : undefined;
  const familyId = family?.id ?? "";
  const columnKey = `${ref.id}:${ref.kind ?? ""}:${ref.analysisId ?? ""}:${typeFamily}:${familyId}:${catalogVersion}:${kindCountsRev}`;
  // biome-ignore lint/correctness/useExhaustiveDependencies: columns only depend on the collection/kind/family
  const baseColumns = useMemo(
    () =>
      def.columnsFor?.(ref, columnTypes, { columnFilters: routeColumnFilters, rowTypes: analysisRowTypes }) ??
      def.columns,
    [def, columnKey],
  );
  // Promoted keys holding lists in the loaded rows: shown, but not server-sortable.
  const listSig = useMemo(
    () => [...listKeysIn(loadedRows, promotedKeys)].sort().join(","),
    [loadedRows, promotedKeys],
  );
  // Columns with several candidate keys sort on the first candidate present in the loaded rows
  // (the one the cells show first), e.g. eventlog 메시지: message, else event_message.
  const candidateSig = useMemo(() => {
    const picked: Record<string, string> = {};
    for (const column of baseColumns) {
      if (!column.sortCandidates) continue;
      const key = column.sortCandidates.find((k) =>
        loadedRows.some((row) => {
          const details = row.fields.details;
          return isRecord(details) && details[k] !== undefined && details[k] !== null && details[k] !== "";
        }),
      );
      if (key) picked[column.id] = key;
    }
    return JSON.stringify(picked);
  }, [baseColumns, loadedRows]);
  const columns = useMemo(() => {
    const picked = JSON.parse(candidateSig) as Record<string, string>;
    const resolved = baseColumns.map((column) => {
      const key = picked[column.id];
      if (!key) return column;
      return { ...column, sortKey: `details.${key}`, sortHint: column.sortHintFor?.(key) ?? column.sortHint };
    });
    if (promotedKeys.length === 0) return resolved;
    const lists = new Set(listSig ? listSig.split(",") : []);
    const takenHeaders = new Set(baseColumns.map((c) => c.header));
    return [
      ...resolved,
      ...promotedKeys.map((key) => promotedColumn(key, { list: lists.has(key), takenHeaders })),
    ];
  }, [baseColumns, candidateSig, promotedKeys, listSig]);
  return { family, familyId, baseColumns, columns };
}
