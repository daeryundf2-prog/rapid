import { useMemo } from "react";
import type { CollectionRef, ColumnFilter, GridRow } from "../../contracts/collection";
import {
  AXIOM_PINNED,
  type ColumnSizingState,
  SELECT_COL_WIDTH,
  type SortingState,
  type VisibilityState,
} from "./gridMetrics";
import {
  type AutoHideReason,
  autoHideKeep,
  emptyColumnIds,
  priorityHiddenColumns,
  uniformColumns,
} from "./gridUtils";
import type { CollectionDef, ColumnSpec, GridPreset } from "./types";

export function useAutoHiddenColumns({
  def,
  ref,
  columnTypes,
  columns,
  preset,
  reporting,
  reportColumns,
  loadedRows,
  visibility,
  pinnedColumns,
  columnFilters,
  sorting,
  serverSortKey,
  columnSizing,
  paneWidth,
}: {
  def: CollectionDef;
  ref: CollectionRef;
  columnTypes: readonly string[] | undefined;
  columns: ColumnSpec[];
  preset: GridPreset;
  reporting: boolean;
  reportColumns: ColumnSpec[];
  loadedRows: GridRow[];
  visibility: VisibilityState;
  pinnedColumns: ReadonlySet<string>;
  columnFilters: ColumnFilter[] | undefined;
  sorting: SortingState;
  serverSortKey?: string;
  columnSizing: ColumnSizingState;
  paneWidth: number;
}) {
  // AXIOM preset: chip column first (pinned after the select cell), then the two-line title.
  const normalColumns = useMemo(() => {
    if (preset !== "axiom") return columns;
    const pinned = columns.find((c) => c.id === AXIOM_PINNED);
    const title = columns.find((c) => c.id === "title");
    const lead = [pinned, title].filter((c): c is ColumnSpec => Boolean(c));
    return [...lead, ...columns.filter((c) => !lead.includes(c))];
  }, [columns, preset]);

  // WHY: Keeping raw columns as hidden sort keys lets the draft preserve the analyst's filter and evidence order.
  const orderedColumns = useMemo(
    () => (reporting ? [...normalColumns, ...reportColumns] : normalColumns),
    [reporting, normalColumns, reportColumns],
  );

  // Responsive default layout (분석 기본 preset only): a default column with no value in any
  // loaded row goes (시각, 판정 … — review #9), so does one whose loaded rows all read the same
  // (X7: the column note above the table names that value), then the lowest-priority columns go
  // while their minimum widths exceed the grid width. 항목 (the first column) always stays.
  const widthPriority = useMemo(
    () => (!reporting && preset === "analysis" ? def.widthPriority?.(ref, columnTypes) : undefined),
    [preset, def, ref, columnTypes, reporting],
  );
  // Empty / uniform candidates: the priority list past 항목, else every shown column past the first.
  const autoCandidates = useMemo(() => {
    if (reporting || preset !== "analysis") return [];
    if (widthPriority) return widthPriority.slice(1);
    return orderedColumns
      .slice(1)
      .filter((c) => visibility[c.id] !== false)
      .map((c) => c.id);
  }, [preset, widthPriority, orderedColumns, visibility, reporting]);
  // A column the user filters or sorts by stays (review P2-2), like one shown explicitly.
  const autoKeep = useMemo(
    () =>
      autoHideKeep(pinnedColumns, columnFilters, [
        ...sorting.map((item) => item.id),
        ...orderedColumns.filter((c) => c.sortKey && c.sortKey === serverSortKey).map((c) => c.id),
        ...orderedColumns.filter((c) => c.keepUniform).map((c) => c.id),
      ]),
    [pinnedColumns, columnFilters, sorting, serverSortKey, orderedColumns],
  );
  const emptyIds = useMemo(
    () => emptyColumnIds(orderedColumns, loadedRows, { candidates: autoCandidates, keep: autoKeep }),
    [autoCandidates, orderedColumns, loadedRows, autoKeep],
  );
  const uniformValues = useMemo(
    () => uniformColumns(orderedColumns, loadedRows, { candidates: autoCandidates, keep: autoKeep }),
    [autoCandidates, orderedColumns, loadedRows, autoKeep],
  );
  const autoHidden = useMemo(() => {
    const out = new Map<string, AutoHideReason>();
    for (const id of emptyIds) out.set(id, "empty");
    for (const id of uniformValues.keys()) out.set(id, "uniform");
    if (!widthPriority) return out;
    const shown = orderedColumns
      .filter((c) => visibility[c.id] !== false && !out.has(c.id))
      .map((c) => ({ id: c.id, min: columnSizing[c.id] ?? c.minWidth ?? c.width }));
    const hidden = priorityHiddenColumns(shown, {
      priority: widthPriority,
      available: paneWidth - SELECT_COL_WIDTH,
      keep: autoKeep,
    });
    for (const id of hidden) out.set(id, "width");
    return out;
  }, [widthPriority, emptyIds, uniformValues, autoKeep, orderedColumns, visibility, columnSizing, paneWidth]);
  const tableVisibility = useMemo(() => {
    if (reporting) return Object.fromEntries(orderedColumns.map((c) => [c.id, c.id.startsWith("report:")]));
    if (autoHidden.size === 0) return visibility;
    const next = { ...visibility };
    for (const id of autoHidden.keys()) next[id] = false;
    return next;
  }, [visibility, autoHidden, reporting, orderedColumns]);
  return { orderedColumns, widthPriority, uniformValues, autoHidden, tableVisibility };
}
