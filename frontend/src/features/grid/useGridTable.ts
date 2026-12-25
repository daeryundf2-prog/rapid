import {
  getCoreRowModel,
  getSortedRowModel,
  type LegacyColumnDef,
  useLegacyTable,
} from "@tanstack/react-table/legacy";
import { type Dispatch, type SetStateAction, useEffect, useMemo } from "react";
import type { GridRow } from "../../contracts/collection";
import { useGridLocalStore } from "./adapter";
import {
  AXIOM_PINNED,
  type ColumnSizingState,
  SELECT_COL_WIDTH,
  type SortingState,
  type VisibilityState,
} from "./gridMetrics";
import { compareValues, fitColumnWidths } from "./gridUtils";
import type { CellValue, ColumnSpec, GridPreset } from "./types";

/** WHY: room for the evidence label, two folders and a file name; a narrower path shows "e…  …lice/a.docx". */
const PATH_READABLE_WIDTH = 480;

interface RowValueReader {
  getValue: (id: string) => unknown;
  original: GridRow;
}

export function useGridTable({
  columns,
  orderedColumns,
  widthPriority,
  tableVisibility,
  setVisibility,
  sorting,
  setSorting,
  columnSizing,
  setColumnSizing,
  data,
  loadedRows,
  paneWidth,
  preset,
}: {
  columns: ColumnSpec[];
  orderedColumns: ColumnSpec[];
  widthPriority: readonly string[] | undefined;
  tableVisibility: VisibilityState;
  setVisibility: Dispatch<SetStateAction<VisibilityState>>;
  sorting: SortingState;
  setSorting: Dispatch<SetStateAction<SortingState>>;
  columnSizing: ColumnSizingState;
  setColumnSizing: Dispatch<SetStateAction<ColumnSizingState>>;
  data: GridRow[];
  loadedRows: GridRow[];
  paneWidth: number;
  preset: GridPreset;
}) {
  const tableColumns = useMemo<LegacyColumnDef<GridRow>[]>(
    () =>
      orderedColumns.map((spec) => ({
        id: spec.id,
        header: spec.header,
        accessorFn: (row: GridRow) => spec.value(row),
        size: spec.width,
        minSize: spec.minWidth ?? 60,
        sortingFn: (a: RowValueReader, b: RowValueReader, id: string) =>
          spec.compare
            ? spec.compare(a.original, b.original)
            : compareValues(a.getValue(id) as CellValue, b.getValue(id) as CellValue),
      })),
    [orderedColumns],
  );

  const table = useLegacyTable<GridRow>({
    data,
    columns: tableColumns,
    state: { sorting, columnVisibility: tableVisibility, columnSizing },
    onSortingChange: setSorting,
    onColumnVisibilityChange: setVisibility,
    onColumnSizingChange: setColumnSizing,
    columnResizeMode: "onChange",
    enableColumnResizing: true,
    getRowId: (row) => row.rowKey,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const visibleColumns = table.getVisibleLeafColumns();
  const specById = useMemo(() => new Map(orderedColumns.map((c) => [c.id, c])), [orderedColumns]);
  const headerNotes = useMemo(() => {
    const out = new Map<string, string>();
    for (const spec of columns) {
      const note = spec.headerNote?.(loadedRows);
      if (note) out.set(spec.id, note);
    }
    return out;
  }, [columns, loadedRows]);
  const specs = useMemo(
    () => visibleColumns.map((c) => specById.get(c.id)).filter((c): c is ColumnSpec => !!c),
    [visibleColumns, specById],
  );
  // 항목 flexes into the pane width. Too wide (분석 기본 preset): default-width columns give back
  // width down to their minimum, lowest priority first, before anything is cut at the pane edge;
  // a narrower grid hides default columns by priority (see autoHidden). Widths the user dragged
  // stay as dragged.
  const widths = useMemo(() => {
    const shrink = widthPriority
      ? [...widthPriority]
          .reverse()
          .map((id) => ({ index: visibleColumns.findIndex((c) => c.id === id), spec: specById.get(id) }))
          .filter(
            ({ index, spec }) =>
              index >= 0 && spec?.minWidth !== undefined && columnSizing[spec.id] === undefined,
          )
          .map(({ index, spec }) => ({ index, min: spec?.minWidth ?? 0 }))
      : [];
    return fitColumnWidths(
      visibleColumns.map((c) => c.getSize()),
      {
        grow: columnSizing.title === undefined ? specs.findIndex((s) => s.id === "title") : -1,
        available: paneWidth - SELECT_COL_WIDTH,
        shrink,
        shareWith:
          columnSizing.path === undefined
            ? { index: specs.findIndex((s) => s.id === "path"), upTo: PATH_READABLE_WIDTH }
            : undefined,
      },
    );
  }, [visibleColumns, widthPriority, specById, columnSizing, specs, paneWidth]);
  // Publish the shown column ids (the meta tab's "기본 열에 이미 표시됩니다" checks them).
  const visibleSig = specs.map((s) => s.id).join("\n");
  useEffect(() => {
    const { setVisibleColumnIds } = useGridLocalStore.getState();
    setVisibleColumnIds(visibleSig ? visibleSig.split("\n") : []);
  }, [visibleSig]);
  useEffect(() => () => useGridLocalStore.getState().setVisibleColumnIds(null), []);
  const totalWidth = SELECT_COL_WIDTH + widths.reduce((sum, w) => sum + w, 0);
  // Sticky columns: the first data column, plus the title after a pinned AXIOM chip column.
  const stickyCount = preset === "axiom" && specs[0]?.id === AXIOM_PINNED && specs.length > 1 ? 2 : 1;
  const lefts = useMemo(() => {
    const out: (number | undefined)[] = [];
    let stickyLeft = SELECT_COL_WIDTH;
    widths.forEach((w, i) => {
      out.push(i < stickyCount ? stickyLeft : undefined);
      stickyLeft += w;
    });
    return out;
  }, [widths, stickyCount]);
  const stickyWidth = widths.slice(0, stickyCount).reduce((sum, w) => sum + w, 0);
  return { table, visibleColumns, specById, headerNotes, specs, widths, totalWidth, lefts, stickyWidth };
}
