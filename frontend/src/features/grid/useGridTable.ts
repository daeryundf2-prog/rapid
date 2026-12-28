import {
  getCoreRowModel,
  getSortedRowModel,
  type LegacyColumnDef,
  useLegacyTable,
} from "@tanstack/react-table/legacy";
import { type Dispatch, type SetStateAction, useEffect, useMemo } from "react";
import type { GridRow } from "../../contracts/collection";
import { currentRun } from "../../state/slices/runs";
import { useAppStore } from "../../state/store";
import { WALL_CLOCK_ZONES, zoneShort } from "../../utils/time";
import { useGridLocalStore } from "./adapter";
import { currentTimezone } from "./columns/common";
import { recordsFileTimes } from "./columns/fileTimes";
import {
  AXIOM_PINNED,
  type ColumnSizingState,
  SELECT_COL_WIDTH,
  type SortingState,
  type VisibilityState,
} from "./gridMetrics";
import { compareValues, displayText, fitColumnWidths } from "./gridUtils";
import type { CellValue, ColumnSpec, GridPreset } from "./types";

// WHY: fits "2026-04-24 09:11:00 현지(미확정)", the written wall-clock timestamp with its mark, at the table size.
const WALL_CLOCK_WIDTH = 224;
const OTHER_ZONE_WIDTH = 190;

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
  const fileTimes = useAppStore((s) => recordsFileTimes(currentRun(s)));
  // biome-ignore lint/correctness/useExhaustiveDependencies: a note reads from the store whether the run records file times
  const headerNotes = useMemo(() => {
    const out = new Map<string, string>();
    for (const spec of columns) {
      const note = spec.headerNote?.(loadedRows);
      if (note) out.set(spec.id, note);
    }
    return out;
  }, [columns, loadedRows, fileTimes]);
  const specs = useMemo(
    () => visibleColumns.map((c) => specById.get(c.id)).filter((c): c is ColumnSpec => !!c),
    [visibleColumns, specById],
  );
  // WHY: 현지(미확정) or EDT under "시각 (EST)" stands after the timestamp; cut off, the time reads an hour or more wrong.
  const zoneWidths = useMemo(() => {
    const out = new Map<string, number>();
    const headerZone = zoneShort(currentTimezone(), new Date());
    for (const spec of columns) {
      if (loadedRows.some((row) => Object.hasOwn(WALL_CLOCK_ZONES, spec.sourceZone?.(row) ?? ""))) {
        out.set(spec.id, WALL_CLOCK_WIDTH);
      } else if (spec.zoneInHeader) {
        const other = loadedRows.some((row) => {
          const zone = /\d{2}:\d{2}:\d{2} (\S+)/.exec(displayText(spec, row))?.[1];
          return zone !== undefined && zone !== headerZone;
        });
        if (other) out.set(spec.id, OTHER_ZONE_WIDTH);
      }
    }
    return out;
  }, [columns, loadedRows]);
  const widths = useMemo(() => {
    const floorOf = (id: string) => (columnSizing[id] === undefined ? (zoneWidths.get(id) ?? 0) : 0);
    const shrink = widthPriority
      ? [...widthPriority]
          .reverse()
          .map((id) => ({ index: visibleColumns.findIndex((c) => c.id === id), spec: specById.get(id) }))
          .filter(
            ({ index, spec }) =>
              index >= 0 && spec?.minWidth !== undefined && columnSizing[spec.id] === undefined,
          )
          .map(({ index, spec }) => ({
            index,
            min: Math.max(spec?.minWidth ?? 0, floorOf(spec?.id ?? "")),
          }))
      : [];
    return fitColumnWidths(
      visibleColumns.map((c) => Math.max(c.getSize(), floorOf(c.id))),
      {
        grow: ["title", "path"]
          .filter((id) => columnSizing[id] === undefined)
          .map((id) => specs.findIndex((s) => s.id === id))
          .filter((index) => index >= 0),
        available: paneWidth - SELECT_COL_WIDTH,
        shrink,
      },
    );
  }, [visibleColumns, widthPriority, specById, columnSizing, specs, paneWidth, zoneWidths]);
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
