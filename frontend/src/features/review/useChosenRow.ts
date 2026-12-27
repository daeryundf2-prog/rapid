import { useEffect, useMemo, useRef } from "react";
import type { GridRow } from "../../contracts/collection";
import { sameEvidenceRow } from "../../contracts/rowRef";
import { rowKeyOf } from "../../state/slices/selection";
import { useAppStore } from "../../state/store";
import { noteListState } from "./judgeCursor";
import { registerRowSource } from "./rowSource";

/** WHY: the viewer's verdict buttons read its evidence row; a verdict changes the row of the list, which is the current one. */
export function useRowInViewer(row: GridRow | undefined): void {
  useEffect(() => {
    const { viewerTarget, viewerRow, route, setViewerTarget } = useAppStore.getState();
    if (!row || !viewerTarget || row === viewerRow || viewerTarget.runId !== route.runId) return;
    if (sameEvidenceRow(row.ref, viewerTarget.ref)) setViewerTarget(viewerTarget, { row, syncUrl: false });
  }, [row]);
}

/**
 * WHY: `row=` is written only for a chosen evidence row, never for the first one that a list puts in the viewer. This is
 * the row of `rows` that the examiner opened, for a list that marks it itself (대화, 지도).
 */
export function useOpenedRow(
  rows: readonly GridRow[],
  list: { patchRows: (keys: string[], patch: (row: GridRow) => GridRow) => () => void; refetch: () => void },
): GridRow | undefined {
  const opened = useAppStore(({ viewerTarget, route }) =>
    viewerTarget?.runId === route.runId &&
    viewerTarget &&
    route.row &&
    sameEvidenceRow(route.row, viewerTarget.ref)
      ? rowKeyOf(viewerTarget.ref)
      : null,
  );
  const row = useMemo(() => (opened ? rows.find((r) => r.rowKey === opened) : undefined), [rows, opened]);
  const latest = useRef({ row, rows, list });
  latest.current = { row, rows, list };
  useEffect(
    () =>
      registerRowSource({
        ticks: false,
        getSelectedRows: () => [],
        getFocusedRow: () => latest.current.row,
        patchRows: (keys, patch) => latest.current.list.patchRows(keys, patch),
        refetch: () => latest.current.list.refetch(),
        isShown: (key) => latest.current.rows.some((r) => r.rowKey === key),
      }),
    [],
  );
  useRowInViewer(row);
  const shown = row?.rowKey;
  useEffect(() => noteListState(`opened|${shown ?? ""}`), [shown]);
  return row;
}
