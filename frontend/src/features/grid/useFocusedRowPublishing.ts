import { type RefObject, useCallback, useEffect, useRef } from "react";
import type { GridRow } from "../../contracts/collection";
import type { RowRef } from "../../contracts/rowRef";
import type { ViewerTarget } from "../../contracts/viewer";
import { useGridLocalStore } from "./adapter";
import { buildViewerTarget } from "./gridCommands";
import type { CollectionQueryResult } from "./useCollectionQuery";

/** Publishes the focused row (store, viewer, URL) and its position in the list; returns the immediate publish. */
export function useFocusedRowPublishing({
  cq,
  runId,
  focusedRow,
  clampedFocus,
  displayCount,
  compactMode,
  userNavigated,
  setFocused,
  publishFocusedRow,
  setRow,
}: {
  cq: CollectionQueryResult;
  runId: string | null;
  focusedRow: GridRow | undefined;
  clampedFocus: number;
  displayCount: number;
  compactMode: boolean;
  /** The analyst moved the cursor: only then does the URL follow it. */
  userNavigated: RefObject<boolean>;
  setFocused: (key: string | null) => void;
  publishFocusedRow: (row: GridRow | null, target: ViewerTarget | null) => void;
  setRow: (ref: RowRef | null) => void;
}): (row: GridRow) => void {
  // Focused row -> store and viewer. Identity is published SYNCHRONOUSLY (never debounced) so a
  // mark pressed right after J/K applies to the new row; only the viewer's load may be debounced.
  const lastPublished = useRef<GridRow | null>(null);
  const publishNow = useCallback(
    (row: GridRow) => {
      if (!runId) return;
      lastPublished.current = row;
      publishFocusedRow(row, buildViewerTarget(runId, row));
      setRow(row.ref);
    },
    [runId, publishFocusedRow, setRow],
  );
  useEffect(() => {
    if (!focusedRow || !userNavigated.current || !runId) {
      setFocused(focusedRow?.rowKey ?? null);
      // Automatic focus (first loaded row, deep-link restore): the viewer loads the row too.
      // No setRow here — the shell keeps the URL canonical until the analyst moves/selects.
      if (focusedRow && runId && lastPublished.current !== focusedRow) {
        lastPublished.current = focusedRow;
        publishFocusedRow(focusedRow, buildViewerTarget(runId, focusedRow));
      }
      return;
    }
    if (lastPublished.current !== focusedRow) publishNow(focusedRow);
  }, [focusedRow, runId, setFocused, publishNow, publishFocusedRow, userNavigated]);
  // WHY: A count over only the loaded source records is a lower bound, not the full filtered total.
  const positionMore = compactMode ? cq.canLoadMore : cq.total === null || cq.capped;
  useEffect(() => {
    useGridLocalStore
      .getState()
      .setListPosition(
        focusedRow && runId
          ? { runId, rowKey: focusedRow.rowKey, index: clampedFocus, count: displayCount, more: positionMore }
          : null,
      );
  }, [focusedRow, runId, clampedFocus, displayCount, positionMore]);
  useEffect(() => () => useGridLocalStore.getState().setListPosition(null), []);
  return publishNow;
}
