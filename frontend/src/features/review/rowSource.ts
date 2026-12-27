/**
 * The list on screen (grid or thumbnail gallery) as seen by shell commands that act on "the
 * selection, else the viewer row" (AXIOM E3 tag propagation, digit tag keys). A mounted list
 * registers itself; the most recently mounted one wins and unregisters on unmount. Shell commands
 * therefore work in every view that shows rows, not only while the column grid is mounted.
 */

import type { GridRow } from "../../contracts/collection";
import { sameEvidenceRow } from "../../contracts/rowRef";
import { useAppStore } from "../../state/store";
import { cursorResting, noteListChange } from "./judgeCursor";

/**
 * Where to move the list's focused row (verdict advance, J / K from the viewer, Z back to the
 * judged row): one step from the focused row, the row after the last of `after`, the next row
 * without a verdict (`unreviewed`), or the row with `key`. `domFocus` false keeps DOM focus where
 * it is (the viewer), true moves it onto the row.
 */
export interface RowFocusRequest {
  step?: 1 | -1;
  after?: readonly string[];
  unreviewed?: boolean;
  key?: string;
  domFocus: boolean;
}

/**
 * What a RowFocusRequest did: moved, or stopped at the real end of the list, or stopped at rows
 * the list has not loaded yet (the announcement must not claim "none left" then).
 */
export type RowFocusResult = "moved" | "end" | "unloaded";

export interface RowSource {
  /** WHY: `false` where ticks do not show: evidence rows ticked in another list are no choice on this screen. */
  ticks?: false;
  getSelectedRows: () => GridRow[];
  /** WHY: the evidence row this list highlights now is the only one a verdict can go to; `undefined` when it highlights none. */
  getFocusedRow: () => GridRow | undefined;
  /** Optimistic row patch on the list's own cache; returns the rollback. */
  patchRows?: (keys: string[], patch: (row: GridRow) => GridRow) => () => void;
  refetch?: () => void;
  /** Move the focused row (by key: a judged row leaving a filtered list does not shift the target). */
  moveFocus?: (request: RowFocusRequest) => RowFocusResult;
  clearSelection?: () => void;
  judged?: (keys: readonly string[]) => void;
  /** Replace the selection (a failed verdict puts the judged selection back). */
  setSelection?: (keys: string[]) => void;
  /** The row is on screen under the current filters (selected rows may be filtered out). */
  isShown?: (key: string) => boolean;
}

const sources: RowSource[] = [];

export function registerRowSource(source: RowSource): () => void {
  sources.push(source);
  noteListChange();
  return () => {
    const at = sources.lastIndexOf(source);
    if (at >= 0) sources.splice(at, 1);
    noteListChange();
  };
}

export function currentRowSource(): RowSource | null {
  return sources[sources.length - 1] ?? null;
}

/**
 * WHY: a verdict on an evidence row the examiner did not choose is the worst review defect. A screen without a list of
 * its own registers nothing and so has no row to judge, whatever the viewer still shows of the list before. Where the
 * list and the viewer show different rows, neither is taken.
 */
export function chosenRow(): GridRow | null {
  const row = currentRowSource()?.getFocusedRow();
  if (!row || cursorResting()) return null;
  const { viewerTarget, route } = useAppStore.getState();
  const same =
    !viewerTarget || (viewerTarget.runId === route.runId && sameEvidenceRow(viewerTarget.ref, row.ref));
  return same ? row : null;
}

/** Tests. */
export function resetRowSources(): void {
  sources.length = 0;
}
