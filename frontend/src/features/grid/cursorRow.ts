import { type RefObject, useEffect } from "react";
import type { GridRow } from "../../contracts/collection";
import { rowKeyOf } from "../../state/slices/selection";
import { useAppStore } from "../../state/store";
import { setCursorLost } from "../review/judgeCursor";

/** WHY: positions mean other evidence after a sort, a filter or a refresh, so the grid's cursor is a row, found by its key. */
export interface CursorRow {
  key: string | null;
  index: number;
  listing: string;
  /** WHY: the list put the cursor here itself (its first evidence row): another order or filter starts over. */
  auto: boolean;
  /** WHY: a verdict can take the judged row out of a filtered listing; this one, the row after it, then takes the cursor. */
  next?: string;
}

interface List {
  displayCount: number;
  getDisplayRow: (index: number) => GridRow | undefined;
}

/** WHY: a cursor row missing from a million evidence rows is looked for once per state of the rows, not on every render. */
const absent = new WeakMap<List["getDisplayRow"], string>();

export function indexOfRow(key: string, near: number, { displayCount, getDisplayRow }: List): number {
  if (displayCount === 0 || absent.get(getDisplayRow) === `${displayCount}|${key}`) return -1;
  const from = Math.max(0, Math.min(near, displayCount - 1));
  for (let d = 0; from - d >= 0 || from + d < displayCount; d += 1) {
    if (from - d >= 0 && getDisplayRow(from - d)?.rowKey === key) return from - d;
    if (from + d < displayCount && getDisplayRow(from + d)?.rowKey === key) return from + d;
  }
  absent.set(getDisplayRow, `${displayCount}|${key}`);
  return -1;
}

export function cursorPosition(
  ref: RefObject<CursorRow | null>,
  { focusIdx, listing, ...list }: List & { focusIdx: number; listing: string },
): { clampedFocus: number; lost: boolean } {
  if (ref.current?.auto && ref.current.listing !== listing) ref.current = null;
  if (list.displayCount === 0) return { clampedFocus: -1, lost: true };
  const raw = Math.max(0, Math.min(focusIdx, list.displayCount - 1));
  const cursor = ref.current;
  if (!cursor) return { clampedFocus: raw, lost: false };
  if (cursor.key === null) {
    cursor.key = list.getDisplayRow(cursor.index)?.rowKey ?? null;
    return { clampedFocus: raw, lost: cursor.key === null };
  }
  const at = indexOfRow(cursor.key, raw, list);
  if (at >= 0) return { clampedFocus: at, lost: false };
  if (cursor.next && cursor.listing === listing) {
    const next = indexOfRow(cursor.next, raw, list);
    if (next >= 0) {
      ref.current = { key: cursor.next, index: next, listing, auto: cursor.auto };
      return { clampedFocus: next, lost: false };
    }
  }
  return { clampedFocus: raw, lost: true };
}

export function useLostCursor(
  lost: boolean,
  listing: string,
  focusedRow?: GridRow,
  cursorRef?: RefObject<CursorRow | null>,
): void {
  const key = focusedRow?.rowKey;
  // biome-ignore lint/correctness/useExhaustiveDependencies: read when the list or its own first row changes, not when the viewer goes back in its history
  useEffect(() => {
    // WHY: a search or another kind can open with the evidence row of the previous list still in the viewer.
    const inViewer = useAppStore.getState().viewerTarget;
    const behind = cursorRef?.current?.auto !== false && !!focusedRow && !!inViewer;
    setCursorLost(lost || (behind && rowKeyOf(inViewer.ref) !== rowKeyOf(focusedRow.ref)));
  }, [lost, listing, key]);
}
