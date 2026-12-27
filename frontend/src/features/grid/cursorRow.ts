import { type RefObject, useEffect, useRef } from "react";
import type { GridRow } from "../../contracts/collection";
import { type RowRef, sameEvidenceRow } from "../../contracts/rowRef";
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

const listKey = (row: GridRow) => row.rowKey;
/** WHY: the key of a hit in a search without an index is not made from its evidence reference, which the address names. */
/** WHY: the parts of `sameEvidenceRow` as one text. */
const refKey = (ref: RowRef) => `${rowKeyOf(ref)}|${ref.collection === "search" ? (ref.source ?? "") : ""}`;
const evidenceKey = (row: GridRow) => refKey(row.ref);

const PLACES_KEPT = 500;
/** WHY: a page of evidence rows far down is dropped again, and a reference does not say where its row stands in the list. */
const places = new Map<string, number>();

export function noteRowPlace(listing: string, row: GridRow, index: number): void {
  const key = `${listing}|${evidenceKey(row)}`;
  places.delete(key);
  places.set(key, index);
  const [oldest] = places.keys();
  if (places.size > PLACES_KEPT && oldest !== undefined) places.delete(oldest);
}

export function indexOfRow(
  key: string,
  near: number,
  { displayCount, getDisplayRow }: List,
  keyOf: (row: GridRow) => string = listKey,
): number {
  if (displayCount === 0 || absent.get(getDisplayRow) === `${displayCount}|${key}`) return -1;
  const from = Math.max(0, Math.min(near, displayCount - 1));
  const at = (index: number) => {
    const row = index >= 0 && index < displayCount ? getDisplayRow(index) : undefined;
    return !!row && keyOf(row) === key;
  };
  for (let d = 0; from - d >= 0 || from + d < displayCount; d += 1) {
    if (at(from - d)) return from - d;
    if (at(from + d)) return from + d;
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

/** WHY: a page that has just loaded keeps the focus at its start (본문으로 건너뛰기); only after a key or a click can the evidence list have lost it. */
let used = false;
if (typeof window !== "undefined")
  for (const event of ["keydown", "pointerdown", "mousedown"])
    window.addEventListener(
      event,
      () => {
        used = true;
      },
      { capture: true },
    );

/**
 * WHY: 뒤로 and 앞으로 take away the element that had the keyboard. Without a new place for it, the arrows, Space and Home
 * do nothing on the evidence row that is highlighted.
 */
export function useFocusAfterTravel(
  scroller: RefObject<HTMLElement | null>,
  wantDomFocus: RefObject<boolean>,
  cursorRef: RefObject<CursorRow | null>,
  collection: string,
  index: number,
  row: GridRow | undefined,
): void {
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the list has its row
  useEffect(() => {
    if (!row) return;
    const { route } = useAppStore.getState();
    const onItsWay =
      route.collection !== collection ||
      (cursorRef.current !== null && cursorRef.current.key !== row.rowKey) ||
      (route.row !== undefined && !sameEvidenceRow(route.row, row.ref));
    if (onItsWay || !used) return;
    if (document.activeElement && document.activeElement !== document.body) return;
    const element = scroller.current?.querySelector<HTMLElement>(`[data-index="${index}"]`);
    if (element) element.focus({ preventScroll: true });
    else wantDomFocus.current = true;
  }, [collection, index, row?.rowKey]);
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

/**
 * WHY: back, forward and the viewer's own history name an evidence row in the address. The list goes to that row, so
 * that the highlighted row, the viewer and the next verdict are one row. `addressPending` waits for the page that holds
 * it; a row the examiner chooses meanwhile ends the wait.
 */
export function useAddressRow({
  rowRef,
  listed,
  list,
  listing,
  ensureRange,
  near,
  cursorRef,
  addressPending,
  restoredRow,
  restoreCursor,
  scrollTo,
}: {
  rowRef: RowRef | null;
  listed: (named: RowRef) => boolean;
  list: List;
  listing: string;
  ensureRange: (from: number, to: number) => void;
  near: number;
  cursorRef: RefObject<CursorRow | null>;
  addressPending: RefObject<string | null>;
  restoredRow: RefObject<boolean>;
  restoreCursor: (index: number, key: string) => void;
  scrollTo: (index: number, options: { align: "auto" }) => void;
}): void {
  const named = rowRef && listed(rowRef) ? refKey(rowRef) : null;
  const seen = useRef<string | null>(null);
  const { displayCount, getDisplayRow } = list;
  const cursorNow = () => {
    const row = getDisplayRow(near);
    return row && row.rowKey === cursorRef.current?.key ? evidenceKey(row) : null;
  };
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the address or the loaded rows change
  useEffect(() => {
    if (seen.current !== named) {
      seen.current = named;
      addressPending.current = named !== null && named !== cursorNow() ? named : null;
      if (addressPending.current) restoredRow.current = false;
    }
    const wanted = addressPending.current;
    if (!wanted) return;
    const place = places.get(`${listing}|${wanted}`);
    const at = indexOfRow(wanted, place ?? near, { displayCount, getDisplayRow }, evidenceKey);
    const row = at < 0 ? undefined : getDisplayRow(at);
    if (!row) {
      if (place !== undefined) ensureRange(place, place);
      return;
    }
    addressPending.current = null;
    if (cursorRef.current?.key === row.rowKey) return;
    restoreCursor(at, row.rowKey);
    scrollTo(at, { align: "auto" });
  }, [named, displayCount, getDisplayRow]);
}
