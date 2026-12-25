import type { Virtualizer } from "@tanstack/react-virtual";
import { type Dispatch, type RefObject, type SetStateAction, useCallback, useEffect, useRef } from "react";
import { announce } from "../../a11y";
import { withdrawPolite } from "../../a11y/announcer";
import type { GridRow } from "../../contracts/collection";
import { useGridLocalStore } from "./adapter";
import type { CollectionQueryResult } from "./useCollectionQuery";

/** Rows a Shift range loads by itself before it stops and says so. */
const RANGE_LOAD_CAP_ROWS = 5000;

/* WHY: `applied` is the evidence-row selection this range last wrote. Any other change to the selection (Escape, a click,
 * another listing, a batch command) means the analyst moved on, so late pages must not overwrite it. */
interface PendingRange {
  anchor: number;
  target: number;
  /** WHY: evidence rows already selected that a Ctrl+Shift-click range keeps beside its own rows. */
  base: readonly string[];
  applied: ReadonlySet<string>;
  owner: symbol;
  complete: boolean;
}

export function usePendingRange() {
  const pendingRange = useRef<PendingRange | null>(null);
  const cancelRange = useCallback(() => {
    const range = pendingRange.current;
    pendingRange.current = null;
    if (range) withdrawPolite(range.owner);
  }, []);
  return { pendingRange, cancelRange };
}

export function useRangeSelection({
  cq,
  selectRaw,
  selectedKeys,
  pendingRange,
  cancelRange,
  anchorRef,
  focusIdxRef,
  userNavigated,
  wantDomFocus,
  displayCount,
  compactMode,
  getDisplayRow,
  setFocusIdx,
  publishNow,
  virtualizer,
}: {
  cq: CollectionQueryResult;
  selectRaw: (keys: string[]) => void;
  selectedKeys: ReadonlySet<string>;
  pendingRange: RefObject<PendingRange | null>;
  cancelRange: () => void;
  anchorRef: RefObject<number | null>;
  focusIdxRef: RefObject<number>;
  userNavigated: RefObject<boolean>;
  wantDomFocus: RefObject<boolean>;
  displayCount: number;
  compactMode: boolean;
  getDisplayRow: (index: number) => GridRow | undefined;
  setFocusIdx: Dispatch<SetStateAction<number>>;
  publishNow: (row: GridRow) => void;
  virtualizer: Virtualizer<HTMLDivElement, Element>;
}) {
  const { ensureRange } = cq;
  // Every selection write other than the pending range's own drops that range.
  const setSelectionKeys = useCallback(
    (keys: string[]) => {
      cancelRange();
      selectRaw(keys);
    },
    [selectRaw, cancelRange],
  );
  const rangeKeys = useCallback(
    (from: number, to: number): string[] => {
      const keys: string[] = [];
      for (let i = Math.min(from, to); i <= Math.max(from, to); i += 1) {
        const row = getDisplayRow(i);
        if (row) keys.push(row.rowKey);
      }
      return keys;
    },
    [getDisplayRow],
  );

  const extendRange = useCallback(
    (anchor: number, end: number, base: readonly string[] = []) => {
      anchorRef.current = anchor;
      const span = Math.abs(end - anchor) + 1;
      const step = Math.sign(end - anchor) || 1;
      // WHY: the cap bounds evidence pages still to fetch, not rows already in memory; Shift-click over 6,000 loaded rows must select all 6,000, so count the rows the span still lacks (stop once past the cap).
      let missing = 0;
      for (let i = anchor; missing <= RANGE_LOAD_CAP_ROWS && i !== end + step; i += step) {
        if (!getDisplayRow(i)) missing += 1;
      }
      // Load what the range covers, up to a cap: Shift+End on a million rows must not queue
      // hundreds of page requests. The selection follows as the pages arrive.
      const loadable = missing > RANGE_LOAD_CAP_ROWS ? RANGE_LOAD_CAP_ROWS : span;
      const target = anchor + step * (loadable - 1);
      const keys = rangeKeys(anchor, target);
      setSelectionKeys([...new Set([...base, ...keys])]);
      const complete = keys.length >= loadable;
      // WHY: every row of the uncapped span is in memory, so no evidence page is left to load and nothing to explain.
      if (complete && loadable === span) return;
      const owner = Symbol("range selection");
      pendingRange.current = {
        anchor,
        target,
        base,
        applied: useGridLocalStore.getState().selectedKeys,
        owner,
        complete,
      };
      ensureRange(Math.min(anchor, target), Math.max(anchor, target));
      // Keep the range explanation audible before BatchBar reports the loaded selection.
      announce(
        loadable < span
          ? `범위가 커서 ${loadable.toLocaleString("ko-KR")}행까지 불러와 선택합니다`
          : `범위 ${loadable.toLocaleString("ko-KR")}행의 목록을 불러오는 중입니다`,
        { hold: "range", politeOwner: owner },
      );
    },
    [ensureRange, getDisplayRow, rangeKeys, setSelectionKeys, anchorRef, pendingRange],
  );

  const moveFocus = useCallback(
    (next: number, extend: boolean) => {
      if (displayCount === 0) return;
      const clamped = Math.max(0, Math.min(displayCount - 1, next));
      userNavigated.current = true;
      wantDomFocus.current = true;
      if (extend) extendRange(anchorRef.current ?? focusIdxRef.current, clamped);
      setFocusIdx(clamped);
      const nextRow = getDisplayRow(clamped);
      if (nextRow) publishNow(nextRow);
      if (!compactMode) ensureRange(clamped, clamped);
      virtualizer.scrollToIndex(clamped, { align: "auto" });
    },
    [
      displayCount,
      compactMode,
      ensureRange,
      extendRange,
      virtualizer,
      getDisplayRow,
      publishNow,
      wantDomFocus,
      anchorRef,
      userNavigated,
      setFocusIdx,
      focusIdxRef,
    ],
  );

  // WHY: batch verdict commands can replace the selection outside the grid, even after the last page arrives.
  useEffect(() => {
    if (pendingRange.current && pendingRange.current.applied !== selectedKeys) cancelRange();
  }, [selectedKeys, cancelRange, pendingRange]);

  // A Shift range that crossed unloaded pages is re-applied as each page arrives, so the
  // selection ends up covering the whole (capped) span instead of the first loaded page only.
  useEffect(() => {
    const pending = pendingRange.current;
    if (!pending || pending.complete) return;
    // A failed page means the span never completes; the selection changed means it is no longer wanted.
    if (cq.error || useGridLocalStore.getState().selectedKeys !== pending.applied) {
      cancelRange();
      return;
    }
    const span = Math.abs(pending.target - pending.anchor) + 1;
    const keys = rangeKeys(pending.anchor, pending.target);
    if (keys.length === 0) return;
    selectRaw([...new Set([...pending.base, ...keys])]);
    pending.applied = useGridLocalStore.getState().selectedKeys;
    pending.complete = keys.length >= span;
  }, [rangeKeys, selectRaw, cq.error, cancelRange, pendingRange]);

  const toggleAt = useCallback(
    (index: number, on?: boolean) => {
      const row = getDisplayRow(index);
      if (!row) return;
      const next = new Set(selectedKeys);
      const shouldSelect = on ?? !next.has(row.rowKey);
      if (shouldSelect) next.add(row.rowKey);
      else next.delete(row.rowKey);
      anchorRef.current = index;
      setSelectionKeys([...next]);
    },
    [getDisplayRow, selectedKeys, setSelectionKeys, anchorRef],
  );
  return { setSelectionKeys, rangeKeys, extendRange, moveFocus, toggleAt };
}
