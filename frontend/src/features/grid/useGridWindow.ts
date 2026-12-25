import { defaultRangeExtractor, type Range, useVirtualizer } from "@tanstack/react-virtual";
import { type Dispatch, type RefObject, type SetStateAction, useCallback, useEffect } from "react";
import type { GridRow } from "../../contracts/collection";
import { type CursorRow, cursorPosition } from "./cursorRow";
import type { CollectionQueryResult } from "./useCollectionQuery";

export function useGridWindow({
  cq,
  compactMode,
  displayCount,
  getDisplayRow,
  focusIdx,
  setFocusIdx,
  rowHeight,
  scrollRef,
  cursorRef,
  anchorRef,
  listing,
}: {
  cq: CollectionQueryResult;
  compactMode: boolean;
  displayCount: number;
  getDisplayRow: (index: number) => GridRow | undefined;
  focusIdx: number;
  setFocusIdx: Dispatch<SetStateAction<number>>;
  rowHeight: number;
  scrollRef: RefObject<HTMLDivElement | null>;
  cursorRef: RefObject<CursorRow | null>;
  anchorRef: RefObject<number | null>;
  listing: string;
}) {
  const { clampedFocus, lost } = cursorPosition(cursorRef, {
    focusIdx,
    displayCount,
    listing,
    getDisplayRow,
  });
  useEffect(() => {
    const cursor = cursorRef.current;
    if (lost || clampedFocus < 0) {
      anchorRef.current = null;
      return;
    }
    if (!cursor) {
      anchorRef.current = null;
      const key = getDisplayRow(clampedFocus)?.rowKey;
      if (key) cursorRef.current = { key, index: clampedFocus, listing, auto: true };
      return;
    }
    if (clampedFocus === focusIdx && cursor.listing === listing) return;
    // WHY: a Shift range starts at the evidence row under the cursor, not at the place that row had in the order before.
    anchorRef.current = clampedFocus;
    cursorRef.current = { ...cursor, index: clampedFocus, listing, next: undefined };
    setFocusIdx(clampedFocus);
  }, [clampedFocus, lost, focusIdx, setFocusIdx, getDisplayRow, listing, cursorRef, anchorRef]);

  // The extractor identity changes with the focused row so the virtualizer recomputes and keeps it mounted.
  const rangeExtractor = useCallback(
    (range: Range) => {
      const base = defaultRangeExtractor(range);
      if (clampedFocus >= 0 && !base.includes(clampedFocus))
        return [...base, clampedFocus].sort((a, b) => a - b);
      return base;
    },
    [clampedFocus],
  );

  const virtualizer = useVirtualizer({
    count: displayCount,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 12,
    rangeExtractor,
    initialRect: { width: 1000, height: 600 },
  });
  // A new row height (density, AXIOM preset) drops the cached row sizes.
  // biome-ignore lint/correctness/useExhaustiveDependencies: re-measure only when the height changes
  useEffect(() => {
    virtualizer.measure();
  }, [rowHeight]);
  const virtualItems = virtualizer.getVirtualItems();
  // `range` excludes the always-rendered focused row, so jumping (End) does not request every page in between.
  const firstVisible = virtualizer.range?.startIndex ?? 0;
  const lastVisible = virtualizer.range?.endIndex ?? 0;

  // Random-access mode: request the server pages the viewport covers (+ prefetch next).
  const { ensureRange, loadMore } = cq;
  useEffect(() => {
    if (!compactMode) ensureRange(firstVisible, lastVisible);
  }, [compactMode, ensureRange, firstVisible, lastVisible]);

  // Compact mode: near the end, after the user scrolled, pull the next page.
  useEffect(() => {
    if (!compactMode) return;
    const scrolled = (scrollRef.current?.scrollTop ?? 0) > 0;
    if (scrolled && lastVisible >= displayCount - 15 && cq.canLoadMore) {
      loadMore();
    }
  }, [compactMode, lastVisible, displayCount, cq.canLoadMore, loadMore, scrollRef]);
  return { lost, clampedFocus, virtualizer, virtualItems, firstVisible, lastVisible };
}
