import { defaultRangeExtractor, type Range, useVirtualizer } from "@tanstack/react-virtual";
import { type Dispatch, type RefObject, type SetStateAction, useCallback, useEffect, useRef } from "react";
import type { GridRow } from "../../contracts/collection";
import { followFocusKey } from "./gridCommands";
import type { CollectionQueryResult } from "./useCollectionQuery";

/** The roving cursor and the virtualized row window around it; asks for the pages the window covers. */
export function useGridWindow({
  cq,
  compactMode,
  displayCount,
  getDisplayRow,
  focusIdx,
  setFocusIdx,
  rowHeight,
  scrollRef,
}: {
  cq: CollectionQueryResult;
  compactMode: boolean;
  displayCount: number;
  getDisplayRow: (index: number) => GridRow | undefined;
  focusIdx: number;
  setFocusIdx: Dispatch<SetStateAction<number>>;
  rowHeight: number;
  scrollRef: RefObject<HTMLDivElement | null>;
}) {
  // A verdict advance moves the cursor to a row by key; when the judged rows then leave the
  // filtered / status-sorted list the rows shift up, and the cursor follows its row (review P1-2)
  // until the analyst moves it.
  const followRef = useRef<{ key: string; index: number } | null>(null);
  if (followRef.current && followRef.current.index !== focusIdx) followRef.current = null;
  const rawFocus = displayCount === 0 ? -1 : Math.min(focusIdx, displayCount - 1);
  const clampedFocus = followRef.current
    ? followFocusKey(followRef.current.key, rawFocus, displayCount, getDisplayRow)
    : rawFocus;
  useEffect(() => {
    const follow = followRef.current;
    if (!follow || clampedFocus < 0 || clampedFocus === focusIdx) return;
    follow.index = clampedFocus;
    setFocusIdx(clampedFocus);
  }, [clampedFocus, focusIdx, setFocusIdx]);
  const focusIdxRef = useRef(clampedFocus);
  focusIdxRef.current = clampedFocus;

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
  return { followRef, clampedFocus, focusIdxRef, virtualizer, virtualItems, firstVisible, lastVisible };
}
