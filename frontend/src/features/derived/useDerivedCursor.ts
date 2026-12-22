import { defaultRangeExtractor, type Range, useVirtualizer } from "@tanstack/react-virtual";
import {
  type Dispatch,
  type KeyboardEvent,
  type RefObject,
  type SetStateAction,
  useCallback,
  useEffect,
  useRef,
} from "react";
import { observeScrollRect } from "./virtualRect";

const PAGE_JUMP = 10;
const DERIVED_ROW_HEIGHT = 28;

/** The virtualized value rows and the keyboard cursor over them. */
export function useDerivedCursor({
  rowCount,
  clampedFocus,
  setFocusIdx,
  scrollRef,
  gridRef,
  pendingPanelFocus,
  chooseRow,
  loadMore,
}: {
  rowCount: number;
  clampedFocus: number;
  setFocusIdx: Dispatch<SetStateAction<number>>;
  scrollRef: RefObject<HTMLDivElement | null>;
  gridRef: RefObject<HTMLDivElement | null>;
  /** Enter on a value: focus moves to its original rows once they load. */
  pendingPanelFocus: RefObject<boolean>;
  chooseRow: (index: number) => void;
  loadMore: () => void;
}) {
  const pendingRowFocus = useRef<number | null>(null);
  const rangeExtractor = useCallback(
    (range: Range) => {
      const base = defaultRangeExtractor(range);
      if (clampedFocus >= 0 && !base.includes(clampedFocus)) {
        return [...base, clampedFocus].sort((a, b) => a - b);
      }
      return base;
    },
    [clampedFocus],
  );
  const virtualizer = useVirtualizer({
    count: rowCount,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => DERIVED_ROW_HEIGHT,
    overscan: 10,
    rangeExtractor,
    observeElementRect: observeScrollRect,
    initialRect: { width: 1000, height: 600 },
  });
  const virtualItems = virtualizer.getVirtualItems();

  useEffect(() => {
    const target = pendingRowFocus.current;
    if (target === null || target !== clampedFocus) return;
    const el = gridRef.current?.querySelector<HTMLElement>(`[data-row-index="${target}"]`);
    if (el) {
      pendingRowFocus.current = null;
      el.focus();
    }
  }, [clampedFocus, gridRef]);

  const focusRow = (index: number) => {
    const next = Math.max(0, Math.min(index, rowCount - 1));
    setFocusIdx(next);
    virtualizer.scrollToIndex(next, { align: "auto" });
    const el = gridRef.current?.querySelector<HTMLElement>(`[data-row-index="${next}"]`);
    if (el) {
      pendingRowFocus.current = null;
      el.focus();
    } else {
      pendingRowFocus.current = next;
    }
    if (next >= rowCount - 5) loadMore();
  };

  const onRowKey = (event: KeyboardEvent<HTMLDivElement>, index: number) => {
    const key = event.key;
    if (key === "ArrowDown" || key === "j" || key === "J") focusRow(index + 1);
    else if (key === "ArrowUp" || key === "k" || key === "K") focusRow(index - 1);
    else if (key === "Home") focusRow(0);
    else if (key === "End") focusRow(rowCount - 1);
    else if (key === "PageDown") focusRow(index + PAGE_JUMP);
    else if (key === "PageUp") focusRow(index - PAGE_JUMP);
    else if (key === " ") chooseRow(index);
    else if (key === "Enter") {
      chooseRow(index);
      // The panel renders its rows once the value's samples load; focus follows then.
      pendingPanelFocus.current = true;
    } else return;
    event.preventDefault();
    event.stopPropagation();
  };
  return { virtualizer, virtualItems, onRowKey };
}
