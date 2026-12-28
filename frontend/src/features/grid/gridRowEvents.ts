import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent, RefObject } from "react";
import type { GridRow } from "../../contracts/collection";
import { SELECT_COL_WIDTH } from "./gridMetrics";

interface RowEventContext {
  displayCount: number;
  pageRows: number;
  clampedFocus: number;
  cursorLost: boolean;
  selectedKeys: ReadonlySet<string>;
  anchorRef: RefObject<number | null>;
  userNavigated: RefObject<boolean>;
  wantDomFocus: RefObject<boolean>;
  getDisplayRow: (index: number) => GridRow | undefined;
  rangeKeys: (from: number, to: number) => string[];
  setSelectionKeys: (keys: string[]) => void;
  extendRange: (anchor: number, end: number, base?: readonly string[]) => void;
  chooseRow: (index: number) => void;
  moveFocus: (next: number, extend: boolean) => void;
  toggleAt: (index: number) => void;
  openRow: (row: GridRow) => void;
  publishNow: (row: GridRow) => void;
  openMenu: (index: number, anchor: { x: number; y: number }) => void;
}

export function gridRowEvents({
  displayCount,
  pageRows,
  clampedFocus,
  cursorLost,
  selectedKeys,
  anchorRef,
  userNavigated,
  wantDomFocus,
  getDisplayRow,
  rangeKeys,
  setSelectionKeys,
  extendRange,
  chooseRow,
  moveFocus,
  toggleAt,
  openRow,
  publishNow,
  openMenu,
}: RowEventContext) {
  const onKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const target = event.target as HTMLElement;
    if (target.closest("input, button, select, textarea")) return;
    const rowEl = target.closest<HTMLElement>("[data-index]");
    // Focus on the grid container (or its scroll area) rather than a row: act on the
    // current roving row, so J/K/Enter work right after navigation.
    const onContainer = !rowEl && target.closest('[role="grid"]') !== null;
    if (!rowEl && !onContainer) return;
    // WHY: Alt+← moves the cursor and leaves the DOM focus behind; the keys act on the evidence row that is highlighted.
    const index = rowEl && cursorLost ? Number(rowEl.dataset.index) : Math.max(clampedFocus, 0);
    if (!Number.isFinite(index)) return;
    if (onContainer) wantDomFocus.current = true;
    const mod = event.ctrlKey || event.metaKey;
    const key = event.key;
    const lower = key.length === 1 ? key.toLowerCase() : key;
    const handled = (fn: () => void) => {
      event.preventDefault();
      fn();
    };
    if (key === "ArrowDown" || (lower === "j" && !mod && !event.altKey)) {
      return handled(() => moveFocus(index + 1, event.shiftKey));
    }
    if (key === "ArrowUp" || (lower === "k" && !mod && !event.altKey)) {
      return handled(() => moveFocus(index - 1, event.shiftKey));
    }
    if (key === "Home") return handled(() => moveFocus(0, event.shiftKey));
    if (key === "End") return handled(() => moveFocus(displayCount - 1, event.shiftKey));
    if (key === "PageDown") return handled(() => moveFocus(index + pageRows, event.shiftKey));
    if (key === "PageUp") return handled(() => moveFocus(index - pageRows, event.shiftKey));
    if (key === " " || key === "Spacebar") {
      return handled(() => toggleAt(index));
    }
    if (key === "Enter") {
      const row = getDisplayRow(index);
      if (row)
        handled(() => {
          chooseRow(index);
          openRow(row);
        });
      return;
    }
    if (mod && lower === "a") {
      return handled(() => setSelectionKeys(rangeKeys(0, displayCount - 1)));
    }
    if (key === "Escape" && selectedKeys.size > 0) {
      return handled(() => setSelectionKeys([]));
    }
    if ((key === "F10" && event.shiftKey) || key === "ContextMenu") {
      const rect = target.closest<HTMLElement>("[data-index]")?.getBoundingClientRect();
      return handled(() => {
        chooseRow(index);
        openMenu(index, { x: (rect?.left ?? 0) + SELECT_COL_WIDTH, y: rect?.bottom ?? 0 });
      });
    }
  };

  const onRowMouseDown = (event: ReactMouseEvent<HTMLDivElement>) => {
    const rowEl = (event.target as HTMLElement).closest<HTMLElement>("[data-index]");
    // In-cell links (cross-case 케이스) navigate on their own; they do not select the row.
    if (!rowEl || (event.target as HTMLElement).closest("input, button, a[href]")) return;
    const index = Number(rowEl.dataset.index);
    const row = getDisplayRow(index);
    if (!row || event.button !== 0) return;
    userNavigated.current = true;
    chooseRow(index);
    publishNow(row);
    // WHY: a range starts at the evidence row that was highlighted, as Shift+J does, when no click has set another start.
    const start = anchorRef.current ?? (cursorLost || clampedFocus < 0 ? null : clampedFocus);
    if (event.shiftKey && start !== null) {
      anchorRef.current = start;
      extendRange(start, index, event.ctrlKey || event.metaKey ? [...selectedKeys] : []);
    } else if (event.ctrlKey || event.metaKey) {
      toggleAt(index);
    } else {
      // A plain click moves the cursor (and the viewer) only (F3): the checkbox, Space, Ctrl-click
      // and Shift-click are the selection gestures, so focusing a row never ticks its box.
      anchorRef.current = index;
    }
  };

  const onContextMenu = (event: ReactMouseEvent<HTMLDivElement>) => {
    const rowEl = (event.target as HTMLElement).closest<HTMLElement>("[data-index]");
    if (!rowEl) return;
    event.preventDefault();
    const index = Number(rowEl.dataset.index);
    const row = getDisplayRow(index);
    if (!row) return;
    userNavigated.current = true;
    chooseRow(index);
    // The menu acts on the selection when it holds this row, else on this row alone
    // (gridCommands menuRows): opening it never ticks the row's checkbox (F3).
    if (!selectedKeys.has(row.rowKey)) anchorRef.current = index;
    openMenu(index, { x: event.clientX, y: event.clientY });
  };
  return { onKeyDown, onRowMouseDown, onContextMenu };
}
