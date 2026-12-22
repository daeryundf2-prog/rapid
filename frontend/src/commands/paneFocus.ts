/** Focus and pane moves the shell commands share: landmark ids, viewer / stage-panel folding, and focus into the grid. */

import { announce, isTextEntry } from "../a11y";
import { useViewPrefs } from "../features/review/viewPrefs";
import { STAGE_HEADING_ID } from "../features/stages/stages";
import { stageHasViewer, stageOf } from "../router";
import { viewerPaneCollapsed } from "../state/slices/overlays";
import { treePanelHidden } from "../state/slices/prefs";
import { useAppStore } from "../state/store";

/** Ids of DOM landmarks the commands move focus to (Layout renders them). */
export const MAIN_ID = "main";
export const VIEWER_ID = "viewer";
export const GLOBAL_SEARCH_ID = "global-search";
/** The collapsed viewer rail's expand button (뷰어 접기 lands focus here). */
export const VIEWER_EXPAND_ID = "viewer-expand";
/** Narrow layout: the stage panel (tree) drawer and the stage rail button that toggles it. */
export const TREE_DRAWER_ID = "tree-drawer";
export const TREE_TOGGLE_ID = "tree-drawer-toggle";
/** Wide layout: the folded stage panel's strip button, and the panel's own 접기 button. */
export const TREE_EXPAND_ID = "tree-expand";
export const TREE_COLLAPSE_ID = "tree-collapse";

export function focusById(id: string, preferSelector?: string): void {
  const run = () => {
    const root = document.getElementById(id);
    if (!root) return;
    const preferred = preferSelector ? root.querySelector<HTMLElement>(preferSelector) : null;
    const target = preferred ?? root;
    if (!target.hasAttribute("tabindex") && target === root) target.setAttribute("tabindex", "-1");
    target.focus();
  };
  // Let a just-opened drawer render before moving focus.
  if (typeof window.requestAnimationFrame === "function") window.requestAnimationFrame(run);
  else run();
}

/** Focus the viewer: an element marked `data-viewer-focus` (S2's title) or the panel itself. */
export function focusViewer(): void {
  // The viewer (S2) also listens for the request and re-focuses once its tabs render.
  useAppStore.getState().requestViewerFocus();
  focusById(VIEWER_ID, "[data-viewer-focus]");
}

/**
 * Show the wide viewer pane when it is the collapsed rail (viewer.open, Enter on a row, the rail's
 * button). With a selected row the pane goes back to "auto"; without one it stays open until
 * the analyst collapses it. No-op in the drawer layout.
 */
export function expandViewerPane(): void {
  const s = useAppStore.getState();
  if (s.viewerIsDrawer || !viewerPaneCollapsed(s)) return;
  s.setViewerPane(s.route.row ? "auto" : "open");
}

export const CLASSIC_COLLAPSE_REASON = "클래식 분할에서는 뷰어를 접을 수 없습니다";

/** Why 뷰어 접기 cannot run: the classic split always shows the viewer (no rail to fold into). */
export function collapseViewerReason(): string | undefined {
  const s = useAppStore.getState();
  if (s.viewerIsDrawer || !stageHasViewer(stageOf(s.route))) return undefined;
  return useViewPrefs.getState().classicSplit ? CLASSIC_COLLAPSE_REASON : undefined;
}

/** 뷰어 접기: collapse the wide viewer to its rail for this session; focus moves to the rail. */
export function collapseViewerPane(): void {
  const s = useAppStore.getState();
  if (s.viewerIsDrawer) return;
  // Never a hidden "collapsed" state the classic split cannot show (it would surface later).
  const reason = collapseViewerReason();
  if (reason) {
    announce(reason);
    return;
  }
  s.setViewerPane("collapsed");
  focusById(VIEWER_EXPAND_ID);
}

/**
 * Wide layout (F24): fold the stage panel to its strip or bring it back, pinned for the current
 * collection kind; focus lands on what is left (the strip's button / the panel heading).
 */
export function toggleTreePanel(): void {
  const s = useAppStore.getState();
  if (s.treeIsDrawer) return;
  const hidden = !treePanelHidden(s);
  s.setTreePanelHidden(hidden);
  announce(hidden ? "단계 패널을 접었습니다" : "단계 패널을 펼쳤습니다");
  focusById(hidden ? TREE_EXPAND_ID : STAGE_HEADING_ID);
}

/** Narrow layout: show the stage panel (tree) drawer; focus lands on its heading, like a stage switch. */
export function openTreeDrawer(): void {
  const s = useAppStore.getState();
  if (!s.treeIsDrawer) return;
  s.setOverlay("treeDrawer", true);
  focusById(TREE_DRAWER_ID, "h1");
}

/** Close the stage panel (tree) drawer; focus returns to the stage rail's toggle. */
export function closeTreeDrawer(): void {
  const s = useAppStore.getState();
  if (!s.treeDrawerOpen) return;
  s.setOverlay("treeDrawer", false);
  document.getElementById(TREE_TOGGLE_ID)?.focus();
}

const GRID_ROW_SELECTOR = '[data-grid-focus], [role="row"][tabindex="0"]';

/** Focus the grid area now: the roving row (`[data-grid-focus]` / tabindex=0 row) or `#main`. */
export function focusMain(): void {
  focusById(MAIN_ID, GRID_ROW_SELECTOR);
}

let cancelPendingGridFocus: (() => void) | null = null;

const nextFrame = (fn: () => void): number =>
  typeof window.requestAnimationFrame === "function"
    ? window.requestAnimationFrame(fn)
    : window.setTimeout(fn, 16);

/** Keys the grid handles on its roving row; forwarded to it when pressed before focus landed. */
const GRID_KEYS = new Set([
  "j",
  "k",
  "ArrowDown",
  "ArrowUp",
  "Enter",
  " ",
  "Home",
  "End",
  "PageDown",
  "PageUp",
]);

/**
 * After navigating to a collection, move DOM focus to the grid's roving row as
 * soon as the new page has rendered (so J / Enter work immediately, plan Q-A1);
 * falls back to `#main`. Polls each animation frame (up to `timeoutMs`), only
 * accepts a row of the previous collection once the grid has settled, verifies
 * `document.activeElement`, and re-applies focus once if the virtualised row is
 * re-mounted (or a closing overlay restores focus elsewhere) within `guardMs`.
 *
 * Grid keys (J/K/arrows/Enter/Space) pressed while focus is still on the page body
 * keep the request alive and are forwarded to the row once it is ready. Cancelled
 * when the analyst clicks, types into a field, or works a control outside `#main`.
 */
export function focusGridWhenReady(
  options: { settleMs?: number; timeoutMs?: number; guardMs?: number } = {},
): void {
  const settleMs = options.settleMs ?? 800;
  const timeoutMs = options.timeoutMs ?? 2000;
  const guardMs = options.guardMs ?? 300;
  cancelPendingGridFocus?.();
  const main = () => document.getElementById(MAIN_ID);
  const stale = main()?.querySelector<HTMLElement>(GRID_ROW_SELECTOR) ?? null;
  const staleKey = stale?.dataset.rowKey ?? null;
  const started = Date.now();
  let done = false;
  let focusedAt = 0;
  let reapplied = false;

  const focusEl = (el: HTMLElement): boolean => {
    if (el === main() && !el.hasAttribute("tabindex")) el.setAttribute("tabindex", "-1");
    el.focus({ preventScroll: false });
    return document.activeElement === el;
  };
  const currentRow = (): HTMLElement | null => main()?.querySelector<HTMLElement>(GRID_ROW_SELECTOR) ?? null;
  const readyTarget = (final: boolean): HTMLElement | null => {
    const root = main();
    if (!root) return null;
    if (useAppStore.getState().route.collection === "intake") return root;
    const row = currentRow();
    if (!row?.isConnected) return final ? root : null;
    const busy = root.querySelector('[role="grid"][aria-busy="true"]') !== null;
    const fresh = row !== stale && row.dataset.rowKey !== staleKey;
    const settled = !busy && Date.now() - started >= settleMs;
    return fresh || settled || final ? row : null;
  };
  /** Focus outside the grid area (body, or an element a closing overlay restored focus to). */
  const focusLost = (): boolean => {
    const active = document.activeElement;
    if (!active || active === document.body || !active.isConnected) return true;
    return !main()?.contains(active);
  };

  const tick = () => {
    if (done) return;
    const now = Date.now();
    if (focusedAt) {
      // Guard window: the virtualiser may re-mount the row right after we focused it, or a
      // closing dialog may hand focus back to its opener.
      if (focusLost() && !reapplied) {
        reapplied = true;
        const row = currentRow();
        if (row) focusEl(row);
      }
      if (now - focusedAt >= guardMs) finish();
      else nextFrame(tick);
      return;
    }
    const final = now - started >= timeoutMs;
    const target = readyTarget(final);
    if (target && focusEl(target)) {
      focusedAt = now;
      nextFrame(tick);
      return;
    }
    if (final) finish();
    else nextFrame(tick);
  };

  const onPointerDown = () => finish();
  const onKeyDown = (event: KeyboardEvent) => {
    const target = event.target;
    const root = main();
    const onPage =
      target === document.body ||
      target === document.documentElement ||
      target === document ||
      target === null;
    if (isTextEntry(target) || (!onPage && !(target instanceof Node && root?.contains(target)))) {
      finish();
      return;
    }
    // Once focus has landed, any key is the analyst's own action (Enter may move focus to
    // the viewer on purpose): stop guarding so we never pull focus back.
    if (focusedAt) {
      finish();
      return;
    }
    if (!onPage) return;
    const plain = !event.ctrlKey && !event.metaKey && !event.altKey;
    const key = event.key.length === 1 ? event.key.toLowerCase() : event.key;
    if (!plain || !GRID_KEYS.has(key)) return;
    // Focus is still on the page: land on the row now (if it is ready) and hand it the key.
    const row = readyTarget(false);
    if (!row || row === root || !focusEl(row)) return;
    finish();
    event.preventDefault();
    row.dispatchEvent(
      new KeyboardEvent("keydown", {
        key: event.key,
        code: event.code,
        shiftKey: event.shiftKey,
        bubbles: true,
        cancelable: true,
      }),
    );
  };
  function finish() {
    if (done) return;
    done = true;
    document.removeEventListener("pointerdown", onPointerDown, true);
    document.removeEventListener("keydown", onKeyDown, true);
    if (cancelPendingGridFocus === finish) cancelPendingGridFocus = null;
  }
  cancelPendingGridFocus = finish;
  document.addEventListener("pointerdown", onPointerDown, true);
  document.addEventListener("keydown", onKeyDown, true);
  // The palette / search input closes in the same tick; start on the next frame.
  nextFrame(tick);
}
