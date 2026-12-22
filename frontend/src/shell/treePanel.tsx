/** The stage's left panel: docked and foldable to a strip, or a drawer on narrow windows. */

import { type RefObject, useCallback, useEffect, useRef, useState } from "react";
import { Panel, type PanelImperativeHandle } from "react-resizable-panels";
import { useEscape } from "../a11y";
import { COLLECTION_LABEL } from "../app/collections";
import {
  closeTreeDrawer,
  focusMain,
  TREE_COLLAPSE_ID,
  TREE_DRAWER_ID,
  TREE_EXPAND_ID,
} from "../commands/paneFocus";
import { useCommandState } from "../commands/registry";
import { KEY_MAP } from "../contracts/command";
import { STAGE_DEFS, STAGE_HEADING_ID } from "../features/stages/stages";
import { useTreePrefs } from "../features/tree/treePrefs";
import { Icon } from "../icons";
import { stageOf } from "../router";
import { keyLabel } from "../shortcuts";
import { treePanelHidden } from "../state/slices/prefs";
import { useAppStore } from "../state/store";
import { Slot } from "./slots";

/** Panel ids are DOM ids too: keep them distinct from the landmark ids (#main, #viewer). */
export const PANEL = { tree: "pane-tree", grid: "pane-grid", viewer: "pane-viewer" } as const;
/**
 * Default pane widths (visual-polish B2 #2): the tree and the viewer have fixed pixel widths, the
 * grid takes the rest. On 탐색·검토 the viewer is a 36px rail until a row is selected, so at
 * 1440px the grid gets ≈ 1076px (≈ 672px beside the open viewer; the grid then hides its
 * lowest-priority default columns). Every pane stays resizable; a dragged layout is saved
 * (percentages) and restored when the viewer expands.
 */
export const TREE_DEFAULT = "260px";

/** Width of the folded stage panel strip (F24). */
export const TREE_RAIL = "36px";

/** 접기 at the panel's heading (wide layout, F24): folds the panel to its strip, Alt+0. */
function TreeFoldButton() {
  const panel = useAppStore((s) => STAGE_DEFS[stageOf(s.route)].panelLabel);
  const { run } = useCommandState("tree.panel");
  return (
    <button
      type="button"
      id={TREE_COLLAPSE_ID}
      className="button ghost icon-only tree-fold-button"
      aria-label={`${panel} 접기`}
      aria-expanded={true}
      aria-keyshortcuts={KEY_MAP.treePanel}
      title={`${panel} 접기 (${keyLabel(KEY_MAP.treePanel)})`}
      data-testid="tree-collapse"
      onClick={() => void run()}
    >
      <Icon name="panel-left-close" />
    </button>
  );
}

function TreePane({ foldable = false, hidden = false }: { foldable?: boolean; hidden?: boolean }) {
  // The left panel follows the stage (console-ia §3): domain tree, runs, review lists, exports.
  const label = useAppStore((s) => STAGE_DEFS[stageOf(s.route)].panelLabel);
  const stage = useAppStore((s) => (s.route.runId ? STAGE_DEFS[stageOf(s.route)].label : ""));
  return (
    <nav className="pane-frame" aria-label={label} data-testid="tree-region" hidden={hidden}>
      <div className="stage-heading-row">
        {/* Stage switches (rail / Alt+1..5) land focus here (console-ia §3, Q-IA-1). */}
        <h1 id={STAGE_HEADING_ID} tabIndex={-1} className="stage-heading">
          {stage || "케이스"}
        </h1>
        {foldable ? <TreeFoldButton /> : null}
      </div>
      {/* The panel body scrolls (the frame clipped a long tree at 768px: 결과 없는 계열 vanished). */}
      <div className="pane-scroll">
        <Slot name="tree" fallback={<p className="pane-empty">탐색 트리를 불러오는 중…</p>} />
      </div>
    </nav>
  );
}

/**
 * The folded stage panel (F24, review X2): a 36px strip naming where the analyst is (the tree's
 * selected node, else the view) — the whole strip is the 펼치기 button (Alt+0).
 */
function TreeStrip() {
  const panel = useAppStore((s) => STAGE_DEFS[stageOf(s.route)].panelLabel);
  const treeLocation = useTreePrefs((s) => s.location);
  const collection = useAppStore((s) => s.route.collection);
  const location = treeLocation || (collection ? COLLECTION_LABEL[collection] : "");
  const { run } = useCommandState("tree.panel");
  return (
    <div className="tree-strip" data-testid="tree-strip">
      <button
        type="button"
        id={TREE_EXPAND_ID}
        className="tree-strip-button"
        aria-label={`${panel} 펼치기`}
        aria-description={location ? `현재 위치: ${location}` : undefined}
        aria-expanded={false}
        aria-keyshortcuts={KEY_MAP.treePanel}
        title={`${panel} 펼치기 (${keyLabel(KEY_MAP.treePanel)})${location ? ` — ${location}` : ""}`}
        onClick={() => void run()}
      >
        <Icon name="panel-left-open" />
        {location ? (
          <span className="tree-strip-text" aria-hidden="true">
            {location}
          </span>
        ) : null}
      </button>
    </div>
  );
}

interface TreeFold {
  ref: RefObject<PanelImperativeHandle | null>;
  /** The current collection kind is folded to the strip. */
  hidden: boolean;
  initiallyHidden: boolean;
  /** Re-apply the fold (after a saved layout is restored). */
  sync: () => void;
  /** A user drag across the collapse threshold pins the fold like the buttons. */
  onUserLayout: () => void;
}

/**
 * Wide layout tree fold (F24): the tree Panel collapses to the strip while the current collection
 * kind is folded (timeline · search start folded, pinned per kind).
 */
export function useTreeFold(size: string): TreeFold {
  const ref = useRef<PanelImperativeHandle>(null);
  const hidden = useAppStore(treePanelHidden);
  const hiddenRef = useRef(hidden);
  hiddenRef.current = hidden;
  const [initiallyHidden] = useState(hidden);
  const sync = useCallback(() => {
    const panel = ref.current;
    if (!panel) return;
    if (hiddenRef.current) {
      if (!panel.isCollapsed()) panel.collapse();
    } else if (panel.isCollapsed()) panel.resize(size);
  }, [size]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: re-sync whenever the fold changes
  useEffect(() => sync(), [hidden, sync]);
  const onUserLayout = useCallback(() => {
    const shut = ref.current?.isCollapsed() ?? false;
    if (shut !== hiddenRef.current) useAppStore.getState().setTreePanelHidden(shut);
  }, []);
  return { ref, hidden, initiallyHidden, sync, onUserLayout };
}

export function TreeColumn({ fold, size }: { fold: TreeFold; size: string }) {
  return (
    <Panel
      id={PANEL.tree}
      panelRef={fold.ref}
      defaultSize={fold.initiallyHidden ? TREE_RAIL : size}
      minSize="240px"
      maxSize="320px"
      collapsible
      collapsedSize={TREE_RAIL}
    >
      {fold.hidden ? <TreeStrip /> : null}
      {/* Kept mounted while folded: the tree keeps its open nodes, its search and its location. */}
      <TreePane foldable hidden={fold.hidden} />
    </Panel>
  );
}

/**
 * Narrow layout (< 900px): the stage's left panel as a drawer over the page, opened by the stage
 * rail's toggle (Alt+0, tree.panel). Esc, the scrim and the toggle close it and return focus to
 * the toggle; a destination picked in it closes it too and focus follows to the page. It stays
 * mounted while closed, so the tree keeps its expanded nodes and its search.
 */
export function TreeDrawer() {
  const open = useAppStore((s) => s.treeDrawerOpen);
  const ref = useRef<HTMLDivElement>(null);
  useEscape(closeTreeDrawer, open);
  useEffect(() => {
    if (!open) return;
    return useAppStore.subscribe((state, prev) => {
      // A stage switch only changes which panel the drawer shows.
      if (state.route === prev.route || stageOf(state.route) !== stageOf(prev.route)) return;
      if (!ref.current?.contains(document.activeElement)) return;
      state.setOverlay("treeDrawer", false);
      focusMain();
    });
  }, [open]);
  return (
    <>
      {open ? (
        <button
          type="button"
          className="drawer-scrim"
          aria-label="패널 닫기"
          tabIndex={-1}
          onClick={closeTreeDrawer}
        />
      ) : null}
      <div ref={ref} id={TREE_DRAWER_ID} className="tree-drawer" data-testid="tree-drawer" hidden={!open}>
        <TreePane />
      </div>
    </>
  );
}
