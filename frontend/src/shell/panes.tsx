/** Body layouts of the console frame: two columns, wide, narrow (drawers) and the classic split. */

import { useEffect, useRef, useState } from "react";
import {
  Group,
  type GroupImperativeHandle,
  Panel,
  type PanelImperativeHandle,
  Separator,
} from "react-resizable-panels";
import { useEscape } from "../a11y";
import { CommandButton } from "../commands/CommandButton";
import { focusMain, MAIN_ID, VIEWER_ID } from "../commands/paneFocus";
import { runCommand, useCommandState } from "../commands/registry";
import { readClassicLayout, writeClassicLayout } from "../features/review/viewPrefs";
import { usePopoutHost } from "../features/viewer/popout/host";
import { Icon } from "../icons";
import { usePanelLayout } from "../state/hooks";
import { viewerPaneCollapsed } from "../state/slices/overlays";
import { useAppStore } from "../state/store";
import { PHONE_QUERY, useMediaQuery } from "./layoutQueries";
import { Slot } from "./slots";
import { PANEL, TREE_DEFAULT, TreeColumn, TreeDrawer, useTreeFold } from "./treePanel";
import { PopoutRail, ViewerRail, ViewerSlot } from "./viewerRail";

export const VIEWER_DEFAULT = "440px";
/** Width of the collapsed viewer rail (no row selected, or 뷰어 접기). */
export const VIEWER_RAIL = "36px";

function GridPane() {
  return (
    <main id={MAIN_ID} tabIndex={-1} className="pane-frame" aria-label="목록" data-testid="grid-region">
      <Slot name="grid" fallback={<p className="pane-empty">목록을 불러오는 중…</p>} />
    </main>
  );
}

/** The stage's left panel and the page: side by side, or (`drawer`) the page alone under the panel drawer. */
function TreeAndGrid({ id, treeSize, drawer }: { id: string; treeSize: string; drawer: boolean }) {
  if (drawer) {
    return (
      <>
        <TreeDrawer />
        <GridPane />
      </>
    );
  }
  return <InlineTreeAndGrid id={id} treeSize={treeSize} />;
}

function InlineTreeAndGrid({ id, treeSize }: { id: string; treeSize: string }) {
  const fold = useTreeFold(treeSize);
  return (
    <Group
      id={id}
      orientation="horizontal"
      onLayoutChanged={(_layout, meta) => {
        if (meta?.isUserInteraction) fold.onUserLayout();
      }}
      style={{ height: "100%" }}
    >
      <TreeColumn fold={fold} size={treeSize} />
      <Separator id="inline-tree-resize" aria-label="트리 너비 조절" className="resize-handle" />
      <Panel id={PANEL.grid} minSize="320px">
        <GridPane />
      </Panel>
    </Group>
  );
}

/** 접수·처리·보고: left panel + page, no viewer column. */
export function TwoPanes({ narrow, treeDrawer }: { narrow: boolean; treeDrawer: boolean }) {
  return (
    <TreeAndGrid id="rapidtriage-console-2col" treeSize={narrow ? "28%" : TREE_DEFAULT} drawer={treeDrawer} />
  );
}

function validLayout(layout: Record<string, number> | null): layout is Record<string, number> {
  return Boolean(layout?.[PANEL.tree] && layout[PANEL.grid] && layout[PANEL.viewer]);
}

export function WidePanes() {
  const [saved, setSaved] = usePanelLayout();
  const groupRef = useRef<GroupImperativeHandle>(null);
  const viewerRef = useRef<PanelImperativeHandle>(null);
  const poppedOut = usePopoutHost((s) => s.status === "open");
  const paneCollapsed = useAppStore(viewerPaneCollapsed);
  const collapsed = paneCollapsed || poppedOut;
  const collapsedRef = useRef(collapsed);
  collapsedRef.current = collapsed;
  const savedRef = useRef(saved);
  savedRef.current = saved;
  const [initiallyCollapsed] = useState(collapsed);
  // An explicit expand without a row ("open") falls back to "auto" once a row is selected, so
  // leaving the row (another collection) collapses the pane again.
  const hasRow = useAppStore((s) => Boolean(s.route.row));
  const pane = useAppStore((s) => s.viewerPane);
  const setViewerPane = useAppStore((s) => s.setViewerPane);
  useEffect(() => {
    if (pane === "open" && hasRow) setViewerPane("auto");
  }, [pane, hasRow, setViewerPane]);
  const fold = useTreeFold(TREE_DEFAULT);
  // The library reads `defaultLayout` before panels register; apply a saved (dragged) layout
  // imperatively once after mount. Without one the panels' pixel defaults apply. The tree fold
  // (F24) is re-applied over a restored layout.
  // biome-ignore lint/correctness/useExhaustiveDependencies: mount-only initialisation
  useEffect(() => {
    if (validLayout(saved) && !initiallyCollapsed) {
      groupRef.current?.setLayout(saved);
      fold.sync();
    }
  }, []);
  // Collapse to the rail / expand back to the saved (dragged) width, else the 440px default.
  // biome-ignore lint/correctness/useExhaustiveDependencies: fold.sync is stable for the pane's size
  useEffect(() => {
    const panel = viewerRef.current;
    if (!panel) return;
    if (collapsed) {
      if (!panel.isCollapsed()) panel.collapse();
      return;
    }
    if (!panel.isCollapsed()) return;
    const layout = savedRef.current;
    if (validLayout(layout)) {
      groupRef.current?.setLayout(layout);
      fold.sync();
    }
    if (panel.isCollapsed()) panel.resize(VIEWER_DEFAULT);
  }, [collapsed]);
  return (
    <Group
      id="rapidtriage-console"
      orientation="horizontal"
      groupRef={groupRef}
      onLayoutChanged={(layout, meta) => {
        if (!meta?.isUserInteraction) return;
        fold.onUserLayout();
        const draggedShut = viewerRef.current?.isCollapsed() ?? false;
        // A drag across the collapse threshold is the same choice as the buttons.
        if (draggedShut !== collapsedRef.current) setViewerPane(draggedShut ? "collapsed" : "open");
        // Only an expanded viewer's width is worth restoring.
        if (!draggedShut) setSaved({ ...layout });
      }}
      style={{ height: "100%" }}
    >
      <TreeColumn fold={fold} size={TREE_DEFAULT} />
      <Separator id="wide-tree-resize" aria-label="트리 너비 조절" className="resize-handle" />
      <Panel id={PANEL.grid} minSize="320px">
        <GridPane />
      </Panel>
      <Separator aria-label="뷰어 너비 조절" className="resize-handle" />
      <Panel
        id={PANEL.viewer}
        panelRef={viewerRef}
        defaultSize={initiallyCollapsed ? VIEWER_RAIL : VIEWER_DEFAULT}
        minSize="420px"
        collapsible
        collapsedSize={VIEWER_RAIL}
      >
        <aside
          id={VIEWER_ID}
          tabIndex={-1}
          className="pane-frame"
          aria-label="뷰어 패널"
          data-testid="viewer-region"
          data-collapsed={collapsed ? "" : undefined}
        >
          {poppedOut ? <PopoutRail /> : collapsed ? <ViewerRail /> : null}
          {/* The viewer stays mounted while collapsed: its history (Alt+←/→) and commands live on.
              While it lives in its own window (U-F2) it is unmounted here: one viewer fetches
              previews and hashes, not two. */}
          {poppedOut ? null : (
            <div className="viewer-slot" hidden={collapsed}>
              <ViewerSlot drawer={false} />
            </div>
          )}
        </aside>
      </Panel>
    </Group>
  );
}

/**
 * Phones (F23): a tap on a grid row's text opens the detail (the drawer, full width) — the
 * checkbox, the row menu and in-cell links stay in the list. Enter already opens it (gridBridge).
 */
function useRowTapOpensViewer(enabled: boolean): void {
  useEffect(() => {
    if (!enabled) return;
    const onClick = (event: MouseEvent) => {
      const target = event.target as HTMLElement | null;
      if (!target?.closest(`#${MAIN_ID} [role="row"][data-index]`)) return;
      if (target.closest('input, button, a[href], label, select, textarea, [role="checkbox"]')) return;
      if (target.closest(".grid-cell-select")) return;
      void runCommand("viewer.open");
    };
    document.addEventListener("click", onClick);
    return () => document.removeEventListener("click", onClick);
  }, [enabled]);
}

/**
 * The 뷰어 열기 bar under the list (drawer layout), only while there is a row to open. Its own
 * component: subscribing the panes to the command registry re-rendered the grid on every
 * (un)registration, and the grid's own registrations looped.
 */
function DrawerHandle() {
  const disabledReason = useCommandState("viewer.open").disabledReason;
  return (
    // A bar under the list, not a floating button over the rows' text (before-03-390).
    // Always rendered: hiding it until a row is selected made the viewer look absent, and the
    // bar's own disabled reason is the only place the user learns a row opens it.
    <div className="drawer-handle">
      <CommandButton command="viewer.open" label="뷰어 열기" testId="viewer-drawer-open" />
      {disabledReason ? <span className="drawer-handle-hint">{disabledReason}</span> : null}
    </div>
  );
}

export function NarrowPanes({ treeDrawer }: { treeDrawer: boolean }) {
  const open = useAppStore((s) => s.viewerDrawerOpen);
  const setOverlay = useAppStore((s) => s.setOverlay);
  const phone = useMediaQuery(PHONE_QUERY);
  useRowTapOpensViewer(phone);
  // Back to the list: focus returns to the grid's roving row, the row the detail showed.
  const close = () => {
    setOverlay("viewerDrawer", false);
    focusMain();
  };
  useEscape(close, open);
  return (
    <div className="narrow-panes" data-phone={phone ? "" : undefined}>
      <div className="narrow-panes-main">
        <TreeAndGrid id="rapidtriage-console-narrow" treeSize="28%" drawer={treeDrawer} />
      </div>
      {open ? (
        <button type="button" className="drawer-scrim" aria-label="뷰어 닫기" tabIndex={-1} onClick={close} />
      ) : (
        <DrawerHandle />
      )}
      <aside
        id={VIEWER_ID}
        tabIndex={-1}
        className={`viewer-drawer${open ? " open" : ""}`}
        aria-label="뷰어 패널"
        data-testid="viewer-region"
        hidden={!open}
      >
        <div className="drawer-head">
          {phone ? (
            <button
              type="button"
              className="button ghost drawer-back"
              data-testid="viewer-drawer-back"
              aria-label="목록으로 돌아가기 (Esc)"
              onClick={close}
            >
              <Icon name="arrow-left" />
              <span>목록으로</span>
            </button>
          ) : (
            <button
              type="button"
              className="button ghost icon-only"
              aria-label="뷰어 닫기 (Esc)"
              onClick={close}
            >
              <Icon name="close" />
            </button>
          )}
        </div>
        <ViewerSlot drawer />
      </aside>
    </div>
  );
}

/**
 * 클래식 분할 (AXIOM E3, research §7.2): tree | grid above · viewer (details) below, both
 * resizable. Toggled by ` (view.classicSplit) and kept across reloads. The viewer is always
 * shown here (no rail); while it lives in its own window the bottom pane says so.
 */
export function ClassicPanes() {
  const poppedOut = usePopoutHost((s) => s.status === "open");
  const rowsRef = useRef<GroupImperativeHandle>(null);
  // Like WidePanes: a dragged grid/viewer split is saved and applied once after mount.
  useEffect(() => {
    const saved = readClassicLayout();
    if (saved?.[PANEL.grid] && saved[PANEL.viewer]) rowsRef.current?.setLayout(saved);
  }, []);
  const fold = useTreeFold(TREE_DEFAULT);
  return (
    <Group
      id="rapidtriage-console-classic"
      orientation="horizontal"
      onLayoutChanged={(_layout, meta) => {
        if (meta?.isUserInteraction) fold.onUserLayout();
      }}
      style={{ height: "100%" }}
    >
      <TreeColumn fold={fold} size={TREE_DEFAULT} />
      <Separator id="classic-tree-resize" aria-label="트리 너비 조절" className="resize-handle" />
      <Panel id="pane-classic" minSize="420px">
        <Group
          id="rapidtriage-console-classic-rows"
          orientation="vertical"
          groupRef={rowsRef}
          onLayoutChanged={(layout, meta) => {
            if (meta?.isUserInteraction) writeClassicLayout({ ...layout });
          }}
          style={{ height: "100%" }}
        >
          <Panel id={PANEL.grid} defaultSize="55%" minSize="160px">
            <GridPane />
          </Panel>
          <Separator aria-label="뷰어 높이 조절" className="resize-handle resize-handle-rows" />
          <Panel id={PANEL.viewer} defaultSize="45%" minSize="160px">
            <aside
              id={VIEWER_ID}
              tabIndex={-1}
              className="pane-frame"
              aria-label="뷰어 패널 (아래)"
              data-testid="viewer-region"
              data-split="classic"
            >
              {poppedOut ? (
                <PopoutRail />
              ) : (
                <div className="viewer-slot">
                  <ViewerSlot drawer={false} />
                </div>
              )}
            </aside>
          </Panel>
        </Group>
      </Panel>
    </Group>
  );
}
