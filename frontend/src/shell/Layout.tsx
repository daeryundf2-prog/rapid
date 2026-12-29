import { useEffect } from "react";
import { SkipLink } from "../a11y";
import { MAIN_ID } from "../commands/paneFocus";
import { ToastRegion } from "../components/ToastRegion";
import { ActionsHost } from "../features/actions/ActionsHost";
import { Landing } from "../features/case/Landing";
import { ReviewToolsHost } from "../features/review/ReviewToolsHost";
import { StageRail } from "../features/stages/StageRail";
import { stageHasPanel, stageHasViewer, stageOf } from "../router";
import { useAppStore } from "../state/store";
import { CommandPalette } from "./CommandPalette";
import { ConnectionLost } from "./ConnectionLost";
import { HelpOverlay } from "./HelpOverlay";
import { DRAWER_QUERY, TREE_DRAWER_QUERY, useMediaQuery } from "./layoutQueries";
import { GridPane, NarrowPanes, TreeAndGrid, WidePanes } from "./panes";
import { StatusBar } from "./StatusBar";
import { TopBar } from "./TopBar";
import { TREE_DEFAULT } from "./treePanel";

/** No case open (visual-polish S10): the landing card is the page's main content. */
function LandingPane() {
  return (
    <main id={MAIN_ID} tabIndex={-1} className="pane-frame landing-frame" aria-label="시작">
      <Landing />
    </main>
  );
}

export function Layout() {
  const drawer = useMediaQuery(DRAWER_QUERY);
  const setViewerIsDrawer = useAppStore((s) => s.setViewerIsDrawer);
  useEffect(() => setViewerIsDrawer(drawer), [drawer, setViewerIsDrawer]);
  const hasCase = useAppStore((s) => Boolean(s.route.runId));
  const stage = useAppStore((s) => stageOf(s.route));
  const treeDrawer = useMediaQuery(TREE_DRAWER_QUERY) && hasCase && stageHasPanel(stage);
  const setTreeIsDrawer = useAppStore((s) => s.setTreeIsDrawer);
  useEffect(() => setTreeIsDrawer(treeDrawer), [treeDrawer, setTreeIsDrawer]);
  const columns = !hasCase
    ? "landing"
    : stageHasViewer(stage)
      ? "three"
      : stageHasPanel(stage)
        ? "two"
        : "one";
  // No mode chosen: follow the OS light/dark preference live (prefs.setSystemTheme).
  const osLight = useMediaQuery("(prefers-color-scheme: light)");
  const setSystemTheme = useAppStore((s) => s.setSystemTheme);
  useEffect(() => setSystemTheme(osLight ? "light" : "dark"), [osLight, setSystemTheme]);

  return (
    <div
      className="shell"
      data-testid="workbench-shell"
      data-layout={drawer ? "drawer" : "wide"}
      data-tree={treeDrawer ? "drawer" : undefined}
      data-columns={columns}
    >
      <SkipLink target={MAIN_ID} />
      <TopBar />
      <ConnectionLost />
      <div className="shell-body">
        <StageRail />
        <div className="shell-panes">
          {columns === "landing" ? (
            <LandingPane />
          ) : columns === "one" ? (
            <GridPane />
          ) : columns === "two" ? (
            <TreeAndGrid
              id="rapidtriage-console-2col"
              treeSize={drawer ? "28%" : TREE_DEFAULT}
              drawer={treeDrawer}
            />
          ) : drawer ? (
            <NarrowPanes treeDrawer={treeDrawer} />
          ) : (
            <WidePanes />
          )}
        </div>
      </div>
      <StatusBar />
      <ToastRegion />
      <CommandPalette />
      <HelpOverlay />
      <ReviewToolsHost />
      <ActionsHost />
    </div>
  );
}
