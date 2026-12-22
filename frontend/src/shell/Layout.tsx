import { useEffect } from "react";
import { SkipLink } from "../a11y";
import { MAIN_ID } from "../commands/paneFocus";
import { lazyFeature } from "../components/lazyFeature";
import { ToastRegion } from "../components/ToastRegion";
import { ActionsHost } from "../features/actions/ActionsHost";
import { Landing } from "../features/case/Landing";
import { ReviewToolsHost } from "../features/review/ReviewToolsHost";
import { useViewPrefs } from "../features/review/viewPrefs";
import { StageRail } from "../features/stages/StageRail";
import { stageHasViewer, stageOf } from "../router";
import { useAppStore } from "../state/store";
import { CommandPalette } from "./CommandPalette";
import { HelpOverlay } from "./HelpOverlay";
import { DRAWER_QUERY, TREE_DRAWER_QUERY, useMediaQuery } from "./layoutQueries";
import { ClassicPanes, NarrowPanes, TwoPanes, WidePanes } from "./panes";
import { StatusBar } from "./StatusBar";
import { TopBar } from "./TopBar";

const SettingsOverlay = lazyFeature(() => import("./SettingsOverlay").then((m) => m.SettingsOverlay));

/** No case open (visual-polish S10): the landing card is the page's main content. */
function LandingPane() {
  return (
    <main id={MAIN_ID} tabIndex={-1} className="pane-frame landing-frame" aria-label="시작">
      <Landing />
    </main>
  );
}

/**
 * The console frame (plan §4.1, visual-polish S9/S10): top bar, stage rail, body, status bar.
 * The body is the landing card without a case, two columns on 접수·처리·보고 and three
 * (tree · grid · viewer) on 탐색·검토.
 * Landmarks: banner (top bar) · navigation (tree) · main (grid, #main) ·
 * complementary (viewer, #viewer, 탐색·검토 only) · contentinfo (status bar).
 */
export function Layout() {
  const drawer = useMediaQuery(DRAWER_QUERY);
  const setViewerIsDrawer = useAppStore((s) => s.setViewerIsDrawer);
  useEffect(() => setViewerIsDrawer(drawer), [drawer, setViewerIsDrawer]);
  const settingsOpen = useAppStore((s) => s.settingsOpen);
  const hasCase = useAppStore((s) => Boolean(s.route.runId));
  // The panel drawer exists only while a case (and so a panel) is open.
  const treeDrawer = useMediaQuery(TREE_DRAWER_QUERY) && hasCase;
  const setTreeIsDrawer = useAppStore((s) => s.setTreeIsDrawer);
  useEffect(() => setTreeIsDrawer(treeDrawer), [treeDrawer, setTreeIsDrawer]);
  const withViewer = useAppStore((s) => stageHasViewer(stageOf(s.route)));
  const columns = !hasCase ? "landing" : withViewer ? "three" : "two";
  // 클래식 분할 (AXIOM E3): grid above, viewer below — wide 탐색·검토 only.
  const classic = useViewPrefs((s) => s.classicSplit);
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
      data-split={classic && columns === "three" && !drawer ? "classic" : undefined}
    >
      <SkipLink target={MAIN_ID} />
      <TopBar />
      <div className="shell-body">
        <StageRail />
        <div className="shell-panes">
          {columns === "landing" ? (
            <LandingPane />
          ) : columns === "two" ? (
            <TwoPanes narrow={drawer} treeDrawer={treeDrawer} />
          ) : drawer ? (
            <NarrowPanes treeDrawer={treeDrawer} />
          ) : classic ? (
            <ClassicPanes />
          ) : (
            <WidePanes />
          )}
        </div>
      </div>
      <StatusBar />
      <ToastRegion />
      <CommandPalette />
      <HelpOverlay />
      {settingsOpen && <SettingsOverlay />}
      <ReviewToolsHost />
      <ActionsHost />
    </div>
  );
}
