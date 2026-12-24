/**
 * Slot registrations — the single integration point between the shell and the
 * feature streams: tree + case dialogs (S4), grid (S3, via gridBridge) and
 * viewer (S2, via viewerBridge).
 */

import { useEffect } from "react";
import { CommandButton } from "../commands/CommandButton";
import { lazyFeature } from "../components/lazyFeature";
import { AnalysisProgressChip } from "../features/analysis/AnalysisProgressChip";
import { useCaseDialogs } from "../features/case/dialogs";
import { IntegritySeal } from "../features/case/IntegritySeal";
import { fsExplorerOpen } from "../features/explorers/fsRoute";
import { stageOf } from "../router";
import { registerSlot, type SlotProps } from "../shell/slots";
import { useRoute } from "../state/hooks";
import { connectGridToShell } from "./gridBridge";
import { ViewSwitch } from "./ViewSwitch";
import { connectViewerToShell } from "./viewerBridge";

const AnalysisPane = lazyFeature(() =>
  import("../features/analysis/AnalysisPane").then((m) => m.AnalysisPane),
);
const DerivedPane = lazyFeature(() => import("../features/derived/DerivedPane").then((m) => m.DerivedPane));
const UserActivityPane = lazyFeature(() =>
  import("../features/user-activity/UserActivityPane").then((m) => m.UserActivityPane),
);
const InstalledProgramsPane = lazyFeature(() =>
  import("../features/installed-programs/InstalledProgramsPane").then((m) => m.InstalledProgramsPane),
);
const RegistryExplorer = lazyFeature(() =>
  import("../features/explorers/RegistryExplorer").then((m) => m.RegistryExplorer),
);
const DataGrid = lazyFeature(() => import("../features/grid/DataGrid").then((m) => m.DataGrid));
const EvidenceTree = lazyFeature(() => import("../features/tree/EvidenceTree").then((m) => m.EvidenceTree));
const Viewer = lazyFeature(() => import("../features/viewer/Viewer").then((m) => m.Viewer));
const SearchWorkspace = lazyFeature(() =>
  import("../features/search/SearchWorkspace").then((m) => m.SearchWorkspace),
);
const FsExplorerLayout = lazyFeature(() =>
  import("../features/explorers/FsExplorer").then((m) => m.FsExplorerLayout),
);
const ProcessPage = lazyFeature(() => import("../features/stages/ProcessStage").then((m) => m.ProcessPage));
const ProcessPanel = lazyFeature(() => import("../features/stages/ProcessStage").then((m) => m.ProcessPanel));
const ReportPage = lazyFeature(() =>
  import("../features/stages/ReviewReportStage").then((m) => m.ReportPage),
);
const ReportPanel = lazyFeature(() =>
  import("../features/stages/ReviewReportStage").then((m) => m.ReportPanel),
);
const ReviewPanel = lazyFeature(() =>
  import("../features/stages/ReviewReportStage").then((m) => m.ReviewPanel),
);
const IntakePane = lazyFeature(() => import("./IntakePane").then((m) => m.IntakePane));

/** S4 tree for the routed case; an explicit empty state otherwise. */
function TreeSlot() {
  const { route } = useRoute();
  if (route.runId) {
    switch (stageOf(route)) {
      case "process":
        return <ProcessPanel />;
      case "review":
        return <ReviewPanel />;
      case "report":
        return <ReportPanel />;
      default:
        // 접수 and 탐색: the domain tree (증거 소스 first).
        return <EvidenceTree runId={route.runId} />;
    }
  }
  return (
    <div className="pane-empty-block">
      <p className="pane-empty">열린 케이스가 없습니다.</p>
      <CommandButton command="case.create" label="케이스 만들기…" />
      <CommandButton command="case.switch" label="케이스 열기…" />
      <CommandButton command="case.run-dialog" />
    </div>
  );
}

/** 접수 shows the case summary; every other collection is the one DataGrid. */
function GridSlot() {
  const { route } = useRoute();
  // 분석 작업 nodes: header + history + the one DataGrid over the selected job's rows.
  if (route.runId && route.collection === "analysis") return <AnalysisPane />;
  // 통합 보기 (axiom-adoption §3.2): derived tables + original rows, not the DataGrid.
  if (route.runId && route.collection === "derived") return <DerivedPane />;
  // WHY: 사용자 행위 rows span several artifact kinds (core/user_activity.py), its own pane.
  if (route.runId && route.collection === "user-activity") return <UserActivityPane />;
  // WHY: 설치 프로그램 rows join registry/execution evidence (core/installed_programs.py), its own pane.
  if (route.runId && route.collection === "installed-programs") return <InstalledProgramsPane />;
  // 레지스트리 탐색기 (r4 §2.2): hive → key tree + value table, its own pane.
  if (route.runId && route.collection === "registry") return <RegistryExplorer />;
  if (route.runId && route.collection === "process") return <ProcessPage />;
  if (route.runId && route.collection === "outputs") return <ReportPage key={route.runId} />;
  if (route.runId && route.collection === "intake") return <IntakePane />;
  const grid = (
    <ViewSwitch>
      <DataGrid />
    </ViewSwitch>
  );
  // 검색 결과: the run's searches as chips, the status line and the compare table above the grid.
  if (route.runId && route.collection === "search") {
    return <SearchWorkspace runId={route.runId}>{grid}</SearchWorkspace>;
  }
  // 파일 시스템 탐색기 (r4 §2.2): folder tree beside the grid of the selected folder.
  return route.runId && fsExplorerOpen(route) ? <FsExplorerLayout>{grid}</FsExplorerLayout> : grid;
}

/** "실행/불러오기" opens S4's run dialog (hosted by CaseFeature). */
function RunDialogBridge({ open, onClose }: SlotProps["run-dialog"]) {
  useEffect(() => {
    if (!open) return;
    useCaseDialogs.getState().openDialog("run");
    onClose();
  }, [open, onClose]);
  return null;
}

let registered = false;

export function registerAppSlots(): void {
  if (registered) return;
  registered = true;
  registerSlot("tree", TreeSlot);
  registerSlot("grid", GridSlot);
  connectGridToShell();
  registerSlot("viewer", Viewer);
  connectViewerToShell();
  registerSlot("run-dialog", RunDialogBridge);
  registerSlot("status-extra", AnalysisProgressChip);
  registerSlot("integrity-seal", IntegritySeal);
}
