/**
 * Slot registrations — the single integration point between the shell and the
 * feature streams: tree + case dialogs (S4), grid (S3, via gridBridge) and
 * viewer (S2, via viewerBridge).
 */

import { useQuery } from "@tanstack/react-query";
import { type ReactNode, useEffect } from "react";
import { getRunTree } from "../api/runs";
import { useRunOutputsReady, useRunsPoll } from "../api/runsProgress";
import { CommandButton } from "../commands/CommandButton";
import { lazyFeature } from "../components/lazyFeature";
import { WaitPanel } from "../components/WaitPanel";
import { AnalysisProgressChip } from "../features/analysis/AnalysisProgressChip";
import { useCaseDialogs } from "../features/case/dialogs";
import { IntegritySeal } from "../features/case/IntegritySeal";
import { fsExplorerOpen } from "../features/explorers/fsRoute";
import { stageOf } from "../router";
import { registerSlot, type SlotProps } from "../shell/slots";
import { useRoute } from "../state/hooks";
import { isRunActive } from "../state/slices/runs";
import { connectGridToShell } from "./gridBridge";
import { ViewSwitch } from "./ViewSwitch";
import { connectViewerToShell } from "./viewerBridge";

const AnalysisPane = lazyFeature(() =>
  import("../features/analysis/AnalysisPane").then((m) => m.AnalysisPane),
);
const DerivedPane = lazyFeature(() => import("../features/derived/DerivedPane").then((m) => m.DerivedPane));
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

function FilesSlot({
  runId,
  explorer,
  children,
}: {
  readonly runId: string;
  readonly explorer: boolean;
  readonly children: ReactNode;
}) {
  const run = useRunsPoll().data?.find((entry) => entry.run_id === runId);
  const outputsReady = useRunOutputsReady(runId);
  const active = isRunActive(run);
  const incomplete =
    !outputsReady && (active || run?.status === "interrupted" || run?.status === "cancelled");
  const tree = useQuery({
    queryKey: ["run-tree", runId],
    queryFn: () => getRunTree(runId),
    enabled: incomplete && !explorer,
    retry: false,
    refetchInterval: active && !explorer ? 3000 : false,
  });
  if (incomplete) {
    // A failed readiness probe falls through to the grid, whose error card already offers a retry.
    if (!explorer && tree.isPending) return <WaitPanel label="파일 목록의 준비 상태를 확인하는 중…" />;
    if (explorer || tree.data?.live?.files_available === false) {
      const message = !active
        ? "런이 멈춰 이 목록을 열 수 없습니다. 처리 단계에서 이어서 실행할 수 있습니다."
        : explorer
          ? "파일 시스템은 런이 끝나면 열립니다."
          : "파일 목록은 파일 인벤토리 단계가 끝나면 열립니다.";
      return (
        <p className="pane-empty live-files-wait" role="status">
          {message}
        </p>
      );
    }
  }
  return explorer ? <FsExplorerLayout>{children}</FsExplorerLayout> : children;
}

/** 접수 shows the case summary; every other collection is the one DataGrid. */
function GridSlot() {
  const { route } = useRoute();
  // 분석 작업 nodes: header + history + the one DataGrid over the selected job's rows.
  if (route.runId && route.collection === "analysis") return <AnalysisPane />;
  // 통합 보기 (axiom-adoption §3.2): derived tables + original rows, not the DataGrid.
  if (route.runId && route.collection === "derived") return <DerivedPane />;
  // 레지스트리 탐색기 (r4 §2.2): hive → key tree + value table, its own pane.
  if (route.runId && route.collection === "registry") return <RegistryExplorer />;
  if (route.runId && route.collection === "process") return <ProcessPage />;
  if (route.runId && route.collection === "outputs") return <ReportPage />;
  if (route.runId && route.collection === "intake") return <IntakePane />;
  const grid = (
    <ViewSwitch>
      <DataGrid />
    </ViewSwitch>
  );
  if (route.runId && route.collection === "files") {
    return (
      <FilesSlot runId={route.runId} explorer={fsExplorerOpen(route)}>
        {grid}
      </FilesSlot>
    );
  }
  // 검색 결과: the run's searches as chips, the status line and the compare table above the grid.
  if (route.runId && route.collection === "search") {
    return <SearchWorkspace runId={route.runId}>{grid}</SearchWorkspace>;
  }
  return grid;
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
