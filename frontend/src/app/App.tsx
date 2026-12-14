import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import { LiveRegion } from "../a11y";
import { RUNS_QUERY_KEY, useRunsPoll } from "../api/runsProgress";
import { caseOpenCommands, registerBuiltinCommands } from "../commands/builtin";
import { registerCommands } from "../commands/registry";
import { AnalysisFeature } from "../features/analysis/AnalysisFeature";
import { CaseFeature } from "../features/case/CaseFeature";
import { DerivedFeature } from "../features/derived/DerivedFeature";
import { explorerCommands } from "../features/explorers/commands";
import { useFamilyCatalogLoader } from "../features/flags/catalog";
import { useReviewInvalidation } from "../features/grid/reviewMap";
import { registerStageCommands } from "../features/stages/stages";
import { installPopoutHost, popoutCommands } from "../features/viewer/popout/host";
import { Layout } from "../shell/Layout";
import { useShortcuts } from "../shortcuts";
import { useRoute } from "../state/hooks";
import { useAppStore } from "../state/store";
import { runDisplayName } from "./collections";
import { routeDocumentTitle } from "./documentTitle";
import { TokenGate } from "./TokenGate";

function RunsPoller() {
  const runsQuery = useRunsPoll();
  useFamilyCatalogLoader(!runsQuery.isError);
  const runs = runsQuery.data;
  const runKey = (runs ?? []).map((r) => `${r.run_id}:${r.request?.root ?? ""}`).join("|");
  // biome-ignore lint/correctness/useExhaustiveDependencies: keyed on run ids/names, not poll identity
  const caseCommands = useMemo(() => caseOpenCommands(runs ?? []), [runKey]);
  useEffect(() => registerCommands(caseCommands), [caseCommands]);
  return null;
}

function DocumentTitleSync() {
  const { route } = useRoute();
  const unauthorized = useAppStore((s) => s.runsUnauthorized);
  const activeRunName = useAppStore((s) => {
    const runId = s.route.runId;
    if (!runId) return null;
    const run = s.runs.find((item) => item.run_id === runId);
    return run ? runDisplayName(run) : null;
  });

  useEffect(() => {
    const run =
      route.runId && activeRunName ? { run_id: route.runId, request: { root: activeRunName } } : null;
    document.title = unauthorized ? "연결 — RapidForensic" : routeDocumentTitle(route, run);
  }, [unauthorized, route, activeRunName]);

  return null;
}

/** Shell root: commands, key map, runs poller, token gate, layout. */
export function App() {
  const queryClient = useQueryClient();
  const { route } = useRoute();
  const unauthorized = useAppStore((s) => s.runsUnauthorized);
  useShortcuts();
  useReviewInvalidation();

  useEffect(() => registerBuiltinCommands(queryClient), [queryClient]);
  useEffect(() => registerStageCommands(), []);
  // 뷰어 창 모드 (U-F2): Ctrl+Shift+V, 되돌리기, and the popout's requests.
  useEffect(() => registerCommands(popoutCommands()), []);
  useEffect(() => registerCommands(explorerCommands()), []);
  useEffect(() => installPopoutHost(queryClient), [queryClient]);

  return (
    <>
      <RunsPoller />
      <DocumentTitleSync />
      {unauthorized ? (
        <div className="shell" data-testid="workbench-shell">
          <TokenGate onSaved={() => void queryClient.invalidateQueries({ queryKey: RUNS_QUERY_KEY })} />
          <LiveRegion />
        </div>
      ) : (
        <>
          <Layout />
          <CaseFeature runId={route.runId} />
          <AnalysisFeature runId={route.runId} />
          <DerivedFeature runId={route.runId} />
          <LiveRegion />
        </>
      )}
    </>
  );
}
