import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { lazyFeature } from "../../components/lazyFeature";
import { registerAnalysisCommands } from "./commands";
import { useAnalyses, useAnalysisStore } from "./store";

const AnalysisDialog = lazyFeature(() => import("./AnalysisDialog").then((m) => m.AnalysisDialog));

/**
 * Mount ONCE in the app (next to CaseFeature): registers the analysis.* commands, keeps
 * the run's job list loaded for their disabled reasons, and hosts the run dialog.
 */
export function AnalysisFeature({ runId }: { runId: string | null }) {
  const queryClient = useQueryClient();
  useEffect(() => registerAnalysisCommands(queryClient), [queryClient]);
  useAnalyses(runId);
  const dialog = useAnalysisStore((s) => s.dialog);
  const closeDialog = useAnalysisStore((s) => s.closeDialog);
  // WHY: a dialog's preset (artifact locators, snapshot root) names one run's rows, so it never outlives its case.
  const dialogRun = useRef(runId);
  useEffect(() => {
    if (runId === null || dialogRun.current !== runId) useAnalysisStore.getState().closeDialog();
    dialogRun.current = runId;
  }, [runId]);
  if (!dialog || !runId) return null;
  return (
    <AnalysisDialog
      key={`${dialog.kind}:${JSON.stringify(dialog.preset ?? {})}`}
      kind={dialog.kind}
      runId={runId}
      preset={dialog.preset}
      onClose={closeDialog}
    />
  );
}
