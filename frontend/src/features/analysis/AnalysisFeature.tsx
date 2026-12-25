import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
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
  // WHY: evidence scope: A dialog never outlives its case: its preset names that case's rows.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runId is the trigger
  useEffect(() => () => useAnalysisStore.getState().closeDialog(), [runId]);
  if (!dialog || !runId) return null;
  return (
    <AnalysisDialog
      key={`${runId}:${dialog.kind}:${JSON.stringify(dialog.preset ?? {})}`}
      kind={dialog.kind}
      runId={runId}
      preset={dialog.preset}
      // WHY: evidence scope: A late answer closes the dialog it belongs to, not one opened since.
      onClose={() => {
        const store = useAnalysisStore.getState();
        if (store.dialog === dialog) store.closeDialog();
      }}
    />
  );
}
