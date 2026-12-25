import { type QueryClient, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { resetArtifactCountsCache } from "../../api/collections";
import { useVerdictUndo } from "../../commands/verdict";
import { resetEvidenceView } from "../../state/evidenceView";
import { artifactRunRevision } from "../../state/slices/runs";
import { useAppStore } from "../../state/store";
import { resetCaseDbHandles } from "../grid/reviewActions";
import { forgetSessionNotes } from "../grid/sessionNotes";
import { resetMarkVersions } from "../review/markVersions";
import { useReviewConflict } from "../review/reviewConflict";
import { reloadReplacedTags } from "../review/tagStore";
import { useReviewToolsUi } from "../review/uiStore";
import { resetSearchCursors } from "../search/rows";
import { resetArtifactRecords } from "../viewer/artifactRecordCache";
import { resetPivotCounts } from "../viewer/pivotCounts";
import { forgetViewedRecords } from "../viewer/session";
import { resetSidNames } from "../viewer/sidNames";

/** An import replaced the result of `runId`: nothing of the earlier one is shown or written to any more. */
export function forgetRun(queryClient: QueryClient, runId: string): void {
  // WHY: the summary can be identical even when a referenced JSONL artifact was replaced.
  resetArtifactCountsCache(runId);
  resetArtifactRecords(runId);
  resetPivotCounts(runId);
  resetSidNames(runId);
  resetEvidenceView(runId);
  forgetViewedRecords(runId);
  resetCaseDbHandles(runId);
  resetMarkVersions(runId);
  forgetSessionNotes(runId);
  useReviewConflict.getState().dropRun(runId);
  useReviewToolsUi.getState().dropRun(runId);
  useVerdictUndo.getState().dropRun(runId);
  reloadReplacedTags(runId);
  resetSearchCursors();
  void queryClient.resetQueries({ predicate: (query) => query.queryKey.includes(runId) });
}

/** Mounted once by the app: a run imported again elsewhere (another tab, another examiner) is forgotten too. */
export function useReplacedRuns(): void {
  const queryClient = useQueryClient();
  useEffect(
    () =>
      useAppStore.subscribe((state, before) => {
        if (state.runs === before.runs) return;
        for (const { run_id: runId } of state.runs) {
          const known = artifactRunRevision(before, runId);
          const now = artifactRunRevision(state, runId);
          if (known !== null && now !== null && known !== now) forgetRun(queryClient, runId);
        }
      }),
    [queryClient],
  );
}
