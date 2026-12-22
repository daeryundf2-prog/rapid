import { useQuery } from "@tanstack/react-query";
import { fetchAnalysisRowsPage } from "../../api/analyses";
import { analysesFor, useAnalyses } from "./store";

/**
 * Snapshot roots found by the newest completed volume-shadow discovery of the run. Reactive
 * on the run's job list (it may still be loading when the dialog opens); `loading` covers
 * both the job list and the discover rows.
 */
export function useSnapshotChoices(runId: string, enabled: boolean) {
  const jobs = useAnalyses(enabled ? runId : null);
  const discover = (jobs.analyses.length ? jobs.analyses : analysesFor(runId)).find(
    (job) => job.kind === "vsc-discover" && job.status === "completed",
  );
  const query = useQuery({
    queryKey: ["analysis-snapshots", runId, discover?.analysis_id ?? ""],
    queryFn: async ({ signal }) => {
      // WHY: discovery writes its artifact rows best score first; asking for a server sort would answer
      // without rows while the sort index is still building.
      const page = await fetchAnalysisRowsPage(
        runId,
        discover?.analysis_id as string,
        { offset: 0, limit: 200 },
        signal,
      );
      const roots: Array<{ root: string; score: string }> = [];
      for (const row of page.rows) {
        const details = (row.details ?? {}) as Record<string, unknown>;
        const root = typeof details.snapshot_root === "string" ? details.snapshot_root : "";
        if (root && !roots.some((r) => r.root === root)) {
          roots.push({ root, score: details.score === undefined ? "" : String(details.score) });
        }
      }
      return roots;
    },
    enabled: enabled && Boolean(discover),
    retry: false,
  });
  const listLoading = enabled && jobs.loading && !discover;
  // A disabled query (kinds without a snapshot field) stays `isPending` forever: only an
  // enabled one is loading.
  return {
    discover,
    choices: query.data ?? [],
    loading: listLoading || (enabled && Boolean(discover) && query.isPending),
  };
}
