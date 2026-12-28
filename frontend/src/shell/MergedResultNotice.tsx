import { useQuery } from "@tanstack/react-query";
import { getRunProblems } from "../api/cases";
import { useRuns } from "../state/hooks";
import { isRunActive } from "../state/slices/runs";
import { useAppStore } from "../state/store";

/**
 * WHY: evidence rows can be missing from results that an earlier version merged on resume. An examiner who only
 * opens such a case has to learn it on every page, not in the problem list of one.
 */
export function MergedResultNotice() {
  const runId = useAppStore((s) => s.route.runId);
  const { currentRun } = useRuns();
  const problems = useQuery({
    queryKey: ["run-problems", runId, "merged-result"],
    queryFn: () => getRunProblems(runId as string, { reasonId: "merged-result", limit: 1 }),
    enabled: Boolean(runId && currentRun) && !isRunActive(currentRun),
    retry: false,
  });
  const text = problems.data?.groups[0]?.items[0]?.message;
  return text ? (
    <p className="merged-result-notice" data-testid="merged-result-notice">
      {text}
    </p>
  ) : null;
}
