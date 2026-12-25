import { useQuery } from "@tanstack/react-query";
import { getReviewCounts } from "../../api/caseDb";
import { useRunWithoutResults } from "../../state/hooks";

export function useReviewCounts(runId: string | null) {
  const noResults = useRunWithoutResults(runId);
  return useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId as string),
    enabled: Boolean(runId) && !noResults,
    retry: false,
  });
}
