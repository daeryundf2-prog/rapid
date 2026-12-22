import { useQuery } from "@tanstack/react-query";
import { getReviewCounts } from "../../api/caseDb";

export function useReviewCounts(runId: string | null) {
  return useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId as string),
    enabled: Boolean(runId),
    retry: false,
  });
}
