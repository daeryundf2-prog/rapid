import { useQuery } from "@tanstack/react-query";
import { getReviewCounts } from "../../api/caseDb";

/** The run's review counts (판정별 건수), shared by the 검토 panel and the 보고 page. */
export function useReviewCounts(runId: string | null) {
  return useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId as string),
    enabled: Boolean(runId),
    retry: false,
  });
}
