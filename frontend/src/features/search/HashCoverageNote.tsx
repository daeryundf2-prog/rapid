import { useQuery } from "@tanstack/react-query";
import { getFileHashCoverage } from "../../api/hashLists";
import { formatCount } from "../grid/gridUtils";

/** WHY: a file whose hash was not stored during processing is missing from a hash search although it is in the evidence. */
export function HashCoverageNote({ runId, className }: { runId: string | null; className: string }) {
  const coverage = useQuery({
    queryKey: ["file-hash-coverage", runId],
    queryFn: ({ signal }) => getFileHashCoverage(runId ?? "", signal),
    enabled: runId !== null,
    staleTime: 300_000,
    retry: false,
  }).data;
  return (
    <p className={className} role="note" data-testid="hash-coverage">
      해시가 저장되지 않은 파일은 목록과 대조할 수 없습니다.
      {coverage
        ? ` 파일 목록 ${formatCount(coverage.files)}개 중 ${formatCount(coverage.withoutHash)}개에 해시가 없습니다.`
        : ""}
    </p>
  );
}
