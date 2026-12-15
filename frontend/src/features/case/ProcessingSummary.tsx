import { useQuery } from "@tanstack/react-query";
import { getRunSummary } from "../../api/runs";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import "../dashboard/FirstLook.css";

export const FILE_CATEGORY_LABEL: ReadonlyArray<readonly [string, string]> = [
  ["documents", "문서"],
  ["images", "이미지"],
  ["videos", "동영상"],
  ["emails", "이메일"],
  ["archives", "압축파일"],
  ["databases", "데이터베이스"],
  ["disk-images", "디스크 이미지"],
  ["mobile-images", "모바일 이미지"],
  ["memory-dumps", "메모리 덤프"],
  ["vehicle-images", "차량 이미지"],
];

const count = (value: unknown, unit: string) =>
  typeof value === "number" ? `${value.toLocaleString("ko-KR")}${unit}` : "—";

// WHY: a first-time examiner cannot read rule hits as anything but a verdict, so the landing shows only processing counts; rule, search-term and indicator hits stay on the case's 접수 screen.
export function ProcessingSummary({ runId, name }: { runId: string; name: string }) {
  const { navigate } = useRoute();
  const { timezone } = useTimezone();
  const summary = useQuery({
    queryKey: ["run-summary", runId],
    queryFn: () => getRunSummary(runId),
    retry: false,
    staleTime: 30_000,
  });
  const data = summary.isError ? undefined : summary.data;
  const body = data?.summary;
  const counts = body?.counts;
  const categories = (body?.file_category_counts ?? {}) as Record<string, unknown>;
  const byType = FILE_CATEGORY_LABEL.flatMap(([key, label]) => {
    const value = categories[key];
    return typeof value === "number" && value > 0 ? [`${label} ${value.toLocaleString("ko-KR")}`] : [];
  });
  const finished = data?.generated_at
    ? formatTimestamp(data.generated_at, timezone, { precision: "minute" })
    : "";
  return (
    <section className="first-look" aria-label="처리 현황" data-testid="processing-summary">
      <div className="first-look-head">
        <strong>처리 현황</strong>
        <span>
          {name}
          {finished ? ` · 처리 완료 ${finished}` : ""}
        </span>
      </div>
      <div className="first-look-links">
        <div className="first-look-stat" data-testid="summary-processed">
          처리 파일 <b>{count(body?.scanned_file_count, "개")}</b>
          {byType.length ? <small>{byType.join(" · ")}</small> : null}
        </div>
        <button
          type="button"
          data-testid="summary-records"
          onClick={() => navigate({ runId, collection: "artifacts", report: true })}
        >
          추출 레코드 <b>{count(counts?.artifacts, "건")}</b>
          <small>전체 보기</small>
        </button>
        <button
          type="button"
          data-testid="summary-timeline"
          onClick={() => navigate({ runId, collection: "timeline", report: true })}
        >
          타임라인 이벤트 <b>{count(counts?.timeline_events, "건")}</b>
          <small>시간순 보기</small>
        </button>
        <button
          type="button"
          data-testid="summary-exceptions"
          onClick={() => navigate({ runId, collection: "intake" })}
        >
          처리 예외 <b>{count(counts?.validation_issues, "건")}</b>
          <small>처리 중 확인이 필요한 항목</small>
        </button>
      </div>
      <span className="first-look-note">
        {summary.isError
          ? "처리 현황을 불러오지 못했습니다. 케이스를 열어 다시 확인하세요."
          : "검색어 적중·자동 탐지 결과는 케이스를 열면 접수 화면에서 볼 수 있습니다."}
      </span>
    </section>
  );
}
