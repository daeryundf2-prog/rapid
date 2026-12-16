import { useQuery } from "@tanstack/react-query";
import { getRunSummary } from "../../api/runs";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import "./ProcessingSummary.css";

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

export const SUMMARY_LABELS = {
  collected: { text: "이미지 안 파일", term: "수집(Collection) 파일" },
  processed: { text: "열어 본 파일", term: "처리 범위(Processing scope) 파일" },
  reviewable: { text: "검토할 파일", term: "검토 대상(Review set) 파일" },
  records: { text: "읽어 낸 기록", term: "추출 레코드(Processing output)" },
  timeline: { text: "시간순 기록", term: "타임라인 이벤트" },
  exceptions: { text: "처리 중 문제", term: "처리 예외(Processing exception)" },
} as const;

const count = (value: unknown, unit: string) =>
  typeof value === "number" ? `${value.toLocaleString("ko-KR")}${unit}` : "—";

function scanScope(root?: string, scopeRoot?: string): string {
  if (!root || !scopeRoot) return "";
  if (scopeRoot === root) return "전체 폴더";
  if (!scopeRoot.startsWith(root)) return "";
  const inside = scopeRoot.slice(root.length).replace(/^[\\/]+/, "");
  return inside ? `${inside} 폴더` : "전체 폴더";
}

function Label({ name }: { name: keyof typeof SUMMARY_LABELS }) {
  const label = SUMMARY_LABELS[name];
  return (
    <span className="ps-label" title={`e-Discovery 용어: ${label.term}`}>
      {label.text}
    </span>
  );
}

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
  const image = data?.source?.recovered_root_manifest?.native_extraction_stats;
  const scope = scanScope(data?.root, data?.scan_scope_root);
  const finished = data?.generated_at
    ? formatTimestamp(data.generated_at, timezone, { precision: "minute" })
    : "";
  const exceptions = counts?.validation_issues;
  return (
    <section className="ps" aria-label="처리 현황" data-testid="processing-summary">
      <div className="ps-head">
        <strong>처리 현황</strong>
        <span>
          {name}
          {finished ? ` · 처리 완료 ${finished}` : ""}
        </span>
      </div>
      <ol className="ps-flow" aria-label="파일을 어디까지 처리했는지">
        {typeof image?.files === "number" ? (
          <li className="ps-step" data-testid="summary-collected">
            <Label name="collected" />
            <b>{count(image.files, "개")}</b>
            {typeof image.deleted_files === "number" && image.deleted_files > 0 ? (
              <small>지운 파일 {image.deleted_files.toLocaleString("ko-KR")}개 포함</small>
            ) : null}
          </li>
        ) : null}
        <li className="ps-step" data-testid="summary-processed">
          <Label name="processed" />
          <b>{count(body?.scanned_file_count, "개")}</b>
          {scope ? <small>{scope === "전체 폴더" ? "이미지 전체" : `${scope}만`}</small> : null}
        </li>
        <li className="ps-step">
          <button
            type="button"
            className="ps-link"
            data-testid="summary-reviewable"
            onClick={() => navigate({ runId, collection: "files" })}
          >
            <Label name="reviewable" />
            <b>{count(body?.file_candidate_count, "개")}</b>
            {byType.length ? <small>{byType.join(" · ")}</small> : null}
          </button>
        </li>
      </ol>
      <div className="ps-results">
        <button
          type="button"
          className="ps-link"
          data-testid="summary-records"
          onClick={() => navigate({ runId, collection: "artifacts", report: true })}
        >
          <Label name="records" />
          <b>{count(counts?.artifacts, "건")}</b>
          <small>실행·접속·브라우저·이벤트 로그 등</small>
        </button>
        <button
          type="button"
          className="ps-link"
          data-testid="summary-timeline"
          onClick={() => navigate({ runId, collection: "timeline", report: true })}
        >
          <Label name="timeline" />
          <b>{count(counts?.timeline_events, "건")}</b>
          <small>시각이 있어 시간순으로 볼 수 있는 기록</small>
        </button>
      </div>
      {typeof exceptions === "number" && exceptions > 0 ? (
        <button
          type="button"
          className="ps-problem"
          data-testid="summary-exceptions"
          onClick={() => navigate({ runId, collection: "intake" })}
        >
          <Label name="exceptions" />
          <b>{count(exceptions, "건")}</b>
          <small>읽지 못한 파일·지원하지 않는 형식 등 · 확인하기</small>
        </button>
      ) : null}
      {summary.isError ? (
        <p className="ps-note">처리 현황을 불러오지 못했습니다. 케이스를 열어 다시 확인하세요.</p>
      ) : null}
    </section>
  );
}
