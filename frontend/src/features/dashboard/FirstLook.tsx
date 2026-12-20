import { useQuery } from "@tanstack/react-query";
import { getReviewCounts } from "../../api/caseDb";
import { DOCS_MATCHED } from "../../api/collections";
import { getRunBriefing } from "../../api/dashboard";
import { getRunSummary } from "../../api/runs";
import { CommandButton } from "../../commands/CommandButton";
import { useRoute } from "../../state/hooks";
import { zoneShort } from "../../utils/time";
import { errorText } from "../viewer/useAsync";
import { ErrorState } from "../views/ViewState";
import { useActivity } from "./useActivity";
import "./FirstLook.css";

const n = (value?: number) => (value == null ? "미확인" : `${value.toLocaleString("ko-KR")}건`);

// WHY: Machine matches alone cannot establish an examiner's verdict, so these links stay read-only and never create a review DB.
export function FirstLook({ runId, compact = false }: { runId: string; compact?: boolean }) {
  const { navigate } = useRoute();
  const summary = useQuery({
    queryKey: ["run-summary", runId],
    queryFn: () => getRunSummary(runId),
    retry: false,
    staleTime: 30_000,
  });
  const review = useQuery({
    queryKey: ["review-counts", runId],
    queryFn: () => getReviewCounts(runId),
    retry: false,
    staleTime: 10_000,
  });
  const c = summary.isError ? undefined : summary.data?.summary?.counts;
  const priority = useQuery({
    queryKey: ["run-briefing", runId],
    queryFn: () => getRunBriefing(runId),
    retry: false,
    staleTime: 30_000,
  });
  const first =
    priority.data?.run_id === runId && !priority.isError
      ? priority.data.lines.find(
          (l) =>
            l.route?.flags?.length && (l.route.collection === "artifacts" || l.route.collection === "files"),
        )
      : undefined;
  const { activity, timezone, histogram } = useActivity(runId, Boolean(c?.timeline_events));
  const busy = histogram.isError ? null : activity.busiest;

  const marks = review.isError ? undefined : review.data;
  const pending = marks?.exists ? marks.by_status?.["needs-review"] : undefined;
  return (
    <section className={compact ? "first-look first-look-compact" : "first-look"} aria-label="먼저 볼 것">
      <div className="first-look-head">
        <strong>먼저 볼 것</strong>
        <span>의심 후보는 검토 순서일 뿐, 확정 소견이 아님</span>
      </div>
      {compact && first?.route && (
        <button
          type="button"
          className="button"
          data-testid="first-flag"
          onClick={() =>
            navigate({
              runId,
              collection: first.route?.collection === "files" ? "files" : "artifacts",
              kind: first.route?.kind,
              flags: first.route?.flags,
              report: true,
            })
          }
        >
          {first.severity} · 규칙 근거 확인: {first.text}
        </button>
      )}
      <div className="first-look-links">
        <button
          type="button"
          data-testid="first-review"
          onClick={() => navigate({ runId, collection: "review", status: "needs-review" })}
        >
          검토 필요 <b>{n(pending)}</b>
          {!compact && <small>검토자가 표시한 항목</small>}
        </button>
        <button
          type="button"
          data-testid="first-docs"
          onClick={() => navigate({ runId, collection: "docs", category: DOCS_MATCHED, report: true })}
        >
          키워드 적중 <b>{n(c?.docs)}</b>
          {!compact && <small>문서 후보 {n(c?.document_candidates)} 중 일치</small>}
        </button>
        <button
          type="button"
          data-testid="first-indicators"
          onClick={() => navigate({ runId, collection: "indicators", report: true })}
        >
          지표 후보 <b>{n(c?.indicators)}</b>
          {!compact && <small>주소·도메인 등 원문 대조</small>}
        </button>
        <button
          type="button"
          data-testid="first-timeline"
          onClick={() => navigate({ runId, collection: "timeline", report: true })}
        >
          시각 이벤트 <b>{n(c?.timeline_events)}</b>
          {busy ? (
            <small>
              시간대 확인분 중 최다 · {busy.label} ({zoneShort(timezone, new Date(busy.startMs))}){" "}
              {n(busy.count)}
            </small>
          ) : (
            !compact && <small>시각 기준·전후 흐름 확인</small>
          )}
        </button>
      </div>
      {review.isError ? (
        <ErrorState
          message={`검토 필요 건수를 확인하지 못했습니다. ${errorText(review.error)}`}
          onRetry={() => void review.refetch()}
        />
      ) : null}
      {!compact && (
        <div className="first-look-head">
          <button
            className="button"
            type="button"
            data-testid="first-artifacts"
            onClick={() => navigate({ runId, collection: "artifacts", report: true })}
          >
            보고서용 보기 · 아티팩트 {n(c?.artifacts)}
          </button>
          <CommandButton testId="first-carve" command="analysis.run.carve" label="카빙 분석…" />
          {c?.validation_issues ? (
            <strong>검증 문제 {n(c.validation_issues)} · 접수에서 먼저 확인</strong>
          ) : null}
          {summary.isError || priority.isError || histogram.isError ? (
            <span>일부 집계 조회 실패 · 접수에서 재확인</span>
          ) : null}
        </div>
      )}
    </section>
  );
}
