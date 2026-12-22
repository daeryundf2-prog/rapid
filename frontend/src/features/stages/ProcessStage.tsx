/**
 * 처리 stage (console-ia §3): left panel = runs (status · elapsed · errors) + "추가 분석";
 * centre = the routed run's summary, the processing plan placeholder (existing step list;
 * the group/task table is P2) and one card per analysis (options dialog · run · progress ·
 * history · cancel · "결과 보기 →").
 */

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { getRunProblems } from "../../api/cases";
import { ApiError } from "../../api/client";
import { useRunPlan } from "../../api/runPlan";
import { type DirectReadStats, normalizeRunStatus, RETRYABLE_RUN_STATUSES } from "../../api/runs";
import { RUNS_QUERY_KEY } from "../../api/runsProgress";
import { RUN_MODE_LABEL, runDisplayName } from "../../app/collections";
import { CommandButton } from "../../commands/CommandButton";
import { StatusBadge } from "../../components/Badge";
import { progressText as runProgressText, staleText } from "../../shell/runProgressText";
import { useRoute, useRuns, useTimezone } from "../../state/hooks";
import { isRunActive } from "../../state/slices/runs";
import { formatTimestamp } from "../../utils/time";
import { ANALYSIS_NODES } from "../analysis/kinds";
import { useAnalyses } from "../analysis/store";
import { useRunCaseLink } from "../case/caseLink";
import { CardError, CardLoading } from "../dashboard/Card";
import { PROBLEM_PREVIEW, ProblemsCard, SnapshotCard } from "../dashboard/caseCards";
import { formatCount } from "../grid/gridUtils";
import { formatBytes } from "../tree/model/evidence";
import { ErrorState } from "../views/ViewState";
import { AnalysisCard } from "./AnalysisCard";
import { elapsedOf } from "./ProcessPanel";
import { RunPlanTable } from "./RunPlanTable";
import { StepList } from "./StepList";
import { useNow } from "./useNow";
import "../analysis/analysis.css";
import "../dashboard/dashboard.css";
import "./stages.css";

export { disambiguatedRunNames, ProcessPanel, runNameParts } from "./ProcessPanel";

export { stepNameLabel, stepStatusLabel } from "./stepLabels";

// WHY: processing quality is not evidence; 처리 문제 and 처리 설정 스냅샷 moved here off the 접수 first screen.
function ProcessingRecord({ runId, finished }: { runId: string; finished: boolean }) {
  const snapshot = useRunCaseLink(runId);
  const problems = useQuery({
    queryKey: ["run-problems", runId],
    queryFn: () => getRunProblems(runId, { limit: PROBLEM_PREVIEW }),
    enabled: finished,
    retry: false,
  });
  return (
    <>
      <section
        className="stage-section"
        aria-labelledby="process-problems-title"
        data-testid="process-problems"
      >
        <h3 id="process-problems-title">
          처리 문제
          {problems.data ? <span className="badge muted">{formatCount(problems.data.total)}건</span> : null}
        </h3>
        {!finished ? (
          <p className="analysis-desc">처리 작업이 완료되면 표시됩니다.</p>
        ) : problems.isPending ? (
          <CardLoading />
        ) : problems.isError || !problems.data ? (
          <CardError error={problems.error} />
        ) : (
          <ProblemsCard runId={runId} problems={problems.data} />
        )}
      </section>
      <section
        className="stage-section"
        aria-labelledby="process-snapshot-title"
        data-testid="process-snapshot"
      >
        <h3 id="process-snapshot-title">처리 설정 스냅샷</h3>
        {snapshot.isPending ? (
          <CardLoading />
        ) : snapshot.isError || !snapshot.data ? (
          <CardError error={snapshot.error} />
        ) : (
          <SnapshotCard snapshot={snapshot.data} />
        )}
      </section>
    </>
  );
}

function formatDirectReadSummary(stats: DirectReadStats): string {
  const parts = [formatBytes(stats.bytes_read), `파일 ${formatCount(stats.files_read)}개 읽음`];
  if (stats.placeholders > 0) parts.push(`가상 항목 ${formatCount(stats.placeholders)}개`);
  if (stats.read_errors > 0) parts.push(`읽기 오류 ${formatCount(stats.read_errors)}건`);
  if (stats.short_reads > 0) parts.push(`부분 읽기 ${formatCount(stats.short_reads)}건`);
  return parts.join(" · ");
}

/** Centre of the 처리 stage. */
export function ProcessPage() {
  const { route } = useRoute();
  const { currentRun, runsStatus } = useRuns();
  const queryClient = useQueryClient();
  const { timezone } = useTimezone();
  const runId = route.runId;
  const { analyses, unavailable } = useAnalyses(runId);
  const now = useNow(isRunActive(currentRun));
  const plan = useRunPlan(runId ?? null, currentRun?.status);
  if (!runId) return <p className="pane-empty">케이스를 먼저 선택하세요.</p>;
  const run = currentRun;
  const runStatus = normalizeRunStatus(run?.status);
  const active = isRunActive(run);
  const retryable = RETRYABLE_RUN_STATUSES.has(runStatus);
  return (
    <section className="stage-page" aria-labelledby="process-title" data-testid="process-page">
      <h2 id="process-title">처리</h2>
      <section className="stage-section" aria-labelledby="process-run-title">
        <h3 id="process-run-title">처리 작업 {run ? runDisplayName(run) : runId.slice(0, 8)}</h3>
        {run ? (
          <dl className="stage-dl">
            <dt>상태</dt>
            <dd data-testid="process-run-status">
              <StatusBadge status={String(run.status)} />
              {runStatus === "interrupted" ? <span className="process-run-note"> · 서버 재시작</span> : null}
              {staleText(run, now) ? (
                <span className="process-run-note is-warn"> · {staleText(run, now)}</span>
              ) : null}
            </dd>
            <dt>모드</dt>
            <dd>{RUN_MODE_LABEL[String(run.request?.mode ?? "")] ?? run.request?.mode ?? "—"}</dd>
            <dt>시작</dt>
            <dd>{run.created_at ? formatTimestamp(run.created_at, timezone) : "—"}</dd>
            <dt>소요</dt>
            <dd>{elapsedOf(run, now)}</dd>
            <dt>진행</dt>
            <dd>{runProgressText(run) || "—"}</dd>
            <dt>오류</dt>
            <dd>{run.progress?.error_count ?? 0}</dd>
          </dl>
        ) : null}
        {run ? (
          <details className="stage-details" data-testid="process-run-more">
            <summary>자세히</summary>
            <dl className="stage-dl">
              <dt>처리 ID</dt>
              <dd className="mono" data-testid="process-run-id">
                {run.run_id}
              </dd>
              <dt>증거 경로</dt>
              <dd className="mono">{run.request?.root ?? "—"}</dd>
              {run.direct_read ? (
                <>
                  <dt>읽기 방식</dt>
                  <dd data-testid="process-direct-read">직접 읽기 (꺼내지 않음)</dd>
                  <dt>이미지에서 읽은 양</dt>
                  <dd data-testid="process-direct-read-bytes">{formatDirectReadSummary(run.direct_read)}</dd>
                </>
              ) : null}
            </dl>
          </details>
        ) : runsStatus === "error" ? (
          <div data-testid="process-run-error">
            <ErrorState
              message="처리 작업 목록을 불러오지 못했습니다."
              onRetry={() => void queryClient.invalidateQueries({ queryKey: RUNS_QUERY_KEY })}
            />
          </div>
        ) : runsStatus === "ok" ? (
          <div data-testid="process-run-missing">
            <ErrorState message={`처리 작업을 찾을 수 없습니다 (${runId}).`} />
          </div>
        ) : (
          <p className="analysis-desc">처리 작업 정보를 불러오는 중…</p>
        )}
        {/* Run controls (R4 V1): 모두 취소 / 마치기 while it runs; 이어서 실행 (completed tasks
            reused) / 처음부터 다시 after a failure, a cancel or a server restart. */}
        {active || retryable ? (
          <div className="analysis-actions" data-testid="process-run-actions">
            {active ? (
              <>
                <CommandButton command="run.plan.cancelAll" label="모두 취소" testId="process-cancel-all" />
                <CommandButton command="run.plan.finish" label="마치기" testId="process-finish" />
              </>
            ) : (
              <>
                <CommandButton
                  command="run.resume"
                  label="이어서 실행"
                  variant="primary"
                  testId="process-resume"
                />
                <CommandButton command="case.retry" label="처음부터 다시" testId="process-restart" />
              </>
            )}
          </div>
        ) : null}
      </section>
      {plan.data ? <RunPlanTable key={runId} runId={runId} plan={plan.data} controls={false} /> : null}
      {!plan.data && plan.error && !(plan.error instanceof ApiError && plan.error.status === 404) ? (
        // A run written before R4 has no plan (404 → the step list alone); any other failure is said.
        <p className="run-plan-stale" role="status" data-testid="run-plan-error">
          처리 계획을 불러오지 못했습니다: {plan.error.message}
        </p>
      ) : null}
      <StepList runId={runId} planned={Boolean(plan.data)} />
      <ProcessingRecord runId={runId} finished={Boolean(run) && !active} />
      <section aria-labelledby="process-analyses-heading">
        <h3 id="process-analyses-heading">추가 분석</h3>
        {unavailable ? <p className="analysis-desc">이 서버는 분석 작업을 지원하지 않습니다.</p> : null}
        <div className="analysis-cards">
          {ANALYSIS_NODES.map((node) => (
            <AnalysisCard
              key={node.id}
              runId={runId}
              node={node}
              jobs={analyses.filter((job) => (node.kinds as string[]).includes(job.kind))}
              selected={route.kind === node.id}
            />
          ))}
        </div>
      </section>
    </section>
  );
}
