import { useQuery, useQueryClient } from "@tanstack/react-query";
import { getRunProblems } from "../../api/cases";
import { ApiError } from "../../api/client";
import { type RunPlan, useRunPlan } from "../../api/runPlan";
import {
  type DirectReadStats,
  normalizeRunStatus,
  RETRYABLE_RUN_STATUSES,
  shownRunStatus,
} from "../../api/runs";
import { RUNS_QUERY_KEY } from "../../api/runsProgress";
import { RUN_MODE_LABEL, runDisplayName } from "../../app/collections";
import { CommandButton } from "../../commands/CommandButton";
import { StatusBadge } from "../../components/Badge";
import { RunFailureNote } from "../../components/RunFailure";
import { progressText as runProgressText, staleText } from "../../shell/runProgressText";
import { useRoute, useRuns, useTimezone } from "../../state/hooks";
import { isRunActive } from "../../state/slices/runs";
import { formatTimestamp } from "../../utils/time";
import { JOBS_LOADING, JOBS_UNREAD } from "../analysis/AnalysisPane";
import { ANALYSIS_NODES } from "../analysis/kinds";
import { useAnalyses } from "../analysis/store";
import { LEVEL_LABEL } from "../case/CaseDialogs";
import { useRunCaseLink } from "../case/caseLink";
import { CardError, CardLoading } from "../dashboard/Card";
import { PROBLEM_PREVIEW, ProblemsCard, SnapshotCard } from "../dashboard/caseCards";
import { problemCount } from "../dashboard/overviewModel";
import { getRunDetail } from "../dashboard/useDashboardData";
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

// WHY: processing quality is not evidence; 처리 문제 and 처리 설정 moved here off the 접수 first screen.
function RunProblemsSection({ runId }: { runId: string }) {
  const problems = useQuery({
    queryKey: ["run-problems", runId],
    queryFn: () => getRunProblems(runId, { limit: PROBLEM_PREVIEW }),
    retry: false,
  });
  return (
    <section
      className="stage-section"
      aria-labelledby="process-problems-title"
      data-testid="process-problems"
    >
      <h3 id="process-problems-title">
        처리 문제
        {problems.data?.total ? (
          <span className="stage-section-meta">
            {["error", "warning", "notice"]
              .map((level) => [LEVEL_LABEL[level], problemCount(problems.data, level)] as const)
              .filter(([, count]) => count > 0)
              .map(([label, count]) => `${label} ${formatCount(count)}`)
              .join(" · ")}
          </span>
        ) : null}
      </h3>
      {problems.isPending ? (
        <CardLoading />
      ) : problems.isError ? (
        <CardError error={problems.error} />
      ) : (
        <ProblemsCard runId={runId} problems={problems.data} />
      )}
    </section>
  );
}

function RunSettingsSection({ runId, plan }: { runId: string; plan?: RunPlan }) {
  const snapshot = useRunCaseLink(runId);
  return (
    <section
      className="stage-section"
      aria-labelledby="process-snapshot-title"
      data-testid="process-snapshot"
    >
      <h3 id="process-snapshot-title">처리 설정</h3>
      {snapshot.isPending ? (
        <CardLoading />
      ) : snapshot.isError || !snapshot.data ? (
        <CardError error={snapshot.error} />
      ) : (
        <SnapshotCard snapshot={snapshot.data} plan={plan} />
      )}
    </section>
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
  const { analyses, loading: analysesLoading, unavailable, error: analysesError } = useAnalyses(runId);
  const now = useNow(isRunActive(currentRun));
  const plan = useRunPlan(runId ?? null, currentRun?.status);
  const detailNeeded = Boolean(
    runId && currentRun && currentRun.progress == null && !isRunActive(currentRun),
  );
  const detail = useQuery({
    queryKey: ["run-detail", runId],
    queryFn: () => getRunDetail(runId as string),
    enabled: detailNeeded,
  });
  if (!runId) return <p className="pane-empty">케이스를 먼저 선택하세요.</p>;
  const run = currentRun;
  const progress = run ? runProgressText(run) : "";
  const elapsed = run ? elapsedOf(run, now) : "—";
  const runStatus = normalizeRunStatus(run?.status);
  const active = isRunActive(run);
  const retryable = RETRYABLE_RUN_STATUSES.has(runStatus);
  const errorCount =
    run?.progress?.error_count ?? (detailNeeded ? detail.data?.progress?.error_count : undefined);
  return (
    <section className="stage-page" aria-labelledby="process-run-title" data-testid="process-page">
      <section className="stage-section is-lead" aria-labelledby="process-run-title">
        <h2 id="process-run-title">처리 작업 {run ? runDisplayName(run) : runId.slice(0, 8)}</h2>
        {run ? (
          <dl className="stage-dl">
            <dt>상태</dt>
            <dd data-testid="process-run-status">
              <StatusBadge status={shownRunStatus(run)} />
              {runStatus === "interrupted" ? <span className="process-run-note"> · 서버 재시작</span> : null}
              {staleText(run, now) ? (
                <span className="process-run-note is-warn"> · {staleText(run, now)}</span>
              ) : null}
            </dd>
            <dt>모드</dt>
            <dd>{RUN_MODE_LABEL[String(run.request?.mode ?? "")] ?? run.request?.mode ?? "—"}</dd>
            <dt>시작</dt>
            <dd>{run.created_at ? formatTimestamp(run.created_at, timezone) : "—"}</dd>
            {elapsed === "—" ? null : (
              <>
                <dt>소요</dt>
                <dd>{elapsed}</dd>
              </>
            )}
            {progress ? (
              <>
                <dt>진행</dt>
                <dd>{progress}</dd>
              </>
            ) : null}
            <dt>오류</dt>
            <dd data-testid="process-run-errors">{errorCount == null ? "—" : formatCount(errorCount)}</dd>
          </dl>
        ) : null}
        {run ? <RunFailureNote run={run} /> : null}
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
        ) : runsStatus === "ok" && plan.isError ? (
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
      {run && !active ? <RunProblemsSection runId={runId} /> : null}
      {plan.data ? <RunPlanTable key={runId} runId={runId} plan={plan.data} /> : null}
      {!plan.data && plan.error && !(plan.error instanceof ApiError && plan.error.status === 404) ? (
        // A run written before R4 has no plan (404 → the step list alone); any other failure is said.
        <p className="run-plan-stale" role="status" data-testid="run-plan-error">
          처리 계획을 불러오지 못했습니다: {plan.error.message}
        </p>
      ) : null}
      {plan.data || plan.isLoading ? null : <StepList runId={runId} />}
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
              jobsUnread={
                analyses.length > 0
                  ? undefined
                  : analysesLoading
                    ? JOBS_LOADING
                    : analysesError
                      ? JOBS_UNREAD
                      : undefined
              }
              selected={route.kind === node.id}
            />
          ))}
        </div>
      </section>
      <RunSettingsSection runId={runId} plan={plan.data} />
    </section>
  );
}
