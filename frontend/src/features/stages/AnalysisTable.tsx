import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { announce } from "../../a11y";
import { type AnalysisKind, type AnalysisState, isAnalysisActive } from "../../api/analyses";
import { CommandButton } from "../../commands/CommandButton";
import { chipToneOf, ToneChip } from "../../components/ToneChip";
import { Icon } from "../../icons";
import { serializeRoute } from "../../router";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { formatTimestamp } from "../../utils/time";
import { History, jobStatusLabel } from "../analysis/AnalysisPane";
import { cancelAnalysisJob, runCommandId, runDisabledReason } from "../analysis/commands";
import {
  ANALYSIS_NODES,
  type AnalysisNodeDef,
  isAllFailed,
  isPartialResult,
  kindLabel,
  progressText,
  STATUS_LABEL,
  summaryNotes,
} from "../analysis/kinds";
import { useAnalyses } from "../analysis/store";
import { formatCount } from "../grid/gridUtils";

type ReasonOf = (kind: AnalysisKind) => string | undefined;

/** One line per kind; neighbours that never ran and wait for the same thing share a line (비교·추출). */
function stepLines(node: AnalysisNodeDef, jobs: AnalysisState[], reasonOf: ReasonOf): AnalysisKind[][] {
  const waits = (kind: AnalysisKind) => (jobs.some((job) => job.kind === kind) ? undefined : reasonOf(kind));
  const lines: AnalysisKind[][] = [];
  for (const kind of node.kinds) {
    const line = lines.at(-1);
    if (line?.[0] && waits(kind) && waits(line[0]) === waits(kind)) line.push(kind);
    else lines.push([kind]);
  }
  return lines;
}

function StepState({
  runId,
  node,
  jobs,
  picked,
  idle,
  reason,
}: {
  runId: string;
  node: AnalysisNodeDef;
  /** This step's own jobs, newest first. */
  jobs: AnalysisState[];
  picked: AnalysisState | undefined;
  idle: string;
  reason: string | undefined;
}) {
  const { timezone } = useTimezone();
  const last = jobs[0];
  if (!last)
    return (
      <>
        <span className="process-plan-note">{idle}</span>
        {reason ? <span data-testid="command-disabled-reason">{reason}</span> : null}
      </>
    );
  // The history row the analyst picked, else the newest completed job, else a cancelled / failed
  // one that still wrote rows (a partial result).
  const result = picked ?? jobs.find((job) => job.status === "completed") ?? jobs.find(isPartialResult);
  const count = result ? `${formatCount(result.row_count)}건` : "";
  const resultText = !result
    ? ""
    : isPartialResult(result)
      ? `부분 결과 ${count} 보기 → (${STATUS_LABEL[result.status]})`
      : `${result === picked ? "고른 실행의 결과" : result === last ? "결과" : "이전 결과"} ${count} 보기 →`;
  const when = last.finished_at ?? last.started_at ?? last.created_at;
  const active = isAnalysisActive(last);
  const { percent } = last.progress;
  const notes = summaryNotes(last);
  return (
    <>
      <ToneChip tone={chipToneOf(isAllFailed(last) ? "failed" : last.status)}>
        {jobStatusLabel(last)}
      </ToneChip>
      {active ? <span>{progressText(last)}</span> : null}
      {active && typeof percent === "number" ? (
        <progress
          className="status-progress"
          max={100}
          value={Math.max(0, Math.min(100, percent))}
          aria-label={`${kindLabel(last.kind)} 진행률`}
        />
      ) : null}
      {result !== last && (last.status === "completed" || last.status === "cancelled") ? (
        <span>{formatCount(last.row_count)}건</span>
      ) : null}
      {result ? (
        <a
          className="analysis-result-link"
          data-testid="analysis-results-link"
          data-kind={result.kind}
          aria-label={`${kindLabel(result.kind)} ${resultText}`}
          href={serializeRoute({
            runId,
            collection: "analysis",
            kind: node.id,
            analysisId: result.analysis_id,
          })}
        >
          {resultText}
        </a>
      ) : null}
      {when ? (
        <span className="process-plan-note">
          {active ? "시작" : "마지막 실행"} {formatTimestamp(when, timezone)}
        </span>
      ) : null}
      {notes.length ? <p>{notes.join(" · ")}</p> : null}
      {reason && !active ? <p data-testid="command-disabled-reason">{reason}</p> : null}
    </>
  );
}

function CancelButton({ runId, job }: { runId: string; job: AnalysisState }) {
  const queryClient = useQueryClient();
  const [cancelling, setCancelling] = useState(false);
  return (
    // This line's own job, not `analysis.cancel`, whose target follows the route.
    <button
      type="button"
      className="button"
      data-testid="analysis-cancel"
      disabled={cancelling}
      onClick={() => {
        setCancelling(true);
        cancelAnalysisJob(queryClient, runId, job)
          .catch((error: unknown) => {
            const message = `분석 취소 실패: ${error instanceof Error ? error.message : String(error)}`;
            useAppStore.getState().showNotice(message, "error");
            announce(message, { politeness: "assertive" });
          })
          .finally(() => setCancelling(false));
      }}
    >
      <Icon name="stop" />
      <span>분석 취소</span>
    </button>
  );
}

function AnalysisRows({
  runId,
  node,
  jobs,
  selected,
  idle,
  reasonOf,
  sharedReason,
}: {
  runId: string;
  node: AnalysisNodeDef;
  jobs: AnalysisState[];
  selected: boolean;
  idle: string;
  reasonOf: ReasonOf;
  sharedReason: string | undefined;
}) {
  const ref = useRef<HTMLTableSectionElement>(null);
  const [pickedId, setPickedId] = useState<string | undefined>(undefined);
  const picked = jobs.find((job) => job.analysis_id === pickedId);
  const lines = stepLines(node, jobs, reasonOf);
  const detailId = `analysis-detail-${node.id}`;
  useEffect(() => {
    if (selected) ref.current?.scrollIntoView?.({ block: "nearest" });
  }, [selected]);
  return (
    <tbody
      ref={ref}
      className={selected ? "is-selected" : undefined}
      data-testid={`analysis-card-${node.id}`}
    >
      {lines.map((kinds, index) => {
        const kind = kinds[0] as AnalysisKind;
        const mine = jobs.filter((job) => job.kind === kind);
        const active = mine.find(isAnalysisActive);
        const reason = reasonOf(kind);
        return (
          <tr key={kind}>
            {index === 0 ? (
              <>
                <th scope="row" rowSpan={lines.length}>
                  <a
                    className="analysis-name"
                    href={serializeRoute({
                      runId,
                      collection: "process",
                      kind: selected ? undefined : node.id,
                    })}
                    aria-current={selected ? "page" : undefined}
                    aria-expanded={selected}
                    aria-controls={selected ? detailId : undefined}
                  >
                    <Icon name={selected ? "chevron-down" : "chevron-right"} />
                    {node.label}
                  </a>
                </th>
                <td rowSpan={lines.length} className="process-plan-note">
                  {node.finds}
                </td>
              </>
            ) : null}
            <td>
              <div className="analysis-state" data-testid="analysis-last">
                {node.kinds.length > 1 ? (
                  <strong>{kinds.map((k) => kindLabel(k).replace(node.label, "").trim()).join("·")}</strong>
                ) : null}
                <StepState
                  runId={runId}
                  node={node}
                  jobs={mine}
                  picked={picked?.kind === kind ? picked : undefined}
                  idle={idle}
                  reason={sharedReason ? undefined : reason}
                />
              </div>
            </td>
            <td>
              {active ? (
                <CancelButton runId={runId} job={active} />
              ) : reason ? null : (
                <CommandButton
                  command={runCommandId(kind)}
                  label="실행…"
                  accessibleName={`${kindLabel(kind)} 실행…`}
                />
              )}
            </td>
          </tr>
        );
      })}
      {selected ? (
        <tr id={detailId}>
          <td colSpan={4} className="analysis-detail">
            <p className="analysis-desc">{node.description}</p>
            <History
              jobs={jobs}
              selectedId={pickedId}
              onSelect={(job) =>
                setPickedId((prev) => (prev === job.analysis_id ? undefined : job.analysis_id))
              }
            />
          </td>
        </tr>
      ) : null}
    </tbody>
  );
}

/** 추가 분석 of the 처리 stage: what each analysis finds, whether it ran, its result and its one action. */
export function AnalysisTable({ runId, selectedId }: { runId: string; selectedId: string | undefined }) {
  const { analyses, error } = useAnalyses(runId);
  const reasonOf: ReasonOf = (kind) => runDisabledReason(kind, { runId });
  const reasons = new Set(ANALYSIS_NODES.flatMap((node) => node.kinds).map(reasonOf));
  // One reason that blocks every analysis (the run is not finished) is said once, above the table.
  const sharedReason = reasons.size === 1 ? [...reasons][0] : undefined;
  return (
    <section aria-labelledby="process-analyses-heading">
      <h3 id="process-analyses-heading">추가 분석</h3>
      {sharedReason ? <p className="analysis-desc">{sharedReason}</p> : null}
      {error ? <p className="error-text">분석 목록을 불러오지 못했습니다: {error.message}</p> : null}
      <table className="data-table analysis-list" aria-labelledby="process-analyses-heading">
        <thead>
          <tr>
            <th scope="col">분석</th>
            <th scope="col">찾는 것</th>
            <th scope="col">상태와 결과</th>
            <th scope="col">
              <span className="visually-hidden">동작</span>
            </th>
          </tr>
        </thead>
        {ANALYSIS_NODES.map((node) => (
          <AnalysisRows
            key={node.id}
            runId={runId}
            node={node}
            jobs={analyses.filter((job) => (node.kinds as string[]).includes(job.kind))}
            selected={selectedId === node.id}
            idle={error ? "알 수 없음" : "미실행"}
            reasonOf={reasonOf}
            sharedReason={sharedReason}
          />
        ))}
      </table>
    </section>
  );
}
