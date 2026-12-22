/** One 추가 분석 card of the 처리 page: state, result links, run / cancel and history. */

import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { announce } from "../../a11y";
import { type AnalysisState, isAnalysisActive } from "../../api/analyses";
import { CommandButton } from "../../commands/CommandButton";
import { Icon } from "../../icons";
import { serializeRoute } from "../../router";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { History, lastStateText } from "../analysis/AnalysisPane";
import { cancelAnalysisJob, runCommandId } from "../analysis/commands";
import {
  type AnalysisNodeDef,
  isAllFailed,
  isPartialResult,
  kindLabel,
  nodeStateIcon,
  progressText,
  STATUS_LABEL,
} from "../analysis/kinds";
import { formatCount } from "../grid/gridUtils";

export function AnalysisCard({
  runId,
  node,
  jobs,
  selected,
}: {
  runId: string;
  node: AnalysisNodeDef;
  jobs: AnalysisState[];
  selected: boolean;
}) {
  const { timezone } = useTimezone();
  const ref = useRef<HTMLElement>(null);
  const [picked, setPicked] = useState<string | undefined>(undefined);
  const [cancelling, setCancelling] = useState(false);
  const queryClient = useQueryClient();
  const last = jobs[0];
  const chosen = jobs.find((job) => job.analysis_id === picked);
  // One 결과 link per API kind (볼륨 섀도우: 탐색 / 비교 / 추출, each with its own count): the
  // history row the analyst selected for its kind, else that kind's newest completed job, else
  // its newest cancelled / failed job that still wrote rows (a partial result).
  const multiKind = node.kinds.length > 1;
  const resultLinks = node.kinds
    .map((kind) =>
      chosen && chosen.kind === kind
        ? chosen
        : (jobs.find((job) => job.kind === kind && job.status === "completed") ??
          jobs.find((job) => job.kind === kind && isPartialResult(job))),
    )
    .filter((job): job is AnalysisState => Boolean(job));
  const active = jobs.find(isAnalysisActive);
  useEffect(() => {
    if (selected) ref.current?.scrollIntoView?.({ block: "nearest" });
  }, [selected]);
  const titleId = `analysis-card-${node.id}`;
  return (
    <section
      ref={ref}
      className={`analysis-card${selected ? " is-selected" : ""}`}
      aria-labelledby={titleId}
      data-testid={`analysis-card-${node.id}`}
    >
      <h3 id={titleId}>
        <Icon name={nodeStateIcon(last ? (isAllFailed(last) ? "failed" : last.status) : null)} />
        {node.label}
      </h3>
      <p className="analysis-desc">{node.description}</p>
      <p className="analysis-last" data-testid="analysis-last">
        {lastStateText(last, timezone)}
      </p>
      {active ? (
        <p className="analysis-desc">
          진행: {progressText(active) || "대기 중"}
          {typeof active.progress.percent === "number" ? (
            <progress
              className="status-progress"
              max={100}
              value={Math.max(0, Math.min(100, active.progress.percent))}
              aria-label={`${node.label} 진행률`}
            />
          ) : null}
        </p>
      ) : null}
      <div className="analysis-actions">
        {node.kinds.map((kind) => (
          <CommandButton
            key={kind}
            command={runCommandId(kind)}
            variant={jobs.length ? "default" : "primary"}
            showReason
          />
        ))}
        {active ? (
          // This card's own job — not `analysis.cancel`, whose target follows the route.
          <button
            type="button"
            className="button"
            data-testid="analysis-cancel"
            disabled={cancelling}
            onClick={() => {
              setCancelling(true);
              cancelAnalysisJob(queryClient, runId, active)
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
        ) : null}
        {resultLinks.length === 0 ? <span className="analysis-desc">결과 없음</span> : null}
      </div>
      {resultLinks.length ? (
        <ul className="analysis-result-links" aria-label={`${node.label} 결과`}>
          {resultLinks.map((job) => (
            <li key={job.kind}>
              <a
                className="stage-link"
                data-testid="analysis-results-link"
                data-kind={job.kind}
                href={serializeRoute({
                  runId,
                  collection: "analysis",
                  kind: node.id,
                  analysisId: job.analysis_id,
                })}
              >
                {isPartialResult(job)
                  ? `${multiKind ? `${kindLabel(job.kind)} ` : ""}부분 결과 ${formatCount(job.row_count)}건 보기 → (${STATUS_LABEL[job.status]})`
                  : `${multiKind ? `${kindLabel(job.kind)} 결과` : "결과 보기"} → (${formatCount(job.row_count)}건)`}
              </a>
            </li>
          ))}
        </ul>
      ) : null}
      {selected ? (
        <History
          jobs={jobs}
          selectedId={chosen?.analysis_id}
          onSelect={(job) => setPicked((prev) => (prev === job.analysis_id ? undefined : job.analysis_id))}
        />
      ) : null}
    </section>
  );
}
