/** Left panel of the 처리 stage: one card per analysis, then the recent runs. */

import { useState } from "react";
import { DisabledReason } from "../../a11y";
import { type AnalysisState, isAnalysisActive } from "../../api/analyses";
import { runDisplayName } from "../../app/collections";
import { useCommandState } from "../../commands/registry";
import { StatusBadge, statusLabel } from "../../components/Badge";
import { chipToneOf, ToneChip } from "../../components/ToneChip";
import { Icon } from "../../icons";
import { serializeRoute } from "../../router";
import { formatElapsed } from "../../shell/StatusBar";
import { useRoute, useRuns, useTimezone } from "../../state/hooks";
import { isRunActive } from "../../state/slices/runs";
import { formatTimestamp } from "../../utils/time";
import { runCommandId } from "../analysis/commands";
import {
  ANALYSIS_NODES,
  isAllFailed,
  latestForNode,
  nodeStateLabel,
  progressText,
  STATUS_LABEL,
} from "../analysis/kinds";
import { useAnalyses } from "../analysis/store";
import { formatCount } from "../grid/gridUtils";
import { useNow } from "./useNow";

export function elapsedOf(
  run: { created_at?: string; updated_at?: string; finished_at?: string | null; status?: unknown },
  now: number,
): string {
  const start = run.created_at ? Date.parse(run.created_at) : Number.NaN;
  if (!Number.isFinite(start)) return "—";
  const finished = run.finished_at ?? run.updated_at;
  const active = isRunActive(run);
  const end = active ? now : finished ? Date.parse(finished) : Number.NaN;
  if (!Number.isFinite(end) || (!active && end - start < 1000)) return "—";
  return formatElapsed(end - start);
}

/** Runs listed before "더 보기" in the 처리 panel (the routed run is always listed). */
export const RECENT_RUN_COUNT = 5;

type RunLike = { run_id: string; created_at?: string; request?: { root?: string; output_dir?: string } };

/** One run's list label: the shared name, and what tells it apart (start time · short id). */
export interface RunNameParts {
  name: string;
  /** "2026-10-12 11:26 · 2a942078" for a name shared by several runs, else "". */
  detail: string;
  /** Tooltip: full name, start time and the full run id. */
  tooltip: string;
}

export function runNameParts(runs: readonly RunLike[], timezone: string): Map<string, RunNameParts> {
  const counts = new Map<string, number>();
  for (const run of runs) {
    const name = runDisplayName(run);
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  const out = new Map<string, RunNameParts>();
  for (const run of runs) {
    const name = runDisplayName(run);
    const when = run.created_at ? formatTimestamp(run.created_at, timezone, { precision: "minute" }) : "";
    const detail =
      (counts.get(name) ?? 0) < 2 ? "" : [when, run.run_id.slice(0, 8)].filter(Boolean).join(" · ");
    const tooltip = [name, when, run.run_id].filter(Boolean).join(" · ");
    out.set(run.run_id, { name, detail, tooltip });
  }
  return out;
}

/**
 * Display names for a run list: a name shared by several runs ("evidence", "BSH.E01") gets
 * the start time and the short run id appended, so the list never shows identical rows.
 */
export function disambiguatedRunNames(runs: readonly RunLike[], timezone: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const [id, parts] of runNameParts(runs, timezone)) {
    out.set(id, parts.detail ? `${parts.name} · ${parts.detail}` : parts.name);
  }
  return out;
}

/** "완료 · 10-12 21:37 · 35건" — the compact last-run line of a 처리 panel card. */
export function lastRunShort(job: AnalysisState | undefined, timezone: string): string {
  if (!job) return "아직 실행하지 않았습니다";
  const when = job.finished_at ?? job.started_at ?? job.created_at;
  const parts = [isAllFailed(job) ? "전부 실패" : STATUS_LABEL[job.status]];
  if (when) parts.push(formatTimestamp(when, timezone, { precision: "minute" }));
  if (job.status === "completed" || job.status === "cancelled") parts.push(`${formatCount(job.row_count)}건`);
  if (isAnalysisActive(job)) {
    const progress = progressText(job);
    if (progress) parts.push(progress);
  }
  return parts.join(" · ");
}

/** Run button of a panel card: the node's first analysis kind, opening its options dialog. */
function PanelRunButton({ kind, label }: { kind: string; label: string }) {
  const { command, disabledReason, run } = useCommandState(runCommandId(kind));
  if (!command) return null;
  return (
    <DisabledReason reason={disabledReason}>
      <button
        type="button"
        className="icon-btn process-card-run"
        aria-label={`${label} 실행`}
        title={disabledReason ? undefined : command.label}
        data-command={command.id}
        onClick={() => void run()}
      >
        <Icon name="play" />
      </button>
    </DisabledReason>
  );
}

/**
 * Left panel of the 처리 stage (visual-polish S8): one card per analysis — state, last run,
 * run button — first, then the recent runs (RECENT_RUN_COUNT, "더 보기").
 */
export function ProcessPanel() {
  const { route } = useRoute();
  const { runs } = useRuns();
  const { timezone } = useTimezone();
  const runId = route.runId;
  const { analyses } = useAnalyses(runId);
  const now = useNow(runs.some(isRunActive));
  const [showAll, setShowAll] = useState(false);
  const names = runNameParts(runs, timezone);
  const shown = showAll
    ? runs
    : runs.filter((run, index) => index < RECENT_RUN_COUNT || run.run_id === runId);
  const hidden = runs.length - shown.length;
  return (
    <div className="stage-panel" data-testid="process-panel">
      <h2 id="process-analyses-title">추가 분석</h2>
      <ul aria-labelledby="process-analyses-title" className="process-cards">
        {runId
          ? ANALYSIS_NODES.map((node) => {
              const nodeJobs = analyses.filter((job) => (node.kinds as string[]).includes(job.kind));
              const last = latestForNode(analyses, node);
              const current = route.collection === "process" && route.kind === node.id;
              const state = nodeStateLabel(last?.status ?? null);
              const failed = last ? isAllFailed(last) : false;
              return (
                <li
                  key={node.id}
                  className={`process-card${current ? " is-current" : ""}`}
                  data-testid={`process-analysis-${node.id}`}
                  data-state={failed ? "failed" : (last?.status ?? "none")}
                >
                  <a
                    className="process-card-link"
                    href={serializeRoute({ runId, collection: "process", kind: node.id })}
                    aria-current={current ? "page" : undefined}
                    aria-label={`${node.label}, ${state}`}
                  >
                    {/* State as a dot + text chip (review #11): no leading status glyph. */}
                    <span className="process-card-title">{node.label}</span>
                    <ToneChip tone={chipToneOf(failed ? "failed" : (last?.status ?? null))}>{state}</ToneChip>
                  </a>
                  {last ? (
                    <span className="process-card-last">
                      {lastRunShort(nodeJobs.find(isAnalysisActive) ?? last, timezone)}
                    </span>
                  ) : null}
                  <PanelRunButton kind={node.kinds[0] as string} label={node.label} />
                </li>
              );
            })
          : null}
      </ul>
      <h2 id="process-runs-title">처리 작업</h2>
      <ul id="process-run-list" aria-labelledby="process-runs-title" data-testid="process-run-list">
        {shown.map((run) => {
          const current = run.run_id === runId;
          const errors = run.progress?.error_count ?? 0;
          const parts = names.get(run.run_id) ?? {
            name: runDisplayName(run),
            detail: "",
            tooltip: `${runDisplayName(run)} · ${run.run_id}`,
          };
          const elapsed = elapsedOf(run, now);
          const label = [
            parts.detail ? `${parts.name} · ${parts.detail}` : parts.name,
            statusLabel(String(run.status)),
            `소요 ${elapsed}`,
            errors > 0 ? `오류 ${errors}` : "",
          ]
            .filter(Boolean)
            .join(", ");
          return (
            <li key={run.run_id}>
              <a
                className="stage-link"
                href={serializeRoute({ runId: run.run_id, collection: "process" })}
                aria-current={current ? "page" : undefined}
                aria-label={label}
                title={parts.tooltip}
              >
                {/* The distinguishing date · id gets its own line (the shared name ellipsizes). */}
                <span className="stage-link-name">
                  <span className="stage-link-title">{parts.name}</span>
                  {parts.detail ? (
                    <>
                      <span className="stage-link-sep"> · </span>
                      <span className="stage-link-detail">{parts.detail}</span>
                    </>
                  ) : null}
                </span>
                <StatusBadge status={String(run.status)} />
                <span className="badge muted">{elapsed}</span>
                {errors > 0 ? <span className="badge muted">오류 {errors}</span> : null}
              </a>
            </li>
          );
        })}
      </ul>
      {hidden > 0 || showAll ? (
        <button
          type="button"
          className="button ghost stage-more"
          aria-expanded={showAll}
          aria-controls="process-run-list"
          onClick={() => setShowAll((open) => !open)}
        >
          {showAll ? "최근 처리 작업만 보기" : `더 보기 (${formatCount(hidden)}개 더)`}
        </button>
      ) : null}
    </div>
  );
}
