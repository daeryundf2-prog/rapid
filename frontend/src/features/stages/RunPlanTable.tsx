/**
 * 처리 계획표 (R4 V1, plan run-model-p2 §3.7 U-P2-1/2): the run's groups → tasks as a treegrid.
 * Group rows: progress bar + "3/5 태스크", state, row counts, duration and one × button (건너뛰기
 * while every remaining task is queued, 취소 while one runs). Task rows: state, rows (live
 * `rows_so_far` and a ticking elapsed clock while running), duration, message, the reason of a
 * partial / cancelled / skipped task, and their own × button. "모두 취소" and "지금까지로 마치기"
 * sit above the table. Keyboard: ↑/↓ move, →/← expand / collapse (or go to child / parent),
 * Enter / Space toggle, Home / End.
 */

import { type KeyboardEvent, useMemo, useRef, useState } from "react";
import { DisabledReason } from "../../a11y";
import { isPlanPolling, type RunPlan } from "../../api/runPlan";
import { normalizeRunStatus } from "../../api/runs";
import { NO_QUEUED_REASON, NOT_RUNNING_REASON } from "../../commands/builtin";
import { Icon } from "../../icons";
import { PlanGroupRow, type PlanRowProps, PlanTaskRow } from "./RunPlanRows";
import { durationText, planSummaryText, type RowRef, rowKey, startedMs } from "./runPlanModel";
import { useNow } from "./useNow";
import { useRunPlanControl, useRunPlanTransitions } from "./useRunPlanControl";

export function RunPlanTable({
  runId,
  plan,
  controls = true,
}: {
  runId: string;
  plan: RunPlan;
  /** Show "모두 취소" / "지금까지로 마치기" above the table (the 처리 run card carries its own). */
  controls?: boolean;
}) {
  const runStatus = normalizeRunStatus(plan.run_status);
  const runActive = isPlanPolling(runStatus);
  const now = useNow(runActive);
  const [expanded, setExpanded] = useState<Set<string>>(
    () => new Set(plan.groups.filter((g) => g.status === "running").map((g) => g.id)),
  );
  const [focusedKey, setFocusedKey] = useState<string | null>(null);
  const { busy, send } = useRunPlanControl(runId);
  const rowRefs = useRef(new Map<string, HTMLTableRowElement>());
  useRunPlanTransitions(runId, plan);

  const rows = useMemo(() => {
    const out: RowRef[] = [];
    for (const group of plan.groups) {
      out.push({ kind: "group", group });
      if (expanded.has(group.id)) for (const task of group.tasks) out.push({ kind: "task", group, task });
    }
    return out;
  }, [plan.groups, expanded]);
  const tabStop = rows.some((row) => rowKey(row) === focusedKey)
    ? focusedKey
    : rows[0]
      ? rowKey(rows[0])
      : null;

  const startMs = startedMs(plan.started_at);
  const elapsedMs = runActive && Number.isFinite(startMs) ? now - startMs : (plan.elapsed_ms ?? Number.NaN);
  const summary = planSummaryText(plan, { elapsed: durationText(elapsedMs) });
  const queued = plan.counts.tasks.queued;

  const toggle = (groupId: string) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(groupId)) next.delete(groupId);
      else next.add(groupId);
      return next;
    });

  const focusRow = (key: string) => {
    setFocusedKey(key);
    rowRefs.current.get(key)?.focus();
  };

  /** The row's × button (out of the tab order; → from the row reaches it, ← goes back). */
  const focusRowAction = (key: string): boolean => {
    const button = rowRefs.current.get(key)?.querySelector<HTMLButtonElement>("button.run-plan-x");
    if (!button) return false;
    button.focus();
    return true;
  };

  const onKeyDown = (event: KeyboardEvent<HTMLTableElement>) => {
    const target = event.target as HTMLElement;
    const actionOf = target.dataset.actionFor;
    if (actionOf) {
      // On a row's × button: ← / Esc back to the row, ↑ / ↓ to the neighbouring rows.
      const at = rows.findIndex((row) => rowKey(row) === actionOf);
      let moved: RowRef | undefined;
      if (event.key === "ArrowLeft" || event.key === "Escape") moved = rows[at];
      else if (event.key === "ArrowDown") moved = rows[at + 1];
      else if (event.key === "ArrowUp") moved = rows[at - 1];
      else return;
      if (moved) focusRow(rowKey(moved));
      event.preventDefault();
      return;
    }
    if (!target.dataset.rowKey) return;
    const key = target.dataset.rowKey ?? "";
    const index = rows.findIndex((row) => rowKey(row) === key);
    const row = rows[index];
    if (!row) return;
    let handled = true;
    switch (event.key) {
      case "ArrowDown": {
        const next = rows[index + 1];
        if (next) focusRow(rowKey(next));
        break;
      }
      case "ArrowUp": {
        const prev = rows[index - 1];
        if (prev) focusRow(rowKey(prev));
        break;
      }
      case "Home": {
        const first = rows[0];
        if (first) focusRow(rowKey(first));
        break;
      }
      case "End": {
        const last = rows[rows.length - 1];
        if (last) focusRow(rowKey(last));
        break;
      }
      case "ArrowRight":
        if (row.kind === "group") {
          if (!expanded.has(row.group.id) && row.group.tasks.length) toggle(row.group.id);
          else if (row.group.tasks[0]) focusRow(`t:${row.group.tasks[0].id}`);
          else focusRowAction(key);
        } else focusRowAction(key);
        break;
      case "ArrowLeft":
        if (row.kind === "group") {
          if (expanded.has(row.group.id)) toggle(row.group.id);
        } else focusRow(`g:${row.group.id}`);
        break;
      case "Enter":
      case " ":
        if (row.kind === "group") toggle(row.group.id);
        else handled = false;
        break;
      default:
        handled = false;
    }
    if (handled) event.preventDefault();
  };

  const cancelAllReason = runActive ? undefined : NOT_RUNNING_REASON;
  const finishReason = !runActive ? NOT_RUNNING_REASON : queued === 0 ? NO_QUEUED_REASON : undefined;

  return (
    <section className="stage-section process-plan run-plan" aria-labelledby="run-plan-title">
      <div className="process-plan-head">
        <h3 id="run-plan-title">처리 계획</h3>
        <p className="process-plan-tally" data-testid="run-plan-summary">
          {summary}
        </p>
      </div>
      {plan.stale ? (
        <p className="run-plan-stale" data-testid="run-plan-stale">
          응답 없음 · 처리 작업 프로세스의 신호가 90초 넘게 없습니다
        </p>
      ) : null}
      {controls ? (
        <div className="analysis-actions run-plan-controls">
          <DisabledReason reason={busy ? "요청을 보내는 중입니다" : cancelAllReason}>
            <button
              type="button"
              className="button"
              data-testid="run-plan-cancel-all"
              onClick={() => void send("cancel_all", undefined, "모두 취소")}
            >
              <Icon name="stop" />
              <span>모두 취소</span>
            </button>
          </DisabledReason>
          <DisabledReason reason={busy ? "요청을 보내는 중입니다" : finishReason}>
            <button
              type="button"
              className="button"
              data-testid="run-plan-finish"
              onClick={() => void send("finish", undefined, "지금까지로 마치기")}
            >
              <Icon name="check" />
              <span>지금까지로 마치기</span>
            </button>
          </DisabledReason>
        </div>
      ) : null}
      <div className="process-plan-wrap">
        <table
          // biome-ignore lint/a11y/noNoninteractiveElementToInteractiveRole: a table is the treegrid container (rows expand)
          role="treegrid"
          className="analysis-history process-plan-table run-plan-table"
          aria-label="처리 계획표"
          onKeyDown={onKeyDown}
        >
          <thead>
            <tr>
              <th scope="col">그룹 · 태스크</th>
              <th scope="col">상태</th>
              <th scope="col">진행</th>
              <th scope="col" className="is-right">
                건수
              </th>
              <th scope="col" className="is-right">
                소요
              </th>
              <th scope="col">비고</th>
              <th scope="col">
                <span className="visually-hidden">동작</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const key = rowKey(row);
              const rowProps: PlanRowProps = {
                ref: (el: HTMLTableRowElement | null) => {
                  if (el) rowRefs.current.set(key, el);
                  else rowRefs.current.delete(key);
                },
                "data-row-key": key,
                tabIndex: key === tabStop ? 0 : -1,
                onFocus: () => setFocusedKey(key),
              };
              return row.kind === "group" ? (
                <PlanGroupRow
                  key={key}
                  group={row.group}
                  open={expanded.has(row.group.id)}
                  onToggle={() => toggle(row.group.id)}
                  rowProps={rowProps}
                  runActive={runActive}
                  busy={busy}
                  send={send}
                />
              ) : (
                <PlanTaskRow
                  key={key}
                  task={row.task}
                  now={now}
                  rowProps={rowProps}
                  runActive={runActive}
                  busy={busy}
                  send={send}
                />
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
