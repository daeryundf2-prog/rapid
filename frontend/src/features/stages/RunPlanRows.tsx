import type { Ref } from "react";
import { DisabledReason } from "../../a11y";
import type { PlanGroup, PlanTask } from "../../api/runPlan";
import { StatusBadge } from "../../components/Badge";
import { Icon } from "../../icons";
import { formatElapsed } from "../../shell/runProgressText";
import { useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { formatCount } from "../grid/gridUtils";
import {
  doneCount,
  durationText,
  groupAction,
  groupAriaLabel,
  rowActionReason,
  startedMs,
  taskAction,
  taskReasonText,
} from "./runPlanModel";
import type { SendPlanControl } from "./useRunPlanControl";

export interface PlanRowProps {
  ref: Ref<HTMLTableRowElement>;
  "data-row-key": string;
  tabIndex: number;
  onFocus: () => void;
}

interface PlanRowState {
  rowProps: PlanRowProps;
  /** A finished plan has no row action, so it has no action column. */
  runActive: boolean;
  busy: boolean;
  send: SendPlanControl;
}

export function PlanGroupRow({
  group,
  open,
  onToggle,
  rowProps,
  runActive,
  busy,
  send,
}: PlanRowState & {
  group: PlanGroup;
  open: boolean;
  onToggle: () => void;
}) {
  const action = groupAction(group);
  const reason = busy ? "요청을 보내는 중입니다" : rowActionReason(action, group.skippable);
  const verb = action === "skip" ? "건너뛰기" : "취소";
  const done = doneCount(group.counts);
  return (
    <tr
      {...rowProps}
      aria-level={1}
      aria-expanded={group.tasks.length ? open : undefined}
      aria-label={groupAriaLabel(group)}
      className="run-plan-group"
      data-status={group.status}
      data-testid={`run-plan-group-${group.id}`}
    >
      <td>
        <button
          type="button"
          data-testid="run-plan-table.button.toggle"
          className="run-plan-twisty"
          tabIndex={-1}
          aria-label={`${group.label} ${open ? "접기" : "펼치기"}`}
          onClick={onToggle}
        >
          <Icon name={open ? "chevron-down" : "chevron-right"} />
        </button>
        <span className="run-plan-label">{group.label}</span>
      </td>
      <td>
        <StatusBadge status={String(group.status)} />
      </td>
      <td className="run-plan-progress">
        <progress
          className="status-progress"
          max={Math.max(1, group.counts.total)}
          value={Math.min(done, group.counts.total)}
          aria-label={`${group.label} 진행률`}
        />
        <span>{`${done}/${group.counts.total}`}</span>
      </td>
      <td className="is-right">
        {typeof group.artifact_count === "number" ? `${formatCount(group.artifact_count)}건` : "—"}
      </td>
      <td className="is-right">{durationText(group.duration_ms) || "—"}</td>
      <td className="process-plan-note">
        {group.counts.skipped ? `건너뜀 ${group.counts.skipped}` : ""}
        {group.counts.cancelled ? `${group.counts.skipped ? " · " : ""}취소 ${group.counts.cancelled}` : ""}
      </td>
      {runActive ? (
        <td>
          <DisabledReason reason={reason}>
            <button
              data-testid="run-plan-table.button.icon-btn-run-plan-x"
              type="button"
              className="icon-btn run-plan-x"
              aria-label={`${group.label} 그룹 ${verb}`}
              tabIndex={-1}
              data-action-for={rowProps["data-row-key"]}
              data-action={action ?? "none"}
              onClick={() => {
                if (!action) return;
                void send(action, [{ group: group.id }], `${group.label} 그룹 ${verb}`);
              }}
            >
              <Icon name="close" />
            </button>
          </DisabledReason>
        </td>
      ) : null}
    </tr>
  );
}

export function PlanTaskRow({
  task,
  now,
  rowProps,
  runActive,
  busy,
  send,
}: PlanRowState & {
  task: PlanTask & { members?: string[] };
  now: number;
}) {
  const { timezone } = useTimezone();
  const action = taskAction(task);
  const reason = busy ? "요청을 보내는 중입니다" : rowActionReason(action, task.skippable);
  const verb = action === "skip" ? "건너뛰기" : "취소";
  const running = task.status === "running";
  const taskStart = startedMs(task.started_at);
  const count = running
    ? typeof task.rows_so_far === "number"
      ? `행 ${formatCount(task.rows_so_far)}`
      : "—"
    : typeof task.artifact_count === "number"
      ? `${formatCount(task.artifact_count)}건`
      : "—";
  const duration =
    running && Number.isFinite(taskStart)
      ? `${formatElapsed(now - taskStart)} 경과`
      : durationText(task.duration_ms) || "—";
  const why =
    task.status === "partial" || task.status === "cancelled" || task.status === "skipped"
      ? taskReasonText(task)
      : "";
  const note = [task.message?.trim() ?? "", why, task.reused ? "이전 결과 재사용" : ""]
    .filter(Boolean)
    .join(" · ");
  const tooltip =
    why && task.requested_by?.at
      ? `${why} (${formatTimestamp(task.requested_by.at, timezone)})`
      : why || undefined;
  return (
    <tr
      {...rowProps}
      aria-level={2}
      className="run-plan-task"
      data-status={task.status}
      data-testid={`run-plan-task-${task.id}`}
    >
      <td className="run-plan-task-label">{task.label}</td>
      <td>
        <StatusBadge status={String(task.status)} title={tooltip} />
      </td>
      <td />
      <td className="is-right">{count}</td>
      <td className="is-right">{duration}</td>
      <td className="process-plan-note" title={tooltip}>
        {note || "—"}
      </td>
      {runActive ? (
        <td>
          <DisabledReason reason={reason}>
            <button
              data-testid="run-plan-table.button.icon-btn-run-plan-x-2"
              type="button"
              className="icon-btn run-plan-x"
              aria-label={`${task.label} ${verb}`}
              tabIndex={-1}
              data-action-for={rowProps["data-row-key"]}
              data-action={action ?? "none"}
              onClick={() => {
                if (!action) return;
                void send(
                  action,
                  (task.members ?? [task.id]).map((id) => ({ task: id })),
                  `${task.label} ${verb}`,
                );
              }}
            >
              <Icon name="close" />
            </button>
          </DisabledReason>
        </td>
      ) : null}
    </tr>
  );
}
