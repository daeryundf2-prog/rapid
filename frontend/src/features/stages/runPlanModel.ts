import type { PlanGroup, PlanTask, RunPlan } from "../../api/runPlan";
import { FINISHED_TASK_REASON, NOT_RUNNING_REASON } from "../../commands/builtin";
import { statusLabel } from "../../components/Badge";
import { formatElapsed } from "../../shell/StatusBar";
import { formatCount } from "../grid/gridUtils";

/** A required group / task (준비 · 지문 · 보고서): never skipped or cancelled alone. */
export const REQUIRED_TASK_REASON = "필수 단계는 건너뛰거나 따로 취소할 수 없습니다";

/** Completed rows of a group / task count (일부 완료 included): the progress numerator. */
export function doneCount(counts: PlanGroup["counts"]): number {
  return counts.completed + counts.partial;
}

/** "완료 a/36 · 실패 b · 부분 c · 건너뜀 d · 취소 e · 경과 …". */
export function planSummaryText(plan: RunPlan, opts: { elapsed?: string } = {}): string {
  const tasks = plan.counts.tasks;
  const nonzero = (label: string, count: number) => (count ? [`${label} ${formatCount(count)}`] : []);
  return [
    `완료 ${formatCount(tasks.completed)}/${formatCount(tasks.total)}`,
    ...nonzero("실패", tasks.failed),
    ...nonzero("부분", tasks.partial),
    ...nonzero("건너뜀", tasks.skipped),
    ...nonzero("취소", tasks.cancelled),
    ...(opts.elapsed ? [`경과 ${opts.elapsed}`] : []),
  ].join(" · ");
}

/** "이벤트 로그, 실행 중, 3/5 태스크" — a group row's accessible name. */
export function groupAriaLabel(group: PlanGroup): string {
  return `${group.label}, ${statusLabel(group.status)}, ${doneCount(group.counts)}/${group.counts.total} 태스크`;
}

/** What a group's × does now: cancel while a task runs, skip while the rest is queued, else nothing. */
export function groupAction(group: PlanGroup): "cancel" | "skip" | null {
  if (group.counts.running > 0) return "cancel";
  if (group.counts.queued > 0) return "skip";
  return null;
}

export function taskAction(task: PlanTask): "cancel" | "skip" | null {
  if (task.status === "running") return "cancel";
  if (task.status === "queued") return "skip";
  return null;
}

/** Disabled reason of a row's × (undefined = it can run). */
export function rowActionReason(
  runActive: boolean,
  action: "cancel" | "skip" | null,
  skippable: boolean | undefined,
): string | undefined {
  if (!runActive) return NOT_RUNNING_REASON;
  if (!action) return FINISHED_TASK_REASON;
  if (skippable === false) return REQUIRED_TASK_REASON;
  return undefined;
}

/** Reason text of a task ("검사관 요청 · web"), shown for partial / cancelled / skipped tasks. */
export function taskReasonText(task: PlanTask): string {
  const reason = task.reason?.trim() ?? "";
  const actor = task.requested_by?.actor ? `요청: ${task.requested_by.actor}` : "";
  return [reason, actor].filter(Boolean).join(" · ");
}

export function durationText(ms: number | null | undefined): string {
  return typeof ms === "number" && ms >= 0 ? formatElapsed(ms) : "";
}

export function startedMs(value: string | null | undefined): number {
  return value ? Date.parse(value) : Number.NaN;
}

export type RowRef = { kind: "group"; group: PlanGroup } | { kind: "task"; group: PlanGroup; task: PlanTask };

export const rowKey = (row: RowRef) => (row.kind === "group" ? `g:${row.group.id}` : `t:${row.task.id}`);
