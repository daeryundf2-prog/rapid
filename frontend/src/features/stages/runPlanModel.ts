import type { PlanGroup, PlanTask, RunPlan } from "../../api/runPlan";
import { FINISHED_TASK_REASON, NOT_RUNNING_REASON } from "../../commands/builtin";
import { statusLabel } from "../../components/Badge";
import { formatElapsed } from "../../shell/runProgressText";
import { formatCount } from "../grid/gridUtils";

const AI_TOOL_KINDS: ReadonlySet<string> = new Set([
  "claude-code",
  "codex-cli",
  "gemini-cli",
  "omp-pi",
  "editor-chat",
  "agent-mcp",
  "cataly-hub",
  "dori-state",
  "herdr-sessions",
  "orca-bots",
]);

/** The collectors of AI coding tools in one row per plain state; one that runs or went wrong keeps its own row. */
export function groupedTasks(tasks: readonly PlanTask[]): Array<PlanTask & { members?: string[] }> {
  const rows: Array<PlanTask & { members?: string[] }> = [];
  const merged = new Map<string, PlanTask & { members: string[] }>();
  for (const task of tasks) {
    const plain = ["queued", "completed", "skipped"].includes(task.status);
    if (!plain || !AI_TOOL_KINDS.has(task.id.replace(/^artifacts-/, ""))) {
      rows.push(task);
      continue;
    }
    const row = merged.get(task.status);
    if (!row) {
      const first = { ...task, id: `ai-tools-${task.status}`, members: [task.id] };
      merged.set(task.status, first);
      rows.push(first);
      continue;
    }
    row.members.push(task.id);
    row.artifact_count = (row.artifact_count ?? 0) + (task.artifact_count ?? 0);
    row.duration_ms = (row.duration_ms ?? 0) + (task.duration_ms ?? 0);
  }
  for (const row of merged.values()) row.label = `AI 코딩 도구 기록 ${row.members.length}종`;
  return rows;
}

/** A required group / task (준비 · 지문 · 보고서): never skipped or cancelled alone. */
export const REQUIRED_TASK_REASON = "필수 단계는 건너뛰거나 따로 취소할 수 없습니다";

/** Completed rows of a group / task count (일부 완료 included): the progress numerator. */
export function doneCount(counts: PlanGroup["counts"]): number {
  return counts.completed + counts.partial;
}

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
