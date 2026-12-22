import type { RunWithProgress } from "../api/runsProgress";
import { formatCount } from "../features/grid/gridUtils";
import { isRunActive } from "../state/slices/runs";

export function formatElapsed(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  const total = Math.floor(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const mm = String(m).padStart(2, "0");
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

/** Heartbeat age after which a running run reads "응답 없음" (the server's `stale` threshold). */
export const STALE_HEARTBEAT_MS = 90_000;

/**
 * Run-plan progress (R4 V1): "그룹 7/23 · 태스크 19/36 · 실행 중: 이벤트 로그(12,340행) · 건너뜀 3".
 * `groups` / `tasks` of `plan_counts` are totals; the rest are task counts. The finished-group
 * count is shown only when the server sends one (`groups_done`).
 */
export function planProgressText(progress: RunWithProgress["progress"]): string {
  const counts = progress?.plan_counts;
  if (!counts || typeof counts.tasks !== "number") return "";
  const parts: string[] = [];
  if (typeof counts.groups === "number") {
    parts.push(
      typeof counts.groups_done === "number"
        ? `그룹 ${formatCount(counts.groups_done)}/${formatCount(counts.groups)}`
        : `그룹 ${formatCount(counts.groups)}`,
    );
  }
  const finished =
    (counts.completed ?? 0) +
    (counts.partial ?? 0) +
    (counts.failed ?? 0) +
    (counts.skipped ?? 0) +
    (counts.cancelled ?? 0);
  parts.push(`태스크 ${formatCount(finished)}/${formatCount(counts.tasks)}`);
  const current = (progress?.current ?? []).slice(0, 3);
  if (current.length) {
    parts.push(
      `실행 중: ${current
        .map((task) => {
          const label = task.label || task.task;
          return typeof task.rows_so_far === "number"
            ? `${label}(${formatCount(task.rows_so_far)}행)`
            : label;
        })
        .join(", ")}`,
    );
  } else if (progress?.running?.length) {
    parts.push(
      `실행 중: ${progress.running.slice(0, 3).join(", ")}${progress.running.length > 3 ? " 외" : ""}`,
    );
  }
  if (counts.skipped) parts.push(`건너뜀 ${formatCount(counts.skipped)}`);
  if (counts.cancelled) parts.push(`취소 ${formatCount(counts.cancelled)}`);
  if (counts.failed) parts.push(`실패 ${formatCount(counts.failed)}`);
  return parts.join(" · ");
}

/**
 * "응답 없음 · 마지막 신호 3분 전" when an active run's heartbeat stopped (server `stale`, or the
 * heartbeat is older than 90 s); "" otherwise.
 */
export function staleText(run: RunWithProgress, now: number): string {
  if (!isRunActive(run)) return "";
  const beat = run.progress?.heartbeat_at ? Date.parse(run.progress.heartbeat_at) : Number.NaN;
  const age = Number.isFinite(beat) ? now - beat : Number.NaN;
  const stale = run.progress?.stale === true || (Number.isFinite(age) && age > STALE_HEARTBEAT_MS);
  if (!stale) return "";
  if (!Number.isFinite(age)) return "응답 없음";
  const minutes = Math.max(1, Math.floor(age / 60_000));
  return `응답 없음 · 마지막 신호 ${formatCount(minutes)}분 전`;
}

/** Plain-language progress line for a run (also the live-region sentence). */
export function progressText(run: RunWithProgress): string {
  const p = run.progress;
  const plan = planProgressText(p);
  if (plan) return plan;
  const parts: string[] = [];
  if (p?.stage) parts.push(p.stage);
  if (typeof p?.total_count === "number" && p.total_count > 0) {
    parts.push(`provider ${p.completed_count ?? 0}/${p.total_count}`);
  }
  if (p?.running?.length)
    parts.push(`실행 중: ${p.running.slice(0, 3).join(", ")}${p.running.length > 3 ? " 외" : ""}`);
  return parts.join(" · ");
}
