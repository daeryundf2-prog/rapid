import type { StateCreator } from "zustand";
import type { RunWithProgress } from "../../api/runsProgress";
import type { AppState } from "../store";

export const ACTIVE_RUN_STATUSES: ReadonlySet<string> = new Set(["queued", "running"]);

export interface RunsSlice {
  /** Latest GET /api/runs payload (kept fresh by `useRunsPoll`). */
  runs: RunWithProgress[];
  runsStatus: "loading" | "ok" | "error";
  runsUnauthorized: boolean;
  setRuns: (runs: RunWithProgress[]) => void;
  setRunsStatus: (status: RunsSlice["runsStatus"]) => void;
  setRunsUnauthorized: (unauthorized: boolean) => void;
  /** Run whose 이어서 실행 / 처음부터 다시 request is in flight (one at a time). */
  retryPendingRunId: string | null;
  setRetryPendingRunId: (runId: string | null) => void;
}

export const createRunsSlice: StateCreator<AppState, [], [], RunsSlice> = (set) => ({
  runs: [],
  runsStatus: "loading",
  runsUnauthorized: false,
  setRuns: (runs) => set({ runs, runsStatus: "ok", runsUnauthorized: false }),
  setRunsStatus: (runsStatus) => set({ runsStatus }),
  setRunsUnauthorized: (runsUnauthorized) => set({ runsUnauthorized }),
  retryPendingRunId: null,
  setRetryPendingRunId: (retryPendingRunId) => set({ retryPendingRunId }),
});

export function isRunActive(run: { status?: unknown } | null | undefined): boolean {
  return !!run && ACTIVE_RUN_STATUSES.has(String(run.status));
}

export function currentRun(state: Pick<AppState, "route" | "runs">): RunWithProgress | null {
  const { runId } = state.route;
  return runId ? (state.runs.find((r) => r.run_id === runId) ?? null) : null;
}

/** WHY: a changed re-import keeps the run ID; the appended transition, not the second-resolution timestamp, marks the new artifact revision. */
export function artifactRunRevision(state: Pick<AppState, "runs">, runId: string | null): string | null {
  if (!runId) return null;
  const run = state.runs.find((item) => item.run_id === runId);
  return run?.origin === "imported"
    ? (run.transition_log_profile?.head_hash ?? run.updated_at ?? null)
    : null;
}

export function anyRunActive(state: Pick<AppState, "runs">): boolean {
  return state.runs.some(isRunActive);
}

/**
 * True while the run cannot be resumed / restarted again: a retry request for it is in flight,
 * or a retry of it (`retry_of_run_id`) is still queued or running.
 */
export function runRetryInFlight(
  state: Pick<AppState, "runs" | "retryPendingRunId">,
  runId: string | null,
): boolean {
  if (!runId) return false;
  if (state.retryPendingRunId === runId) return true;
  return state.runs.some((r) => r.retry_of_run_id === runId && isRunActive(r));
}
