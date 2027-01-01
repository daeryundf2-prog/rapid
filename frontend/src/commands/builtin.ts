/**
 * Built-in commands owned by the shell (S1): app, navigate, case lifecycle,
 * viewer focus. Other streams register their own groups (grid, viewer,
 * review, export) — see the S1 report for the ids reserved here.
 */

import type { QueryClient } from "@tanstack/react-query";
import { announce } from "../a11y";
import { ApiError } from "../api/client";
import { cancelRun, retryRun } from "../api/runControl";
import { controlRunPlan, runPlanQueryKey } from "../api/runPlan";
import { normalizeRunStatus, RETRYABLE_RUN_STATUSES } from "../api/runs";
import { RUNS_QUERY_KEY, type RunPlanCountsCompact, type RunWithProgress } from "../api/runsProgress";
import { COLLECTION_NODES, runDisplayName } from "../app/collections";
import { type Command, type CommandContext, KEY_MAP } from "../contracts/command";
import { conditionsCommand } from "../features/filters/conditionPanel";
import { treeEmptyCommand } from "../features/tree/treePrefs";
import { recordsKind } from "../features/viewer/fileKind";
import { focusPopout } from "../features/viewer/popout/host";
import { NO_VIEWER_REASON, stageHasPanel, stageHasViewer, stageOf } from "../router";
import { shownPath } from "../state/evidenceView";
import { topOverlay } from "../state/slices/overlays";
import { themeAnnouncement } from "../state/slices/prefs";
import { currentRun } from "../state/slices/runs";
import { useAppStore } from "../state/store";
import {
  closeTreeDrawer,
  expandViewerPane,
  focusById,
  focusGridWhenReady,
  focusMain,
  focusViewer,
  GLOBAL_SEARCH_ID,
  openTreeDrawer,
  toggleTreePanel,
} from "./paneFocus";
import { CANCEL_ALL_CONFIRM, CANCEL_RUN_CONFIRM, confirmAction, NO_RUN_REASON } from "./reasons";
import { registerCommands } from "./registry";
import { reviewCommands } from "./review";
import { focusInViewer } from "./verdict";

export { collapseViewerPane, focusGridWhenReady } from "./paneFocus";

export { NO_RUN_REASON };

const needsRun = (ctx: CommandContext) => (ctx.runId ? undefined : NO_RUN_REASON);

/** Collections "같은 출처" filters in place; any other route falls back to files. */
const ROWS_FOR_SOURCE_KEEP: ReadonlySet<string> = new Set(["files", "docs", "artifacts", "timeline"]);

export const ROWS_FOR_SOURCE_INTAKE_REASON =
  "접수 화면에는 행 목록이 없습니다. 파일·아티팩트 등 목록에서 행을 선택한 뒤 사용하세요";

export function appCommands(): Command[] {
  const store = useAppStore.getState;
  return [
    {
      id: "app.palette",
      label: "명령 팔레트",
      group: "app",
      shortcut: "Ctrl+K",
      icon: "command",
      run: () => store().setOverlay("palette", !store().paletteOpen),
    },
    {
      id: "app.help",
      label: "단축키 도움말",
      group: "app",
      shortcut: "?",
      icon: "help",
      run: () => {
        store().setOverlay("palette", false);
        store().setOverlay("help", true);
      },
    },
    {
      id: "app.close",
      label: "닫기",
      group: "app",
      shortcut: "Escape",
      icon: "close",
      // With nothing open, Esc in the (wide) viewer goes back to the same grid row (F17).
      disabledReason: () => (topOverlay(store()) || focusInViewer() ? undefined : "닫을 창이 없습니다"),
      run: () => {
        const top = topOverlay(store());
        if (!top) {
          focusMain();
          return;
        }
        // The tree drawer hands focus back to its toggle, the viewer drawer to the page.
        if (top === "treeDrawer") closeTreeDrawer();
        else store().closeTopOverlay();
        if (top === "viewerDrawer") focusMain();
      },
    },
    {
      id: "app.theme.toggle",
      label: "색상 모드 전환 (다크/라이트)",
      group: "app",
      icon: "sun",
      run: () => {
        store().toggleTheme();
        announce(themeAnnouncement(store().theme, store().systemTheme));
      },
    },
  ];
}

const STAGE_PAGES: ReadonlySet<string> = new Set(["intake", "process", "review", "outputs"]);

export function navigateCommands(): Command[] {
  const store = useAppStore.getState;
  return COLLECTION_NODES.filter((node) => !STAGE_PAGES.has(node.id)).map(
    (node): Command => ({
      id: `navigate.${node.id}`,
      label: `이동: ${node.label}`,
      group: "navigate",
      icon: node.icon,
      disabledReason: needsRun,
      run: () => {
        store().openCollection(node.id);
        focusGridWhenReady();
      },
    }),
  );
}

/** Korean disabled reasons of the run-plan controls (R4 V1, plan run-model-p2 §3.7). */
export const NOT_RUNNING_REASON = "실행 중인 처리 작업이 아닙니다";
export const NO_QUEUED_REASON = "대기 중인 항목이 없습니다";
export const FINISHED_TASK_REASON = "이미 끝난 항목입니다";
export const RETRY_REASON = "실패·취소·중단된 처리 작업만 다시 실행할 수 있습니다";
export const RESUME_REASON = "실패·취소·중단된 처리 작업만 이어서 실행할 수 있습니다";
export const RETRY_IN_FLIGHT_REASON = "이 처리 작업의 다시 실행이 이미 진행 중입니다";
export const RETRY_CONFLICT_MESSAGE =
  "이 처리 작업은 이미 다시 실행되고 있습니다. 새 처리 작업으로 이동해 확인하세요";

/** Queued tasks of a run from the runs-list `plan_counts`; null when the server sent none. */
export function queuedTaskCount(counts: RunPlanCountsCompact | null | undefined): number | null {
  if (!counts || typeof counts.tasks !== "number") return null;
  const settled =
    (counts.completed ?? 0) +
    (counts.partial ?? 0) +
    (counts.failed ?? 0) +
    (counts.skipped ?? 0) +
    (counts.cancelled ?? 0) +
    (counts.running ?? 0);
  return Math.max(0, counts.tasks - settled);
}

function retryInFlightReason(ctx: CommandContext): string | undefined {
  return ctx.runRetryInFlight ? RETRY_IN_FLIGHT_REASON : undefined;
}

function retryReason(state: ReturnType<typeof useAppStore.getState>, reason: string): string | undefined {
  return RETRYABLE_RUN_STATUSES.has(normalizeRunStatus(currentRun(state)?.status)) ? undefined : reason;
}

/** WHY: verdict: the folder of such a run holds the results and verdicts of the run that went on in it. */
function takenOverReason(state: ReturnType<typeof useAppStore.getState>): string | undefined {
  const next = currentRun(state)?.superseded_by;
  return next && state.runs.some((run) => run.run_id === next)
    ? `이 작업은 처리 작업 ${next.slice(0, 8)}에서 이어서 처리했습니다. 그 작업을 여세요`
    : undefined;
}

export function caseCommands(queryClient: QueryClient): Command[] {
  const store = useAppStore.getState;
  const refresh = () => queryClient.invalidateQueries({ queryKey: RUNS_QUERY_KEY });
  /**
   * 이어서 실행 / 처음부터 다시: one request at a time; on success the examiner follows the new
   * run (처리 stage) instead of staying on the old one with the button still enabled. A 409
   * (the run is already being retried) becomes a Korean message.
   */
  const submitRetry = async (runId: string, resume: boolean, message: string) => {
    if (store().retryPendingRunId) return;
    store().setRetryPendingRunId(runId);
    try {
      const job = await retryRun(runId, { resume });
      if (job.run_id && store().route.runId === runId) {
        store().navigate({ runId: job.run_id, collection: "process" });
      }
      announce(message);
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) throw new Error(RETRY_CONFLICT_MESSAGE);
      throw error;
    } finally {
      store().setRetryPendingRunId(null);
      await refresh();
    }
  };
  /** Plan controls: stop in-flight plan polls first so an older plan never overwrites the reply. */
  const controlPlan = async (runId: string, action: "cancel_all" | "finish") => {
    await queryClient.cancelQueries({ queryKey: runPlanQueryKey(runId) });
    const result = await controlRunPlan(runId, action);
    await queryClient.cancelQueries({ queryKey: runPlanQueryKey(runId) });
    queryClient.setQueryData(runPlanQueryKey(runId), result.plan);
  };
  return [
    {
      id: "case.cancel",
      pendingTarget: (ctx) => ctx.runId,
      label: "처리 작업 취소",
      group: "case",
      icon: "stop",
      disabledReason: (ctx) => needsRun(ctx) ?? (ctx.runIsActive ? undefined : NOT_RUNNING_REASON),
      run: async (ctx) => {
        if (!ctx.runId) return;
        if (!confirmAction(CANCEL_RUN_CONFIRM)) return;
        await cancelRun(ctx.runId);
        announce("처리 작업 취소를 요청했습니다");
        await refresh();
      },
    },
    {
      id: "case.retry",
      label: "처리 작업 다시 실행",
      group: "case",
      icon: "refresh",
      disabledReason: (ctx) =>
        needsRun(ctx) ?? retryInFlightReason(ctx) ?? retryReason(store(), RETRY_REASON),
      run: async (ctx) => {
        if (!ctx.runId) return;
        await submitRetry(ctx.runId, false, "처리 작업을 처음부터 다시 실행합니다");
      },
    },
    {
      id: "run.resume",
      label: "이어서 실행",
      group: "case",
      icon: "play",
      disabledReason: (ctx) =>
        needsRun(ctx) ??
        retryInFlightReason(ctx) ??
        retryReason(store(), RESUME_REASON) ??
        takenOverReason(store()),
      run: async (ctx) => {
        if (!ctx.runId) return;
        await submitRetry(
          ctx.runId,
          true,
          "처리 작업을 이어서 실행합니다 · 끝난 부분은 다시 쓰지 않고 이어 갑니다",
        );
      },
    },
    {
      id: "run.plan.cancelAll",
      label: "모두 취소",
      group: "case",
      icon: "stop",
      disabledReason: (ctx) => needsRun(ctx) ?? (ctx.runIsActive ? undefined : NOT_RUNNING_REASON),
      run: async (ctx) => {
        if (!ctx.runId) return;
        if (!confirmAction(CANCEL_ALL_CONFIRM)) return;
        await controlPlan(ctx.runId, "cancel_all");
        announce("남은 처리를 모두 취소합니다 · 보고서는 지금까지의 결과로 만듭니다");
        await refresh();
      },
    },
    {
      id: "run.plan.finish",
      label: "지금까지로 마치기",
      group: "case",
      icon: "check",
      disabledReason: (ctx) => {
        const missing = needsRun(ctx);
        if (missing) return missing;
        if (!ctx.runIsActive) return NOT_RUNNING_REASON;
        const queued = queuedTaskCount(currentRun(store())?.progress?.plan_counts);
        return queued === 0 ? NO_QUEUED_REASON : undefined;
      },
      run: async (ctx) => {
        if (!ctx.runId) return;
        await controlPlan(ctx.runId, "finish");
        announce("대기 중인 항목을 취소하고 지금까지의 결과로 마칩니다");
        await refresh();
      },
    },
    {
      id: "search.global",
      label: "전체 검색",
      group: "search",
      icon: "search",
      disabledReason: needsRun,
      run: () => focusById(GLOBAL_SEARCH_ID),
    },
    {
      id: "viewer.open",
      label: "뷰어로 이동",
      group: "viewer",
      shortcut: "Enter",
      icon: "panel-right",
      disabledReason: (ctx) =>
        // 접수·처리·보고 mount no viewer (S9): say so instead of silently doing nothing.
        !stageHasViewer(stageOf(store().route))
          ? NO_VIEWER_REASON
          : ctx.viewerHasTarget
            ? undefined
            : "선택된 행이 없습니다",
      run: () => {
        if (!stageHasViewer(stageOf(store().route))) return;
        // The viewer lives in its own window (U-F2): bring that window forward.
        if (focusPopout()) return;
        if (store().viewerIsDrawer) store().setOverlay("viewerDrawer", true);
        else expandViewerPane();
        focusViewer();
      },
    },
    {
      // The stage's left panel: a drawer on a narrow window (< 900px), a foldable column on a wide one.
      id: "tree.panel",
      label: "단계 패널(탐색 트리) 열기/접기",
      group: "navigate",
      shortcut: KEY_MAP.treePanel,
      icon: "sidebar",
      disabledReason: (ctx) =>
        needsRun(ctx) ??
        (stageHasPanel(stageOf(store().route)) ? undefined : "이 단계에는 왼쪽 패널이 없습니다"),
      run: () => {
        if (!store().treeIsDrawer) toggleTreePanel();
        else if (store().treeDrawerOpen) closeTreeDrawer();
        else openTreeDrawer();
      },
    },
    {
      id: "navigate.rows-for-source",
      label: "같은 출처의 다른 행",
      group: "navigate",
      icon: "filter",
      disabledReason: (ctx) => {
        if (!ctx.runId) return NO_RUN_REASON;
        // The intake dashboard has no row list: a viewer target there is a leftover from another
        // route, so "같은 출처" has nothing to act on until a collection with rows is open.
        if (store().route.collection === "intake") return ROWS_FOR_SOURCE_INTAKE_REASON;
        const { viewerTarget: target, route } = store();
        if (!target) return "뷰어에 표시된 행이 없습니다";
        if (!target.sourcePath) return "원본 파일 경로가 없는 행입니다";
        // Re-running it would change nothing (never a silent no-op, plan U3).
        if (route.q === shownPath(target.sourcePath) && ROWS_FOR_SOURCE_KEEP.has(route.collection ?? "")) {
          return "이미 이 원본에서 나온 행만 표시하고 있습니다";
        }
        return undefined;
      },
      run: () => {
        const { viewerTarget, route } = store();
        if (!viewerTarget?.sourcePath) return;
        // Same collection filtered by the source path (server path_contains where the
        // grid supports it, client filter otherwise); collections without paths fall back to files.
        const current = route.collection;
        const keep = ROWS_FOR_SOURCE_KEEP.has(current ?? "");
        store().openCollection(keep && current ? current : "files", {
          kind: current === "artifacts" ? route.kind : undefined,
          q: shownPath(viewerTarget.sourcePath),
        });
        focusGridWhenReady();
      },
    },
    {
      id: "navigate.records-of-file",
      label: "이 파일에서 뽑은 기록 보기",
      group: "navigate",
      icon: "list",
      disabledReason: (ctx) => {
        if (!ctx.runId) return NO_RUN_REASON;
        const path = store().viewerTarget?.sourcePath;
        return path && recordsKind(path) ? undefined : "뽑은 기록 목록이 없는 파일입니다";
      },
      run: () => {
        const path = store().viewerTarget?.sourcePath;
        const kind = path ? recordsKind(path) : null;
        if (!path || !kind) return;
        store().openCollection("artifacts", { kind, q: shownPath(path) });
        focusGridWhenReady();
      },
    },
  ];
}

/** Register every built-in command; returns the unregister function. */
export function registerBuiltinCommands(queryClient: QueryClient): () => void {
  return registerCommands([
    ...appCommands(),
    ...navigateCommands(),
    ...caseCommands(queryClient),
    ...reviewCommands(queryClient),
    conditionsCommand(),
    treeEmptyCommand(),
  ]);
}

/** One "case.open.{runId}" command per known run (palette: 케이스 전환). */
export function caseOpenCommands(runs: readonly RunWithProgress[]): Command[] {
  const store = useAppStore.getState;
  return runs.map(
    (run): Command => ({
      id: `case.open.${run.run_id}`,
      label: `케이스 열기: ${runDisplayName(run)}`,
      group: "case",
      icon: "folder",
      disabledReason: (ctx) => (ctx.runId === run.run_id ? "이미 열려 있는 케이스입니다" : undefined),
      run: () => store().navigate({ runId: run.run_id, collection: "intake" }),
    }),
  );
}
