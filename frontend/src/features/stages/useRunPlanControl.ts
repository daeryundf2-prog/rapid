import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { announce } from "../../a11y";
import {
  controlRunPlan,
  FINISHED_TASK_STATUSES,
  type PlanControlAction,
  type PlanTarget,
  type RunPlan,
  runPlanQueryKey,
} from "../../api/runPlan";
import { RUNS_QUERY_KEY } from "../../api/runsProgress";
import { CANCEL_ALL_CONFIRM, confirmAction } from "../../commands/reasons";
import { statusLabel } from "../../components/Badge";
import { useAppStore } from "../../state/store";
import { formatCount } from "../grid/gridUtils";

/**
 * Polite announcements of finished groups (one sentence per poll: "이벤트 로그 그룹 완료 ·
 * 48,120건") and refreshes of what they feed: when the completed task count grows, the run tree
 * and the artifact pages refetch. The first plan of a run is history, not news.
 */
export function useRunPlanTransitions(runId: string | null, plan: RunPlan | undefined): void {
  const queryClient = useQueryClient();
  const previous = useRef<{ runId: string | null; groups: Map<string, string>; done: number } | null>(null);
  useEffect(() => {
    if (!plan || !runId) return;
    const before = previous.current?.runId === runId ? previous.current : null;
    const done = plan.counts.tasks.completed + plan.counts.tasks.partial;
    previous.current = { runId, groups: new Map(plan.groups.map((g) => [g.id, String(g.status)])), done };
    if (!before) return;
    const sentences: string[] = [];
    let failed = false;
    for (const group of plan.groups) {
      const old = before.groups.get(group.id);
      if (!old || FINISHED_TASK_STATUSES.has(old) || !FINISHED_TASK_STATUSES.has(String(group.status)))
        continue;
      const rows =
        typeof group.artifact_count === "number" &&
        (group.status === "completed" || group.status === "partial")
          ? ` · ${formatCount(group.artifact_count)}건`
          : "";
      sentences.push(`${group.label} 그룹 ${statusLabel(String(group.status))}${rows}`);
      if (group.status === "failed") failed = true;
    }
    if (sentences.length) announce(sentences.join(", "), { politeness: failed ? "assertive" : "polite" });
    if (done > before.done) {
      void queryClient.invalidateQueries({ queryKey: ["run-tree", runId] });
      void queryClient.invalidateQueries({ queryKey: ["collection", runId, "artifacts"] });
    }
  }, [runId, plan, queryClient]);
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Sends one skip / cancel / finish request at a time and says how it went; `busy` while it runs. */
export function useRunPlanControl(runId: string) {
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const send = async (action: PlanControlAction, targets: PlanTarget[] | undefined, what: string) => {
    if (action === "cancel_all" && !confirmAction(CANCEL_ALL_CONFIRM)) return;
    setBusy(true);
    try {
      // An in-flight plan poll that resolves after the reply would put the old plan back.
      await queryClient.cancelQueries({ queryKey: runPlanQueryKey(runId) });
      const result = await controlRunPlan(runId, action, targets);
      await queryClient.cancelQueries({ queryKey: runPlanQueryKey(runId) });
      queryClient.setQueryData(runPlanQueryKey(runId), result.plan);
      void queryClient.invalidateQueries({ queryKey: RUNS_QUERY_KEY });
      if (result.rejected.length) {
        const message = `${what} 거부: ${result.rejected.map((item) => item.reason).join(" · ")}`;
        useAppStore.getState().showNotice(message, "error");
        announce(message, { politeness: "assertive" });
      } else {
        announce(`${what} 요청을 보냈습니다`);
      }
    } catch (error) {
      const message = `${what} 실패: ${errorText(error)}`;
      useAppStore.getState().showNotice(message, "error");
      announce(message, { politeness: "assertive" });
    } finally {
      setBusy(false);
    }
  };
  return { busy, send };
}

export type SendPlanControl = ReturnType<typeof useRunPlanControl>["send"];
