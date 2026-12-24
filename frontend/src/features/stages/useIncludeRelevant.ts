/**
 * WHY: '관련 있음 N건 보고서에 포함' on the 보고 page changes every relevant verdict's report flag at once, so
 * it asks with the count, writes once on the server while the page shows progress, then offers a one-click
 * undo of exactly that write, also after a reload (the server names the last undoable write).
 */

import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { announce } from "../../a11y/announcer";
import {
  fetchLastIncludeRelevant,
  includeRelevantInReport,
  undoIncludeRelevantInReport,
} from "../../api/caseDb";
import { ApiError } from "../../api/client";
import { emit, tagApplied } from "../../telemetry/telemetry";
import { notifyReviewApplied, tagActionOf } from "../grid/reviewActions";
import { currentReviewer } from "../review/author";

const n = (value: number) => value.toLocaleString("ko-KR");

/** WHY: the `action_id` of a 500 `bulk-write-committed` answer (the verdict include was saved), else null. */
function committedActionId(error: unknown): string | null {
  if (!(error instanceof ApiError) || error.status !== 500) return null;
  const detail = error.detail as { code?: unknown; action_id?: unknown } | null;
  if (!detail || typeof detail !== "object" || detail.code !== "bulk-write-committed") return null;
  return typeof detail.action_id === "string" && detail.action_id ? detail.action_id : null;
}

export type IncludeRelevantPhase = "idle" | "confirm" | "writing" | "undoing";

export interface IncludeRelevant {
  phase: IncludeRelevantPhase;
  /** WHY: the confirmation names the verdict count the button showed when it was pressed. */
  asked: number;
  message: { text: string; tone: "info" | "error" } | null;
  /**
   * WHY: the last bulk include, kept while its undo is offered; verdicts are never undone. `earlier`: the
   * server named it (made before this page was opened), so the button does not say "방금".
   */
  undo: { actionId: string; count: number; earlier: boolean } | null;
  ask: () => void;
  cancel: () => void;
  confirm: () => Promise<void>;
  undoLast: () => Promise<void>;
  /**
   * WHY: the server's last undoable bulk include could not be read (e.g. a 503 while the SQLite case DB is busy); the
   * page says so instead of silently showing no undo, and `recheckLast` asks again.
   */
  lastUnknown: boolean;
  lastChecking: boolean;
  recheckLast: () => void;
}

/**
 * WHY: one bulk write changes every 관련 있음 verdict item at once (tens of thousands in a large case), so it is
 * confirmed with its count first and can be taken back in one click; `refetchSummary` reloads the
 * checklist after a 409 so the button names the count the server holds.
 */
export function useIncludeRelevant(
  runId: string | null,
  shown: number,
  refetchSummary: () => void,
): IncludeRelevant {
  const [phase, setPhase] = useState<IncludeRelevantPhase>("idle");
  const [asked, setAsked] = useState(0);
  const [message, setMessage] = useState<IncludeRelevant["message"]>(null);
  const [undo, setUndo] = useState<IncludeRelevant["undo"]>(null);
  const last = useQuery({
    queryKey: ["report-include-relevant-last", runId],
    queryFn: ({ signal }) => fetchLastIncludeRelevant(runId as string, signal),
    enabled: Boolean(runId),
    retry: false,
  });
  const lastAction = last.data?.action ?? null;
  const lastUnknown = last.isError && !undo;
  useEffect(() => {
    // WHY: after a reload the undo of the last bulk include is still offered; a verdict write this page made wins.
    if (lastAction)
      setUndo(
        (current) => current ?? { actionId: lastAction.action_id, count: lastAction.count, earlier: true },
      );
  }, [lastAction]);

  const report = (text: string, tone: "info" | "error") => {
    setMessage({ text, tone });
    announce(text, tone === "error" ? { politeness: "assertive" } : undefined);
  };
  const failed = (prefix: string, error: unknown) => {
    // WHY: a 409 wrote nothing; the checklist reloads so the button names the current verdict count.
    if (error instanceof ApiError && error.status === 409) refetchSummary();
    report(`${prefix} ${error instanceof Error ? error.message : String(error)}`, "error");
  };

  const ask = () => {
    if (phase !== "idle" || !shown) return;
    setAsked(shown);
    setMessage(null);
    setPhase("confirm");
  };
  const cancel = () => {
    if (phase === "confirm") setPhase("idle");
  };
  const confirm = async () => {
    if (!runId || phase !== "confirm") return;
    setPhase("writing");
    announce(`관련 있음 ${n(asked)}건을 보고서에 포함하는 중입니다.`);
    try {
      // WHY: one server write with the verdict count on the button: no mark list is loaded or sent.
      const result = await includeRelevantInReport(runId, asked, currentReviewer());
      emit(
        tagApplied({
          runId,
          action: tagActionOf("include-in-report"),
          rowCount: result.updated_count,
          surface: "grid",
          artifactType: "mixed",
        }),
      );
      notifyReviewApplied(runId);
      setUndo({ actionId: result.action_id, count: result.updated_count, earlier: false });
      report(`관련 있음 ${n(result.updated_count)}건을 보고서에 포함했습니다.`, "info");
    } catch (error) {
      const committed = committedActionId(error);
      if (!committed) {
        failed("보고서에 포함하지 못했습니다.", error);
        return;
      }
      // WHY: a 500 `bulk-write-committed` means the case DB committed the verdict include (only a finishing step failed), so the write stands: reload the tallies and offer its undo.
      notifyReviewApplied(runId);
      refetchSummary();
      const refreshed = await last.refetch();
      const action = refreshed.data?.action;
      const count = action?.action_id === committed ? action.count : asked;
      setUndo({ actionId: committed, count, earlier: false });
      const errorId =
        error instanceof Error ? (error.message.match(/\((오류 (?:기록|번호) [^)]+)\)\s*$/)?.[0] ?? "") : "";
      report(
        `관련 있음 ${n(count)}건을 보고서에 포함했습니다. 마무리 중 오류가 나 집계와 되돌리기를 다시 읽었습니다.${errorId ? ` ${errorId}` : ""}`,
        "info",
      );
    } finally {
      setPhase("idle");
    }
  };
  const undoLast = async () => {
    if (!runId || !undo || phase !== "idle") return;
    setPhase("undoing");
    try {
      const result = await undoIncludeRelevantInReport(runId, undo.actionId, currentReviewer());
      notifyReviewApplied(runId);
      setUndo(null);
      void last.refetch();
      report(
        `${undo.earlier ? "마지막으로" : "방금"} 포함한 ${n(result.updated_count)}건을 보고서에서 다시 뺐습니다.`,
        "info",
      );
    } catch (error) {
      // WHY: a refused undo (a verdict or report flag changed since, or already undone) is refused again.
      if (error instanceof ApiError && (error.status === 409 || error.status === 404)) {
        setUndo(null);
        void last.refetch();
      }
      failed("되돌리지 못했습니다.", error);
    } finally {
      setPhase("idle");
    }
  };
  return {
    phase,
    asked,
    message,
    undo,
    ask,
    cancel,
    confirm,
    undoLast,
    lastUnknown,
    lastChecking: last.isFetching,
    recheckLast: () => void last.refetch(),
  };
}
