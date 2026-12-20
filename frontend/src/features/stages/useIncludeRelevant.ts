/**
 * '관련 있음 N건 보고서에 포함' on the 보고 page: ask with the count, write once on the server while the page
 * shows progress, then offer a one-click undo of exactly that write.
 */

import { useState } from "react";
import { announce } from "../../a11y/announcer";
import { includeRelevantInReport, undoIncludeRelevantInReport } from "../../api/caseDb";
import { ApiError } from "../../api/client";
import { emit, tagApplied } from "../../telemetry/telemetry";
import { notifyReviewApplied, tagActionOf } from "../grid/reviewActions";
import { currentReviewer } from "../review/author";

const n = (value: number) => value.toLocaleString("ko-KR");

export type IncludeRelevantPhase = "idle" | "confirm" | "writing" | "undoing";

export interface IncludeRelevant {
  phase: IncludeRelevantPhase;
  /** The count the confirmation names (the button's count when it was pressed). */
  asked: number;
  message: { text: string; tone: "info" | "error" } | null;
  /** The last bulk include of this page, while its undo is still offered. */
  undo: { actionId: string; count: number } | null;
  ask: () => void;
  cancel: () => void;
  confirm: () => Promise<void>;
  undoLast: () => Promise<void>;
}

/**
 * WHY: one bulk write changes every 관련 있음 item at once (tens of thousands in a large case), so it is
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

  const report = (text: string, tone: "info" | "error") => {
    setMessage({ text, tone });
    announce(text, tone === "error" ? { politeness: "assertive" } : undefined);
  };
  const failed = (prefix: string, error: unknown) => {
    // WHY: a 409 wrote nothing; the checklist reloads so the button names the current count.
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
      setUndo({ actionId: result.action_id, count: result.updated_count });
      report(`관련 있음 ${n(result.updated_count)}건을 보고서에 포함했습니다.`, "info");
    } catch (error) {
      failed("보고서에 포함하지 못했습니다.", error);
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
      report(`방금 포함한 ${n(result.updated_count)}건을 보고서에서 다시 뺐습니다.`, "info");
    } catch (error) {
      // WHY: a refused undo (items changed since, or already undone) will be refused again; the button goes.
      if (error instanceof ApiError && (error.status === 409 || error.status === 404)) setUndo(null);
      failed("되돌리지 못했습니다.", error);
    } finally {
      setPhase("idle");
    }
  };
  return { phase, asked, message, undo, ask, cancel, confirm, undoLast };
}
