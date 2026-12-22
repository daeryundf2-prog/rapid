import { useMemo, useRef, useState } from "react";
import { announce } from "../../a11y/announcer";
import { formatCount } from "../grid/gridUtils";
import { applyReviewAction } from "../grid/reviewActions";
import { reportChecklist, useReviewBoardRows } from "../review/boardModel";

/** 보고 전 점검 of a run: its board rows checked, the reload, and 관련 있음 → 보고서 포함 in one press. */
export function useReportChecklist(runId: string | null) {
  const board = useReviewBoardRows(runId);
  const [including, setIncluding] = useState(false);
  const [message, setMessage] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  const checklistRef = useRef<HTMLElement>(null);
  const check = useMemo(
    () => (board.isSuccess ? reportChecklist(board.data) : null),
    [board.isSuccess, board.data],
  );
  const reloadingBoard = board.isPending || (board.isError && board.isFetching);

  const retryBoard = async () => {
    const section = checklistRef.current;
    section?.focus();
    announce("판정 목록을 다시 불러오는 중입니다.");
    const result = await board.refetch();
    if (result.isSuccess && checklistRef.current === section) {
      announce("판정 목록을 다시 불러왔습니다.");
    }
  };

  const includeRelevant = async () => {
    if (!runId || including || !check?.relevantLeftOut.length) return;
    setIncluding(true);
    setMessage(null);
    try {
      const result = await applyReviewAction(runId, check.relevantLeftOut, "include-in-report");
      const text = `관련 있음 ${formatCount(result.applied)}건을 보고서에 포함했습니다.`;
      setMessage({ text, tone: "info" });
      announce(text);
    } catch (error) {
      const text = `보고서에 포함하지 못했습니다. ${error instanceof Error ? error.message : String(error)}`;
      setMessage({ text, tone: "error" });
      announce(text, { politeness: "assertive" });
    } finally {
      setIncluding(false);
    }
  };

  return { board, check, reloadingBoard, checklistRef, retryBoard, including, includeRelevant, message };
}
