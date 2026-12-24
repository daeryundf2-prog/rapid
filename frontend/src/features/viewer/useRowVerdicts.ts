import { useEffect, useRef, useState } from "react";
import { announce } from "../../a11y";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { applyReviewAction, MARK_LABELS, storeNotice, unmarkActionOf } from "../grid/reviewActions";
import { targetAsGridRow } from "./reviewTarget";

const EXCLUSIVE = ["relevant", "needs-review", "excluded"];

interface Applied {
  key: string;
  state: string;
  actions: string[];
  cleared: string[];
}

const NOTHING_APPLIED: Applied = { key: "", state: "", actions: [], cleared: [] };

export function useRowVerdicts(target: ViewerTarget | null, row: GridRow | null, key: string) {
  const [applied, setApplied] = useState<Applied>(NOTHING_APPLIED);
  const reviewState = row
    ? JSON.stringify([row.reviewStatus, row.fields.includeInReport === true, row.tags])
    : "";
  const latestReviewState = useRef(reviewState);
  latestReviewState.current = reviewState;
  // WHY: a stored verdict can change after this button wrote it (Z, another key, another examiner); the row's review mark then says what it is.
  useEffect(() => {
    setApplied((prev) => (prev.key === key && prev.state !== reviewState ? NOTHING_APPLIED : prev));
  }, [key, reviewState]);

  const isPressed = (action: string): boolean => {
    const own = applied.key === key && applied.state === reviewState ? applied : null;
    if (own?.actions.includes(action)) return true;
    if (own?.cleared.includes(action)) return false;
    if (!row) return false;
    if (action === "bookmark") return row.tags.includes("북마크");
    if (action === "include-in-report") {
      return row.fields.includeInReport === true || row.reviewStatus === "include-in-report";
    }
    return row.reviewStatus === action;
  };

  const record = (rowKey: string, marked: readonly string[], unmarked: readonly string[]) =>
    setApplied((prev) => {
      const state = latestReviewState.current;
      const base = prev.key === rowKey && prev.state === state ? prev : NOTHING_APPLIED;
      // Review statuses are exclusive; bookmark / include-in-report accumulate.
      const gone = [...unmarked, ...marked, ...(marked.some((a) => EXCLUSIVE.includes(a)) ? EXCLUSIVE : [])];
      return {
        key: rowKey,
        state,
        actions: [...base.actions.filter((a) => !gone.includes(a)), ...marked],
        cleared: [...base.cleared.filter((a) => !gone.includes(a)), ...unmarked],
      };
    });

  const markApplied = (rowKey: string, action: string) => record(rowKey, [action], []);
  const markCleared = (rowKey: string) => record(rowKey, [], EXCLUSIVE);

  /** A pressed review toggle un-presses: status back to `unreviewed` / out of the report. */
  const unmark = async (action: string) => {
    const undo = unmarkActionOf(action);
    if (!target || !undo) return;
    try {
      const result = await applyReviewAction(target.runId, [row ?? targetAsGridRow(target)], undo, {
        surface: "viewer",
      });
      record(key, [], undo === "clear-review" ? EXCLUSIVE : [action]);
      window.dispatchEvent(new CustomEvent("rapidtriage:viewer-marked", { detail: { runId: target.runId } }));
      announce(`표시 해제됨: ${MARK_LABELS[undo]}${storeNotice(result)}`);
    } catch (error) {
      announce(`표시 해제 실패: ${error instanceof Error ? error.message : String(error)}`);
    }
  };

  return { isPressed, markApplied, markCleared, unmark };
}
