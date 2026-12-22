import { useState } from "react";
import { announce } from "../../a11y";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { applyReviewAction, MARK_LABELS, storeNotice, unmarkActionOf } from "../grid/reviewActions";
import { targetAsGridRow } from "./reviewTarget";

const EXCLUSIVE = ["relevant", "needs-review", "excluded"];

interface Applied {
  key: string;
  actions: string[];
  cleared: string[];
}

function appliedTo(applied: Applied, key: string): Applied {
  return applied.key === key ? applied : { key, actions: [], cleared: [] };
}

export function useRowVerdicts(target: ViewerTarget | null, row: GridRow | null, key: string) {
  const [applied, setApplied] = useState<Applied>({ key: "", actions: [], cleared: [] });

  const isPressed = (action: string): boolean => {
    if (applied.key === key && applied.actions.includes(action)) return true;
    if (applied.key === key && applied.cleared.includes(action)) return false;
    if (!row) return false;
    if (action === "bookmark") return row.tags.includes("북마크");
    if (action === "include-in-report") {
      return row.fields.includeInReport === true || row.reviewStatus === "include-in-report";
    }
    return row.reviewStatus === action;
  };

  const markApplied = (rowKey: string, action: string) =>
    setApplied((prev) => {
      const base = appliedTo(prev, rowKey);
      // Review statuses are exclusive; bookmark / include-in-report accumulate.
      const kept = EXCLUSIVE.includes(action)
        ? base.actions.filter((a) => !EXCLUSIVE.includes(a))
        : base.actions;
      return {
        key: rowKey,
        actions: [...kept.filter((a) => a !== action), action],
        cleared: base.cleared.filter((a) => a !== action),
      };
    });

  const markCleared = (rowKey: string) =>
    setApplied((prev) => ({
      key: rowKey,
      actions: appliedTo(prev, rowKey).actions.filter((a) => !EXCLUSIVE.includes(a)),
      cleared: EXCLUSIVE,
    }));

  /** A pressed review toggle un-presses: status back to `unreviewed` / out of the report. */
  const unmark = async (action: string) => {
    const undo = unmarkActionOf(action);
    if (!target || !undo) return;
    try {
      const result = await applyReviewAction(target.runId, [row ?? targetAsGridRow(target)], undo, {
        surface: "viewer",
      });
      setApplied((prev) => {
        const base = appliedTo(prev, key);
        const clears = undo === "clear-review" ? EXCLUSIVE : [action];
        return {
          key,
          actions: base.actions.filter((a) => !clears.includes(a)),
          cleared: [...base.cleared.filter((a) => !clears.includes(a)), ...clears],
        };
      });
      announce(`표시 해제됨: ${MARK_LABELS[undo]}${storeNotice(result)}`);
    } catch (error) {
      announce(`표시 해제 실패: ${error instanceof Error ? error.message : String(error)}`);
    }
  };

  return { isPressed, markApplied, markCleared, unmark };
}
