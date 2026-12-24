import { useEffect, useRef, useState } from "react";
import { announce } from "../../a11y";
import { writeUndoable } from "../../commands/verdict";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { applyReviewAction, MARK_LABELS, storeNotice, unmarkActionOf } from "../grid/reviewActions";
import { targetAsGridRow } from "./reviewTarget";
import { announceViewerMark } from "./viewerMarked";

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

  // The button's own memory only bridges the time until the row says it: once the row's stored
  // verdict changes (saved, undone with Z, changed by a key), the row is right.
  const stored = row
    ? JSON.stringify([row.reviewStatus, row.tags.includes("북마크"), row.fields.includeInReport === true])
    : null;
  const seen = useRef({ key, stored });
  useEffect(() => {
    const before = seen.current;
    seen.current = { key, stored };
    if (before.key === key && before.stored !== stored) setApplied({ key: "", actions: [], cleared: [] });
  }, [key, stored]);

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

  const clearActions = (rowKey: string, clears: string[]) =>
    setApplied((prev) => {
      const base = appliedTo(prev, rowKey);
      return {
        key: rowKey,
        actions: base.actions.filter((a) => !clears.includes(a)),
        cleared: [...base.cleared.filter((a) => !clears.includes(a)), ...clears],
      };
    });

  const markCleared = (rowKey: string) => clearActions(rowKey, EXCLUSIVE);

  /** A pressed review toggle un-presses: status back to `unreviewed` / out of the report. */
  const unmark = async (action: string) => {
    const undo = unmarkActionOf(action);
    if (!target || !undo) return;
    try {
      const result = row
        ? await writeUndoable(target.runId, [row], undo, { surface: "viewer" })
        : await applyReviewAction(target.runId, [targetAsGridRow(target)], undo, { surface: "viewer" });
      clearActions(key, undo === "clear-review" ? EXCLUSIVE : [action]);
      announceViewerMark(target.runId);
      announce(`표시 해제됨: ${MARK_LABELS[undo]}${storeNotice(result)}`);
    } catch (error) {
      announce(`표시 해제 실패: ${error instanceof Error ? error.message : String(error)}`);
    }
  };

  return { isPressed, markApplied, markCleared, unmark };
}
