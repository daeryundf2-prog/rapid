/**
 * Review author (AXIOM E3): the name written with tags, notes and baselines. Kept per browser
 * (localStorage through readStored/writeStored, which never throw); "web-ui" when unset, the
 * same default the console used before.
 */

import { readStored, writeStored } from "../../state/storage";

export const REVIEWER_STORAGE_KEY = "rapidtriage.reviewer";
export const DEFAULT_REVIEWER = "web-ui";
export const REVIEWER_MAX = 60;

export function currentReviewer(): string {
  const stored = (readStored(REVIEWER_STORAGE_KEY) ?? "").trim();
  return stored || DEFAULT_REVIEWER;
}

/** Saves the author name (empty → back to the default). */
export function setReviewer(name: string): void {
  const clean = name.replace(/\s+/g, " ").trim().slice(0, REVIEWER_MAX);
  writeStored(REVIEWER_STORAGE_KEY, clean || null);
}

/** Shown for a mark whose stored reviewer names nobody (F13). */
export const UNNAMED_REVIEWER_LABEL = "이름 없음";

/** Stored reviewer values that name no person: unset, the console's old default, the server's actor fallback. */
const UNNAMED_REVIEWERS = new Set(["", DEFAULT_REVIEWER, "local-user"]);

/** The reviewer as the board shows it: the stored name, or "이름 없음" for an empty / legacy default value. */
export function reviewerLabel(name: string | null | undefined): string {
  const clean = (name ?? "").trim();
  return UNNAMED_REVIEWERS.has(clean) ? UNNAMED_REVIEWER_LABEL : clean;
}

/** A Z write as the server records it (`review_mark_history` undo columns; re-review P2-D1). */
export interface UndoRecord {
  /** The verdict version Z cancelled and its reviewer. */
  undoneVersion: number;
  undoneReviewer: string | null | undefined;
  /** The verdict Z put back and its reviewer; `null` when the row had no verdict before. */
  restoredVersion: number | null | undefined;
  restoredReviewer: string | null | undefined;
  /** Who pressed Z (the actor of the undo write). */
  actor: string | null | undefined;
}

/**
 * "kim v2 취소 → lee v1 판정(2026-11-28 16:03 KST) 복원 (되돌린 사람 kim)": a write made by Z. Its actor is
 * whoever pressed Z; the restored verdict keeps its own author, version and time (`restoredWhen`, already
 * formatted; "" leaves it out). A Z back to no verdict reads "… → 판정 없음으로 복원 …". The 메모·이력 list
 * and the review board's 판정자 tooltip both say it.
 */
export function undoText(undo: UndoRecord, restoredWhen = ""): string {
  const cancelled = `${reviewerLabel(undo.undoneReviewer)} v${undo.undoneVersion} 취소`;
  const restored =
    typeof undo.restoredVersion === "number"
      ? `${reviewerLabel(undo.restoredReviewer)} v${undo.restoredVersion} 판정${restoredWhen ? `(${restoredWhen})` : ""} 복원`
      : "판정 없음으로 복원";
  return `${cancelled} → ${restored} (되돌린 사람 ${reviewerLabel(undo.actor)})`;
}
