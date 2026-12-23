/**
 * Review author (AXIOM E3): the name written with tags, notes and baselines. Kept per browser
 * (localStorage through readStored/writeStored, which never throw); "web-ui" when unset, the
 * same default the console used before.
 */

import { create } from "zustand";
import { fetchWhoami } from "../../api/support";
import { readStored, writeStored } from "../../state/storage";

export const REVIEWER_STORAGE_KEY = "rapidtriage.reviewer";
export const DEFAULT_REVIEWER = "web-ui";
export const REVIEWER_MAX = 60;
export const REVIEWER_ASKED_KEY = "rapidtriage.reviewer.asked";

export function currentReviewer(): string {
  const stored = (readStored(REVIEWER_STORAGE_KEY) ?? "").trim();
  return stored || DEFAULT_REVIEWER;
}

export const useReviewerName = create<{ name: string }>(() => ({
  name: (readStored(REVIEWER_STORAGE_KEY) ?? "").trim(),
}));

/** Saves the author name (empty → back to the default). */
export function setReviewer(name: string): void {
  const clean = name.replace(/\s+/g, " ").trim().slice(0, REVIEWER_MAX);
  writeStored(REVIEWER_STORAGE_KEY, clean || null);
  useReviewerName.setState({ name: clean });
}

type AskReviewer = () => Promise<void>;

let askReviewer: AskReviewer | null = null;
let asked = false;
let asking: Promise<void> | null = null;

export function setReviewerPrompt(ask: AskReviewer | null): void {
  askReviewer = ask;
}

async function askOnce(ask: AskReviewer): Promise<void> {
  const server = await fetchWhoami().catch(() => null);
  if (!server || server.actor) return;
  await ask();
  asked = true;
  writeStored(REVIEWER_ASKED_KEY, "1");
}

export function nameReviewerOnce(): Promise<void> {
  if (asking) return asking;
  // WHY: a verdict sent from the viewer window runs here while the examiner looks there; a prompt nobody sees would hold that verdict back.
  if (!askReviewer || asked || !document.hasFocus()) return Promise.resolve();
  if (currentReviewer() !== DEFAULT_REVIEWER || readStored(REVIEWER_ASKED_KEY)) return Promise.resolve();
  asking = askOnce(askReviewer).finally(() => {
    asking = null;
  });
  return asking;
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
 * and the review board's 검토자 tooltip both say it.
 */
export function undoText(undo: UndoRecord, restoredWhen = ""): string {
  const cancelled = `${reviewerLabel(undo.undoneReviewer)} v${undo.undoneVersion} 취소`;
  const restored =
    typeof undo.restoredVersion === "number"
      ? `${reviewerLabel(undo.restoredReviewer)} v${undo.restoredVersion} 판정${restoredWhen ? `(${restoredWhen})` : ""} 복원`
      : "판정 없음으로 복원";
  return `${cancelled} → ${restored} (되돌린 사람 ${reviewerLabel(undo.actor)})`;
}
