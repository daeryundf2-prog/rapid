import { announce } from "../../../a11y/announcer";
import { type ReviewConflict, reviewConflictsOf } from "../../../api/caseDb";
import { ApiError } from "../../../api/client";
import {
  type BookmarkBody,
  type CaseDbHandle,
  postBookmark,
  postReviewBatch,
  type ReviewBatchAnswer,
  type ReviewBatchTarget,
  type ReviewMarkBody,
} from "../../../api/collections";
import type { RunExtractResult } from "../../../api/extract";
import type { GridRow } from "../../../contracts/collection";
import { currentReviewer, nameReviewerOnce } from "../../review/author";
import {
  currentVersion,
  noteSeenVersion,
  noteWrittenMarks,
  resolvePin,
  reviewKey,
  trackReviewWrite,
  type WrittenMark,
} from "../../review/markVersions";
import { type ConflictChoice, conflictSentence, useReviewConflict } from "../../review/reviewConflict";
import { currentTimezone } from "../columns/common";
import type { MarkPayload } from "./marks";
import { bookmarkTarget, markAddress, reviewTargetOf } from "./rowTargets";
import {
  ensureRunCaseDb,
  notifyReviewApplied,
  type ReviewStore,
  refuseReplacedRun,
  replacementsOf,
} from "./store";

async function inChunks<T>(items: T[], size: number, work: (item: T) => Promise<unknown>): Promise<void> {
  for (let i = 0; i < items.length; i += size) {
    await Promise.all(items.slice(i, i + size).map(work));
  }
}

export interface ApplyResult {
  applied: number;
  extract?: RunExtractResult;
  store?: ReviewStore;
  /**
   * WHY: Undo needs the version each verdict wrote to detect subsequent edits. Versions follow the request
   * row order.
   */
  versions?: Array<number | undefined>;
  /** WHY: rows (by position) that already had the value: the server stored no new verdict for them. */
  unchanged?: number[];
}

/**
 * WHY: F14/P1-1 pins the verdict versions the examiner saw when editing began. A changed version produces
 * a 409. A row with an unknown version has no such check.
 */
export type ExpectedVersions = ReadonlyArray<number | undefined>;

/**
 * WHY: A 409 (F14) means another examiner changed the verdict before this write. The form waits for the
 * conflict prompt to finish its write. Choosing “keep” preserves the draft, while “mine” marks it saved
 * (P3-4).
 */
export class ReviewConflictError extends Error {
  readonly conflicts: ReviewConflict[];
  readonly choice: Promise<ConflictChoice>;

  constructor(conflicts: ReviewConflict[], tz: string, choice: Promise<ConflictChoice>) {
    const first = conflicts[0];
    const more = conflicts.length > 1 ? ` 외 ${conflicts.length - 1}건` : "";
    super(
      `${first ? conflictSentence(first, tz) : "다른 판정이 먼저 저장됨"}${more}. 저장하지 않았습니다. 내 판정으로 바꿀지 고르세요.`,
    );
    this.name = "ReviewConflictError";
    this.conflicts = conflicts;
    this.choice = choice;
  }
}

/**
 * WHY: A review-map refresh during an edit must not advance the verdict version the examiner agreed to
 * change (P1-1). Pin the displayed version at edit start, using the latest known version when the row
 * carries none.
 */
export function pinExpected(runId: string, rows: readonly GridRow[]): ExpectedVersions {
  return rows.map((row) => {
    if (row.fields.reviewUnknown) return undefined;
    if (typeof row.fields.markVersion === "number") return row.fields.markVersion;
    const target = reviewTargetOf(row);
    return target ? currentVersion(runId, markAddress(target)) : undefined;
  });
}

function sameTarget(conflict: ReviewConflict, target: ReviewBatchTarget): boolean {
  if ("target_type" in target) {
    return target.target_type === conflict.target_type && target.target_id === conflict.target_id;
  }
  return (
    target.collection === conflict.collection &&
    target.locator === conflict.locator &&
    (target.kind ?? "") === (conflict.kind ?? "")
  );
}

/**
 * WHY: A subsequent edit must recognize this console’s own verdict version (P3-2). The locator comes from
 * the mark or from the target at the same index in the batch response.
 */
export function rememberWrite(
  runId: string,
  answer: {
    marks?: ReadonlyArray<Record<string, unknown>>;
    targets?: ReadonlyArray<Record<string, unknown>>;
  },
): WrittenMark[] {
  const marks = Array.isArray(answer.marks) ? answer.marks : [];
  const targets = Array.isArray(answer.targets) ? answer.targets : [];
  const written: WrittenMark[] = [];
  marks.forEach((mark, index) => {
    const at = typeof mark.locator === "string" ? mark : targets[index];
    const { target_type: type, target_id: id, version, previous_version: previous } = mark;
    if (typeof type !== "string" || typeof id !== "string") return;
    if (typeof version !== "number" || typeof previous !== "number") return;
    const locatorKey =
      at && typeof at.collection === "string" && typeof at.locator === "string"
        ? reviewKey(at.collection, typeof at.kind === "string" ? at.kind : "", at.locator)
        : null;
    written.push({ target_type: type, target_id: id, previous_version: previous, version, locatorKey });
  });
  noteWrittenMarks(runId, written);
  return written;
}

/** WHY: `null` where the server kept the version: the row already had the value, so an undo would take back an older verdict. */
type StoredVersion = number | null | undefined;

async function postChecked(
  runId: string,
  handle: CaseDbHandle,
  targets: ReviewBatchTarget[],
  rows: GridRow[],
  mark: ReviewMarkBody,
  label: string,
): Promise<StoredVersion[]> {
  const seen = replacementsOf(runId);
  let answer: ReviewBatchAnswer;
  try {
    answer = await postReviewBatch(handle, targets, mark, runId);
  } catch (error) {
    const conflicts =
      error instanceof ApiError && error.status === 409 ? reviewConflictsOf(error.detail) : null;
    if (!conflicts || conflicts.length === 0) throw error;
    refuseReplacedRun(runId, seen);
    const choice = openConflictPrompt(runId, handle, targets, rows, mark, label, conflicts);
    throw new ReviewConflictError(conflicts, currentTimezone(), choice);
  }
  /*
   * WHY: The batch response lists case-DB targets before resolved locators. Row identity restores the
   * request order.
   */
  if (replacementsOf(runId) !== seen) return [];
  const written = rememberWrite(runId, answer);
  return targets.map((target) => {
    const address = markAddress(target);
    const hit = written.find((mark) =>
      "target" in address
        ? `${mark.target_type}:${mark.target_id}` === address.target
        : mark.locatorKey === address.locator,
    );
    return hit && hit.version === hit.previous_version ? null : hit?.version;
  });
}

function openConflictPrompt(
  runId: string,
  handle: CaseDbHandle,
  targets: ReviewBatchTarget[],
  rows: GridRow[],
  mark: ReviewMarkBody,
  label: string,
  conflicts: ReviewConflict[],
): Promise<ConflictChoice> {
  const conflictOf = (target: ReviewBatchTarget) => conflicts.find((c) => sameTarget(c, target));
  const others = targets.filter((target) => !conflictOf(target));
  const sentence = conflictSentence(conflicts[0] as ReviewConflict, currentTimezone());
  let settle: (choice: ConflictChoice) => void = () => {};
  const choice = new Promise<ConflictChoice>((resolve) => {
    settle = resolve;
  });
  /*
   * WHY: A third edit can open a fresh verdict conflict. The replacement prompt must resolve the original
   * choice.
   */
  let followed = false;
  useReviewConflict.getState().open({
    runId,
    conflicts,
    titles: conflicts.map((c) => rows[targets.findIndex((target) => sameTarget(c, target))]?.title ?? ""),
    others: others.length,
    action: label,
    ...(typeof mark.note === "string" ? { mine: { note: mark.note } } : {}),
    resolve: async (picked) => {
      /*
       * WHY: The examiner has now seen the conflicting verdict version. Future writes can use that version
       * as their expectation.
       */
      for (const target of targets) {
        const conflict = conflictOf(target);
        if (conflict && "expected_version" in target && typeof target.expected_version === "number")
          noteSeenVersion(runId, markAddress(target), target.expected_version, conflict.current.version);
      }
      /*
       * WHY: An undo that names only a version cannot be turned into a new verdict: the one to put back is not known here.
       */
      const unknown = Object.keys(mark).every((field) => field === "reviewer");
      if (picked === "mine" && !unknown) {
        /*
         * WHY: P3-D1 permits undo only against the current verdict. Overwriting another examiner’s
         * decision is a new write against the version shown in the conflict prompt.
         */
        const again = targets.map((target) => {
          const conflict = conflictOf(target);
          if (!conflict) return target;
          const { undo_of_version: _undone, ...rest } = target;
          return { ...rest, expected_version: conflict.current.version };
        });
        followed = true;
        try {
          await postChecked(runId, handle, again, rows, mark, label);
        } catch (error) {
          if (error instanceof ReviewConflictError) void error.choice.then(settle);
          else followed = false;
          throw error;
        }
        announce(`내 판정으로 바꿨습니다: ${label} ${targets.length}건.`);
      } else {
        const keptRows = rows.filter((_, index) => !conflictOf(targets[index] as ReviewBatchTarget));
        if (others.length > 0) await postChecked(runId, handle, others, keptRows, mark, label);
        announce(
          others.length > 0
            ? `다른 판정 ${conflicts.length}건은 그대로 두고 나머지 ${others.length}건에 적용했습니다(${label}).`
            : "다른 판정을 그대로 두었습니다.",
        );
        if (picked === "mine")
          announce("되돌릴 판정을 알 수 없어 바꾸지 않았습니다. 행을 확인하고 직접 고치세요.", {
            politeness: "assertive",
          });
      }
      notifyReviewApplied(runId);
      settle(unknown ? "keep" : picked);
    },
    abandon: () => {
      if (!followed) settle("keep");
    },
  });
  announce(`판정 충돌: ${sentence}. 저장하지 않았습니다.`, { politeness: "assertive" });
  return choice;
}

export function applyBody(runId: string, ...write: BodyWrite): Promise<ApplyResult> {
  return trackReviewWrite(runId, writeBody(runId, ...write));
}

type BodyWrite = Parameters<typeof writeBody> extends [string, ...infer Rest] ? Rest : never;

async function writeBody(
  runId: string,
  rows: GridRow[],
  body: MarkPayload,
  mark: ReviewMarkBody,
  /*
   * WHY: The conflict prompt names the pending verdict action so the examiner knows which change they are
   * resolving.
   */
  label = "판정",
  expected?: ExpectedVersions,
  /*
   * WHY: The verdict history needs the original version to attribute an undo to the decision it reverses
   * (re-review P2).
   */
  undoOf?: ExpectedVersions,
): Promise<ApplyResult> {
  const displayed = currentReviewer();
  const targets = rows.map(reviewTargetOf);
  const unresolved = targets.filter((t) => t === null).length;
  if (unresolved > 0) throw new Error(`출처 위치를 알 수 없는 행이 ${unresolved}건 있습니다.`);
  const seen = replacementsOf(runId);
  // WHY: A verdict entered during case import still belongs in that run’s database once it becomes available.
  const handle = await ensureRunCaseDb(runId);
  let store: ReviewStore;
  let versions: StoredVersion[] = [];
  if (handle) {
    /*
     * WHY: F14/P1-1 protects newer verdicts from silent overwrites. The version pin advances only for
     * edits this console observed.
     */
    const pins = expected ?? pinExpected(runId, rows);
    const reviewer = await nameReviewerOnce(displayed);
    refuseReplacedRun(runId, seen);
    /*
     * WHY: Each verdict needs reviewer attribution (E3), including the web-ui default when no author was
     * configured.
     */
    const authored: ReviewMarkBody = { ...mark, reviewer };
    const checked = (targets as ReviewBatchTarget[]).map((target, index) => {
      // WHY: A batch verdict must detect a concurrent note even when the reviewer never saw it.
      const pin = pins[index];
      const version =
        mark.note !== undefined && pin === undefined ? 0 : resolvePin(runId, markAddress(target), pin);
      const undone = undoOf?.[index];
      const sent = version === undefined ? target : { ...target, expected_version: version };
      return undone === undefined ? sent : { ...sent, undo_of_version: undone };
    });
    versions = await postChecked(runId, handle, checked, rows, authored, label);
    store = "case-db";
  } else {
    refuseReplacedRun(runId, seen);
    const bookmarkRows = rows.filter((r) => bookmarkTarget(r) !== null);
    if (bookmarkRows.length !== rows.length) {
      throw new Error("케이스 DB를 만들 수 없고 이 행은 북마크 위치 정보도 없습니다.");
    }
    await inChunks(bookmarkRows, 8, (row) => {
      const target = bookmarkTarget(row) as { source: string; pointer: string };
      const payload: BookmarkBody = { source: target.source, pointer: target.pointer };
      if (body.review_status) payload.review_status = body.review_status;
      if (typeof body.include_in_report === "boolean") payload.include_in_report = body.include_in_report;
      if (body.tags) payload.tags = body.tags;
      if (body.note) payload.note = body.note;
      return postBookmark(runId, payload);
    });
    store = "bookmarks";
  }
  notifyReviewApplied(runId, store);
  return {
    applied: rows.length,
    store,
    ...(versions.some((version) => version !== undefined)
      ? { versions: versions.map((version) => version ?? undefined) }
      : {}),
    ...(versions.includes(null)
      ? { unchanged: versions.flatMap((v, index) => (v === null ? [index] : [])) }
      : {}),
  };
}
