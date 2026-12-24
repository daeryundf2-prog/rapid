import { announce } from "../../a11y/announcer";
import { type ReviewConflict, reviewConflictsOf } from "../../api/caseDb";
import { ApiError } from "../../api/client";
import {
  type BookmarkBody,
  type CaseDbHandle,
  ensureCaseDb,
  postBookmark,
  postReviewBatch,
  type ReviewBatchAnswer,
  type ReviewBatchTarget,
  type ReviewMarkBody,
} from "../../api/collections";
import { extractRows, type RunExtractBody, type RunExtractResult } from "../../api/extract";
import type { GridRow, ReviewStatus } from "../../contracts/collection";
import type { MarkAction } from "../../contracts/viewer";
import { useAppStore } from "../../state/store";
import { emit, type TagAction, type TagSurface, tagApplied } from "../../telemetry/telemetry";
import { currentReviewer } from "../review/author";
import {
  currentVersion,
  type MarkAddress,
  noteSeenVersion,
  noteWrittenMarks,
  resolvePin,
  reviewKey,
  type WrittenMark,
} from "../review/markVersions";
import { type ConflictChoice, conflictSentence, useReviewConflict } from "../review/reviewConflict";
import { baseName, currentTimezone, str } from "./columns/common";

export type BatchAction = MarkAction | "tag" | "extract" | UnmarkAction;

/**
 * WHY: The case DB stores an undecided verdict as `unreviewed` (core/case.py REVIEW_STATUSES). Report
 * inclusion is a separate flag.
 */
export type UnmarkAction = "clear-review" | "remove-from-report";

/** WHY: Clearing a verdict must preserve bookmark tags, which may have been assigned independently. */
export function unmarkActionOf(action: string): UnmarkAction | null {
  if (action === "relevant" || action === "needs-review" || action === "excluded") return "clear-review";
  if (action === "include-in-report") return "remove-from-report";
  return null;
}

export const MARK_LABELS: Record<BatchAction, string> = {
  relevant: "관련",
  "needs-review": "재검토",
  excluded: "제외",
  "include-in-report": "보고서 포함",
  bookmark: "북마크",
  tag: "태그",
  extract: "추출",
  "clear-review": "선별 해제",
  "remove-from-report": "보고서 포함 해제",
};

/** WHY: The extraction API accepts at most 500 evidence rows per request. */
export const EXTRACT_LIMIT = 500;

/**
 * WHY: A bookmark identifies a source record by its source alias and JSON pointer. A row without that
 * address cannot be bookmarked.
 */
export function bookmarkTarget(row: GridRow): { source: string; pointer: string } | null {
  const raw = row.fields.pointer ? str(row.fields.pointer) : row.ref.locator;
  /*
   * WHY: A search locator such as "docs-index:/results/3" includes a scheme outside the source record’s
   * JSON pointer.
   */
  const pointer = raw.includes(":/") ? raw.slice(raw.indexOf(":/") + 1) : raw;
  if (!pointer.startsWith("/")) return reviewRowTarget(row);
  /*
   * WHY: The docs.json format shares the /candidates/ prefix with files (parser-quality r1), so the
   * collection, or for a run-search hit the output it came from, disambiguates them.
   */
  if (row.ref.collection === "docs") return { source: "docs", pointer };
  if (pointer.startsWith("/candidates/"))
    return { source: row.ref.source === "documents" ? "docs" : "files", pointer };
  if (pointer.startsWith("/results/")) return { source: "docs", pointer };
  if (pointer.startsWith("/events/")) return { source: "timeline", pointer };
  if (pointer.startsWith("/indicators/") || pointer.startsWith("/ioc_scanner_hits/")) {
    return { source: "indicators", pointer };
  }
  if (pointer.startsWith("/artifacts/") && row.ref.kind)
    return { source: `artifacts:${row.ref.kind}`, pointer };
  return null;
}

/**
 * WHY: A review-board bookmark points back to its original source record. Its board address identifies a
 * different row.
 */
function reviewRowTarget(row: GridRow): { source: string; pointer: string } | null {
  if (row.ref.collection !== "review") return null;
  const pointer = str(row.fields.pointer);
  if (!pointer.startsWith("/")) return null;
  const command = str(row.fields.sourceCommand);
  const fileMatch = /artifacts_([A-Za-z0-9_-]+)/.exec(baseName(str(row.fields.sourceFile)));
  if (fileMatch?.[1]) return { source: `artifacts:${fileMatch[1]}`, pointer };
  if (["files", "docs", "timeline", "indicators"].includes(command)) return { source: command, pointer };
  return null;
}

interface MarkPayload {
  review_status?: string;
  status?: string;
  include_in_report?: boolean;
  tags?: string[];
  note?: string;
}

function markBody(action: BatchAction, tag?: string): MarkPayload {
  switch (action) {
    case "relevant":
      return { review_status: "relevant", status: "relevant" };
    case "needs-review":
      return { review_status: "needs-review", status: "needs-review" };
    case "excluded":
      return { review_status: "excluded", status: "excluded", include_in_report: false };
    case "include-in-report":
      return { include_in_report: true };
    case "clear-review":
      return { review_status: "unreviewed", status: "unreviewed" };
    case "remove-from-report":
      return { include_in_report: false };
    case "tag":
      return { tags: tag ? [tag] : [] };
    default:
      return { tags: ["북마크"] };
  }
}

/** WHY: The pending verdict must show the same status and report membership that the server will store. */
export function optimisticPatch(action: BatchAction, tag?: string): (row: GridRow) => GridRow {
  return (row) => {
    switch (action) {
      case "relevant":
      case "needs-review":
        return { ...row, reviewStatus: action as ReviewStatus };
      case "excluded":
        return { ...row, reviewStatus: action, fields: { ...row.fields, includeInReport: false } };
      case "include-in-report":
        return {
          ...row,
          reviewStatus: row.reviewStatus ?? "include-in-report",
          fields: { ...row.fields, includeInReport: true },
        };
      case "clear-review":
        return {
          ...row,
          reviewStatus: row.fields.includeInReport === true ? "include-in-report" : null,
        };
      case "remove-from-report":
        return {
          ...row,
          reviewStatus: row.reviewStatus === "include-in-report" ? null : row.reviewStatus,
          fields: { ...row.fields, includeInReport: false },
        };
      case "tag":
        return tag && !row.tags.includes(tag) ? { ...row, tags: [...row.tags, tag] } : row;
      case "bookmark":
        return row.tags.includes("북마크") ? row : { ...row, tags: [...row.tags, "북마크"] };
      default:
        return row;
    }
  };
}

function isCaseDbRow(row: GridRow): boolean {
  return typeof row.ref.caseDbId === "number" && typeof row.fields.targetType === "string";
}

/**
 * WHY: The case DB needs the collection, kind and locator to distinguish source records with the same JSON
 * pointer.
 */
export function reviewLocatorTarget(
  row: GridRow,
): { collection: string; kind: string; locator: string } | null {
  // WHY: Each analysis uses its own /rows/ namespace, so the analysis ID is part of row identity.
  if (row.ref.collection === "analysis") {
    return row.ref.kind && row.ref.locator.startsWith("/rows/")
      ? { collection: "analysis", kind: row.ref.kind, locator: row.ref.locator }
      : null;
  }
  const target = bookmarkTarget(row);
  if (!target) return null;
  if (target.source.startsWith("artifacts:")) {
    return {
      collection: "artifacts",
      kind: target.source.slice("artifacts:".length),
      locator: target.pointer,
    };
  }
  return { collection: target.source, kind: "", locator: target.pointer };
}

export function reviewTargetOf(row: GridRow): ReviewBatchTarget | null {
  if (isCaseDbRow(row))
    return { target_type: str(row.fields.targetType), target_id: String(row.ref.caseDbId) };
  const located = reviewLocatorTarget(row);
  if (!located) return null;
  return located.kind
    ? { collection: located.collection, kind: located.kind, locator: located.locator }
    : { collection: located.collection, locator: located.locator };
}

async function inChunks<T>(items: T[], size: number, work: (item: T) => Promise<unknown>): Promise<void> {
  for (let i = 0; i < items.length; i += size) {
    await Promise.all(items.slice(i, i + size).map(work));
  }
}

/** WHY: The examiner needs the store that actually recorded the verdict to retrieve it later. */
export type ReviewStore = "case-db" | "bookmarks";

export interface ApplyResult {
  applied: number;
  extract?: RunExtractResult;
  /** WHY: rows that name no source file cannot be extracted, so the evidence ZIP lacks them and the result must say so. */
  withoutPath?: number;
  store?: ReviewStore;
  /**
   * WHY: Undo needs the version each verdict wrote to detect subsequent edits. Versions follow the request
   * row order.
   */
  versions?: Array<number | undefined>;
}

/**
 * WHY: F14/P1-1 pins the verdict versions the examiner saw when editing began. A changed version produces
 * a 409. A row with an unknown version has no such check.
 */
export type ExpectedVersions = ReadonlyArray<number | undefined>;

export interface ApplyOptions {
  /**
   * WHY: An edit form can pin verdict versions when it opens. An immediate action uses the versions
   * displayed at the time of the action.
   */
  expected?: ExpectedVersions;
}

/**
 * WHY: A case.json bookmark and a case DB verdict have different storage locations. The examiner needs a
 * notice when the bookmark was used.
 */
export const BOOKMARK_FALLBACK_NOTICE = "케이스 DB를 만들 수 없어 case.json 북마크에 저장했습니다";

export function storeNotice(result: ApplyResult): string {
  return result.store === "bookmarks" ? ` (${BOOKMARK_FALLBACK_NOTICE})` : "";
}

const caseDbHandles = new Map<string, Promise<CaseDbHandle | null>>();
const settledRuns = new Set<string>();

/** WHY: Reimporting a run can replace the database holding its verdicts, invalidating the cached handle. */
export function resetCaseDbHandles(): void {
  caseDbHandles.clear();
  settledRuns.clear();
}

/**
 * WHY: A first import can take minutes. Queuing a verdict warrants a different status from confirming that
 * it was written.
 */
export const CASE_DB_PREPARING_NOTICE = "케이스 DB 준비 중… 완료되면 표시가 적용됩니다";

function notifyPreparing(): void {
  announce(CASE_DB_PREPARING_NOTICE);
  useAppStore.getState().showNotice(CASE_DB_PREPARING_NOTICE);
}

function apiReason(error: ApiError): string {
  return error.message && error.message !== `HTTP ${error.status}` ? error.message : `HTTP ${error.status}`;
}

/**
 * WHY: An unavailable case DB can redirect a verdict to case.json. Authentication, network and server
 * failures must remain visible to the examiner.
 */
function caseDbHandle(runId: string): Promise<CaseDbHandle | null> {
  const cached = caseDbHandles.get(runId);
  if (cached) return cached;
  const pending = ensureCaseDb(runId).then(
    (handle) => {
      settledRuns.add(runId);
      return handle;
    },
    (error: unknown) => {
      caseDbHandles.delete(runId);
      if (error instanceof ApiError && error.status < 500 && error.status !== 401) {
        announce(`케이스 DB를 만들 수 없습니다(${apiReason(error)}). ${BOOKMARK_FALLBACK_NOTICE}`);
        return null;
      }
      throw error;
    },
  );
  caseDbHandles.set(runId, pending);
  return pending;
}

type ReviewListener = (runId: string, store: ReviewStore) => void;
const listeners = new Set<ReviewListener>();

/** WHY: Review counts and overlays must reflect the store that recorded the verdict. */
export function onReviewApplied(listener: ReviewListener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/**
 * WHY: The case DB is the canonical verdict store. Its batch endpoint resolves source locators to rows. A
 * run without a case DB can still record addressable rows as case.json bookmarks.
 */
export async function applyReviewAction(
  runId: string,
  rows: GridRow[],
  action: BatchAction,
  options: ApplyOptions & { tag?: string; surface?: TagSurface } = {},
): Promise<ApplyResult> {
  if (action === "extract") {
    const files = new Map<string, RunExtractBody["rows"][number]>();
    for (const row of rows) {
      const path = row.sourcePath;
      if (!path) {
        if (row.ref.collection === "review")
          throw new Error("원본 경로가 없는 검토 행이 있어 추출을 중단했습니다.");
        continue;
      }
      const file: RunExtractBody["rows"][number] = files.get(path) ?? { path, locator: row.ref.locator };
      if (row.ref.collection === "review") {
        file.requested_records ??= [];
        file.requested_records.push({
          item_id: row.rowKey,
          source: str(row.fields.sourceCommand),
          locator: str(row.fields.pointer),
        });
      }
      files.set(path, file);
    }
    const items = [...files.values()];
    if (items.length === 0) throw new Error("원본 경로가 있는 행이 없습니다.");
    if (items.length > EXTRACT_LIMIT) throw new Error(`한 번에 ${EXTRACT_LIMIT}건까지 추출할 수 있습니다.`);
    const extract = await extractRows(runId, { rows: items });
    return {
      applied: extract.summary.extracted_count,
      extract,
      withoutPath: rows.filter((row) => !row.sourcePath).length,
    };
  }
  const result = await applyBody(
    runId,
    rows,
    markBody(action, options.tag),
    caseDbMark(action, options.tag),
    MARK_LABELS[action],
    options.expected,
  );
  emit(
    tagApplied({
      runId,
      action: tagActionOf(action),
      rowCount: rows.length,
      surface: options.surface ?? tagSurfaceOf(rows),
      artifactType: uniformKind(rows),
      ...(action === "tag" && options.tag ? { tag: options.tag } : {}),
    }),
  );
  return result;
}

/**
 * WHY: The telemetry schema uses a fixed action vocabulary across review surfaces, including different
 * controls for the same mark.
 */
export function tagActionOf(action: Exclude<BatchAction, "extract">): TagAction {
  switch (action) {
    case "tag":
      return "tag";
    case "relevant":
      return "relevant";
    case "excluded":
      return "irrelevant";
    case "bookmark":
    case "include-in-report":
      return "bookmark";
    case "clear-review":
    case "remove-from-report":
      return "untag";
    case "needs-review":
      return "other";
    default: {
      const unreachable: never = action;
      return unreachable;
    }
  }
}

function tagSurfaceOf(rows: readonly GridRow[]): TagSurface {
  const collection = rows[0]?.ref.collection;
  return collection === "search" || collection === "timeline" ? collection : "grid";
}

/** WHY: Reporting a single artifact kind for a heterogeneous selection would misattribute the batch. */
function uniformKind(rows: readonly GridRow[]): string {
  const kinds = new Set(rows.map((row) => row.ref.kind ?? row.ref.collection));
  return kinds.size === 1 ? ([...kinds][0] ?? "other") : "mixed";
}

/**
 * WHY: A review note (X5) belongs to each selected source record and follows the same storage rules as its
 * verdict.
 */
export async function applyNote(
  runId: string,
  rows: GridRow[],
  note: string,
  options: ApplyOptions = {},
): Promise<ApplyResult> {
  const text = note.trim();
  if (!text) throw new Error("메모 내용이 비어 있습니다.");
  return applyBody(runId, rows, { note: text }, { note: text }, "메모", options.expected);
}

function caseDbMark(action: BatchAction, tag?: string): ReviewMarkBody {
  switch (action) {
    case "relevant":
    case "needs-review":
      return { status: action };
    case "excluded":
      return { status: "excluded", include_in_report: false };
    case "include-in-report":
      return { include_in_report: true };
    case "clear-review":
      return { status: "unreviewed" };
    case "remove-from-report":
      return { include_in_report: false };
    case "tag":
      return { add_tags: tag ? [tag] : [] };
    default:
      return { add_tags: ["북마크"] };
  }
}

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

/** WHY: Pending verdict versions follow the stored row identity, which may be known only by its run locator. */
function markAddress(target: ReviewBatchTarget): MarkAddress {
  return "target_type" in target
    ? { target: `${target.target_type}:${target.target_id}` }
    : { locator: reviewKey(target.collection, target.kind ?? "", target.locator) };
}

/**
 * WHY: A review-map refresh during an edit must not advance the verdict version the examiner agreed to
 * change (P1-1). Pin the displayed version at edit start, using the latest known version when the row
 * carries none.
 */
export function pinExpected(runId: string, rows: readonly GridRow[]): ExpectedVersions {
  return rows.map((row) => {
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

async function postChecked(
  runId: string,
  handle: CaseDbHandle,
  targets: ReviewBatchTarget[],
  rows: GridRow[],
  mark: ReviewMarkBody,
  label: string,
): Promise<Array<number | undefined>> {
  let answer: ReviewBatchAnswer;
  try {
    answer = await postReviewBatch(handle, targets, mark, runId);
  } catch (error) {
    const conflicts =
      error instanceof ApiError && error.status === 409 ? reviewConflictsOf(error.detail) : null;
    if (!conflicts || conflicts.length === 0) throw error;
    const choice = openConflictPrompt(runId, handle, targets, rows, mark, label, conflicts);
    throw new ReviewConflictError(conflicts, currentTimezone(), choice);
  }
  /*
   * WHY: The batch response lists case-DB targets before resolved locators. Row identity restores the
   * request order.
   */
  const written = rememberWrite(runId, answer);
  return targets.map((target) => {
    const address = markAddress(target);
    const hit = written.find((mark) =>
      "target" in address
        ? `${mark.target_type}:${mark.target_id}` === address.target
        : mark.locatorKey === address.locator,
    );
    return hit?.version;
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
      if (picked === "mine") {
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
      }
      for (const listener of listeners) listener(runId, "case-db");
      settle(picked);
    },
    abandon: () => {
      if (!followed) settle("keep");
    },
  });
  announce(`판정 충돌: ${sentence}. 저장하지 않았습니다.`, { politeness: "assertive" });
  return choice;
}

async function applyBody(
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
  const targets = rows.map(reviewTargetOf);
  const unresolved = targets.filter((t) => t === null).length;
  if (unresolved > 0) throw new Error(`출처 위치를 알 수 없는 행이 ${unresolved}건 있습니다.`);
  // WHY: A verdict entered during case import still belongs in that run’s database once it becomes available.
  const pending = caseDbHandle(runId);
  if (!settledRuns.has(runId)) notifyPreparing();
  const handle = await pending;
  let store: ReviewStore;
  let versions: Array<number | undefined> | undefined;
  if (handle) {
    /*
     * WHY: Each verdict needs reviewer attribution (E3), including the web-ui default when no author was
     * configured.
     */
    const authored: ReviewMarkBody = { ...mark, reviewer: currentReviewer() };
    /*
     * WHY: F14/P1-1 protects newer verdicts from silent overwrites. The version pin advances only for
     * edits this console observed.
     */
    const pins = expected ?? pinExpected(runId, rows);
    const checked = (targets as ReviewBatchTarget[]).map((target, index) => {
      const version = resolvePin(runId, markAddress(target), pins[index]);
      const undone = undoOf?.[index];
      const sent = version === undefined ? target : { ...target, expected_version: version };
      return undone === undefined ? sent : { ...sent, undo_of_version: undone };
    });
    versions = await postChecked(runId, handle, checked, rows, authored, label);
    store = "case-db";
  } else {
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
  for (const listener of listeners) listener(runId, store);
  return {
    applied: rows.length,
    store,
    ...(versions?.some((version) => version !== undefined) ? { versions } : {}),
  };
}

export function ensureRunCaseDb(runId: string): Promise<CaseDbHandle | null> {
  const pending = caseDbHandle(runId);
  if (!settledRuns.has(runId)) notifyPreparing();
  return pending;
}

export function notifyReviewApplied(runId: string): void {
  for (const listener of listeners) listener(runId, "case-db");
}

/**
 * WHY: F17 undo must preserve verdict fields an independent edit could have changed since the original
 * action.
 */
export function changedReviewFields(action: BatchAction): {
  status: boolean;
  report: boolean;
  tags: boolean;
} {
  switch (action) {
    case "relevant":
    case "needs-review":
    case "clear-review":
      return { status: true, report: false, tags: false };
    case "excluded":
      // WHY: Excluding evidence also removes it from the report. Undo needs both prior values.
      return { status: true, report: true, tags: false };
    case "include-in-report":
    case "remove-from-report":
      return { status: false, report: true, tags: false };
    case "bookmark":
    case "tag":
      return { status: false, report: false, tags: true };
    default:
      return { status: false, report: false, tags: false };
  }
}

const EXCLUSIVE_STATUSES: ReadonlySet<string> = new Set(["relevant", "needs-review", "excluded"]);

/**
 * WHY: The case DB stores the exclusive verdict separately from report membership and uses `unreviewed`
 * for an undecided row.
 */
export function storedStatusOf(row: GridRow): string {
  return row.reviewStatus && EXCLUSIVE_STATUSES.has(row.reviewStatus) ? row.reviewStatus : "unreviewed";
}

/**
 * WHY: Imported rows can represent report membership with a flag or a derived status. Undo must preserve
 * either representation of the evidence selection.
 */
export function inReportOf(row: GridRow): boolean {
  return row.fields.includeInReport === true || row.reviewStatus === "include-in-report";
}

/**
 * WHY: Undo callers must preserve any verdict the examiner explicitly chose to keep during conflict
 * resolution.
 */
export interface RestoreResult extends ApplyResult {
  kept: ReviewConflict[];
}

/**
 * WHY: Undo writes only the fields changed by the original verdict, preserving later notes. Rows with the
 * same prior values can share a request. The written version identifies both the version to check and the
 * verdict to reverse in history (#106 P1-1). If another examiner changed it, “keep” returns that row in
 * `kept`. Choosing “mine” records an ordinary write attributed to the person pressing Z.
 */
export async function restoreReviewState(
  runId: string,
  previous: GridRow[],
  action: BatchAction,
  written?: ExpectedVersions,
): Promise<RestoreResult> {
  const changed = changedReviewFields(action);
  const groups = new Map<
    string,
    { rows: GridRow[]; expected: Array<number | undefined>; body: MarkPayload; mark: ReviewMarkBody }
  >();
  previous.forEach((row, index) => {
    const body: MarkPayload = {};
    const mark: ReviewMarkBody = {};
    if (changed.status) {
      body.review_status = storedStatusOf(row);
      body.status = storedStatusOf(row);
      mark.status = storedStatusOf(row);
    }
    if (changed.report) {
      body.include_in_report = inReportOf(row);
      mark.include_in_report = inReportOf(row);
    }
    if (changed.tags) {
      body.tags = [...row.tags];
      mark.tags = [...row.tags];
    }
    const key = JSON.stringify(mark);
    const group = groups.get(key) ?? { rows: [], expected: [], body, mark };
    group.rows.push(row);
    group.expected.push(written?.[index]);
    groups.set(key, group);
  });
  let store: ReviewStore | undefined;
  const kept: ReviewConflict[] = [];
  for (const group of groups.values()) {
    try {
      const result = await applyBody(
        runId,
        group.rows,
        group.body,
        group.mark,
        "되돌리기",
        written ? group.expected : undefined,
        written ? group.expected : undefined,
      );
      store = result.store;
    } catch (error) {
      if (!(error instanceof ReviewConflictError)) throw error;
      /*
       * WHY: The conflict prompt already writes the accepted rows. Replaying those verdicts here would
       * create duplicate history.
       */
      store = "case-db";
      if ((await error.choice) === "keep") kept.push(...error.conflicts);
    }
  }
  return { applied: previous.length, store, kept };
}

/**
 * WHY: A local undo must restore the same verdict fields as the persisted undo, preserving the row’s other
 * fields.
 */
export function restoredPatch(before: GridRow, action: BatchAction): (row: GridRow) => GridRow {
  const changed = changedReviewFields(action);
  return (row) => {
    const next: GridRow = { ...row, fields: { ...row.fields } };
    if (changed.status || changed.report) next.reviewStatus = before.reviewStatus;
    if (changed.report) {
      if (Object.hasOwn(before.fields, "includeInReport")) {
        next.fields.includeInReport = before.fields.includeInReport;
      } else {
        delete next.fields.includeInReport;
      }
    }
    if (changed.tags) next.tags = [...before.tags];
    return next;
  };
}
