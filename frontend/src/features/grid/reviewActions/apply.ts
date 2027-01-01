import type { ReviewConflict } from "../../../api/caseDb";
import type { ReviewMarkBody } from "../../../api/collections";
import type { GridRow } from "../../../contracts/collection";
import { emit, type TagSurface, tagApplied } from "../../../telemetry/telemetry";
import {
  type BatchAction,
  caseDbMark,
  changedReviewFields,
  inReportOf,
  MARK_LABELS,
  type MarkPayload,
  markBody,
  storedStatusOf,
  tagActionOf,
} from "./marks";
import { BOOKMARK_FALLBACK_NOTICE, type ReviewStore } from "./store";
import { type ApplyResult, applyBody, type ExpectedVersions, ReviewConflictError } from "./write";

export interface ApplyOptions {
  /**
   * WHY: An edit form can pin verdict versions when it opens. An immediate action uses the versions
   * displayed at the time of the action.
   */
  expected?: ExpectedVersions;
}

export function storeNotice(result: ApplyResult): string {
  return result.store === "bookmarks" ? ` (${BOOKMARK_FALLBACK_NOTICE})` : "";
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
    /* WHY: a verdict given before the list had its stored verdicts does not know the one it replaced. The server does, and
       puts it back when the request names only the version. */
    const unknown = written?.[index] !== undefined && typeof row.fields.markVersion !== "number";
    if (changed.status && !unknown) {
      body.review_status = storedStatusOf(row);
      body.status = storedStatusOf(row);
      mark.status = storedStatusOf(row);
    }
    if (changed.report && !unknown) {
      body.include_in_report = inReportOf(row);
      mark.include_in_report = inReportOf(row);
    }
    if (changed.tags && !unknown) {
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
