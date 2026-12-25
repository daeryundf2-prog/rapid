import type { ReviewConflict } from "../../../api/caseDb";
import type { ReviewMarkBody } from "../../../api/collections";
import { extractRows, type RunExtractBody } from "../../../api/extract";
import type { GridRow } from "../../../contracts/collection";
import { emit, type TagSurface, tagApplied } from "../../../telemetry/telemetry";
import { type MarkPlace, recordMark } from "../../review/undoLog";
import { str } from "../columns/common";
import {
  type BatchAction,
  caseDbMark,
  changedReviewFields,
  inReportOf,
  MARK_LABELS,
  type MarkPayload,
  markBody,
  optimisticPatch,
  storedStatusOf,
  tagActionOf,
  verdictLabel,
} from "./marks";
import { BOOKMARK_FALLBACK_NOTICE, type ReviewStore } from "./store";
import { type ApplyResult, applyBody, type ExpectedVersions, ReviewConflictError } from "./write";

/** WHY: The extraction API accepts at most 500 evidence rows per request. */
export const EXTRACT_LIMIT = 500;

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

function extractSources(rows: readonly GridRow[]): RunExtractBody["rows"] {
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
  return [...files.values()];
}

/**
 * WHY: The case DB is the canonical verdict store. Its batch endpoint resolves source locators to rows. A
 * run without a case DB can still record addressable rows as case.json bookmarks.
 */
export async function applyReviewAction(
  runId: string,
  rows: GridRow[],
  action: BatchAction,
  options: ApplyOptions & {
    tag?: string;
    surface?: TagSurface;
    focusKey?: string | null;
    place?: MarkPlace;
  } = {},
): Promise<ApplyResult> {
  if (action === "extract") {
    const items = extractSources(rows);
    if (items.length === 0) throw new Error("원본 경로가 있는 행이 없습니다.");
    if (items.length > EXTRACT_LIMIT) throw new Error(`한 번에 ${EXTRACT_LIMIT}건까지 추출할 수 있습니다.`);
    const extract = await extractRows(runId, { rows: items });
    return { applied: extract.summary.extracted_count, extract };
  }
  const result = await recordMark(
    {
      runId,
      rows,
      action,
      label: verdictLabel(action, options.tag),
      patch: optimisticPatch(action, options.tag),
      focusKey: options.focusKey,
      place: options.place,
    },
    () =>
      applyBody(
        runId,
        rows,
        markBody(action, options.tag),
        caseDbMark(action, options.tag),
        MARK_LABELS[action],
        options.expected,
      ),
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
