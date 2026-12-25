import type { GridRow } from "../../contracts/collection";
import type { MarkAction, ViewerTarget } from "../../contracts/viewer";
import { reviewTargetOf } from "../grid/reviewActions";

/** case.json bookmark source (search.normalize_bookmark_source aliases). */
export function bookmarkSource(target: ViewerTarget): string | null {
  const { collection, kind } = target.ref;
  switch (collection) {
    case "files":
    case "docs":
    case "timeline":
    case "indicators":
      return collection;
    case "artifacts":
      return kind ? `artifacts:${kind}` : null;
    default:
      return null;
  }
}

/**
 * JSON pointer into the run output the bookmark API resolves. Locators that
 * are already pointers ("/candidates/894", "/events/278261") pass through;
 * "artifacts_x:row:N" → "/artifacts/N"; "doc:N" → "/results/N" (CASE_SOURCE_ROWS).
 */
export function bookmarkPointer(target: ViewerTarget): string | null {
  const locator = target.ref.locator;
  if (locator.startsWith("/")) return locator;
  const row = locator.match(/:row:(\d+)$/);
  if (row && target.ref.collection === "artifacts") return `/artifacts/${row[1]}`;
  const doc = locator.match(/^doc:(\d+)$/);
  if (doc && target.ref.collection === "docs") return `/results/${doc[1]}`;
  return null;
}

/** case-db REVIEW_TARGET_TABLES key for a persisted row. */
export function caseDbTargetType(target: ViewerTarget): string | null {
  switch (target.ref.collection) {
    case "artifacts":
      return "artifact";
    case "timeline":
      return "event";
    case "files":
      return "file_record";
    case "docs":
      return "indexed_document";
    case "review":
      // Review-board rows from the case DB: "case-db:<target_type>:<target_id>".
      return /^case-db:([a-z_]+):/.exec(target.ref.locator)?.[1] ?? null;
    default:
      return null;
  }
}

export function markDisabledReason(target: ViewerTarget | null, action: MarkAction): string | undefined {
  if (!target) return "뷰어에 표시된 행이 없습니다.";
  // Same routing as the write path: a case-db id or a run-output locator the case DB resolves.
  if (reviewTargetOf(targetAsGridRow(target))) return undefined;
  return action === "bookmark"
    ? "이 행은 북마크할 수 있는 위치 정보(locator)가 없습니다."
    : "이 행은 리뷰 표시를 저장할 위치 정보(locator)가 없습니다.";
}

/**
 * The ViewerTarget as the GridRow shape the shared review implementation
 * (features/grid/reviewActions.ts `applyReviewAction`) expects: the bookmark
 * pointer and the case-db target type are resolved here, so the grid batch
 * bar, the viewer toolbar and the R/X/I/B · 1–5 keys post identical requests.
 */
export function targetAsGridRow(target: ViewerTarget): GridRow {
  const pointer = bookmarkPointer(target);
  const targetType = caseDbTargetType(target);
  // WHY: verdict undo: The target alone does not say how the row was judged before: Z cannot put a mark on it back.
  const fields: Record<string, unknown> = { reviewStateUnknown: true };
  if (pointer) fields.pointer = pointer;
  if (target.ref.caseDbId !== undefined && targetType) fields.targetType = targetType;
  return {
    rowKey: target.ref.kind
      ? `${target.ref.collection}:${target.ref.kind}:${target.ref.locator}`
      : `${target.ref.collection}:${target.ref.locator}`,
    ref: target.ref,
    title: target.sourcePath ?? target.ref.locator,
    sourcePath: target.sourcePath,
    timestamp: null,
    artifactType: null,
    provider: null,
    sha256: null,
    reviewStatus: null,
    tags: [],
    fields,
  };
}
