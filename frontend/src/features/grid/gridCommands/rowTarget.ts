import type { GridRow } from "../../../contracts/collection";
import type { ViewerMode, ViewerTarget } from "../../../contracts/viewer";
import { shownPath } from "../../../state/evidenceView";
import { caseCitationParts } from "../../case/caseLink";
import type { RowFocusRequest } from "../../review/rowSource";
import { recordCitationParts } from "../../viewer/citation";
import { currentTimezone, isRecord } from "../columns/common";

export function buildViewerTarget(runId: string, row: GridRow, mode?: ViewerMode): ViewerTarget {
  const highlight = row.fields.highlight as ViewerTarget["highlight"] | undefined;
  // Rows that point at a decoded record open on it first (meta), hex second (F18): artifact rows,
  // and timeline events that carry their source artifact record.
  const isArtifact =
    row.ref.collection === "artifacts" ||
    row.ref.locator.startsWith("/artifacts/") ||
    (row.ref.collection === "timeline" && isRecord(row.fields.sourceRecord));
  // Rows may ask for a mode (analysis carve hits open their source in hex at the offset).
  const rowMode =
    typeof row.fields.viewerMode === "string" ? (row.fields.viewerMode as ViewerMode) : undefined;
  const preferred = mode ?? rowMode ?? (isArtifact ? "meta" : undefined);
  return {
    ref: row.ref,
    runId,
    sourcePath: row.sourcePath,
    ...(row.fields.isDirectory === true ? { isDirectory: true, preferredMode: "meta" as const } : {}),
    ...(preferred && row.fields.isDirectory !== true ? { preferredMode: preferred } : {}),
    ...(highlight ? { highlight } : {}),
  };
}

/**
 * Display index a RowFocusRequest lands on, else why not: "end" (no such row: end of the list,
 * none unjudged, the key is not in the list) or "unloaded" (the 미판정 search reached rows not
 * loaded yet; `rowAt` returns undefined for those — it stops there instead of guessing).
 */
export function rowFocusTarget(
  request: RowFocusRequest,
  focus: number,
  count: number,
  rowAt: (index: number) => GridRow | undefined,
): number | "end" | "unloaded" {
  if (count === 0) return "end";
  if (request.key !== undefined) {
    for (let i = 0; i < count; i += 1) if (rowAt(i)?.rowKey === request.key) return i;
    return "end";
  }
  let from = Math.max(focus, 0);
  const after = request.after?.length ? new Set(request.after) : null;
  if (after) {
    let seen = 0;
    for (let i = 0; i < count && seen < after.size; i += 1) {
      const key = rowAt(i)?.rowKey;
      if (key !== undefined && after.has(key)) {
        from = i;
        seen += 1;
      }
    }
  }
  if (request.unreviewed) {
    for (let i = from + 1; i < count; i += 1) {
      const row = rowAt(i);
      if (!row) return "unloaded";
      if (!row.reviewStatus && !after?.has(row.rowKey)) return i;
    }
    return "end";
  }
  const next = from + (request.step ?? 1);
  return next < 0 || next >= count ? "end" : next;
}

/** How far a followed row may have shifted (rows judged out of a filtered list in one batch). */
const FOLLOW_WINDOW = 512;

/**
 * The display index of the row the list moved to by key (verdict advance, review P1-2): when
 * judged rows leave a filtered / status-sorted list the rows below shift up, so the position the
 * cursor was given now holds another row. Finds `key` near `focus` (nearest first); `focus` when
 * the row is still there or gone.
 */
export function followFocusKey(
  key: string,
  focus: number,
  count: number,
  rowAt: (index: number) => GridRow | undefined,
): number {
  if (focus < 0 || rowAt(focus)?.rowKey === key) return focus;
  for (let d = 1; d <= FOLLOW_WINDOW; d += 1) {
    if (focus - d >= 0 && rowAt(focus - d)?.rowKey === key) return focus - d;
    if (focus + d < count && rowAt(focus + d)?.rowKey === key) return focus + d;
    if (focus - d < 0 && focus + d >= count) break;
  }
  return focus;
}

/**
 * Grid citation: (사건 번호 · 증거 번호 when the run belongs to a case), path, locator, (container)
 * sha256, then the record id and record time.
 */
export function citationText(row: GridRow, runId?: string | null): string {
  const parts = [
    ...caseCitationParts(runId),
    row.sourcePath ? shownPath(row.sourcePath, runId) : row.title,
    `[${row.ref.collection}:${row.ref.locator}]`,
  ];
  if (row.sha256)
    parts.push(`${row.ref.collection === "artifacts" ? "컨테이너 sha256" : "sha256"}=${row.sha256}`);
  const record = recordCitationParts(row, currentTimezone());
  if (record.length) parts.push(...record);
  else if (row.timestamp) parts.push(row.timestamp);
  return parts.join(" ");
}
