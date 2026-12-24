/**
 * Citation text and review-mark routing for a ViewerTarget.
 */

import { isArchiveEntryPath } from "../../api/viewer";
import { writeUndoable } from "../../commands/verdict";
import type { GridRow } from "../../contracts/collection";
import type { MarkAction, ViewerTarget } from "../../contracts/viewer";
import { evidenceTime, exactEvidenceTime } from "../../utils/time";
import { timestampKindLabel } from "../../utils/timeKinds";
import { caseCitationParts } from "../case/caseLink";
import { derivedOriginOf } from "../derived/store";
import { DERIVED_TABLE_LABELS } from "../derived/tables";
import { flagCitation, rowFlags } from "../flags/flags";
import { rowTimeZone } from "../grid/columns/common";
import { type ApplyResult, applyReviewAction, resetCaseDbHandles } from "../grid/reviewActions";
import { fieldTimeZone, layoutFields, recordIdentifier, recordLayout } from "./fieldSheets";
import { formatOffset } from "./hex";
import { markDisabledReason, targetAsGridRow } from "./reviewTarget";

export const MARK_LABELS: Record<MarkAction, string> = {
  relevant: "관련 있음",
  "needs-review": "재검토",
  excluded: "제외",
  "include-in-report": "보고서 포함",
  bookmark: "북마크",
};

export const MARK_ORDER: MarkAction[] = [
  "relevant",
  "needs-review",
  "excluded",
  "include-in-report",
  "bookmark",
];

export function locatorText(target: ViewerTarget): string {
  const { ref } = target;
  return [ref.collection, ref.kind, ref.locator].filter(Boolean).join(":");
}

/** The record's identifier and time for citations ("EventRecordID 1001", evidence-format time + kind). */
export function recordCitationParts(row: GridRow | null | undefined, tz: string): string[] {
  if (!row) return [];
  const parts: string[] = [];
  const id = recordIdentifier(row);
  if (id) parts.push(`레코드=${id.label} ${id.value}`);
  const fields = layoutFields(row);
  if (fields.source_offset_unit === "line" && typeof fields.source_offset === "number") {
    parts.push(`원본 줄=${fields.source_offset}`);
  }
  if (row.artifactType === "execution-feature-usage" || row.artifactType === "registry-taskband-pin") {
    if (typeof fields.key_path === "string") parts.push(`키=${fields.key_path}`);
    if (typeof fields.value_name === "string") parts.push(`값=${fields.value_name}`);
    if (typeof fields.value_data_offset === "number") {
      parts.push(`값 내부 오프셋=${formatOffset(fields.value_data_offset)}`);
    }
  }
  if (typeof fields.record_sha256 === "string") parts.push(`레코드 sha256=${fields.record_sha256}`);
  const time = recordTime(row, tz);
  if (time) parts.push(`시각=${time.kind ? `${time.kind}: ` : ""}${time.text}`);
  return parts;
}

/**
 * The record's own time and what it means ("마지막 방문", "생성"): the core time field of the
 * record sheet, else the row time with its `timestamp_kind`; null when nothing parses.
 */
export function recordTime(
  row: GridRow | null | undefined,
  tz: string,
): { kind: string; text: string } | null {
  if (!row) return null;
  const fields = layoutFields(row);
  const layout = recordLayout(row);
  const entry = layout.core.find((e) => e.format === "time" && evidenceTime(scalarOf(e.raw), tz) !== null);
  const value = entry ? scalarOf(entry.raw) : row.timestamp;
  const sourceZone = entry ? fieldTimeZone(fields, entry.key, entry.raw) : rowTimeZone(row);
  const reading = exactEvidenceTime(value, tz, { sourceZone });
  if (!reading) return null;
  const own =
    !entry || entry.key === "timestamp" ? (fields.timestamp_kind ?? fields.timestamp_label) : undefined;
  const kind = typeof own === "string" && own ? own : (entry?.timeKind ?? "");
  return { kind: kind ? (entry?.label ?? timestampKindLabel(kind)) : "", text: reading.display };
}

function scalarOf(value: unknown): string | number | null {
  return typeof value === "string" || typeof value === "number" ? value : null;
}

/**
 * One-line citation: path + container sha256 + locator (+ record id + record time when the row is
 * known) + run id (+ byte range / sqlite row when highlighted).
 */
export function buildCitation(
  target: ViewerTarget,
  sha256: string | null,
  row?: GridRow | null,
  tz = "utc",
): string {
  // WHY: source-metadata hashes the ZIP itself for an `archive.zip::member` path, so that sha256 is the container's.
  const container =
    (row && target.ref.collection === "artifacts") || isArchiveEntryPath(target.sourcePath ?? "");
  const parts = [
    // 사건=… 증거=… first when the run belongs to a case (AXIOM adoption E1).
    ...caseCitationParts(target.runId),
    `원본=${target.sourcePath ?? "(원본 경로 없음)"}`,
    `${container ? "컨테이너 sha256" : "sha256"}=${sha256 || "미계산"}`,
    `위치=${locatorText(target)}`,
    ...recordCitationParts(row, tz),
    `처리 작업=${target.runId}`,
  ];
  // 통합 보기 (axiom-adoption §3.2): the row was opened from a derived table value.
  const origin = derivedOriginOf(target.runId, target.ref);
  if (origin) parts.push(`통합=통합:${DERIVED_TABLE_LABELS[origin.table]}/${origin.normalized}`);
  // 특이사항 (U-F6): each flag as `rule_id@version (evidence field=value, …)`.
  const flags = rowFlags(row);
  if (flags.length) parts.push(`특이사항=${flags.map((flag) => flagCitation(flag)).join(" | ")}`);
  const highlight = target.highlight;
  if (highlight?.offset !== undefined) {
    const end = highlight.offset + Math.max((highlight.length ?? 1) - 1, 0);
    parts.push(`바이트=${formatOffset(highlight.offset)}-${formatOffset(end)}`);
  }
  if (highlight?.table) {
    parts.push(
      `테이블=${highlight.table}${highlight.rowid !== undefined ? `#rowid ${highlight.rowid}` : ""}`,
    );
  }
  return parts.join("; ");
}

// ---------------------------------------------------------------------------
// Review marks
// ---------------------------------------------------------------------------

/**
 * Apply a mark through the shared review implementation (case-db review-batch or case.json
 * bookmark). `row`: the grid row the viewer shows for `target`; its mark version is what the
 * examiner saw, so a decision someone else made since is a conflict, not an overwrite (P1-1).
 */
export async function applyMark(
  target: ViewerTarget,
  action: MarkAction,
  row?: GridRow | null,
): Promise<ApplyResult> {
  const reason = markDisabledReason(target, action);
  if (reason) throw new Error(reason);
  // Without the grid row the earlier state is unknown, so there is nothing Z could put back.
  return row
    ? writeUndoable(target.runId, [row], action, { surface: "viewer" })
    : applyReviewAction(target.runId, [targetAsGridRow(target)], action, { surface: "viewer" });
}

/** Tests: forget the per-run case-db handles cached by the shared review implementation. */
export function clearCaseDbCache(): void {
  resetCaseDbHandles();
}
