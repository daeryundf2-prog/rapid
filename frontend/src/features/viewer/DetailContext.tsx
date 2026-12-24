/**
 * WHY: Examiners need to see who set a verdict before overwriting it. Attribution comes from
 * the mark in `/review-map`; the detailed audit history is fetched only when unfolded.
 */

import { useId, useState } from "react";
import type { ReviewMapMark } from "../../api/caseDb";
import { getReviewHistory } from "../../api/reviewTools";
import { runCommand } from "../../commands/registry";
import { isVerdictStatus, VerdictShape } from "../../components/VerdictGlyph";
import type { GridRow } from "../../contracts/collection";
import { KEY_MAP } from "../../contracts/command";
import { Icon } from "../../icons";
import { keyLabel } from "../../shortcuts";
import { useTimezone } from "../../state/hooks";
import { formatMinute } from "../../utils/time";
import { type ListPosition, useGridLocalStore } from "../grid/adapter";
import { currentTimezone, REVIEW_LABELS, rowMark, toReviewStatus } from "../grid/columns/common";
import { reviewLocatorTarget } from "../grid/reviewActions";
import { rowReviewKey } from "../grid/reviewMap";
import { reviewerLabel, undoText } from "../review/author";
import { currentVersion } from "../review/markVersions";
import { HistoryItem } from "../review/NotePanel";
import { useAsync } from "./useAsync";

const n = (value: number) => value.toLocaleString("ko-KR");
const NOT_CURSOR_ROW = "이 행은 지금 표의 커서 행이 아닙니다. 표에서 행을 고르세요";

export function positionText(position: ListPosition): string {
  return `${n(position.index + 1)} / ${n(position.count)}${position.more ? "+" : ""}`;
}

export interface VerdictLine {
  status: { id: string; label: string } | null;
  /**
   * WHY: Undo restores the earlier verdict's author; the undo actor is a separate fact.
   */
  by: string;
  at: string;
  /**
   * WHY: A bookmark or report-flag change updates the mark timestamp without establishing who made
   * that change; the stored reviewer may still be the earlier verdict's author.
   */
  lastChange: boolean;
  changes: number;
  undoBy: string;
  undo: string;
  /** WHY: An unconfirmed verdict must not be attributed to the previous mark's author. */
  pending: boolean;
}

function isMark(value: unknown): value is ReviewMapMark {
  return typeof value === "object" && value !== null && typeof (value as ReviewMapMark).status === "string";
}

export function rowReviewMark(row: GridRow): ReviewMapMark | null {
  return isMark(row.fields.reviewMark) ? row.fields.reviewMark : null;
}

function minute(value: string | undefined, tz: string): string {
  const ms = value ? Date.parse(value) : Number.NaN;
  return Number.isNaN(ms) ? "" : formatMinute(ms, tz);
}

/**
 * WHY: A locally known version newer than the stored mark means verdict provenance is not confirmed,
 * even when the visible status matches.
 */
export function verdictLine(
  row: GridRow,
  tz: string = currentTimezone(),
  knownVersion?: number,
): VerdictLine {
  const status = rowMark(row);
  const mark = rowReviewMark(row);
  const changes = typeof mark?.change_count === "number" ? mark.change_count : 0;
  const none = { status, by: "", at: "", lastChange: false, changes, undoBy: "", undo: "", pending: false };
  if (!mark) return none;
  const stored = mark.status === "unreviewed" ? null : toReviewStatus(mark.status);
  const verdict = row.reviewStatus !== null && row.reviewStatus !== "include-in-report";
  const bookmarked = (tags: readonly string[]) => tags.some((tag) => tag === "북마크" || tag === "bookmark");
  // WHY: Divergent verdicts or bookmarks indicate an unconfirmed write; the report flag can stay stale after the server clears it.
  const unread =
    (verdict && stored !== row.reviewStatus) ||
    bookmarked(row.tags) !== bookmarked(mark.tags) ||
    (typeof mark.version === "number" && knownVersion !== undefined && knownVersion > mark.version);
  if (unread) return { ...none, pending: true };
  if (!verdict) {
    // WHY: The mark's timestamp can change without a new verdict, and a tag deletion can leave the prior reviewer in place.
    return status ? { ...none, at: minute(mark.updated_at, tz), lastChange: true } : none;
  }
  const undo = mark.undo_of;
  if (undo) {
    // WHY: An undo actor and the restored verdict's author are different facts, and older records may lack the latter.
    const actor = undo.actor ?? mark.status_by;
    const restored = typeof undo.restored_version === "number";
    return {
      ...none,
      by: restored ? reviewerLabel(undo.restored_reviewer) : "",
      at: restored ? minute(undo.restored_at, tz) : "",
      undoBy: reviewerLabel(actor),
      // WHY: Missing restored-version provenance must not be described as restoring an empty verdict.
      undo: restored
        ? undoText(
            {
              undoneVersion: undo.undone_version,
              undoneReviewer: undo.undone_reviewer,
              restoredVersion: undo.restored_version,
              restoredReviewer: undo.restored_reviewer,
              actor,
            },
            minute(undo.restored_at, tz),
          )
        : `${reviewerLabel(undo.undone_reviewer)} v${undo.undone_version} 취소 (되돌린 사람 ${reviewerLabel(actor)})`,
    };
  }
  return { ...none, by: reviewerLabel(mark.status_by), at: minute(mark.status_at, tz) };
}

export function DetailContext({ row, runId }: { row: GridRow; runId: string }) {
  const { timezone } = useTimezone();
  const position = useGridLocalStore((s) => s.listPosition);
  const gridRunId = useGridLocalStore((s) => s.route.runId);
  const here = gridRunId === runId && position?.runId === runId && position.rowKey === row.rowKey;
  const [open, setOpen] = useState(false);
  const historyId = useId();
  const mark = rowReviewMark(row);
  const locator = rowReviewKey(row);
  // WHY: version 0 comes only from a complete review map, so this row was never judged and has no history. A write of this console is newer than that map.
  const neverJudged =
    !mark && row.fields.markVersion === 0 && !(locator && currentVersion(runId, { locator }));
  const target = mark ? `${mark.target_type}:${mark.target_id}` : null;
  const line = verdictLine(row, timezone, target ? currentVersion(runId, { target }) : undefined);
  /**
   * WHY: A source record locator can be shared by separate targets; use the mark's case-DB identity
   * when available. Cleared marks still have history by run-output locator; fallback bookmarks do not.
   */
  const historyTarget = mark
    ? { target_type: mark.target_type, target_id: mark.target_id }
    : row.ref.collection === "review"
      ? null
      : reviewLocatorTarget(row);
  // WHY: Hidden marks still change version; refresh any open verdict history when that version changes.
  const hiddenVersion = typeof row.fields.markVersion === "number" ? row.fields.markVersion : "";
  const history = useAsync(
    open && historyTarget ? `${runId}|${row.rowKey}|${mark?.version ?? hiddenVersion}|${line.changes}` : null,
    (signal) => getReviewHistory(runId, historyTarget ?? { collection: "", locator: "" }, signal),
  );

  const words: string[] = [];
  if (line.pending) words.push("저장 확인 중");
  else if (line.lastChange) words.push(`마지막 변경 ${line.at}`);
  else if (line.by) words.push(line.by, line.at);
  if (line.undoBy) words.push(`Z로 되돌림(${line.undoBy})`);
  if (line.changes > 0) words.push(`변경 ${n(line.changes)}회`);
  // A verdict and the report flag are two decisions: the line names both.
  const alsoReported = row.fields.includeInReport === true && line.status?.id !== "include-in-report";
  const summary = [
    line.status?.label ?? "판정 없음",
    ...(alsoReported ? [REVIEW_LABELS["include-in-report"]] : []),
    ...words.filter(Boolean),
  ].join(" · ");

  return (
    <div className="detail-context" data-testid="detail-context">
      <div className="detail-context-row">
        <p className="detail-verdict" title={line.undo || undefined}>
          {line.status && isVerdictStatus(line.status.id) ? <VerdictShape status={line.status.id} /> : null}
          <span>{summary}</span>
        </p>
        {historyTarget && !neverJudged ? (
          <button
            type="button"
            className="viewer-button detail-history-toggle"
            aria-expanded={open}
            aria-controls={open ? historyId : undefined}
            onClick={() => setOpen(!open)}
          >
            <Icon name={open ? "chevron-down" : "chevron-right"} />
            판정 이력
          </button>
        ) : null}
        {position ? (
          /**
           * WHY: The viewer and grid can report different row identities during navigation or filtering.
           * Keep focus on the controls, but do not move a cursor on a different source record.
           */
          // biome-ignore lint/a11y/useSemanticElements: a labelled group of two buttons and a count, not a form fieldset
          <div className="detail-position" role="group" aria-label="지금 조건의 목록에서 위치">
            <span
              className="detail-position-text"
              title={
                here ? "지금 조건(필터·정렬)의 목록에서 이 행의 위치" : "이 행은 지금 표의 커서 행이 아닙니다"
              }
            >
              {here ? positionText(position) : "–"}
            </span>
            <StepButton
              label={`이전 행 (${keyLabel(KEY_MAP.rowUp)})`}
              icon="chevron-up"
              reason={!here ? NOT_CURSOR_ROW : position.index === 0 ? "첫 행입니다" : undefined}
              command="navigate.row.prev"
            />
            <StepButton
              label={`다음 행 (${keyLabel(KEY_MAP.rowDown)})`}
              icon="chevron-down"
              // WHY: More source records may match than are loaded; J cannot step past the loaded rows here.
              reason={
                !here
                  ? NOT_CURSOR_ROW
                  : position.index + 1 >= position.count
                    ? position.more
                      ? "불러온 행의 끝입니다. 뒤에 행이 더 있을 수 있습니다"
                      : "마지막 행입니다"
                    : undefined
              }
              command="navigate.row.next"
            />
          </div>
        ) : null}
      </div>
      {open && historyTarget ? (
        <div id={historyId} className="detail-history">
          {history.status === "loading" || history.status === "idle" ? (
            <p className="detail-history-note">판정 이력을 읽는 중…</p>
          ) : null}
          {history.status === "error" ? (
            <p className="detail-history-note">판정 이력을 읽지 못했습니다: {history.error}</p>
          ) : null}
          {history.status === "ok" ? (
            history.data.entries.length ? (
              <ol className="note-history detail-history-list" aria-label="판정 이력 (최근 것부터)">
                {history.data.entries.map((entry) => (
                  <HistoryItem key={entry.version} entry={entry} timezone={timezone} />
                ))}
              </ol>
            ) : (
              <p className="detail-history-note">기록된 이력이 없습니다.</p>
            )
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/**
 * WHY: Keep keyboard focus at list bounds with `aria-disabled`, not native `disabled`:
 * https://www.w3.org/WAI/ARIA/apg/practices/keyboard-interface/#focusabilityofdisabledcontrols
 */
function StepButton(props: {
  label: string;
  icon: "chevron-up" | "chevron-down";
  reason?: string;
  command: string;
}) {
  const reasonId = useId();
  return (
    <button
      type="button"
      className="viewer-icon-button"
      aria-label={props.label}
      aria-disabled={props.reason ? true : undefined}
      aria-describedby={props.reason ? reasonId : undefined}
      title={props.reason ?? props.label}
      onClick={() => {
        if (!props.reason) void runCommand(props.command);
      }}
    >
      <Icon name={props.icon} />
      {props.reason ? (
        <span id={reasonId} className="visually-hidden">
          {props.reason}
        </span>
      ) : null}
    </button>
  );
}
