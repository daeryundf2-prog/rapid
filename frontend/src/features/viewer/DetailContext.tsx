/**
 * 상세 머리 (craft-study S3), under the viewer header: where the row sits in the list on screen
 * ("12 / 720", under the current conditions, ↑ ↓ = K / J) and one line of the row's verdict
 * history — glyph · verdict · who set it · when · 변경 n회 — that unfolds into the mark's change
 * history (the same entries as 메모·이력). An examiner sees whose verdict a key would overwrite
 * before pressing it.
 *
 * The verdict facts are the case-DB mark the grid laid over the row (`fields.reviewMark`, from
 * GET /review-map); the history is GET /review-history, loaded only when unfolded (read-only).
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
import { currentTimezone, rowMark, toReviewStatus } from "../grid/columns/common";
import { reviewLocatorTarget } from "../grid/reviewActions";
import { reviewerLabel, undoText } from "../review/author";
import { currentVersion } from "../review/markVersions";
import { HistoryItem } from "../review/NotePanel";
import { useAsync } from "./useAsync";

const n = (value: number) => value.toLocaleString("ko-KR");
const NOT_CURSOR_ROW = "이 행은 지금 표의 커서 행이 아닙니다 — 표에서 행을 고르세요";

/** "12 / 720" · "12 / 250+" (the list has pages past the loaded ones). */
export function positionText(position: ListPosition): string {
  return `${n(position.index + 1)} / ${n(position.count)}${position.more ? "+" : ""}`;
}

export interface VerdictLine {
  /** The row's verdict word ("관련 있음", "북마크"); null when it has none. */
  status: { id: string; label: string } | null;
  /**
   * Who set the current verdict ("이름 없음" for an unnamed one) — for a verdict Z put back, the
   * author of that verdict, not whoever pressed Z; "" when unknown.
   */
  by: string;
  /** When ("2026-11-27 12:28 KST"); "" when unknown. */
  at: string;
  /**
   * `at` is the mark's last change, not a verdict (a bookmark or the report flag); `by` stays
   * empty — the stored `reviewer` is not always who made that change.
   */
  lastChange: boolean;
  /** The mark's change count (its history versions). */
  changes: number;
  /** Who pressed Z when Z put the current verdict back; "" otherwise. */
  undoBy: string;
  /** The whole Z record: "kim v2 취소 → lee v1 판정 복원 (되돌린 사람 kim)". */
  undo: string;
  /** The row's verdict is not the stored mark yet (a write not read back): nobody is named. */
  pending: boolean;
}

function isMark(value: unknown): value is ReviewMapMark {
  return typeof value === "object" && value !== null && typeof (value as ReviewMapMark).status === "string";
}

/** The case-DB mark the grid (or the review board) laid over the row, if any. */
export function rowReviewMark(row: GridRow): ReviewMapMark | null {
  return isMark(row.fields.reviewMark) ? row.fields.reviewMark : null;
}

function minute(value: string | undefined, tz: string): string {
  const ms = value ? Date.parse(value) : Number.NaN;
  return Number.isNaN(ms) ? "" : formatMinute(ms, tz);
}

/**
 * The verdict line of a row from its review mark (none: the row's own status, unattributed).
 * `knownVersion`: the newest mark version this console knows (its own writes included); newer than
 * the mark on the row means the row's verdict is a write the review map has not read back yet.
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
  // What the row shows and the stored mark disagree (a verdict or a bookmark this console just
  // wrote), or this console wrote a newer version: not read back yet, nobody named. (The report
  // flag is left out: a verdict that clears it on the server keeps the optimistic flag on the row.)
  const unread =
    (verdict && stored !== row.reviewStatus) ||
    bookmarked(row.tags) !== bookmarked(mark.tags) ||
    (typeof mark.version === "number" && knownVersion !== undefined && knownVersion > mark.version);
  if (unread) return { ...none, pending: true };
  if (!verdict) {
    // 북마크 / 보고서 포함 only: when the mark last changed. No name — the mark's `reviewer` is
    // not always who made that change (a tag deleted in the tag manager keeps the old one).
    return status ? { ...none, at: minute(mark.updated_at, tz), lastChange: true } : none;
  }
  const undo = mark.undo_of;
  if (undo) {
    // Z set the current verdict: name who pressed Z, and the restored verdict's own author and
    // time when the record has them (older undo records do not).
    const actor = undo.actor ?? mark.status_by;
    const restored = typeof undo.restored_version === "number";
    return {
      ...none,
      by: restored ? reviewerLabel(undo.restored_reviewer) : "",
      at: restored ? minute(undo.restored_at, tz) : "",
      undoBy: reviewerLabel(actor),
      // An older undo record has no restored verdict: say who pressed Z, claim nothing about what
      // came back (`undoText` would read the missing version as "판정 없음으로 복원").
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
  // The grid's list position (any row: see the group below), and whether it is this row's.
  const position = useGridLocalStore((s) => s.listPosition);
  const gridRunId = useGridLocalStore((s) => s.route.runId);
  const here = gridRunId === runId && position?.runId === runId && position.rowKey === row.rowKey;
  const [open, setOpen] = useState(false);
  const historyId = useId();
  const mark = rowReviewMark(row);
  const target = mark ? `${mark.target_type}:${mark.target_id}` : null;
  const line = verdictLine(row, timezone, target ? currentVersion(runId, { target }) : undefined);
  // The mark's own case-DB target when the row carries one (a review-board row's locator can name
  // another target with the same path); else a run-output row's locator — a row whose mark was
  // cleared (Z back to nothing) still has its history there. A review-board row without a case-DB
  // mark (a case.json bookmark) has no case-DB history.
  const historyTarget = mark
    ? { target_type: mark.target_type, target_id: mark.target_id }
    : row.ref.collection === "review"
      ? null
      : reviewLocatorTarget(row);
  // Keyed by the mark's version and change count: a new write while unfolded reloads the list. A row
  // whose mark the board leaves out (cleared / assignment-only) has no `reviewMark` but still carries
  // that hidden mark's version (`fields.markVersion`, laid over by the review map), so an assignment
  // change on it reloads the list too.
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
  const summary = [line.status?.label ?? "판정 없음", ...words.filter(Boolean)].join(" · ");

  return (
    <div className="detail-context" data-testid="detail-context">
      <div className="detail-context-row">
        <p className="detail-verdict" title={line.undo || undefined}>
          {line.status && isVerdictStatus(line.status.id) ? <VerdictShape status={line.status.id} /> : null}
          <span>{summary}</span>
        </p>
        {historyTarget ? (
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
          // Mounted for as long as the grid lists rows, whatever row it names: the viewer row and the
          // grid's position arrive in different renders after ↑ / ↓, and an unmounted group would
          // drop the keyboard focus on the pressed button to <body>. While the grid's cursor is on
          // another row (a moment after a step, or the viewer kept a row the filter left out) the
          // count is "–" and both buttons are inert: a step would move a cursor the viewer does not show.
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
              // At the loaded end of a lower-bound count ("1 / 1+") J cannot load the rest here.
              reason={
                !here
                  ? NOT_CURSOR_ROW
                  : position.index + 1 >= position.count
                    ? position.more
                      ? "불러온 행의 끝입니다 — 뒤에 행이 더 있을 수 있습니다"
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
 * ↑ / ↓ of the position group: always the same button node. At an end it is `aria-disabled` with
 * the reason (never natively `disabled`, which would push the keyboard focus out of it).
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
