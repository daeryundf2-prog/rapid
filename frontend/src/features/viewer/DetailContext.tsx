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
import { HistoryItem } from "../review/NotePanel";
import { useAsync } from "./useAsync";

const n = (value: number) => value.toLocaleString("ko-KR");

/** "12 / 720" · "12 / 250+" (the list has pages past the loaded ones). */
export function positionText(position: ListPosition): string {
  return `${n(position.index + 1)} / ${n(position.count)}${position.more ? "+" : ""}`;
}

export interface VerdictLine {
  /** The row's verdict word ("관련 있음", "북마크"); null when it has none. */
  status: { id: string; label: string } | null;
  /** Who set the current verdict ("이름 없음" for an unnamed one); "" when unknown. */
  by: string;
  /** When ("2026-11-27 12:28 KST"); "" when unknown. */
  at: string;
  /** The mark's change count (its history versions). */
  changes: number;
  /** Set when Z set the current verdict: "kim v2 취소 → lee v1 판정 복원 (되돌린 사람 kim)". */
  undo: string;
  /** The row's verdict differs from the stored mark (a write not yet read back). */
  pending: boolean;
}

function isMark(value: unknown): value is ReviewMapMark {
  return typeof value === "object" && value !== null && typeof (value as ReviewMapMark).status === "string";
}

function minute(value: string | undefined, tz: string): string {
  const ms = value ? Date.parse(value) : Number.NaN;
  return Number.isNaN(ms) ? "" : formatMinute(ms, tz);
}

/** The verdict line of a row from its review mark (none: the row's own status, unattributed). */
export function verdictLine(row: GridRow, tz: string = currentTimezone()): VerdictLine {
  const status = rowMark(row);
  const mark = isMark(row.fields.reviewMark) ? row.fields.reviewMark : null;
  const changes = typeof mark?.change_count === "number" ? mark.change_count : 0;
  if (!mark) return { status, by: "", at: "", changes, undo: "", pending: false };
  const stored = mark.status === "unreviewed" ? null : toReviewStatus(mark.status);
  // A bookmark or a report flag is no verdict: nobody "set" it in status_by.
  const verdict = row.reviewStatus !== null && row.reviewStatus !== "include-in-report";
  const pending = verdict && stored !== row.reviewStatus;
  const decided = verdict && !pending && Boolean(mark.status_at || mark.status_by);
  const undo =
    decided && mark.undo_of
      ? undoText(
          {
            undoneVersion: mark.undo_of.undone_version,
            undoneReviewer: mark.undo_of.undone_reviewer,
            restoredVersion: mark.undo_of.restored_version,
            restoredReviewer: mark.undo_of.restored_reviewer,
            actor: mark.undo_of.actor ?? mark.status_by,
          },
          minute(mark.undo_of.restored_at, tz),
        )
      : "";
  return {
    status,
    by: decided ? reviewerLabel(mark.status_by) : "",
    at: decided ? minute(mark.status_at, tz) : "",
    changes,
    undo,
    pending,
  };
}

export function DetailContext({ row, runId }: { row: GridRow; runId: string }) {
  const { timezone } = useTimezone();
  const position = useGridLocalStore((s) => (s.listPosition?.rowKey === row.rowKey ? s.listPosition : null));
  const [open, setOpen] = useState(false);
  const historyId = useId();
  const line = verdictLine(row, timezone);
  const locator = reviewLocatorTarget(row);
  const canUnfold = line.changes > 0 && locator !== null;
  // Keyed by the change count: a new verdict while unfolded reloads the list.
  const history = useAsync(open && canUnfold ? `${runId}|${row.rowKey}|${line.changes}` : null, (signal) =>
    getReviewHistory(runId, locator ?? { collection: "", locator: "" }, signal),
  );

  const words: string[] = [];
  if (line.pending) words.push("저장 확인 중");
  else if (line.status && line.by) words.push(line.by, line.at);
  if (line.undo) words.push("Z로 되돌림");
  if (line.changes > 0) words.push(`변경 ${n(line.changes)}회`);
  const summary = [line.status?.label ?? "판정 없음", ...words.filter(Boolean)].join(" · ");

  return (
    <div className="detail-context" data-testid="detail-context">
      <div className="detail-context-row">
        <p className="detail-verdict" title={line.undo || undefined}>
          {line.status && isVerdictStatus(line.status.id) ? <VerdictShape status={line.status.id} /> : null}
          <span>{summary}</span>
        </p>
        {canUnfold ? (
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
          // biome-ignore lint/a11y/useSemanticElements: a labelled group of two buttons and a count, not a form fieldset
          <div className="detail-position" role="group" aria-label="지금 조건의 목록에서 위치">
            <span className="detail-position-text" title="지금 조건(필터·정렬)의 목록에서 이 행의 위치">
              {positionText(position)}
            </span>
            <button
              type="button"
              className="viewer-icon-button"
              aria-label={`이전 행 (${keyLabel(KEY_MAP.rowUp)})`}
              title={`이전 행 (${keyLabel(KEY_MAP.rowUp)})`}
              disabled={position.index === 0}
              onClick={() => void runCommand("navigate.row.prev")}
            >
              <Icon name="chevron-up" />
            </button>
            <button
              type="button"
              className="viewer-icon-button"
              aria-label={`다음 행 (${keyLabel(KEY_MAP.rowDown)})`}
              title={`다음 행 (${keyLabel(KEY_MAP.rowDown)})`}
              disabled={position.index + 1 >= position.count && !position.more}
              onClick={() => void runCommand("navigate.row.next")}
            >
              <Icon name="chevron-down" />
            </button>
          </div>
        ) : null}
      </div>
      {open && canUnfold ? (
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
