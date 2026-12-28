/**
 * 메모·이력 (AXIOM E3): one row's note with its author and time, a form to save a new note
 * under the configured author, and the mark's change history (author · time · what changed,
 * note before → after) from the case DB's append-only review_mark_history. A Modal: Esc
 * closes, focus returns to the opener.
 */

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { announce } from "../../a11y";
import { getReviewHistory, type ReviewHistoryEntry } from "../../api/reviewTools";
import { WaitPanel } from "../../components/WaitPanel";
import { useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { ErrorText } from "../case/ErrorText";
import { Modal } from "../case/Modal";
import { ReasonButton } from "../case/ReasonButton";
import {
  applyNote,
  pinExpected,
  ReviewConflictError,
  reviewTargetOf,
  storeNotice,
} from "../grid/reviewActions";
import { noteKey, sessionDraft, setSessionNote } from "../grid/sessionNotes";
import { currentReviewer, DEFAULT_REVIEWER, reviewerLabel, setReviewer, undoText } from "./author";
import type { NotePanelTarget } from "./uiStore";
import "./review.css";

const FIELD_LABELS: Record<string, string> = {
  note: "메모",
  tags: "태그",
  status: "상태",
  include_in_report: "보고서 포함",
  verification_status: "검증",
  reviewer: "작성자",
  assignee: "담당자",
  priority: "우선순위",
  due_at: "기한",
  source_citation_package: "인용 패키지",
};

const STATUS_LABELS: Record<string, string> = {
  unreviewed: "미검토",
  relevant: "관련 있음",
  "needs-review": "재검토",
  excluded: "제외",
};

/** "메모, 태그" — the changed fields of a history entry in Korean (unknown names kept). */
export function changedLabel(entry: ReviewHistoryEntry): string {
  const names = entry.changed_fields
    .filter((field) => field !== "reviewer")
    .map((field) => FIELD_LABELS[field] ?? field);
  return names.length ? names.join(", ") : "변경 없음";
}

export function HistoryItem({ entry, timezone }: { entry: ReviewHistoryEntry; timezone: string }) {
  const when = formatTimestamp(entry.changed_at, timezone);
  const noteChanged = Boolean(entry.note_before || entry.note_after) && entry.changed_fields.includes("note");
  const tagsChanged =
    entry.tags_before.length + entry.tags_after.length > 0 && entry.changed_fields.includes("tags");
  const statusChanged = entry.changed_fields.includes("status");
  const undone =
    entry.kind === "undo" && typeof entry.undone_version === "number"
      ? undoText(
          {
            undoneVersion: entry.undone_version,
            undoneReviewer: entry.undone_reviewer,
            restoredVersion: entry.restored_version,
            restoredReviewer: entry.restored_reviewer,
            actor: entry.author,
          },
          entry.restored_at ? formatTimestamp(entry.restored_at, timezone) : "",
        )
      : "";
  return (
    <li className="note-history-item" data-testid="note-history-item">
      <p className="note-history-head">
        <strong>{reviewerLabel(entry.author)}</strong> · <time dateTime={entry.changed_at}>{when}</time> ·{" "}
        {changedLabel(entry)}
        {undone ? ` · ${undone}` : null}
      </p>
      {noteChanged ? (
        <p className="note-history-body">
          {entry.note_before ? (
            <>
              <span className="note-history-old">{entry.note_before}</span> →{" "}
            </>
          ) : null}
          <span>{entry.note_after || "(메모 지움)"}</span>
        </p>
      ) : null}
      {tagsChanged ? (
        <p className="note-history-body">
          태그: {entry.tags_before.join(", ") || "없음"} → {entry.tags_after.join(", ") || "없음"}
        </p>
      ) : null}
      {statusChanged ? (
        <p className="note-history-body">
          상태: {STATUS_LABELS[entry.status_before] ?? (entry.status_before || "없음")} →{" "}
          {STATUS_LABELS[entry.status_after] ?? entry.status_after}
        </p>
      ) : null}
    </li>
  );
}

export function NotePanel({ target, onClose }: { target: NotePanelTarget; onClose: () => void }) {
  const { runId, row } = target;
  const { timezone } = useTimezone();
  const queryClient = useQueryClient();
  const locator = reviewTargetOf(row);
  const history = useQuery({
    queryKey: ["review-history", runId, row.rowKey],
    queryFn: ({ signal }) =>
      locator
        ? getReviewHistory(runId, locator, signal)
        : Promise.resolve({ entries: [] as ReviewHistoryEntry[], entry_count: 0 }),
    retry: false,
  });
  const entries = history.data?.entries ?? [];
  const entryCount = history.data?.entry_count ?? entries.length;
  const lastNote = entries.find(
    (entry) => entry.changed_fields.includes("note") && (entry.note_before || entry.note_after),
  );
  const unknown = row.fields.reviewUnknown === true;
  const latest = entries[0];
  const pending = unknown && (!history.data || history.isFetching || !!history.error);
  const [cached] = useState(() => (unknown ? undefined : sessionDraft(noteKey(runId, row.ref), row)));
  const current =
    cached?.text ??
    (unknown
      ? (latest?.note_after ?? "")
      : typeof row.fields.note === "string"
        ? row.fields.note
        : (lastNote?.note_after ?? ""));
  const [draft, setDraft] = useState<string | null>(null);
  const text = draft ?? current;
  // The mark version this panel shows, pinned when it opened (P1-1): a background review-map reload
  // must not make another examiner's newer note the one this save expects.
  const [pin, setPin] = useState(() => (cached ? [cached.version] : pinExpected(runId, [row])));
  const [author, setAuthor] = useState(() =>
    currentReviewer() === DEFAULT_REVIEWER ? "" : currentReviewer(),
  );
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const noteId = useId();
  const authorId = useId();

  const save = async () => {
    setBusy(true);
    setError(null);
    if (author.trim()) setReviewer(author);
    const saved = async (notice: string, version?: number) => {
      setAuthor(currentReviewer() === DEFAULT_REVIEWER ? "" : currentReviewer());
      setSessionNote(noteKey(runId, row.ref), text.trim(), version);
      announce(`메모를 저장했습니다 (작성자 ${reviewerLabel(currentReviewer())}).${notice}`);
      await queryClient.invalidateQueries({ queryKey: ["review-history", runId, row.rowKey] });
    };
    try {
      const answer = await applyNote(runId, [row], text, { expected: pin });
      await saved(storeNotice(answer), answer.versions?.[0]);
    } catch (failure) {
      if (failure instanceof ReviewConflictError) {
        // The conflict prompt decides: "내 판정으로" saved this note; "그대로 두기" keeps the text
        // here (P3-4) and the history below shows the other examiner's note.
        if ((await failure.choice) === "mine") await saved("");
        else await queryClient.invalidateQueries({ queryKey: ["review-history", runId, row.rowKey] });
        return;
      }
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  };

  const reason = pending
    ? "기존 메모와 버전을 확인한 뒤 편집할 수 있습니다"
    : !locator
      ? "출처 위치를 알 수 없는 행에는 메모를 남길 수 없습니다"
      : !text.trim()
        ? "메모 내용을 입력하세요"
        : text.trim() === current.trim()
          ? "바뀐 내용이 없습니다"
          : busy
            ? "저장하는 중입니다"
            : undefined;

  return (
    <Modal
      title={`메모·이력: ${row.title || row.rowKey}`}
      wide
      onClose={onClose}
      footer={
        <button type="button" className="button roomy" onClick={onClose}>
          닫기
        </button>
      }
    >
      <div className="note-panel" data-testid="note-panel">
        {lastNote ? (
          <p className="case-help" data-testid="note-current-meta">
            현재 메모: {reviewerLabel(lastNote.author)} ·{" "}
            <time dateTime={lastNote.changed_at}>{formatTimestamp(lastNote.changed_at, timezone)}</time>
          </p>
        ) : null}
        <form
          className="note-panel-form"
          aria-label="메모 저장"
          onSubmit={(event) => {
            event.preventDefault();
            if (!reason) void save();
          }}
        >
          <div className="case-field">
            <label htmlFor={authorId}>작성자</label>
            <input
              id={authorId}
              type="text"
              value={author}
              placeholder="이름 없음"
              maxLength={60}
              onChange={(event) => setAuthor(event.target.value)}
            />
          </div>
          <div className="case-field">
            <label htmlFor={noteId}>메모</label>
            <textarea
              id={noteId}
              rows={3}
              value={text}
              disabled={pending}
              onChange={(event) => {
                if (unknown && draft === null) setPin([latest?.version ?? 0]);
                setDraft(event.target.value);
              }}
            />
          </div>
          {error ? <ErrorText key={error}>메모 저장 실패: {error}</ErrorText> : null}
          <div className="case-actions">
            <ReasonButton type="submit" className="button primary" reason={reason} data-testid="note-save">
              메모 저장
            </ReasonButton>
          </div>
        </form>
        <section aria-labelledby={`${noteId}-history`}>
          <h3 id={`${noteId}-history`} className="note-history-title">
            검토 이력
          </h3>
          {history.isPending ? (
            <WaitPanel label="이력을 불러오는 중…" />
          ) : history.error ? (
            <ErrorText>
              이력을 불러오지 못했습니다. {String((history.error as Error).message ?? history.error)}
            </ErrorText>
          ) : entries.length === 0 ? (
            <p className="case-help">이 행의 검토 기록이 없습니다.</p>
          ) : (
            <>
              {entryCount > entries.length ? (
                <p className="case-help">
                  최근 {entries.length}건만 보입니다 (전체 {entryCount}건)
                </p>
              ) : null}
              <ol className="note-history" aria-label={`검토 이력 ${entryCount}건, 최신순`}>
                {entries.map((entry) => (
                  <HistoryItem key={entry.version} entry={entry} timezone={timezone} />
                ))}
              </ol>
            </>
          )}
        </section>
      </div>
    </Modal>
  );
}
