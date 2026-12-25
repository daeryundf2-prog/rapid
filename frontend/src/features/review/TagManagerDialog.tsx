/**
 * 태그 관리 (AXIOM E3, plan §3.3): the case's review tags — name, one of the eight colour
 * tokens, a digit key 1–9 and a description — with their mark counts and author. Create,
 * edit and (soft) delete; system tags (북마크 · 우선순위 1–5) keep their name. The dialog is the
 * shared Modal: labelled, Esc closes, Tab trapped, focus returns to the opener. Errors are a
 * visible line + one assertive sentence (ErrorText); results go through the polite announcer.
 */

import { type KeyboardEvent, useId } from "react";
import { TAG_COLOR_LABELS, TAG_COLOR_TOKENS } from "../../api/reviewTools";
import { WaitPanel } from "../../components/WaitPanel";
import { ErrorText } from "../case/ErrorText";
import { Modal } from "../case/Modal";
import { ReasonButton } from "../case/ReasonButton";
import { reviewerLabel, setReviewer, UNNAMED_REVIEWER_LABEL } from "./author";
import { SYSTEM_TAG_REASON, useTagManager } from "./useTagManager";
import "./review.css";

const DIGITS = [1, 2, 3, 4, 5, 6, 7, 8, 9] as const;

function Swatch({ token }: { token: string }) {
  return <span className="tag-swatch" style={{ background: `var(--${token})` }} aria-hidden="true" />;
}

export function TagManagerDialog({ runId, onClose }: { runId: string; onClose: () => void }) {
  const manager = useTagManager(runId);
  const {
    state,
    tags,
    draft,
    setDraft,
    confirmDelete,
    error,
    busy,
    author,
    setAuthor,
    closeForm,
    closeConfirm,
    saveReason,
  } = manager;
  const formId = useId();
  const nameId = useId();
  const shortcutId = useId();
  const descriptionId = useId();
  const authorId = useId();
  const escapeForm = (event: KeyboardEvent) => {
    if (event.key !== "Escape") return;
    event.stopPropagation();
    closeForm();
  };

  return (
    <Modal
      title="태그 관리"
      wide
      onClose={onClose}
      footer={
        <>
          {draft ? (
            <>
              <button type="button" className="button roomy" onKeyDown={escapeForm} onClick={closeForm}>
                취소
              </button>
              <ReasonButton
                type="submit"
                form={formId}
                className="button primary roomy"
                reason={saveReason}
                data-testid="tag-save"
                onKeyDown={escapeForm}
              >
                {draft.id === null ? "태그 만들기" : "저장"}
              </ReasonButton>
            </>
          ) : (
            <>
              <button type="button" className="button roomy" onClick={onClose}>
                닫기
              </button>
              {confirmDelete ? null : (
                <button
                  ref={manager.newButtonRef}
                  type="button"
                  className="button primary roomy"
                  onClick={() => manager.startEdit(null)}
                  data-testid="tag-new"
                >
                  새 태그
                </button>
              )}
            </>
          )}
        </>
      }
    >
      <div className="tag-manager" data-testid="tag-manager">
        <div className="case-field">
          <label htmlFor={authorId}>작성자 (태그·메모에 기록)</label>
          <input
            id={authorId}
            type="text"
            value={author}
            placeholder={UNNAMED_REVIEWER_LABEL}
            maxLength={60}
            onChange={(event) => setAuthor(event.target.value)}
            onBlur={() => setReviewer(author)}
          />
        </div>
        {error ? <ErrorText key={error}>{error}</ErrorText> : null}
        {state.status === "loading" && tags.length === 0 ? (
          <WaitPanel label="태그를 불러오는 중…" />
        ) : state.status === "error" ? (
          <ErrorText>태그를 불러오지 못했습니다. {state.error}</ErrorText>
        ) : !state.exists ? (
          <p className="case-help">
            이 처리 작업에는 아직 케이스 DB가 없습니다. 새 태그를 만들면 케이스 DB를 준비한 뒤 저장합니다.
          </p>
        ) : null}
        <table className="data-table is-dense" aria-label="케이스 태그">
          <thead>
            <tr>
              <th scope="col">이름</th>
              <th scope="col">단축키</th>
              <th scope="col" className="num">
                행
              </th>
              <th scope="col">설명</th>
              <th scope="col">작성자</th>
              <th scope="col">
                <span className="visually-hidden">동작</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {tags.map((tag) => (
              <tr key={tag.id} data-testid="tag-row">
                <th scope="row">
                  <span className="tag-name">
                    <Swatch token={tag.color_token} />
                    <span>{tag.name}</span>
                    <span className="visually-hidden">
                      , {TAG_COLOR_LABELS[tag.color_token] ?? tag.color_token}
                    </span>
                    {tag.kind === "system" ? <span className="badge muted">기본</span> : null}
                  </span>
                </th>
                <td>{tag.shortcut ?? "—"}</td>
                <td className="num">{tag.count.toLocaleString("ko-KR")}</td>
                <td className="tag-desc">{tag.description || "—"}</td>
                <td>{tag.created_by ? reviewerLabel(tag.created_by) : "—"}</td>
                <td className="tag-actions">
                  <button
                    type="button"
                    className="button ghost"
                    aria-label={`${tag.name} 태그 편집`}
                    data-testid="tag-manager-dialog.button.start-edit"
                    onClick={() => manager.startEdit(tag)}
                  >
                    편집
                  </button>
                  {tag.kind === "system" ? null : (
                    <button
                      type="button"
                      className="button ghost"
                      aria-label={`${tag.name} 태그 삭제`}
                      data-testid="tag-manager-dialog.button.remember"
                      onClick={() => manager.askDelete(tag)}
                    >
                      삭제
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="tag-note">{SYSTEM_TAG_REASON}</p>
        {confirmDelete ? (
          <fieldset className="tag-confirm">
            <legend className="visually-hidden">태그 삭제 확인</legend>
            <p>
              '{confirmDelete.name}' 태그를 삭제할까요? 이 태그가 붙은{" "}
              {confirmDelete.count.toLocaleString("ko-KR")}개 행에서 빠집니다. 태그 기록은 삭제 표시로
              남습니다.
            </p>
            <div className="case-actions">
              <button type="button" className="button" onClick={closeConfirm}>
                취소
              </button>
              <ReasonButton
                className="button danger"
                reason={busy ? "처리하는 중입니다" : undefined}
                onClick={() => manager.remove(confirmDelete)}
              >
                삭제
              </ReasonButton>
            </div>
          </fieldset>
        ) : null}
        {draft ? (
          <form
            id={formId}
            className="tag-form"
            aria-label={draft.id === null ? "새 태그" : `${draft.name} 태그 편집`}
            onSubmit={(event) => {
              event.preventDefault();
              if (!saveReason) manager.save();
            }}
            onKeyDown={escapeForm}
          >
            <div className="case-field">
              <label htmlFor={nameId}>이름</label>
              <input
                ref={manager.nameRef}
                id={nameId}
                type="text"
                value={draft.name}
                maxLength={60}
                readOnly={draft.system}
                aria-describedby={draft.system ? `${nameId}-help` : undefined}
                onChange={(event) => setDraft({ ...draft, name: event.target.value })}
              />
              {draft.system ? (
                <p id={`${nameId}-help`} className="case-help">
                  {SYSTEM_TAG_REASON}
                </p>
              ) : null}
            </div>
            <fieldset className="case-field">
              <legend>색</legend>
              <div className="case-radio-group">
                {TAG_COLOR_TOKENS.map((token) => (
                  <label key={token} className="case-option">
                    <input
                      type="radio"
                      name={`${formId}-color`}
                      value={token}
                      checked={draft.color === token}
                      onChange={() => setDraft({ ...draft, color: token })}
                    />
                    <Swatch token={token} />
                    {TAG_COLOR_LABELS[token]}
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="case-field">
              <label htmlFor={shortcutId}>단축키</label>
              <select
                id={shortcutId}
                value={draft.shortcut ?? ""}
                onChange={(event) =>
                  setDraft({ ...draft, shortcut: event.target.value ? Number(event.target.value) : null })
                }
              >
                <option value="">없음</option>
                {DIGITS.map((digit) => {
                  const owner = manager.takenBy(digit);
                  return (
                    <option key={digit} value={digit} disabled={Boolean(owner)}>
                      {digit}
                      {owner ? ` ('${owner.name}'에 지정됨)` : ""}
                    </option>
                  );
                })}
              </select>
              <p className="case-help">탐색·검토 단계에서 행을 고르고 숫자 키를 누르면 이 태그가 붙습니다.</p>
            </div>
            <div className="case-field">
              <label htmlFor={descriptionId}>설명</label>
              <textarea
                id={descriptionId}
                value={draft.description}
                maxLength={500}
                rows={2}
                onChange={(event) => setDraft({ ...draft, description: event.target.value })}
              />
            </div>
          </form>
        ) : null}
      </div>
    </Modal>
  );
}
