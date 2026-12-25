import { useEffect, useRef, useState } from "react";

/** Inline 메모 form: textarea (the row's current note, which a save replaces) + 저장/취소, Esc cancels. */
export function NoteForm({
  initial,
  onEdit,
  onSave,
  onCancel,
}: {
  initial: string;
  /** WHY: verdict notes: Every change of the text (the unsaved draft). */
  onEdit: (text: string) => void;
  onSave: (text: string) => void;
  onCancel: () => void;
}) {
  const [text, setText] = useState(initial);
  const ref = useRef<HTMLTextAreaElement>(null);
  useEffect(() => ref.current?.focus(), []);
  return (
    <form
      className="note-form"
      aria-label="메모 입력"
      onSubmit={(event) => {
        event.preventDefault();
        if (text.trim()) onSave(text);
      }}
    >
      <label>
        <span className="visually-hidden">메모</span>
        <textarea
          ref={ref}
          value={text}
          placeholder="이 항목에 대한 메모"
          onChange={(event) => {
            setText(event.target.value);
            onEdit(event.target.value);
          }}
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              event.stopPropagation();
              onCancel();
            }
          }}
        />
      </label>
      <div className="note-form-actions">
        <button type="submit" className="button primary" disabled={!text.trim()}>
          저장
        </button>
        <button type="button" className="button ghost" onClick={onCancel}>
          취소
        </button>
      </div>
    </form>
  );
}
