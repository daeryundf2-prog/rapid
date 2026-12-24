import { useEffect, useId, useRef, useState } from "react";
import { announce } from "../../a11y";
import { useEscape, useRestoreFocus } from "../../a11y/focus";
import { useAppStore } from "../../state/store";
import { caseLinkOf } from "../case/caseLink";
import { REVIEWER_MAX, setReviewer, setReviewerPrompt } from "./author";

export function ReviewerPrompt() {
  const [settle, setSettle] = useState<(() => void) | null>(null);
  useEffect(() => {
    let pending: (() => void) | null = null;
    setReviewerPrompt(
      () =>
        new Promise<void>((resolve) => {
          pending = resolve;
          setSettle(() => resolve);
        }),
    );
    return () => {
      setReviewerPrompt(null);
      pending?.();
    };
  }, []);
  if (!settle) return null;
  return (
    <ReviewerForm
      onDone={() => {
        setSettle(null);
        settle();
      }}
    />
  );
}

function ReviewerForm({ onDone }: { onDone: () => void }) {
  const [name, setName] = useState(() => caseLinkOf(useAppStore.getState().route.runId)?.examiner ?? "");
  const input = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const helpId = useId();
  const { capture, restore } = useRestoreFocus();
  useEffect(() => {
    capture();
    input.current?.focus();
    // WHY: the verdict is written after the answer; leaving the page now would lose it.
    const hold = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", hold);
    return () => {
      window.removeEventListener("beforeunload", hold);
      restore();
    };
  }, [capture, restore]);
  const skip = () => {
    announce("이름 없이 기록합니다");
    onDone();
  };
  useEscape(skip);
  const typed = name.trim();
  return (
    <div className="reviewer-prompt" role="dialog" aria-labelledby={titleId} data-testid="reviewer-prompt">
      <h2 id={titleId}>검토자 이름</h2>
      <p id={helpId}>판정과 메모에 누가 남겼는지 기록합니다. 한 번만 묻고, 설정에서 바꿀 수 있습니다.</p>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!typed) return;
          setReviewer(typed);
          announce(`검토자 이름을 ${typed}(으)로 기억합니다`);
          onDone();
        }}
      >
        <input
          ref={input}
          type="text"
          value={name}
          maxLength={REVIEWER_MAX}
          aria-labelledby={titleId}
          aria-describedby={helpId}
          data-testid="reviewer-prompt-name"
          onChange={(event) => setName(event.target.value)}
        />
        <div className="reviewer-prompt-actions">
          <button type="button" className="button" data-testid="reviewer-prompt-skip" onClick={skip}>
            이름 없이 기록
          </button>
          <button
            type="submit"
            className="button primary"
            aria-disabled={typed ? undefined : true}
            data-testid="reviewer-prompt-save"
          >
            이름 저장
          </button>
        </div>
      </form>
    </div>
  );
}
