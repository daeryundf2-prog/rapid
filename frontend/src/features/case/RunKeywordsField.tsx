import { useQuery } from "@tanstack/react-query";
import { type KeyboardEvent, useEffect, useId, useRef, useState } from "react";
import { previewRunPlan } from "../../api/runPlan";
import { ErrorText } from "./ErrorText";
import type { RunForm } from "./runForm";

const MAX_WORDS = 200;
const MAX_LENGTH = 100;

/** WHY: evidence: the form in which the search compares words, so that one written twice is not counted twice. */
const compared = (word: string) => word.normalize("NFC").toLowerCase();
const sameWords = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every((word) => b.some((other) => compared(other) === compared(word)));

export function RunKeywordsField({
  form,
  onChange,
  idPrefix = "run",
}: {
  form: RunForm;
  onChange: <K extends "keywords" | "keywordsTyped" | "keywordProblem">(key: K, value: RunForm[K]) => void;
  idPrefix?: string;
}) {
  const [typed, setTyped] = useState("");
  const problem = form.keywordProblem;
  const clear = useRef(() => {
    onChange("keywordProblem", "");
    onChange("keywordsTyped", null);
  });
  useEffect(() => clear.current, []);
  const input = useRef<HTMLInputElement>(null);
  const helpId = useId();
  const problemId = `${helpId}-problem`;
  const preview = useQuery({
    queryKey: ["run-keywords", form.mode],
    queryFn: () => previewRunPlan({ mode: form.mode, carve: false, extract: false }),
    retry: false,
    staleTime: 60_000,
  });
  const usual = preview.data?.keywords;
  const own = form.keywords[form.mode];
  const words = own ?? usual;
  if (!words) {
    return preview.isPending ? null : (
      <p className="case-reason" data-testid="run-keywords-error">
        기본 키워드를 불러오지 못했습니다. 모드의 기본 키워드로 찾습니다.
      </p>
    );
  }
  /** WHY: evidence: the words together with those typed but not added yet, so that a run started now looks for them too. */
  const merged = (text: string, known: readonly string[]): { next: string[]; problem: string } => {
    const next = [...known];
    for (const part of text.split(/[,\n]/)) {
      const word = part.trim().replace(/\s+/g, " ");
      if (!word || next.some((other) => compared(other) === compared(word))) continue;
      if (word.length > MAX_LENGTH)
        return { next, problem: `키워드 하나는 ${MAX_LENGTH}자까지 쓸 수 있습니다.` };
      next.push(word);
    }
    return { next, problem: next.length > MAX_WORDS ? `키워드는 ${MAX_WORDS}개까지 쓸 수 있습니다.` : "" };
  };
  const type = (text: string, known: readonly string[]) => {
    const { next, problem } = merged(text, known);
    setTyped(text);
    onChange("keywordProblem", problem);
    onChange("keywordsTyped", !problem && next.length > known.length ? next : null);
  };
  const change = (next: string[]) => {
    const { [form.mode]: _before, ...others } = form.keywords;
    onChange("keywords", usual && sameWords(next, usual) ? others : { ...others, [form.mode]: next });
  };
  const add = () => {
    const { next, problem } = merged(typed, words);
    if (problem) return;
    change(next);
    type("", next);
  };
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key !== "Enter" || event.nativeEvent.isComposing) return;
    // WHY: evidence: Enter in a one-line field of the wizard would start the run without the word.
    event.preventDefault();
    event.stopPropagation();
    add();
  };
  return (
    <fieldset className="case-field run-keywords" data-testid="run-keywords">
      <legend>문서에서 찾을 키워드 ({words.length}개)</legend>
      {words.length ? (
        <ul className="run-keywords-list">
          {words.map((word) => (
            <li key={compared(word)}>
              {word}
              <button
                type="button"
                aria-label={`키워드 ${word} 빼기`}
                onClick={() => {
                  const left = words.filter((other) => other !== word);
                  change(left);
                  type(typed, left);
                  input.current?.focus();
                }}
              >
                ×
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="case-reason">키워드가 없어 문서 본문에서 찾는 말이 없습니다.</p>
      )}
      <div className="case-actions run-plan-groups-actions">
        <input
          ref={input}
          id={`${idPrefix}-keyword`}
          type="text"
          value={typed}
          aria-label="더할 키워드"
          aria-invalid={Boolean(problem)}
          aria-describedby={problem ? `${problemId} ${helpId}` : helpId}
          placeholder="예: 비자금, 이면계약"
          onChange={(event) => type(event.target.value, words)}
          onKeyDown={onKeyDown}
        />
        <button type="button" className="button" disabled={!typed.trim()} onClick={add}>
          더하기
        </button>
        {own && usual ? (
          <button
            type="button"
            className="button"
            onClick={() => {
              change([...usual]);
              type(typed, usual);
              input.current?.focus();
            }}
          >
            기본 키워드로
          </button>
        ) : null}
      </div>
      {problem ? (
        <ErrorText key={problem} id={problemId}>
          {problem}
        </ErrorText>
      ) : null}
      <p id={helpId} className="case-reason">
        쉼표로 나누어 여러 개를 더할 수 있습니다. 쓴 키워드는 처리 기록과 보고서에 남고, 처리한 뒤에 바꾸려면
        다시 처리해야 합니다.
      </p>
    </fieldset>
  );
}
