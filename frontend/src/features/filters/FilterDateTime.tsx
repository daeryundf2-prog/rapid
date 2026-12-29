import { useEffect, useId, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { announce } from "../../a11y";
import { dayBounds, toZonedInput, zonedInputToBound } from "../../utils/time";

const WALL_TIME = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(:[0-5]\d(?:\.\d{1,9})?)?$/;
const INVALID_WALL_TIME = "표시 시간대에서 유효한 날짜와 시각을 입력하세요 (YYYY-MM-DD HH:mm).";

function inputBound(text: string, timezone: string, current: string | undefined): string | undefined {
  const match = WALL_TIME.exec(text);
  if (!match) return undefined;
  const wall = `${match[1]}T${match[2]}`;
  const minute = zonedInputToBound(wall, timezone, current);
  return minute && match[3] ? `${minute.slice(0, -1)}${match[3]}Z` : minute;
}

interface FilterDateTimeProps {
  label: string;
  caption?: string;
  title?: string;
  value?: string;
  timezone: string;
  onChange: (bound: string | undefined) => void;
  onValidityChange?: (valid: boolean) => void;
  /** WHY: at the end of a range a date typed alone means its last minute, or the evidence of that day would be left out. */
  end?: boolean;
  min?: string;
  max?: string;
  "data-testid"?: string;
}

export function FilterDateTime(props: FilterDateTimeProps) {
  const { label, value, timezone, onChange, onValidityChange } = props;
  const [calendar, setCalendar] = useState(false);
  const [draft, setDraft] = useState<{ value?: string; timezone: string; text: string } | null>(null);
  const [showError, setShowError] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const id = useId();
  const errorId = useId();
  const invalidDraft = draft && draft.value === value && draft.timezone === timezone ? draft : null;
  useEffect(() => onValidityChange?.(!invalidDraft), [invalidDraft, onValidityChange]);
  const minute = toZonedInput(value, timezone);
  // WHY: A routed timestamp can carry sub-millisecond digits which the native calendar cannot represent.
  const seconds = value?.match(/[T ]\d{2}:\d{2}(:\d{2}(?:\.\d+)?)/)?.[1] ?? "";
  const text = invalidDraft?.text ?? (minute ? minute.replace("T", " ") + seconds : "");
  const error = Boolean(invalidDraft && showError);
  useEffect(() => {
    if (error) announce(`${label}: ${INVALID_WALL_TIME}`);
  }, [error, label]);
  const modeLabel = calendar ? "직접 입력" : "달력";

  function edit(next: string) {
    const bound = inputBound(next, timezone, value);
    const valid = !next || !!bound;
    setDraft(valid ? null : { value, timezone, text: next });
    setShowError(false);
    if (valid) onChange(bound);
  }

  /** WHY: a date is also the first half of a date and time, so it selects evidence only once the examiner leaves the field; its zone stands above. */
  function finish() {
    const day = invalidDraft ? dayBounds(invalidDraft.text.trim(), timezone) : null;
    if (day) {
      setDraft(null);
      onChange(props.end ? day.to : day.from);
    } else setShowError(true);
  }

  function switchMode() {
    setDraft(null);
    setShowError(false);
    flushSync(() => setCalendar(!calendar));
    input.current?.focus();
    if (
      !calendar &&
      input.current?.showPicker &&
      window.self === window.top &&
      navigator.userActivation?.isActive !== false
    ) {
      input.current.showPicker();
    }
  }

  return (
    <div className="filter-date-time">
      {props.caption ? (
        <label className="filter-range-label" htmlFor={id}>
          {props.caption}
        </label>
      ) : null}
      <input
        id={id}
        title={props.title ?? value}
        ref={input}
        type={calendar ? "datetime-local" : "text"}
        className="mono"
        data-testid={props["data-testid"]}
        aria-label={label}
        aria-invalid={error || undefined}
        aria-describedby={error ? errorId : undefined}
        placeholder="YYYY-MM-DD HH:mm"
        autoComplete="off"
        spellCheck={false}
        value={calendar ? (invalidDraft?.text ?? minute) : text}
        min={calendar ? toZonedInput(props.min, timezone) || undefined : undefined}
        max={calendar ? toZonedInput(props.max, timezone) || undefined : undefined}
        onChange={(event) => edit(event.target.value)}
        onBlur={finish}
        onKeyDown={(event) => {
          if (event.key === "Enter") finish();
        }}
      />
      <button
        type="button"
        className="button ghost push-end"
        aria-label={`${label} ${modeLabel}`}
        onClick={switchMode}
      >
        {modeLabel}
      </button>
      {error ? (
        <span id={errorId} className="filter-empty">
          {INVALID_WALL_TIME}
        </span>
      ) : null}
    </div>
  );
}
