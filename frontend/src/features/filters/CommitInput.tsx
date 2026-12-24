import { useEffect, useRef, useState } from "react";

const COMMIT_DEBOUNCE_MS = 250;

/** Text input that commits on a debounce, on Enter and on blur; follows external value changes. */
export function CommitInput(props: {
  label: string;
  value: string;
  placeholder?: string;
  onCommit: (value: string) => void;
  list?: string;
  className?: string;
  /** Multi-value inputs add a chip on Enter and clear themselves. */
  clearOnEnter?: boolean;
  /** Label shown above the input (popover) instead of beside it (toolbar). */
  stacked?: boolean;
}) {
  const [text, setText] = useState(props.value);
  const committed = useRef(props.value);
  const { onCommit, clearOnEnter } = props;
  useEffect(() => {
    if (props.value !== committed.current) {
      committed.current = props.value;
      setText(props.value);
    }
  }, [props.value]);
  useEffect(() => {
    if (clearOnEnter || text === committed.current) return;
    const timer = setTimeout(() => {
      committed.current = text;
      onCommit(text);
    }, COMMIT_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [text, onCommit, clearOnEnter]);
  return (
    <label className={`filter-field${props.stacked ? " is-stacked" : ""} ${props.className ?? ""}`}>
      <span className={props.stacked ? "popover-title" : "sr-only"}>{props.label}</span>
      <input
        type="text"
        value={text}
        list={props.list}
        placeholder={props.placeholder}
        onChange={(event) => setText(event.target.value)}
        onKeyDown={(event) => {
          // WHY: the Enter that ends a Hangul composition commits the syllable; acting on it tagged evidence with half a word.
          if (event.nativeEvent.isComposing || event.keyCode === 229) return;
          if (event.key !== "Enter" && !(clearOnEnter && event.key === ",")) return;
          event.preventDefault();
          const value = text.trim();
          if (!value && clearOnEnter) return;
          committed.current = clearOnEnter ? "" : value;
          onCommit(value);
          if (clearOnEnter) setText("");
        }}
        onBlur={() => {
          if (clearOnEnter || text === committed.current) return;
          committed.current = text;
          onCommit(text);
        }}
      />
    </label>
  );
}
