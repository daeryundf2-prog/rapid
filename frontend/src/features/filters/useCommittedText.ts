import { useEffect, useRef, useState } from "react";

/** Typed text handed to `onCommit` after `delayMs` without a keystroke (never when `manual`); follows outside changes. */
export function useCommittedText(
  value: string,
  onCommit: (value: string) => void,
  delayMs: number,
  manual = false,
) {
  const [text, setText] = useState(value);
  const committed = useRef(value);
  // Latest commit callback without restarting the debounce on every parent render.
  const commitRef = useRef(onCommit);
  commitRef.current = onCommit;
  useEffect(() => {
    const own = committed.current;
    if (value === own || value === own.trim()) return;
    committed.current = value;
    setText(value);
  }, [value]);
  useEffect(() => {
    if (manual || text === committed.current) return;
    const timer = setTimeout(() => {
      committed.current = text;
      commitRef.current(text);
    }, delayMs);
    return () => clearTimeout(timer);
  }, [text, delayMs, manual]);
  return { text, setText, committed };
}
