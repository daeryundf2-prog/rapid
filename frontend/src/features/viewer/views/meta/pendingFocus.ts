import { useEffect } from "react";

/**
 * Toggle buttons keep keyboard focus across the re-render they cause (the meta view may
 * re-render or re-create the button when the grid/viewer state updates): the clicked control's
 * `data-focus-key` is remembered and focused again after the update.
 */
let pendingFocusKey: string | null = null;

/** Bumped on every keepFocus(): effects re-run only when a focus request is pending. */
let pendingFocusSeq = 0;

function focusByKey(key: string): void {
  for (const el of document.querySelectorAll<HTMLElement>("[data-focus-key]")) {
    if (el.dataset.focusKey === key) {
      if (document.activeElement !== el) el.focus();
      return;
    }
  }
}

export function keepFocus(key: string): void {
  pendingFocusKey = key;
  pendingFocusSeq += 1;
}

export function useRestorePendingFocus(): void {
  const seq = pendingFocusKey ? pendingFocusSeq : 0;
  // biome-ignore lint/correctness/useExhaustiveDependencies: seq marks a new pending focus request
  useEffect(() => {
    const key = pendingFocusKey;
    if (!key) return;
    focusByKey(key);
    // A late update (store → bridge → viewer) may still re-create the control or move focus.
    const timer = window.setTimeout(() => {
      focusByKey(key);
      if (pendingFocusKey === key) pendingFocusKey = null;
    }, 0);
    return () => window.clearTimeout(timer);
  }, [seq]);
}
