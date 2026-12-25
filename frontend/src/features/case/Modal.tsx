import { type KeyboardEvent, type ReactNode, useEffect, useId, useRef } from "react";
import { cycleTab } from "../../a11y/focus";
import { getTabbables } from "../../a11y/focusable";
import { Icon } from "../../icons";
import "./case.css";

const FIELD = "input:not([disabled]):not([type='hidden']), select:not([disabled]), textarea:not([disabled])";

/** Minimal accessible modal: labelled dialog, Esc closes, Tab is trapped, focus is restored. */
export function Modal({
  title,
  onClose,
  children,
  wide = false,
  footer,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
  /** Action row under a hairline (review #4): 취소 + the one primary action, right-aligned. */
  footer?: ReactNode;
}) {
  const titleId = useId();
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    // Start on the first form field (not the header's 닫기 button); no field → first focusable.
    const root = ref.current;
    if (!root) return;
    const first =
      root.querySelector<HTMLElement>(".case-modal-body")?.querySelector<HTMLElement>(FIELD) ??
      getTabbables(root)[0];
    (first ?? root).focus();
    return () => previous?.focus?.();
  }, []);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.stopPropagation();
      onClose();
      return;
    }
    if (ref.current) cycleTab(event, ref.current);
  };

  return (
    <div className="case-modal-backdrop">
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={`case-modal${wide ? " wide" : ""}`}
        onKeyDown={onKeyDown}
      >
        <header className="case-modal-header">
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="icon-btn" aria-label="닫기" onClick={onClose}>
            <Icon name="close" />
          </button>
        </header>
        <div className="case-modal-body">{children}</div>
        {footer ? <footer className="case-modal-footer">{footer}</footer> : null}
      </div>
    </div>
  );
}
