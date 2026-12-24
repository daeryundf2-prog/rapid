/**
 * Loading / empty / error cards shared by the explorer views (plan X18):
 * a loading card (the wait panel: label + elapsed seconds) with an optional 취소 action and
 * descriptive empty states.
 */

import { type ReactNode, useEffect } from "react";
import { announce } from "../../a11y";
import { WaitPanel } from "../../components/WaitPanel";
import { errorText } from "../viewer/useAsync";

export function LoadingCard({ label, onCancel }: { label: string; onCancel?: () => void }) {
  return (
    <WaitPanel className="view-state" label={label}>
      {onCancel ? (
        <button type="button" className="view-link" onClick={onCancel}>
          취소
        </button>
      ) : null}
    </WaitPanel>
  );
}

export function EmptyState({
  title,
  hint,
  children,
}: {
  title: string;
  hint?: string;
  children?: ReactNode;
}) {
  return (
    <div className="view-state" role="status">
      <p className="view-state-title">{title}</p>
      {hint ? <p className="view-state-hint">{hint}</p> : null}
      {children}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="view-state view-state-error" role="alert">
      <p className="view-state-title">{message}</p>
      {onRetry ? (
        <button type="button" className="view-link" onClick={onRetry}>
          다시 불러오기
        </button>
      ) : null}
    </div>
  );
}

/** WHY: rows that did load beside a failed later page are not all the artifacts, and the view must say so. */
export function PageErrorNote({ error, onRetry }: { error: Error | null; onRetry: () => void }) {
  const message = error ? `일부 행을 불러오지 못해 지금까지 불러온 행만 보입니다. ${errorText(error)}` : null;
  useEffect(() => {
    if (message) announce(message, { politeness: "assertive" });
  }, [message]);
  if (!message) return null;
  return (
    <p className="view-message view-message-error">
      {message}{" "}
      <button type="button" className="view-link" onClick={onRetry}>
        다시 불러오기
      </button>
    </p>
  );
}
