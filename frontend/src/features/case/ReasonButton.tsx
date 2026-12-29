import { type ButtonHTMLAttributes, type Ref, useId } from "react";

/** Reason shown while a request is in flight (no double submit). */
export const PENDING_REASON = "처리 중입니다";

/**
 * Button that stays focusable but inert while `reason` is set (U3): the reason
 * is exposed as a tooltip and via aria-describedby; click does nothing.
 */
export function ReasonButton({
  reason,
  quiet = false,
  onClick,
  children,
  className = "button",
  ref,
  ...rest
}: {
  reason?: string;
  quiet?: boolean;
  ref?: Ref<HTMLButtonElement>;
} & ButtonHTMLAttributes<HTMLButtonElement>) {
  const id = useId();
  return (
    <>
      <button
        {...rest}
        ref={ref}
        type={rest.type ?? "button"}
        className={className}
        aria-disabled={reason ? true : undefined}
        aria-describedby={reason ? id : undefined}
        title={reason}
        onClick={(event) => {
          if (reason) {
            event.preventDefault();
            return;
          }
          onClick?.(event);
        }}
      >
        {children}
      </button>
      {reason && (
        <span id={id} className={quiet ? "visually-hidden" : "case-reason"} data-testid="disabled-reason">
          {reason}
        </span>
      )}
    </>
  );
}
