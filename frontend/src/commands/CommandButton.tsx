import { useEffect, useRef, useState } from "react";
import { DisabledReason } from "../a11y";
import { Icon, isIconName } from "../icons";
import { keyLabel } from "../shortcuts";
import { BUTTON_CONFIRMATION_MS } from "../tokens/motion";
import { type CommandState, useCommandState } from "./registry";

/**
 * The visible key cap of a button whose command has a key (F15): the one place the batch bar,
 * the viewer header and command buttons print "R" / "Z" next to their text. aria-hidden — the
 * button's aria-keyshortcuts carries the key for assistive technology.
 */
export function KeyCap({ shortcut }: { shortcut: string | undefined }) {
  if (!shortcut) return null;
  return (
    <span className="keycap" aria-hidden="true">
      {keyLabel(shortcut)}
    </span>
  );
}

export interface CommandButtonProps {
  /** Registered command id. */
  command: string;
  /** Visible text; defaults to the command label. Icon-only when `iconOnly`. */
  label?: string;
  /** Full name for assistive technology when the row already names what a short `label` acts on. */
  accessibleName?: string;
  iconOnly?: boolean;
  variant?: "default" | "primary" | "ghost" | "danger";
  className?: string;
  /** Extra attributes for tests / e2e. */
  testId?: string;
  /**
   * Also print the disabled reason as visible helper text beside the button (not only the
   * hover/focus tooltip). The sentence is already the button's description, so the visible
   * copy is aria-hidden.
   */
  showReason?: boolean;
}

/**
 * A button is a view of a Command (contracts/command.ts): it runs the command
 * or, when `disabledReason` is set, stays focusable with aria-disabled and a
 * reason tooltip (a11y DisabledReason).
 */
export function CommandButton(props: CommandButtonProps) {
  const state = useCommandState(props.command);
  return <CommandButtonView key={state.pendingKey ?? props.command} {...props} state={state} />;
}

/* WHY: These handlers can resolve after reporting an error. A second success mark
 * could tell the examiner that a failed evidence export succeeded. */
const SELF_REPORTED_COMMANDS = new Set([
  "case.sample",
  "derived.copy-citation",
  "derived.rebuild",
  "export.artifact-export",
  "export.reviewer-bundle",
  "export.submission-manifest",
  "export.validation-package",
]);

const FEEDBACK_ICONS = { pending: "clock", success: "check", failure: "error", idle: undefined } as const;
type Feedback = keyof typeof FEEDBACK_ICONS;

function CommandButtonView({
  command,
  label,
  accessibleName,
  iconOnly,
  variant = "default",
  className,
  testId,
  showReason,
  state,
}: CommandButtonProps & { state: CommandState }) {
  const { command: cmd, pending, run } = state;
  const disabledReason = pending ? undefined : state.disabledReason;
  const [localFeedback, setFeedback] = useState<Feedback>("idle");
  const feedback = pending ? "pending" : localFeedback;
  const running = useRef(false);
  useEffect(() => {
    if (feedback !== "success" && feedback !== "failure") return;
    const timer = window.setTimeout(() => setFeedback("idle"), BUTTON_CONFIRMATION_MS);
    return () => window.clearTimeout(timer);
  }, [feedback]);

  async function activate() {
    if (pending || running.current) return;
    running.current = true;
    setFeedback("pending");
    // WHY: Opening the report dialog completes immediately, before the user has exported any evidence.
    let waited = false;
    try {
      const result = await run({
        onPending: () => {
          waited = true;
        },
      });
      if (!result.ok) {
        setFeedback("failure");
      } else {
        setFeedback(waited && !SELF_REPORTED_COMMANDS.has(command) ? "success" : "idle");
      }
    } finally {
      running.current = false;
    }
  }

  const text = label ?? cmd?.label ?? command;
  const icon = cmd?.icon && isIconName(cmd.icon) ? cmd.icon : undefined;
  const feedbackIcon = FEEDBACK_ICONS[feedback];
  const hint = cmd?.shortcut ? `${text} (${keyLabel(cmd.shortcut)})` : (accessibleName ?? text);
  const classes = [
    "button",
    variant !== "default" ? variant : "",
    iconOnly ? "icon-only" : "",
    className ?? "",
  ]
    .filter(Boolean)
    .join(" ");
  const button = (
    // With `showReason` the reason is printed below; a hover/focus box would draw it twice in
    // a second style (the 처리 card's 비교 reason looked like a button, 추출's like text).
    <DisabledReason reason={disabledReason} tooltip={!showReason}>
      <button
        type="button"
        className={classes}
        data-command={command}
        data-feedback={feedback === "idle" ? undefined : feedback}
        aria-busy={feedback === "pending" || undefined}
        aria-disabled={feedback === "pending" || undefined}
        data-testid={testId}
        aria-label={accessibleName ?? (iconOnly ? text : undefined)}
        aria-keyshortcuts={cmd?.shortcut}
        title={disabledReason ? undefined : hint}
        onClick={activate}
      >
        {icon ? <Icon name={feedbackIcon ?? icon} /> : null}
        {iconOnly ? null : <span>{text}</span>}
        {iconOnly ? null : <KeyCap shortcut={cmd?.shortcut} />}
        {!icon && feedbackIcon && (
          <span className="button-feedback" aria-hidden="true">
            <Icon name={feedbackIcon} />
          </span>
        )}
      </button>
    </DisabledReason>
  );
  if (!showReason || !disabledReason) return button;
  return (
    <span className="command-with-reason">
      {button}
      <span className="disabled-reason-text" aria-hidden="true" data-testid="command-disabled-reason">
        {disabledReason}
      </span>
    </span>
  );
}
