import { useEffect, useState } from "react";
import { DisabledReason } from "../../../../a11y/primitives";
import { Icon } from "../../../../icons";
import { writeClipboard } from "../../commands";

/**
 * 20×20 copy icon button (review #3): shown on row hover / focus; a successful copy swaps the
 * icon for a check for a moment — the row's width never changes.
 */
export function CopyButton({
  text,
  label,
  disabledReason,
}: {
  text: string;
  label: string;
  disabledReason?: string;
}) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <DisabledReason reason={disabledReason}>
      <button
        type="button"
        className="icon-btn meta-copy"
        aria-label={`${label} 복사`}
        title={copied ? "복사됨" : `${label} 복사`}
        data-copied={copied ? "" : undefined}
        onClick={() => {
          writeClipboard(text)
            .then(() => setCopied(true))
            .catch(() => setCopied(false));
        }}
      >
        <Icon name={copied ? "check" : "copy"} size={14} />
      </button>
    </DisabledReason>
  );
}

/** A hash: mono 11px on one line, ellipsized, the full value as tooltip, then the copy button. */
export function HashValue({ value, label }: { value: string; label: string }) {
  return (
    <span className="meta-hash">
      <span className="meta-hash-text mono" title={value}>
        {value}
      </span>
      <CopyButton text={value} label={label} />
    </span>
  );
}
