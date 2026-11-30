import { Fragment, useEffect, useId, useRef } from "react";
import { useEscape } from "../../a11y/focus";
import { reviewScope } from "../../commands/verdict";
import { type CommandContext, KEY_MAP } from "../../contracts/command";
import { Icon, isIconName } from "../../icons";
import { keyLabel } from "../../shortcuts";
import { getRegisteredCommand } from "./adapter";

/** Row-menu entries in order; each is a registered `grid.*` Command. */
export const ROW_MENU_COMMAND_IDS = [
  "grid.openSource",
  "grid.openHex",
  "grid.copyPath",
  "grid.copyCitation",
  "grid.showInTimeline",
  "grid.sameSource",
  // The menu's own OCR entry (menuRows rule), not the BatchBar/palette grid.ocrSelected.
  "grid.row.ocr",
  // Single-row extract: the floating bar only appears for two or more rows, so one file is
  // otherwise reachable only through the command palette.
  "grid.row.extract",
] as const;

/**
 * Row-specific entries listed only when they apply to the focused row (no permanently
 * disabled noise on every other row): cross-case rows → "다른 케이스에서 열기".
 */
export const ROW_MENU_CONTEXTUAL_IDS = ["grid.openOtherCase"] as const;

/** Record pivots (viewer redesign §5), listed after a separator; disabled with a reason when absent. */
export const ROW_MENU_PIVOT_IDS = [
  "grid.pivot.same-user",
  "grid.pivot.same-logon",
  "grid.pivot.same-hash",
  "grid.pivot.same-target",
  "grid.pivot.same-key",
  "grid.pivot.same-source",
  "grid.pivot.timeline-window",
  "grid.pivot.matched-event",
  "grid.pivot.source-artifact",
] as const;

/** Review items, always listed after a separator (disabled with a reason when they cannot run). */
export const ROW_MENU_REVIEW_IDS = [
  "grid.row.relevant",
  "grid.row.needs-review",
  "grid.row.excluded",
  "grid.row.include-in-report",
  "grid.row.bookmark",
  // Tagging a single row: the batch bar's 태그 button needs two rows, and the digit keys only
  // work once a tag is bound, so the menu carries the entry point.
  "grid.row.tag",
] as const;

/** Keys a row-menu entry mirrors (review #13): Enter opens, R / X / I / B mark the row. */
const ROW_MENU_KEYS: Record<string, { command?: string; fallback: string }> = {
  "grid.openSource": { fallback: KEY_MAP.openViewer },
  "grid.row.relevant": { command: "review.mark.relevant", fallback: KEY_MAP.markRelevant },
  "grid.row.excluded": { command: "review.mark.excluded", fallback: KEY_MAP.markExcluded },
  "grid.row.needs-review": { command: "review.mark.needs-review", fallback: KEY_MAP.markNeedsReview },
  "grid.row.bookmark": { command: "review.mark.bookmark", fallback: KEY_MAP.bookmark },
};

/**
 * The key hint of a row-menu entry: the command's own shortcut, else the registered command it
 * mirrors (the shell's review.mark.*), else the KEY_MAP key; undefined when it has none.
 */
export function rowMenuShortcut(id: string, ownShortcut?: string): string | undefined {
  if (ownShortcut) return ownShortcut;
  const entry = ROW_MENU_KEYS[id];
  if (!entry) return undefined;
  return (entry.command ? getRegisteredCommand(entry.command)?.shortcut : undefined) ?? entry.fallback;
}

export interface RowMenuProps {
  /** Element id, referenced by the trigger's aria-controls. */
  id?: string;
  /** Viewport coordinates; null = closed. */
  anchor: { x: number; y: number } | null;
  context: CommandContext;
  onClose: () => void;
  /** Called with the reason when a disabled item is activated (never a silent no-op). */
  onDisabled: (reason: string) => void;
}

export function RowMenu({ id, anchor, context, onClose, onDisabled }: RowMenuProps) {
  const ref = useRef<HTMLDivElement>(null);
  const scopeId = useId();
  // Esc closes the menu wherever focus went (shared Esc stack), not only from inside it.
  useEscape(onClose, anchor !== null);

  useEffect(() => {
    if (!anchor) return;
    ref.current?.querySelector<HTMLElement>("[role=menuitem]")?.focus();
    const onDown = (event: MouseEvent) => {
      const target = event.target as Element | null;
      // The trigger toggles the menu itself (its click closes it again).
      if (id && target?.closest?.(`[aria-controls="${id}"]`)) return;
      if (ref.current && !ref.current.contains(target as Node)) onClose();
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [anchor, onClose, id]);

  if (!anchor) return null;

  const registered = (ids: readonly string[]) =>
    ids
      .map((id) => getRegisteredCommand(id))
      .filter((command): command is NonNullable<typeof command> => !!command);
  const items = [
    ...registered(ROW_MENU_CONTEXTUAL_IDS).filter((command) => !command.disabledReason?.(context)),
    ...registered(ROW_MENU_COMMAND_IDS),
  ];
  const pivotItems = registered(ROW_MENU_PIVOT_IDS);
  const reviewItems = registered(ROW_MENU_REVIEW_IDS);
  // The verdict items act on the verdict scope (same as R / I / X / B): the menu names it.
  const scopeLabel = reviewScope(context).label;

  const move = (delta: number, from: HTMLElement) => {
    const nodes = Array.from(ref.current?.querySelectorAll<HTMLElement>("[role=menuitem]") ?? []);
    const index = nodes.indexOf(from);
    nodes[(index + delta + nodes.length) % nodes.length]?.focus();
  };

  return (
    <div
      ref={ref}
      id={id}
      className="grid-menu"
      role="menu"
      aria-label="행 메뉴"
      style={{ left: anchor.x, top: anchor.y }}
      onKeyDown={(event) => {
        const target = event.target as HTMLElement;
        if (event.key === "Escape" || event.key === "Tab") {
          event.preventDefault();
          event.stopPropagation();
          onClose();
        } else if (event.key === "ArrowDown") {
          event.preventDefault();
          move(1, target);
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          move(-1, target);
        } else if (event.key === "Home") {
          event.preventDefault();
          move(-1000, target);
        }
      }}
    >
      {[...items, ...pivotItems, ...reviewItems].map((command, index) => {
        const reason = command.disabledReason?.(context);
        const shortcut = rowMenuShortcut(command.id, command.shortcut);
        return (
          <Fragment key={command.id}>
            {(index === items.length || index === items.length + pivotItems.length) && index > 0 ? (
              <hr className="grid-menu-sep" />
            ) : null}
            {index === items.length + pivotItems.length && scopeLabel ? (
              <div className="menu-heading" id={scopeId} data-testid="row-menu-scope">
                판정 대상: {scopeLabel}
              </div>
            ) : null}
            <button
              type="button"
              role="menuitem"
              className="grid-menu-item menu-item"
              aria-disabled={reason ? true : undefined}
              aria-keyshortcuts={shortcut}
              aria-describedby={index >= items.length + pivotItems.length && scopeLabel ? scopeId : undefined}
              title={reason}
              data-disabled-reason={reason || undefined}
              data-command={command.id}
              onClick={() => {
                if (reason) {
                  onDisabled(reason);
                  return;
                }
                onClose();
                void command.run(context);
              }}
            >
              {/* 16px lead slot (icon or empty), label + 11px reason line, right-aligned key. */}
              <span className="menu-item-lead" aria-hidden="true">
                {isIconName(command.icon) ? <Icon name={command.icon} /> : null}
              </span>
              <span className="menu-item-text">
                <span className="menu-item-label">{command.label}</span>
                {reason ? (
                  <span className="menu-item-reason" aria-hidden="true">
                    {reason}
                  </span>
                ) : null}
              </span>
              {shortcut ? (
                <span className="menu-item-kbd" aria-hidden="true">
                  {keyLabel(shortcut)}
                </span>
              ) : null}
            </button>
          </Fragment>
        );
      })}
    </div>
  );
}
