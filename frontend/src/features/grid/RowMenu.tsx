import { Fragment, useEffect, useId, useRef, useState } from "react";
import { useEscape } from "../../a11y/focus";
import { reviewScope } from "../../commands/verdict";
import { type CommandContext, KEY_MAP } from "../../contracts/command";
import { Icon, type IconName, isIconName } from "../../icons";
import { keyLabel } from "../../shortcuts";
import { getRegisteredCommand } from "./adapter";

/**
 * First-level row-menu entries in order; each is a registered `grid.*` Command. 원본 보기,
 * 인용 복사 and 같은 출처 행 stay here with the verdicts: they are what an examiner does on nearly
 * every row, and citing the row is part of recording evidence (console complexity review — the
 * rarer entries moved behind 피벗… / 고급…).
 */
export const ROW_MENU_COMMAND_IDS = ["grid.openSource", "grid.copyCitation", "grid.sameSource"] as const;

/** Entries behind "고급…": the rarer per-row actions, each also a palette command. */
export const ROW_MENU_ADVANCED_IDS = [
  "grid.openHex",
  "grid.copyPath",
  "grid.showInTimeline",
  // The menu's own OCR entry (menuRows rule), not the BatchBar/palette grid.ocrSelected.
  "grid.row.ocr",
  // Single-row extract: the floating bar only appears for two or more rows, so one file is
  // otherwise reachable only through the command palette.
  "grid.row.extract",
] as const;

/**
 * Row-specific entries listed only when they apply to the focused row (no permanently
 * disabled noise on every other row): cross-case rows → "다른 케이스에서 열기", search index hits →
 * "원본 목록에서 보기".
 */
export const ROW_MENU_CONTEXTUAL_IDS = ["grid.openOtherCase", "grid.openHomeList"] as const;

/** Record pivots (viewer redesign §5), behind 피벗…; disabled with a reason when absent. */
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

/** Review items, always on the first level (disabled with a reason when they cannot run). */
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

/** Keys a row-menu entry mirrors (review #13): Enter opens, R / X / I / B / Shift+R mark the row. */
const ROW_MENU_KEYS: Record<string, { command?: string; fallback: string }> = {
  "grid.openSource": { fallback: KEY_MAP.openViewer },
  "grid.row.relevant": { command: "review.mark.relevant", fallback: KEY_MAP.markRelevant },
  "grid.row.excluded": { command: "review.mark.excluded", fallback: KEY_MAP.markExcluded },
  "grid.row.needs-review": { command: "review.mark.needs-review", fallback: KEY_MAP.markNeedsReview },
  "grid.row.bookmark": { command: "review.mark.bookmark", fallback: KEY_MAP.bookmark },
  "grid.row.include-in-report": {
    command: "review.mark.include-in-report",
    fallback: KEY_MAP.markIncludeInReport,
  },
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

/** Levels of the menu; "피벗…" / "고급…" open one, "뒤로" returns to the first. */
type RowMenuStage = "root" | "advanced" | "pivot";

/** One rendered row of the open level: a `grid.*` command, or an entry that changes level. */
interface RowMenuEntry {
  /** `data-command` of the entry (tests, e2e). */
  command: string;
  label: string;
  icon?: IconName;
  shortcut?: string;
  /** Korean reason the entry cannot run; the entry stays listed. */
  reason?: string;
  /** Section heading above the entry; implies a rule unless it is the first entry. */
  section?: string;
  /** Rule above the entry. */
  separator?: boolean;
  /** A verdict entry: the 판정 대상 heading describes it (F17). */
  scoped?: boolean;
  run: () => void;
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
  const [stage, setStage] = useState<RowMenuStage>("root");
  // Esc closes the menu wherever focus went (shared Esc stack), not only from inside it.
  useEscape(onClose, anchor !== null);

  // A closed (or re-anchored) menu opens on its first level again.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset the level when the menu re-opens
  useEffect(() => setStage("root"), [anchor]);

  // The first entry of the open level takes focus.
  // biome-ignore lint/correctness/useExhaustiveDependencies: refocus when the level changes
  useEffect(() => {
    if (!anchor) return;
    ref.current?.querySelector<HTMLElement>("[role=menuitem]")?.focus();
  }, [anchor, stage]);

  useEffect(() => {
    if (!anchor) return;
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

  const entriesOf = (ids: readonly string[], scoped?: boolean): RowMenuEntry[] =>
    ids.flatMap((commandId): RowMenuEntry[] => {
      const command = getRegisteredCommand(commandId);
      if (!command) return [];
      return [
        {
          command: command.id,
          label: command.label,
          icon: isIconName(command.icon) ? command.icon : undefined,
          shortcut: rowMenuShortcut(command.id, command.shortcut),
          reason: command.disabledReason?.(context),
          scoped,
          run: () => {
            onClose();
            void command.run(context);
          },
        },
      ];
    });
  /** Entry that opens another level; "…" marks it as a group, like a submenu. */
  const stageEntry = (
    to: Exclude<RowMenuStage, "root">,
    label: string,
    icon: IconName,
    extra?: Partial<RowMenuEntry>,
  ): RowMenuEntry => ({
    command: `grid.menu.${to}`,
    label: `${label}…`,
    icon,
    run: () => setStage(to),
    ...extra,
  });
  const backEntry = (section: string): RowMenuEntry => ({
    command: "grid.menu.back",
    label: "뒤로",
    icon: "arrow-left",
    section,
    run: () => setStage("root"),
  });

  // The verdict items act on the verdict scope (same as R / I / X / B): the menu names it.
  const scopeLabel = reviewScope(context).label;
  const entries: RowMenuEntry[] =
    stage === "advanced"
      ? [backEntry("고급"), ...entriesOf(ROW_MENU_ADVANCED_IDS)]
      : stage === "pivot"
        ? [backEntry("피벗"), ...entriesOf(ROW_MENU_PIVOT_IDS)]
        : [
            ...entriesOf(ROW_MENU_CONTEXTUAL_IDS).filter((entry) => !entry.reason),
            ...entriesOf(ROW_MENU_COMMAND_IDS),
            ...entriesOf(ROW_MENU_REVIEW_IDS, true),
            stageEntry("pivot", "피벗", "filter", { separator: true }),
            stageEntry("advanced", "고급", "more"),
          ];
  /** The first verdict entry: the 판정 대상 heading goes above it. */
  const firstScoped = entries.findIndex((entry) => entry.scoped);

  const focusEntry = (pick: (index: number, count: number) => number, from: HTMLElement) => {
    const nodes = Array.from(ref.current?.querySelectorAll<HTMLElement>("[role=menuitem]") ?? []);
    nodes.at(pick(nodes.indexOf(from), nodes.length))?.focus();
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
          focusEntry((index, count) => (index + 1) % count, target);
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          focusEntry((index) => index - 1, target);
        } else if (event.key === "Home") {
          event.preventDefault();
          focusEntry(() => 0, target);
        } else if (event.key === "End") {
          event.preventDefault();
          focusEntry(() => -1, target);
        }
      }}
    >
      {entries.map((entry, index) => (
        <Fragment key={entry.command}>
          {(entry.section || entry.separator || index === firstScoped) && index > 0 ? (
            <hr className="grid-menu-sep" />
          ) : null}
          {entry.section ? (
            <div className="menu-heading" aria-hidden="true">
              {entry.section}
            </div>
          ) : null}
          {index === firstScoped && scopeLabel ? (
            <div className="menu-heading" id={scopeId} data-testid="row-menu-scope">
              판정 대상: {scopeLabel}
            </div>
          ) : null}
          <button
            type="button"
            role="menuitem"
            className="grid-menu-item menu-item"
            aria-disabled={entry.reason ? true : undefined}
            aria-keyshortcuts={entry.shortcut}
            aria-describedby={entry.scoped && scopeLabel ? scopeId : undefined}
            title={entry.reason}
            data-disabled-reason={entry.reason || undefined}
            data-command={entry.command}
            data-testid={`row-menu-${entry.command}`}
            onClick={() => {
              if (entry.reason) {
                onDisabled(entry.reason);
                return;
              }
              entry.run();
            }}
          >
            {/* 16px lead slot (icon or empty), label + 11px reason line, right-aligned key. */}
            <span className="menu-item-lead" aria-hidden="true">
              {entry.icon ? <Icon name={entry.icon} /> : null}
            </span>
            <span className="menu-item-text">
              <span className="menu-item-label">{entry.label}</span>
              {entry.reason ? (
                <span className="menu-item-reason" aria-hidden="true">
                  {entry.reason}
                </span>
              ) : null}
            </span>
            {entry.shortcut ? (
              <span className="menu-item-kbd" aria-hidden="true">
                {keyLabel(entry.shortcut)}
              </span>
            ) : null}
          </button>
        </Fragment>
      ))}
    </div>
  );
}
