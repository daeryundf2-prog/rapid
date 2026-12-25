/**
 * Viewer actions (visual-polish S5/S6, review #6) — one cluster at the right of the viewer header:
 *  - "관련 있음": the one review action kept as a primary toggle (the batch bar owns the rest);
 *  - a status chip (dot + text): the row's current review status;
 *  - one "⋯" menu (더보기) with two sections — 리뷰: 재검토 · 제외 · 보고서 포함 · 북마크 · 메모,
 *    and 원본: 원본 열기 · 해시 복사 · 경로 복사 · 인용 복사 · 같은 출처의 다른 행.
 * Every entry is a view of a registered Command (same ids as before), so the palette, the key
 * map and this menu run the same code; key hints come from the registry.
 */

import { useEffect, useRef, useState } from "react";
import { announce, DisabledReason } from "../../a11y";
import { KeyCap } from "../../commands/CommandButton";
import { getCommand, runCommand } from "../../commands/registry";
import { CLEAR_VERDICT_COMMAND } from "../../commands/review";
import { reviewScope, verdictShortcut } from "../../commands/verdict";
import { MenuButton, type MenuItem } from "../../components/MenuButton";
import { STATUS_META } from "../../components/StatusChip";
import "../../components/status.css";
import type { GridRow } from "../../contracts/collection";
import type { Command, CommandContext } from "../../contracts/command";
import { Icon, isIconName } from "../../icons";
import { useRoute } from "../../state/hooks";
import {
  applyNote,
  type ExpectedVersions,
  pinExpected,
  ReviewConflictError,
  storeNotice,
  unmarkActionOf,
} from "../grid/reviewActions";
import { getNoteDraft, getSessionNote, noteKey, setNoteDraft, setSessionNote } from "../grid/sessionNotes";
import { useViewerRowContext, useViewerTarget } from "./adapter";
import { VIEWER_COMMAND_IDS } from "./commands";
import { pivotItems, propagationItems, reviewToolItems } from "./menuItems";
import { NoteForm } from "./NoteForm";
import { markDisabledReason, targetAsGridRow } from "./reviewTarget";
import { useRowVerdicts } from "./useRowVerdicts";

/** The verdicts with a header button and a key (F20): 관련 있음 R · 재검토 I · 제외 X · 북마크 B. */
const HEADER_VERDICTS: readonly string[] = ["relevant", "needs-review", "excluded", "bookmark"];

interface ViewerToolbarProps {
  sourceCommands: Command[];
  markCommands: Command[];
  ctx: CommandContext;
  onRun: (command: Command) => void;
  /** "같은 출처의 다른 행": its reason when it cannot run, and the action. */
  rowsForSource: { reason?: string; run: () => void };
}

const MARK_PREFIX = "viewer.mark.";

/**
 * Levels of the 더보기 menu (console complexity review: one flat list of 20 entries). MenuButton
 * has no nested menus, so the one menu swaps its items: the first level keeps what the judging
 * flow needs (보고서 포함 · 메모 · 원본 열기 · 인용 복사 · 같은 출처의 다른 행, each still one click away),
 * and 복사… / 피벗… / 고급… open the rarer ones, each with a 뒤로 entry back to the first level.
 * Everything behind a level is also a registered command (palette, keys).
 */
type MenuStage = "root" | "copy" | "advanced" | "pivot";
const STAGE_BACK: Record<Exclude<MenuStage, "root">, MenuStage> = {
  copy: "root",
  advanced: "root",
  pivot: "root",
};

export function ViewerToolbar({
  sourceCommands,
  markCommands,
  ctx,
  onRun,
  rowsForSource,
}: ViewerToolbarProps) {
  const target = useViewerTarget();
  const row = useViewerRowContext();
  const { route, navigate } = useRoute();
  /** The open level of the ⋯ menu, and a counter a level entry bumps to re-open it there. */
  const [stage, setStage] = useState<MenuStage>("root");
  const [reopen, setReopen] = useState(0);
  const reopening = useRef(false);
  // The open note form, with the mark version pinned when it opened (P1-1): a review-map reload
  // while the examiner types must not turn someone else's newer note into the expected one.
  const [noteForm, setNoteForm] = useState<{
    pin: ExpectedVersions;
    initial: string;
    /** WHY: verdict notes: The stored note: text equal to it is no draft. */
    stored: string;
  } | null>(null);
  const openForm = useRef(noteForm);
  openForm.current = noteForm;
  const moreRef = useRef<HTMLSpanElement>(null);
  const key = target ? noteKey(target.runId, target.ref) : "";
  const noteReason = target ? markDisabledReason(target, "relevant") : "뷰어에 표시된 행이 없습니다.";

  const { isPressed, markApplied, markCleared, unmark } = useRowVerdicts(target, row, key);

  // WHY: verdict notes: A different row closes the form (its unsaved text waits in 메모… of its own row) and returns the menu to its first level.
  // biome-ignore lint/correctness/useExhaustiveDependencies: close on target change only
  useEffect(() => {
    setNoteForm(null);
    setStage("root");
  }, [key]);

  // MenuButton closes on every activation, so a level entry clicks the trigger again.
  useEffect(() => {
    if (reopen === 0) return;
    reopening.current = true;
    moreRef.current?.querySelector<HTMLButtonElement>('button[aria-haspopup="menu"]')?.click();
    reopening.current = false;
  }, [reopen]);

  const goStage = (next: MenuStage) => {
    setStage(next);
    setReopen((count) => count + 1);
  };

  const run = (command: Command) => {
    const markAction = command.id.startsWith(MARK_PREFIX) ? command.id.slice(MARK_PREFIX.length) : "";
    if (markAction && !command.disabledReason?.(ctx) && unmarkActionOf(markAction) && isPressed(markAction)) {
      void unmark(markAction);
      return;
    }
    onRun(command);
    if (markAction && !command.disabledReason?.(ctx)) markApplied(key, markAction);
  };

  const noteRow = (): GridRow | null => (target ? (row ?? targetAsGridRow(target)) : null);

  const openNote = () => {
    const current = noteRow();
    if (!target || !current) return;
    const stored =
      getSessionNote(key) ?? (typeof current.fields.note === "string" ? current.fields.note : "");
    const draft = getNoteDraft(key);
    setNoteForm({
      pin: draft?.pin ?? pinExpected(target.runId, [current]),
      initial: draft?.text ?? stored,
      stored,
    });
  };

  const saveNote = async (text: string) => {
    const current = noteRow();
    if (!target || !current || !noteForm) return;
    const saved = (notice: string) => {
      setSessionNote(key, text.trim());
      const typedSince = getNoteDraft(key);
      if (typedSince?.text === text) setNoteDraft(key, null);
      announce(`메모를 저장했습니다.${notice}`);
      // WHY: verdict notes: The answer can come after the viewer moved on: another row's form stays as it is.
      if (openForm.current !== noteForm) return;
      setNoteForm(null);
      moreRef.current?.querySelector<HTMLButtonElement>("button")?.focus();
    };
    try {
      saved(storeNotice(await applyNote(target.runId, [current], text, { expected: noteForm.pin })));
    } catch (error) {
      if (error instanceof ReviewConflictError) {
        // The conflict prompt decides: "내 판정으로" saved this note; "그대로 두기" keeps the form and
        // its text open (P3-4), and the next save expects the version the prompt showed.
        if ((await error.choice) === "mine") saved("");
        return;
      }
      announce(`메모 저장 실패: ${error instanceof Error ? error.message : String(error)}`);
    }
  };

  const markOf = (command: Command) => command.id.slice(MARK_PREFIX.length);
  // 관련 있음 · 재검토 · 제외 · 북마크 are header buttons (F20); the menu keeps 보고서 포함.
  const others = markCommands.filter((command) => !HEADER_VERDICTS.includes(markOf(command)));
  // The keys' scope (F17): the header buttons are the same commands, so they act on the same rows.
  const scope = reviewScope(ctx);

  /**
   * One verdict button: the shell's review.mark.* (scope, advance, Z) in the main window, the
   * viewer's own mark command in the pop-out window. Pressed = this row has the verdict; pressing
   * it again on this row clears it (판정 해제, also undoable with Z).
   */
  const verdictButton = (action: string) => {
    const shellId = `review.mark.${action}`;
    const shell = getCommand(shellId);
    const own = markCommands.find((command) => markOf(command) === action);
    const command = shell ?? own;
    if (!command) return null;
    const reason = command.disabledReason?.(ctx);
    const pressed = scope.kind !== "selection" && isPressed(action);
    const shortcut = verdictShortcut(action);
    const label = STATUS_META[action as keyof typeof STATUS_META]?.label ?? action;
    const onClick = () => {
      if (!shell) {
        run(command);
        return;
      }
      const clear = pressed && unmarkActionOf(action) === "clear-review";
      const judged = key; // the row the verdict is for (the list may move on right after)
      void runCommand(clear ? CLEAR_VERDICT_COMMAND : shellId).then((result) => {
        if (!result.ok || scope.kind === "selection") return;
        if (clear) markCleared(judged);
        else markApplied(judged, action);
      });
    };
    return (
      <DisabledReason key={action} reason={reason}>
        <button
          type="button"
          className="viewer-verdict"
          data-command={command.id}
          data-status-button={action}
          aria-pressed={pressed}
          aria-keyshortcuts={shortcut}
          title={reason ? undefined : pressed ? `${label}: 다시 누르면 판정을 해제합니다` : undefined}
          onClick={onClick}
        >
          <span>{label}</span>
          <KeyCap shortcut={shortcut} />
        </button>
      </DisabledReason>
    );
  };

  /** The key that marks the row (R / X / I / B): the viewer command's own, else the shell's review.mark.*. */
  const markShortcut = (command: Command, action: string) =>
    command.shortcut ?? getCommand(`review.mark.${action}`)?.shortcut;
  /** 보고서 포함 (Shift+R) stays on the first level: it is the last step of the judging flow. */
  const markItems: MenuItem[] = others.map((command, index) => {
    const action = markOf(command);
    return {
      id: command.id,
      label: command.label.replace(/^표시: /, ""),
      command: command.id,
      status: action,
      checked: isPressed(action),
      shortcut: markShortcut(command, action),
      disabledReason: command.disabledReason?.(ctx),
      section: index === 0 ? "리뷰" : undefined,
      onSelect: () => run(command),
    };
  });

  const noteItem: MenuItem = {
    id: "viewer.note",
    label: "메모…",
    command: "viewer.note",
    icon: "message",
    disabledReason: noteReason,
    onSelect: openNote,
  };

  const sourceItem = (command: Command, section?: string): MenuItem => ({
    id: command.id,
    label: command.label,
    command: command.id,
    icon: isIconName(command.icon) ? command.icon : undefined,
    shortcut: command.shortcut,
    disabledReason: command.disabledReason?.(ctx),
    section,
    onSelect: () => run(command),
  });
  // 원본 열기 and 인용 복사 stay on the first level (one click, like before): citing the row is
  // part of recording evidence. The other copies move behind 복사….
  const openCommand = sourceCommands.find((command) => command.id === VIEWER_COMMAND_IDS.openOriginal);
  const citeCommand = sourceCommands.find((command) => command.id === VIEWER_COMMAND_IDS.cite);
  const copyCommands = sourceCommands.filter((command) => command !== openCommand && command !== citeCommand);

  const rowsForSourceItem: MenuItem = {
    id: "navigate.rows-for-source",
    label: "같은 출처의 다른 행",
    command: "navigate.rows-for-source",
    icon: "list",
    disabledReason: rowsForSource.reason,
    onSelect: rowsForSource.run,
  };

  /** Entry that opens another level of the menu; "…" marks it as a group, like a submenu. */
  const stageItem = (
    to: Exclude<MenuStage, "root">,
    label: string,
    icon: MenuItem["icon"],
    extra?: Partial<MenuItem>,
  ): MenuItem => ({
    id: `viewer.menu.${to}`,
    label: `${label}…`,
    command: `viewer.menu.${to}`,
    icon,
    onSelect: () => goStage(to),
    ...extra,
  });
  const backItem = (from: Exclude<MenuStage, "root">, section: string): MenuItem => ({
    id: "viewer.menu.back",
    label: "뒤로",
    command: "viewer.menu.back",
    icon: "arrow-left",
    section,
    onSelect: () => goStage(STAGE_BACK[from]),
  });

  /** The entries of the open level. */
  const menuItems = (): MenuItem[] => {
    switch (stage) {
      case "copy":
        return [backItem("copy", "복사"), ...copyCommands.map((command) => sourceItem(command))];
      case "pivot":
        return [
          backItem("pivot", "피벗"),
          ...pivotItems(target ? row : null, target?.runId ?? "", route.tz, navigate),
        ];
      case "advanced":
        return [
          backItem("advanced", "고급"),
          ...reviewToolItems(ctx),
          ...propagationItems(noteRow(), target?.runId ?? null),
        ];
      default:
        return [
          ...markItems,
          noteItem,
          ...(openCommand ? [sourceItem(openCommand, "원본")] : []),
          ...(citeCommand ? [sourceItem(citeCommand, openCommand ? undefined : "원본")] : []),
          rowsForSourceItem,
          stageItem("copy", "복사", "copy", { separator: true }),
          stageItem("pivot", "피벗", "filter"),
          stageItem("advanced", "고급", "more"),
        ];
    }
  };

  return (
    <>
      <div className="viewer-actions">
        {HEADER_VERDICTS.map((action) => verdictButton(action))}
        {scope.kind === "selection" ? (
          <span className="viewer-scope" data-testid="viewer-verdict-scope">
            {scope.label}에 적용
          </span>
        ) : null}
        {openCommand && (
          <DisabledReason reason={openCommand.disabledReason?.(ctx)}>
            <button type="button" className="viewer-button" onClick={() => run(openCommand)}>
              원본 받기
            </button>
          </DisabledReason>
        )}
        {/* Opening the menu by hand always starts on the first level (Esc can leave it deeper). */}
        <span
          ref={moreRef}
          className="viewer-actions-more"
          onClickCapture={(event) => {
            if (reopening.current) return;
            if ((event.target as HTMLElement).closest('[aria-haspopup="menu"]')) setStage("root");
          }}
          onKeyDownCapture={(event) => {
            if (event.key !== "ArrowDown") return;
            if ((event.target as HTMLElement).closest('[aria-haspopup="menu"]')) setStage("root");
          }}
        >
          <MenuButton
            label="더보기"
            items={menuItems()}
            triggerClassName="viewer-icon-button"
            onDisabled={(reason) => announce(reason)}
            testId="viewer-actions-menu"
          >
            <Icon name="more" />
          </MenuButton>
        </span>
      </div>
      {noteForm && target ? (
        <NoteForm
          initial={noteForm.initial}
          onSave={(text) => void saveNote(text)}
          onEdit={(text) => setNoteDraft(key, text === noteForm.stored ? null : { text, pin: noteForm.pin })}
          onCancel={() => {
            setNoteDraft(key, null);
            setNoteForm(null);
          }}
        />
      ) : null}
    </>
  );
}
