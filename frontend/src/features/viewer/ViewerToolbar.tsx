import { useEffect, useRef, useState } from "react";
import { announce, DisabledReason } from "../../a11y";
import { getReviewHistory } from "../../api/reviewTools";
import { KeyCap } from "../../commands/CommandButton";
import { getCommand, runCommand } from "../../commands/registry";
import { CLEAR_VERDICT_COMMAND } from "../../commands/review";
import { noScopeReason, type ReviewScope, useReviewScope, verdictShortcut } from "../../commands/verdict";
import { MenuButton, type MenuItem } from "../../components/MenuButton";
import { STATUS_META } from "../../components/StatusChip";
import "../../components/status.css";
import type { GridRow } from "../../contracts/collection";
import type { Command, CommandContext } from "../../contracts/command";
import type { ViewerTarget } from "../../contracts/viewer";
import { Icon, isIconName } from "../../icons";
import { useRoute } from "../../state/hooks";
import { rowKeyOf } from "../../state/slices/selection";
import {
  applyNote,
  type ExpectedVersions,
  pinExpected,
  ReviewConflictError,
  reviewTargetOf,
  storeNotice,
  unmarkActionOf,
} from "../grid/reviewActions";
import { noteKey, sessionDraft, setSessionNote } from "../grid/sessionNotes";
import { useJudgeCursor } from "../review/judgeCursor";
import { getViewerTarget, useViewerRowContext, useViewerTarget } from "./adapter";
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

function judgesOnly(scope: ReviewScope, target: ViewerTarget | null): boolean {
  const [row] = scope.rows;
  return (
    scope.rows.length === 1 &&
    scope.hidden === 0 &&
    !!row &&
    !!target &&
    rowKeyOf(row.ref) === rowKeyOf(target.ref)
  );
}

function noTarget(scope: ReviewScope): string | undefined {
  return scope.kind === "none" ? noScopeReason(scope) : undefined;
}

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
  const [noteForm, setNoteForm] = useState<{ pin: ExpectedVersions; initial: string } | null>(null);
  const moreRef = useRef<HTMLSpanElement>(null);
  const key = target ? noteKey(target.runId, target.ref) : "";
  const noteReason = target ? markDisabledReason(target, "relevant", row) : "뷰어에 표시된 행이 없습니다.";

  const { isPressed, markApplied, markCleared, unmark } = useRowVerdicts(target, row, key);

  // A different row closes the form and returns the menu to its first level.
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

  const openNote = async () => {
    const current = noteRow();
    if (!target || !current) return;
    if (current.fields.reviewUnknown) {
      const address = reviewTargetOf(current);
      if (!address) return;
      try {
        const latest = (await getReviewHistory(target.runId, address)).entries[0];
        if (getViewerTarget() === target)
          setNoteForm({ pin: [latest?.version ?? 0], initial: latest?.note_after ?? "" });
      } catch {
        announce("기존 메모와 버전을 확인하지 못해 편집을 열 수 없습니다.", { politeness: "assertive" });
      }
      return;
    }
    const saved = sessionDraft(key, current);
    const note = saved?.text ?? (typeof current.fields.note === "string" ? current.fields.note : "");
    setNoteForm({ pin: saved ? [saved.version] : pinExpected(target.runId, [current]), initial: note });
  };

  const saveNote = async (text: string) => {
    const current = noteRow();
    if (!target || !current || !noteForm) return;
    const saved = (notice: string, version?: number) => {
      setSessionNote(key, text.trim(), version);
      setNoteForm(null);
      announce(`메모를 저장했습니다.${notice}`);
      moreRef.current?.querySelector<HTMLButtonElement>("button")?.focus();
    };
    try {
      const answer = await applyNote(target.runId, [current], text, { expected: noteForm.pin });
      saved(storeNotice(answer), answer.versions?.[0]);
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
  const scope = useReviewScope(ctx);
  // WHY: the viewer window sends its verdicts to the main window, whose ticked rows this window cannot see.
  const mainScope = useJudgeCursor((s) => s.mainScope);
  const judgesOthers =
    mainScope !== null || (scope.kind !== "row" && scope.label !== "" && !judgesOnly(scope, target));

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
    const reason = mainScope?.reason ?? command.disabledReason?.(ctx);
    const pressed = !judgesOthers && isPressed(action);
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
        if (!result.ok || judgesOthers) return;
        if (clear) markCleared(judged);
        else markApplied(judged, action);
      });
    };
    return (
      <DisabledReason key={action} reason={reason}>
        <button
          type="button"
          className="button"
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
    const shell = judgesOthers ? getCommand(`review.mark.${action}`) : undefined;
    return {
      id: command.id,
      label: command.label.replace(/^표시: /, ""),
      command: command.id,
      status: action,
      checked: !judgesOthers && isPressed(action),
      shortcut: markShortcut(command, action),
      disabledReason: mainScope?.reason ?? (shell ?? command).disabledReason?.(ctx),
      section: index === 0 ? "리뷰" : undefined,
      onSelect: () => (shell ? void runCommand(shell.id) : run(command)),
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
          ...(citeCommand ? [sourceItem(citeCommand, "원본")] : []),
          rowsForSourceItem,
          stageItem("copy", "복사", "copy", { separator: true }),
          stageItem("pivot", "피벗", "filter"),
          stageItem("advanced", "고급", "more"),
        ];
    }
  };

  const named = mainScope ?? (scope.kind === "row" ? null : { label: scope.label, reason: noTarget(scope) });
  const scopeText = named?.label ? (named.reason ? named.label : `${named.label}에 적용`) : "";

  return (
    <>
      <div className="viewer-actions">
        {HEADER_VERDICTS.map((action) => verdictButton(action))}
        {scopeText ? (
          <span className="viewer-scope" data-testid="viewer-verdict-scope">
            {scopeText}
          </span>
        ) : null}
        {openCommand && (
          <DisabledReason reason={openCommand.disabledReason?.(ctx)}>
            <button
              type="button"
              className="button primary"
              data-command={openCommand.id}
              onClick={() => run(openCommand)}
            >
              {openCommand.label}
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
            triggerClassName="icon-btn sm"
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
          onCancel={() => setNoteForm(null)}
        />
      ) : null}
    </>
  );
}
