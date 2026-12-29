import { useEffect, useRef, useState } from "react";
import { announce, DisabledReason } from "../../a11y";
import { KeyCap } from "../../commands/CommandButton";
import { getCommand, runCommand } from "../../commands/registry";
import { CLEAR_VERDICT_COMMAND, UNREPORT_COMMAND } from "../../commands/review";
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
import { useAppStore } from "../../state/store";
import {
  applyNote,
  type ExpectedVersions,
  pinExpected,
  ReviewConflictError,
  storeNotice,
} from "../grid/reviewActions";
import { getSessionNote, keepNoteDraft, noteDraft, noteKey, setSessionNote } from "../grid/sessionNotes";
import { useJudgeCursor } from "../review/judgeCursor";
import { useViewerRowContext, useViewerTarget } from "./adapter";
import { VIEWER_COMMAND_IDS } from "./commands";
import { pivotItems, propagationItems, reviewToolItems } from "./menuItems";
import { NoteForm } from "./NoteForm";
import { markDisabledReason, targetAsGridRow } from "./reviewTarget";
import { hasVerdict } from "./rowVerdicts";

/** The verdicts with a header button and a key (F20): 관련 있음 R · 재검토 I · 제외 X · 북마크 B. */
const HEADER_VERDICTS: readonly string[] = ["relevant", "needs-review", "excluded", "bookmark"];

interface ViewerToolbarProps {
  sourceCommands: Command[];
  ctx: CommandContext;
  onRun: (command: Command) => void;
  /** "같은 출처의 다른 행": its reason when it cannot run, and the action. */
  rowsForSource: { reason?: string; run: () => void };
}

const REPORT_COMMAND = "review.mark.include-in-report";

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

export function ViewerToolbar({ sourceCommands, ctx, onRun, rowsForSource }: ViewerToolbarProps) {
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
    key: string;
    pin: ExpectedVersions;
    initial: string;
    unsaved: boolean;
  } | null>(null);
  const moreRef = useRef<HTMLSpanElement>(null);
  const key = target ? noteKey(target.runId, target.ref) : "";
  const noteReason = target ? markDisabledReason(target, "relevant") : "뷰어에 표시된 행이 없습니다.";

  const isPressed = (action: string) => hasVerdict(row, action);

  // WHY: provenance: another row closes the form, but a note typed on an evidence row waits there until it is saved or cancelled.
  useEffect(() => {
    const draft = noteDraft(key);
    setNoteForm(draft ? { key, pin: draft.pin, initial: draft.text, unsaved: true } : null);
    setStage("root");
    return () => {
      if (!noteDraft(key)) return;
      useAppStore
        .getState()
        .showNotice("저장하지 않은 메모가 있습니다. 그 항목을 다시 열면 이어서 쓸 수 있습니다.");
    };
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

  const noteRow = (): GridRow | null => (target ? (row ?? targetAsGridRow(target)) : null);

  const openNote = () => {
    const current = noteRow();
    if (!target || !current) return;
    const note = getSessionNote(key) ?? (typeof current.fields.note === "string" ? current.fields.note : "");
    setNoteForm({ key, pin: pinExpected(target.runId, [current]), initial: note, unsaved: false });
  };

  const closeNote = () => {
    keepNoteDraft(key, null);
    setNoteForm((form) => (form?.key === key ? null : form));
  };

  const saveNote = async (text: string) => {
    const current = noteRow();
    if (!target || !current || !noteForm) return;
    const saved = (notice: string) => {
      setSessionNote(key, text.trim());
      closeNote();
      announce(`메모를 저장했습니다.${notice}`);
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

  // The keys' scope (F17): the header buttons are the same commands, so they act on the same rows.
  const scope = useReviewScope(ctx);
  // WHY: the viewer window sends its verdicts to the main window, whose ticked rows this window cannot see.
  const mainScope = useJudgeCursor((s) => s.mainScope);
  const judgesOthers =
    mainScope !== null || (scope.kind !== "row" && scope.label !== "" && !judgesOnly(scope, target));

  /**
   * WHY: a button and its key must store the same verdict on the same evidence row, so this is the shell's review.mark.* (scope, advance, Z); the viewer window's commands of the same names
   * send them to the main window. Pressed = this row has the verdict; pressing it again on this row clears it (판정
   * 해제, also undoable with Z).
   */
  const verdictButton = (action: string) => {
    const command = getCommand(`review.mark.${action}`);
    if (!command) return null;
    const reason = mainScope?.reason ?? command.disabledReason?.(ctx);
    const pressed = !judgesOthers && isPressed(action);
    const shortcut = verdictShortcut(action);
    const label = STATUS_META[action as keyof typeof STATUS_META]?.label ?? action;
    const onClick = () => {
      void runCommand(pressed && action !== "bookmark" ? CLEAR_VERDICT_COMMAND : command.id);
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

  /** 보고서 포함 (Shift+R) stays on the first level: it is the last step of the judging flow. */
  const reportCommand = getCommand(REPORT_COMMAND);
  const reported = !judgesOthers && isPressed("include-in-report");
  const markItems: MenuItem[] = reportCommand
    ? [
        {
          id: reportCommand.id,
          label: STATUS_META["include-in-report"].label,
          command: reportCommand.id,
          status: "include-in-report",
          checked: reported,
          shortcut: reportCommand.shortcut,
          disabledReason: mainScope?.reason ?? reportCommand.disabledReason?.(ctx),
          section: "리뷰",
          onSelect: () => void runCommand(reported ? UNREPORT_COMMAND : reportCommand.id),
        },
      ]
    : [];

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
    onSelect: () => onRun(command),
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
              onClick={() => onRun(openCommand)}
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
      {noteForm?.key === key && target ? (
        <NoteForm
          key={key}
          initial={noteForm.initial}
          unsaved={noteForm.unsaved}
          onChange={(text) =>
            keepNoteDraft(
              key,
              text !== noteForm.initial || noteForm.unsaved ? { pin: noteForm.pin, text } : null,
            )
          }
          onSave={(text) => void saveNote(text)}
          onCancel={closeNote}
        />
      ) : null}
    </>
  );
}
