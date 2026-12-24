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
import type { MarkAction } from "../../contracts/viewer";
import { Icon, isIconName } from "../../icons";
import { useRoute } from "../../state/hooks";
import {
  applyNote,
  applyReviewAction,
  type ExpectedVersions,
  MARK_LABELS,
  pinExpected,
  ReviewConflictError,
  storeNotice,
  unmarkActionOf,
} from "../grid/reviewActions";
import { getSessionNote, noteKey, setSessionNote } from "../grid/sessionNotes";
import { NOTE_PANEL_COMMAND, TAG_MANAGER_COMMAND } from "../review/commands";
import {
  defaultPropagationTags,
  isSystemTagName,
  PROPAGATE_COMMAND,
  propagateReason,
  runPropagation,
} from "../review/gridTools";
import { useViewerRowContext, useViewerTarget } from "./adapter";
import { markDisabledReason, targetAsGridRow } from "./citation";
import { VIEWER_COMMAND_IDS } from "./commands";
import { type PivotId, recordPivots } from "./pivots";
import { isPopoutWindow } from "./popout/protocol";
import { rowNote } from "./rowNote";

/** The verdicts with a header button and a key (F20): 관련 있음 R · 재검토 I · 제외 X · 북마크 B. */
const HEADER_VERDICTS: readonly string[] = ["relevant", "needs-review", "excluded", "bookmark"];

/** Menu icons of the pivots. */
const PIVOT_ICONS: Record<PivotId, MenuItem["icon"]> = {
  "same-user": "filter",
  "same-logon": "filter",
  "same-hash": "filter",
  "same-target": "filter",
  "same-key": "filter",
  "same-source": "filter",
  "timeline-window": "clock",
  "matched-event": "external",
  "source-artifact": "external",
};

interface ViewerToolbarProps {
  sourceCommands: Command[];
  markCommands: Command[];
  ctx: CommandContext;
  onRun: (command: Command) => void;
  onMark: (action: MarkAction) => Promise<boolean>;
  /** "같은 출처의 다른 행": its reason when it cannot run, and the action. */
  rowsForSource: { reason?: string; run: () => void };
}

const MARK_PREFIX = "viewer.mark.";
/** A shell command that is not registered in this window (the pop-out viewer). */
export const POPOUT_ONLY_REASON = "이 창에서는 쓸 수 없습니다. 메인 창의 뷰어에서 실행하세요";

/**
 * "같은 해시 행에 전파" section of the viewer menu, always on the viewer row: the default entry
 * spreads every user tag of the row; then one entry per tag on the row (system tags 북마크 ·
 * 우선순위 n only this way) so the examiner chooses what spreads.
 */
export function propagationItems(row: GridRow | null, runId: string | null): MenuItem[] {
  const rows = row ? [row] : [];
  const user = defaultPropagationTags(rows);
  const all: MenuItem = {
    id: PROPAGATE_COMMAND,
    label: user.length
      ? `같은 해시 행에 태그 전파: 사용자 태그 전부 (${user.join(", ")})`
      : "같은 해시 행에 태그 전파",
    command: PROPAGATE_COMMAND,
    icon: "tag",
    section: "같은 해시 행에 전파",
    disabledReason: propagateReason(runId, rows),
    onSelect: () => void runPropagation(runId, rows),
  };
  const each = (row?.tags ?? []).map(
    (name): MenuItem => ({
      id: `${PROPAGATE_COMMAND}.${name}`,
      label: `'${name}'만 전파${isSystemTagName(name) ? " (시스템 태그)" : ""}`,
      command: `${PROPAGATE_COMMAND}.one`,
      icon: "tag",
      disabledReason: propagateReason(runId, rows, [name]),
      onSelect: () => void runPropagation(runId, rows, [name]),
    }),
  );
  return [all, ...each];
}
const EXCLUSIVE = ["relevant", "needs-review", "excluded"];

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

/** Inline 메모 form: textarea (the row's current note, which a save replaces) + 저장/취소, Esc cancels. */
function NoteForm({
  initial,
  onSave,
  onCancel,
}: {
  initial: string;
  onSave: (text: string) => void;
  onCancel: () => void;
}) {
  const [text, setText] = useState(initial);
  const ref = useRef<HTMLTextAreaElement>(null);
  useEffect(() => ref.current?.focus(), []);
  return (
    <form
      className="note-form"
      aria-label="메모 입력"
      onSubmit={(event) => {
        event.preventDefault();
        if (text.trim()) onSave(text);
      }}
    >
      <label>
        <span className="sr-only">메모</span>
        <textarea
          ref={ref}
          value={text}
          placeholder="이 항목에 대한 메모"
          onChange={(event) => setText(event.target.value)}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing || event.keyCode === 229) return;
            if (event.key === "Escape") {
              event.preventDefault();
              event.stopPropagation();
              onCancel();
            }
          }}
        />
      </label>
      <div className="note-form-actions">
        <button type="submit" className="button primary" disabled={!text.trim()}>
          저장
        </button>
        <button type="button" className="button ghost" onClick={onCancel}>
          취소
        </button>
      </div>
    </form>
  );
}

export function ViewerToolbar({
  sourceCommands,
  markCommands,
  ctx,
  onRun,
  onMark,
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
  const openNoteForm = useRef(noteForm);
  openNoteForm.current = noteForm;
  const [applied, setApplied] = useState<{
    key: string;
    state: string;
    actions: string[];
    cleared: string[];
  }>({ key: "", state: "", actions: [], cleared: [] });
  const moreRef = useRef<HTMLSpanElement>(null);
  const key = target ? noteKey(target.runId, target.ref) : "";
  const noteReason = target ? markDisabledReason(target, "relevant") : "뷰어에 표시된 행이 없습니다.";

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

  // WHY: a stored verdict can change after this button wrote it (Z, another key, another examiner); the row's review mark then says what it is.
  const reviewState = row
    ? JSON.stringify([row.reviewStatus, row.fields.includeInReport === true, row.tags])
    : "";
  const latestReviewState = useRef(reviewState);
  latestReviewState.current = reviewState;
  // WHY: once the stored verdict of the shown row has changed, what this button wrote earlier is no longer evidence of its state.
  useEffect(() => {
    setApplied((prev) =>
      prev.key === key && prev.state !== reviewState
        ? { key: "", state: "", actions: [], cleared: [] }
        : prev,
    );
  }, [key, reviewState]);
  const noteApplied = (judged: string, marked: readonly string[], unmarked: readonly string[]) =>
    setApplied((prev) => {
      const state = latestReviewState.current;
      const base = prev.key === judged && prev.state === state ? prev : { actions: [], cleared: [] };
      // Review statuses are exclusive; bookmark / include-in-report accumulate.
      const gone = [...unmarked, ...marked, ...(marked.some((a) => EXCLUSIVE.includes(a)) ? EXCLUSIVE : [])];
      return {
        key: judged,
        state,
        actions: [...base.actions.filter((a) => !gone.includes(a)), ...marked],
        cleared: [...base.cleared.filter((a) => !gone.includes(a)), ...unmarked],
      };
    });

  const isPressed = (action: string): boolean => {
    const own = applied.key === key && applied.state === reviewState ? applied : null;
    if (own?.actions.includes(action)) return true;
    if (own?.cleared.includes(action)) return false;
    if (!row) return false;
    if (action === "bookmark") return row.tags.includes("북마크");
    if (action === "include-in-report") {
      return row.fields.includeInReport === true || row.reviewStatus === "include-in-report";
    }
    return row.reviewStatus === action;
  };

  /** A pressed review toggle un-presses: status back to `unreviewed` / out of the report. */
  const unmark = async (action: string) => {
    const undo = unmarkActionOf(action);
    if (!target || !undo) return;
    try {
      const result = await applyReviewAction(target.runId, [row ?? targetAsGridRow(target)], undo, {
        surface: "viewer",
      });
      noteApplied(key, [], undo === "clear-review" ? EXCLUSIVE : [action]);
      window.dispatchEvent(new CustomEvent("rapidtriage:viewer-marked", { detail: { runId: target.runId } }));
      announce(`표시 해제됨: ${MARK_LABELS[undo]}${storeNotice(result)}`);
    } catch (error) {
      announce(`표시 해제 실패: ${error instanceof Error ? error.message : String(error)}`);
    }
  };

  const markOf = (command: Command) =>
    command.id.startsWith(MARK_PREFIX) ? command.id.slice(MARK_PREFIX.length) : "";
  const run = (command: Command, action = markOf(command)) => {
    if (!action || command.disabledReason?.(ctx)) {
      onRun(command);
      return;
    }
    if (unmarkActionOf(action) && isPressed(action)) {
      void unmark(action);
      return;
    }
    void onMark(action as MarkAction).then((stored) => {
      if (stored) noteApplied(key, [action], []);
    });
  };

  const noteRow = (): GridRow | null => (target ? (row ?? targetAsGridRow(target)) : null);

  const openNote = () => {
    const current = noteRow();
    if (!target || !current) return;
    const note = rowNote(target.runId, current, getSessionNote(key));
    setNoteForm({ pin: pinExpected(target.runId, [current]), initial: note });
  };

  const saveNote = async (text: string) => {
    const current = noteRow();
    if (!target || !current || !noteForm) return;
    const form = noteForm;
    const saved = (notice: string) => {
      setSessionNote(key, text.trim());
      announce(`메모를 저장했습니다.${notice}`);
      if (openNoteForm.current !== form) return;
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
      const clear = pressed && unmarkActionOf(action) === "clear-review";
      if (!shell || (clear && !getCommand(CLEAR_VERDICT_COMMAND))) {
        run(command, action);
        return;
      }
      const judged = key; // the row the verdict is for (the list may move on right after)
      void runCommand(clear ? CLEAR_VERDICT_COMMAND : shellId).then((result) => {
        // WHY: the pop-out only forwards the key; whether the case DB took the verdict comes back as the row's review mark.
        if (!result.ok || scope.kind === "selection" || isPopoutWindow()) return;
        noteApplied(judged, clear ? [] : [action], clear ? EXCLUSIVE : []);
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
          title={reason ? undefined : pressed ? `${label} — 다시 누르면 판정을 해제합니다` : undefined}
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

  // Review tools (AXIOM E3): note history with author/time, tag manager — behind 고급….
  const reviewToolItems: MenuItem[] = [NOTE_PANEL_COMMAND, TAG_MANAGER_COMMAND].map((id, index): MenuItem => {
    const command = getCommand(id);
    return {
      id,
      label: command?.label ?? id,
      command: id,
      icon: id === NOTE_PANEL_COMMAND ? "clock" : "tag",
      section: index === 0 ? "리뷰 도구" : undefined,
      disabledReason: command ? command.disabledReason?.(ctx) : POPOUT_ONLY_REASON,
      onSelect: () => void runCommand(id),
    };
  });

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

  // Pivots (viewer redesign §5): the same list as the grid row menu, each with its reason. The
  // same nine also exist as grid.pivot.* commands (palette, keys) — 피벗… only groups them.
  const pivotItems: MenuItem[] = recordPivots(target ? row : null, target?.runId ?? "", route.tz).map(
    (pivot) => ({
      id: `viewer.pivot.${pivot.id}`,
      label: pivot.value
        ? `${pivot.label}: ${pivot.value.length > 40 ? `${pivot.value.slice(0, 39)}…` : pivot.value}`
        : pivot.label,
      command: `viewer.pivot.${pivot.id}`,
      icon: PIVOT_ICONS[pivot.id],
      disabledReason: pivot.reason,
      onSelect: () => {
        if (pivot.route) navigate(pivot.route);
      },
    }),
  );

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
  const menuItems: MenuItem[] =
    stage === "copy"
      ? [backItem("copy", "복사"), ...copyCommands.map((command) => sourceItem(command))]
      : stage === "pivot"
        ? [backItem("pivot", "피벗"), ...pivotItems]
        : stage === "advanced"
          ? [
              backItem("advanced", "고급"),
              ...reviewToolItems,
              ...propagationItems(target ? (row ?? targetAsGridRow(target)) : null, target?.runId ?? null),
            ]
          : [
              ...markItems,
              noteItem,
              ...(openCommand ? [sourceItem(openCommand, "원본")] : []),
              ...(citeCommand ? [sourceItem(citeCommand, openCommand ? undefined : "원본")] : []),
              rowsForSourceItem,
              stageItem("copy", "복사", "copy", { separator: true }),
              stageItem("pivot", "피벗", "filter"),
              stageItem("advanced", "고급", "more"),
            ];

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
            items={menuItems}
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
          onCancel={() => setNoteForm(null)}
        />
      ) : null}
    </>
  );
}
