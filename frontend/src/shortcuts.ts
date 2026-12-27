/**
 * The single keyboard dispatcher (plan U5). One window keydown listener maps a
 * normalised key ("Ctrl+K", "J", "?", "Alt+ArrowLeft") to the one command
 * that owns it in the registry. Keys are bound by giving a command a
 * `shortcut` from KEY_MAP; the registry rejects a second binding, so a key can
 * never mean two things. Components must not add their own global keydown
 * listeners for KEY_MAP keys — register a command instead.
 *
 * Local keys inside composite widgets (arrows in a tablist / tree / grid,
 * Enter on a button) stay with the widget: the dispatcher ignores plain keys
 * in text fields and in modal dialogs, and Enter/Space on interactive controls.
 */

import { useEffect } from "react";
import { isTextEntry, isTypingField } from "./a11y";
import { commandForShortcut, getCommands, normalizeShortcut, runCommand } from "./commands/registry";
import { type Command, KEY_MAP } from "./contracts/command";

const MODIFIER_KEYS = new Set([
  "Control",
  "Alt",
  "Shift",
  "Meta",
  "AltGraph",
  "CapsLock",
  "Dead",
  "Unidentified",
]);

const INTERACTIVE_ROLES = new Set([
  "button",
  "link",
  "option",
  "tab",
  "treeitem",
  "menuitem",
  "menuitemcheckbox",
  "menuitemradio",
  "checkbox",
  "switch",
  "radio",
  "combobox",
  "slider",
  "spinbutton",
]);

function isInteractiveTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (/^(BUTTON|A|SUMMARY|INPUT|SELECT|TEXTAREA)$/.test(target.tagName)) return true;
  const role = target.getAttribute("role");
  return role !== null && INTERACTIVE_ROLES.has(role);
}

/** Normalise a KeyboardEvent to the registry's shortcut notation; null for bare modifiers / IME. */
export function eventToShortcut(
  event: Pick<KeyboardEvent, "key" | "code" | "ctrlKey" | "metaKey" | "altKey" | "shiftKey" | "isComposing">,
): string | null {
  if (event.isComposing) return null;
  let key = event.key;
  if (!key || MODIFIER_KEYS.has(key)) return null;
  // Korean (or any non-Latin) layout: letters arrive as jamo / "Process"; fall back to the physical key.
  const physical = /^Key([A-Z])$/.exec(event.code ?? "");
  if (physical?.[1] && (key === "Process" || (key.length === 1 && !/^[\x20-\x7e]$/.test(key)))) {
    key = physical[1];
  }
  if (key === "Process") return null;
  // Alt+Shift+1 arrives as key "!" (layout-dependent): with a command modifier, name the digit row by its physical key.
  const digit = /^Digit(\d)$/.exec(event.code ?? "");
  if (digit?.[1] && event.shiftKey && (event.altKey || event.ctrlKey || event.metaKey) && !/^\d$/.test(key)) {
    key = digit[1];
  }
  // Alt/Ctrl+digit shortcuts (stages, views) are the digit ROW only: Alt+NumPad digits are
  // Windows Alt-codes, so a numpad digit keeps its physical name ("Alt+Numpad1" binds nothing).
  const commandModified = event.altKey || event.ctrlKey || event.metaKey;
  if (commandModified && /^\d$/.test(key) && event.code && !event.code.startsWith("Digit")) {
    key = event.code;
  }
  const shiftedDigit = event.shiftKey && /^\d$/.test(key) && commandModified;
  const isLetter = key.length === 1 && /[a-z]/i.test(key);
  const isNamed = key.length > 1;
  const parts: string[] = [];
  if (event.ctrlKey || event.metaKey) parts.push("Ctrl");
  if (event.altKey) parts.push("Alt");
  // Shift is part of the key for punctuation ("?" is Shift+/), explicit for letters and named keys.
  if (event.shiftKey && (isLetter || isNamed || shiftedDigit)) parts.push("Shift");
  if (key === " ") key = "Space";
  parts.push(key.length === 1 ? key.toUpperCase() : key === "Esc" ? "Escape" : key);
  return parts.join("+");
}

function hasCommandModifier(shortcut: string): boolean {
  return shortcut.startsWith("Ctrl+") || shortcut.startsWith("Alt+");
}

const ALT_LETTER = /^Alt\+(Shift\+)?[A-Z]$/;
const ALT_ARROW = /^Alt\+(Shift\+)?Arrow(Left|Right|Up|Down)$/;

/**
 * WHY: modified keys a text field owns: macOS Option+letter types a character (å ß †; review P3-1),
 * macOS Option+arrows move by word / paragraph in a typing field, Ctrl+Shift+V (⌘⇧V) pastes plain
 * text (an evidence path or digest) into one. Elsewhere — Windows/Linux Alt+arrows (no editing
 * meaning, and left alone they become browser back), a checkbox, a select — the command keeps them.
 */
export function textFieldOwnsKey(
  shortcut: string,
  target: EventTarget | null,
  mac: boolean = isMacPlatform(),
): boolean {
  if (ALT_LETTER.test(shortcut)) return isTextEntry(target);
  if (ALT_ARROW.test(shortcut)) return mac && isTypingField(target);
  return shortcut === "Ctrl+Shift+V" && isTypingField(target);
}

/**
 * Global keys that still act while focus is inside a modal dialog: Escape (close) and
 * Ctrl+K (the palette toggles itself closed). Everything else — stage switches (Alt+1~5),
 * view switches, viewer history — would act on the page behind the dialog.
 */
const MODAL_SAFE_SHORTCUTS: ReadonlySet<string> = new Set(["Escape", "Ctrl+K"]);

/**
 * Keys whose "cannot run now" is not news: Esc with nothing to close, J / K where no row list is
 * mounted (a tree, a derived graph handle their own J / K).
 */
const SILENT_WHEN_DISABLED: ReadonlySet<string> = new Set(["Escape", "J", "K"]);

/**
 * Route one keydown to its command. Returns true when a command claimed the
 * key (the event is then preventDefault-ed).
 */
export function dispatchShortcut(event: KeyboardEvent): boolean {
  if (event.defaultPrevented) return false;
  const shortcut = eventToShortcut(event);
  if (!shortcut) return false;
  const command = commandForShortcut(shortcut);
  if (!command) return false;

  const target = event.target;
  const modified = hasCommandModifier(shortcut);
  if (
    !MODAL_SAFE_SHORTCUTS.has(shortcut) &&
    target instanceof Element &&
    target.closest('[aria-modal="true"]')
  ) {
    return false;
  }
  if (!modified && shortcut !== "Escape") {
    if (isTextEntry(target)) return false;
    if ((shortcut === "Enter" || shortcut === "Space") && isInteractiveTarget(target)) return false;
  }
  /* WHY: a hash or path pasted with Ctrl+Shift+V into a search box popped the viewer out instead of
     pasting the digest; text-editing combos never fire inside text entry. Alt+digit still does. */
  if (textFieldOwnsKey(shortcut, target)) return false;

  event.preventDefault();
  // WHY: a held verdict key with 판정 후 이동 would judge row after row the examiner never looked at.
  if (event.repeat && command.group === "review") return true;
  void runCommand(command.id, { silentWhenDisabled: SILENT_WHEN_DISABLED.has(shortcut) });
  return true;
}

let installed = 0;
function onWindowKeyDown(event: KeyboardEvent): void {
  dispatchShortcut(event);
}

/** Install the central dispatcher (once, at the app root). Safe under StrictMode. */
export function useShortcuts(): void {
  useEffect(() => {
    if (installed++ === 0) window.addEventListener("keydown", onWindowKeyDown);
    return () => {
      if (--installed === 0) window.removeEventListener("keydown", onWindowKeyDown);
    };
  }, []);
}

/** Korean description of each canonical key (help overlay). */
export const KEY_DESCRIPTIONS: Record<keyof typeof KEY_MAP, string> = {
  palette: "명령 팔레트 열기",
  gridFilter: "그리드 필터로 이동",
  rowDown: "다음 행 (뷰어에 포커스가 있어도 표의 행이 넘어갑니다)",
  rowUp: "이전 행 (뷰어에 포커스가 있어도 표의 행이 넘어갑니다)",
  openViewer: "뷰어로 이동 (좁은 화면에서는 뷰어 열기)",
  toggleSelect: "행 선택/해제",
  markRelevant: "관련 있음 표시",
  markExcluded: "제외 표시",
  markNeedsReview: "재검토 표시",
  bookmark: "북마크",
  viewerBack: "뷰어 이전 항목",
  viewerForward: "뷰어 다음 항목",
  help: "단축키 도움말",
  close: "닫기 (뷰어에서는 표의 같은 행으로 돌아가기)",
  viewColumns: "열 보기",
  viewThumbnails: "썸네일 보기",
  viewChat: "대화 보기",
  viewHistogram: "히스토그램 보기",
  viewMap: "지도 대체 보기 (좌표 표·근접 묶음)",
  stageIntake: "단계: 접수",
  stageProcess: "단계: 처리",
  stageExplore: "단계: 탐색",
  stageReview: "단계: 검토",
  stageReport: "단계: 보고",
  treePanel: "단계 패널(탐색 트리) 펼치기/접기 (좁은 창: 서랍 열기/닫기)",
  conditions: "조건 패널 열기/닫기",
  treeEmpty: "탐색 트리: 결과 없는 계열 표시/숨김",
  viewerPopout: "뷰어를 새 창으로",
  viewerModes: "새 창 뷰어에서만: 모드 전환 (1–8, 헥스와 메타는 탭에서 방향키)",
  tagShortcuts: "태그 단축키 1–9 (태그 관리에서 지정, 기본 1–5 = 우선순위 1–5)",
  mediaBlur: "미디어 흐리게 켜기/끄기",
  timelinePrev: "타임라인: 같은 폭의 이전 구간",
  timelineNext: "타임라인: 같은 폭의 다음 구간",
  timelineZoomOut: "타임라인: 범위 넓히기 (3배)",
  undoVerdict:
    "직전 판정을 되돌림: 이전 판정을 다시 적용하고 작업자는 되돌린 사람으로 기록. 되돌리기 목록은 이 탭에만 있고 새로고침하면 사라짐",
  pivotTimeline: "피벗: 타임라인 ±5분",
  pivotTarget: "피벗: 같은 대상",
  pivotSource: "피벗: 같은 원본 파일",
  markIncludeInReport: "보고서 포함 표시 (보고서·리뷰어 번들 내보내기 대상)",
};

/** Apple platform (review #14): only there does Ctrl+K read as the ⌘ glyph. */
export function isMacPlatform(
  platform: string = typeof navigator === "undefined" ? "" : navigator.platform,
): boolean {
  return /^(Mac|iPhone|iPad|iPod)/i.test(platform);
}

/** Human-readable key label ("Ctrl+K" → "Ctrl K", "⌘K" on a Mac; arrows as glyphs). */
export function keyLabel(shortcut: string, mac: boolean = isMacPlatform()): string {
  if (mac && shortcut.startsWith("Ctrl+")) return `⌘${keyLabel(shortcut.slice(5), false)}`;
  return shortcut
    .replace("ArrowLeft", "←")
    .replace("ArrowRight", "→")
    .replace("ArrowUp", "↑")
    .replace("ArrowDown", "↓")
    .replace("Escape", "Esc")
    .replace("Space", "스페이스")
    .split("+")
    .join(" ");
}

/**
 * Keys the grid itself handles in its own keydown (DataGrid.tsx) rather than through the command
 * registry: they act on the focused list, so the help table must not read them as unbound.
 */
const GRID_NATIVE_KEYS: Partial<Record<keyof typeof KEY_MAP, true>> = {
  gridFilter: true,
  rowDown: true,
  rowUp: true,
  toggleSelect: true,
};

export interface KeyBindingRow {
  name: keyof typeof KEY_MAP;
  shortcut: string;
  description: string;
  /** Commands currently bound to this key (several only for a digit range). */
  commands: Command[];
  /** Handled inside the grid (no command registration) — works whenever the list has focus. */
  gridNative: boolean;
}

/** One row per KEY_MAP entry, with the commands currently bound (help overlay). */
export function keyBindingRows(): KeyBindingRow[] {
  const all = getCommands();
  return (Object.keys(KEY_MAP) as Array<keyof typeof KEY_MAP>).map((name) => {
    const shortcut = KEY_MAP[name];
    const range = /^(\d)-(\d)$/.exec(shortcut);
    const bound = range
      ? all.filter(
          (c) =>
            c.shortcut &&
            /^\d$/.test(c.shortcut) &&
            c.shortcut >= (range[1] ?? "") &&
            c.shortcut <= (range[2] ?? "") &&
            // 1–9 (tag keys) and 1–8 (viewer window modes) live in different windows.
            c.id.startsWith("popout.mode.") === (name === "viewerModes"),
        )
      : all.filter((c) => c.shortcut === normalizeShortcut(shortcut));
    return {
      name,
      shortcut,
      description: KEY_DESCRIPTIONS[name],
      commands: bound,
      gridNative: GRID_NATIVE_KEYS[name] === true,
    };
  });
}
