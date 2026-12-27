/**
 * WHY: the verdict key flow of the evidence list (design-viewer-keys F17): which rows R / I / X / B act on, what happens
 * after a verdict, and Z.
 *
 * One function, `reviewScope()`, answers "which rows": any selected row → the selected rows the
 * list shows now ("선택 n건"; selected rows the filters hide are left out and named, "숨은 선택 m건
 * 제외"); otherwise the row that the list on screen highlights ("08:02:48 행"). No list on screen, no
 * highlighted row or another row in the viewer: no row (features/review/rowSource.ts `chosenRow`).
 * The status-bar hint, the announcement and the write all read it, so a key never marks rows other
 * than the ones the screen named.
 *
 * After a verdict the cursor stays (setting: 그대로 (default) · 다음 행 · 다음 미판정 행,
 * persisted) and a judged selection is let go with the next cursor move, the result is announced politely ("관련 있음 3건 · Z 되돌리기"), and Z puts the
 * last batch back to its previous status / report flag / tags exactly.
 */

import type { QueryClient } from "@tanstack/react-query";
import { create } from "zustand";
import { announce } from "../a11y";
import type { ReviewConflict } from "../api/caseDb";
import { ApiError } from "../api/client";
import type { CaseTag } from "../api/reviewTools";
import type { GridRow } from "../contracts/collection";
import { type CommandContext, KEY_MAP } from "../contracts/command";
import type { MarkAction } from "../contracts/viewer";
import { useGridLocalStore } from "../features/grid/adapter";
import { baseName, currentTimezone, rowTimeZone } from "../features/grid/columns/common";
import { isMailMessage } from "../features/grid/columns/mail";
import {
  type ApplyResult,
  applyReviewAction,
  type BatchAction,
  type ExpectedVersions,
  optimisticPatch,
  ReviewConflictError,
  refuseReplacedRun,
  replacementsOf,
  restoredPatch,
  restoreReviewState,
  reviewTargetOf,
  storeNotice,
} from "../features/grid/reviewActions";
import { reviewerLabel } from "../features/review/author";
import { cursorResting, useJudgeCursor } from "../features/review/judgeCursor";
import { reviewWritesSettled, trackReviewWrite } from "../features/review/markVersions";
import { withSubject } from "../features/review/reviewConflict";
import { chosenRow, currentRowSource, type RowFocusResult } from "../features/review/rowSource";
import { type ContextRow, toggleCaseTagOnContextRow } from "../features/review/tagKeys";
import { stageHasViewer, stageOf } from "../router";
import { readStored, writeStored } from "../state/storage";
import { useAppStore } from "../state/store";
import { formatGridTime } from "../utils/time";
import { NO_RUN_REASON } from "./reasons";
import { getCommand } from "./registry";

export const NO_ROW_REASON = "표시할 행이 없습니다. 그리드에서 행을 선택하세요";
export const CHOOSE_ROW_REASON = "판정할 행을 고르세요";
export const NO_LIST_REASON = "이 화면에는 판정할 행이 없습니다. 목록에서 행을 고르세요";
export const NO_LIST_STAGE_REASON = "이 단계에는 판정할 행이 없습니다. 탐색이나 검토에서 행을 고르세요";
export const ALL_SELECTED_HIDDEN_REASON =
  "선택한 행이 모두 목록에 보이지 않습니다. 필터를 풀거나 행을 다시 선택하세요";

// --- scope -------------------------------------------------------------------

export interface ReviewScope {
  kind: "selection" | "row" | "none";
  rows: GridRow[];
  label: string;
  reason?: string;
  /** Selected rows left out because the list does not show them (filtered out, not loaded). */
  hidden: number;
  runId: string | null;
}

const NO_SCOPE: ReviewScope = {
  kind: "none",
  rows: [],
  label: "",
  hidden: 0,
  runId: null,
};

/** "숨은 선택 2건 제외": what a selection verdict left out. */
export function hiddenSelectionText(hidden: number): string {
  return hidden > 0 ? `숨은 선택 ${hidden.toLocaleString("ko-KR")}건 제외` : "";
}

/** "08:02:48 행" from the row time in the display zone, else the row's short name. */
export function rowScopeLabel(row: GridRow, tz: string = currentTimezone()): string {
  const mail = isMailMessage(row.artifactType) || row.fields.namedMail === true;
  if (row.timestamp && !mail) {
    const text = formatGridTime(row.timestamp, tz, rowTimeZone(row));
    // WHY: evidence: EXIF writes a date with colons too (2026:04:02), which is no time of day.
    const clock = /(?<![\d:])\d{2}:\d{2}:\d{2}/.exec(text)?.[0];
    if (clock) return `${clock} 행`;
  }
  const name = mail ? row.title : baseName(row.sourcePath ?? row.title ?? row.ref.locator).trim();
  const short = name.length > 24 ? `${name.slice(0, 23)}…` : name;
  return `'${short}' 행`;
}

/** The rows R / I / X / B act on right now (see the module comment). */
export function reviewScope(ctx?: Pick<CommandContext, "selectedRowKeys" | "runId">): ReviewScope {
  const state = useAppStore.getState();
  const selectedKeys = ctx?.selectedRowKeys ?? state.selectedRowKeys;
  const runId = ctx?.runId ?? state.route.runId;
  // WHY: 접수 · 처리 · 보고 show no evidence row and no 판정 대상; the viewer's last row must not be judged from there.
  if ((state.route.collection || !currentRowSource()) && !stageHasViewer(stageOf(state.route)))
    return { ...NO_SCOPE, reason: NO_LIST_STAGE_REASON, runId };
  if (selectedKeys.length > 0 && currentRowSource()?.ticks !== false) {
    // Selection survives filter changes: only the selected rows on screen are judged (review P2-1).
    const source = currentRowSource();
    const loaded = source?.getSelectedRows() ?? [];
    const rows = source?.isShown ? loaded.filter((row) => source.isShown?.(row.rowKey)) : loaded;
    const hidden = Math.max(0, selectedKeys.length - rows.length);
    const [first] = rows;
    if (first) {
      const count = `선택 ${rows.length.toLocaleString("ko-KR")}건${rows.length === 1 ? ` · ${rowScopeLabel(first)}` : ""}`;
      return {
        kind: "selection",
        rows,
        label: hidden > 0 ? `${count} · ${hiddenSelectionText(hidden)}` : count,
        hidden,
        runId,
      };
    }
    // Every selected row is filtered out / not loaded: nothing on screen to judge. Never fall
    // back to the viewer's row, which is one of the hidden ones (D28-01).
    const label = `없음 · ${hiddenSelectionText(hidden)}`;
    return { ...NO_SCOPE, label, reason: ALL_SELECTED_HIDDEN_REASON, hidden, runId };
  }
  const row = chosenRow();
  if (!row) {
    const source = currentRowSource();
    const picked = cursorResting() || source?.getFocusedRow() || state.viewerTarget;
    const reason = !source ? NO_LIST_REASON : picked ? CHOOSE_ROW_REASON : NO_ROW_REASON;
    return { ...NO_SCOPE, label: reason, reason, runId };
  }
  return { kind: "row", rows: [row], label: rowScopeLabel(row), hidden: 0, runId };
}

export function noScopeReason(scope: ReviewScope): string {
  return scope.reason ?? NO_ROW_REASON;
}

export function useReviewScope(ctx: Pick<CommandContext, "selectedRowKeys" | "runId">): ReviewScope {
  useJudgeCursor();
  useAppStore((s) => s.viewerRow);
  useAppStore((s) => s.viewerTarget);
  return reviewScope(ctx);
}

export const NO_LOCATION_REASON = "출처 위치를 알 수 없는 행은 표시할 수 없습니다";

/** A row the case DB (or the case.json fallback) cannot locate cannot carry a verdict. */
export function verdictRowReason(row: GridRow, action: MarkAction | "tag"): string | undefined {
  if (reviewTargetOf(row)) return undefined;
  return action === "bookmark" ? "북마크할 수 있는 위치 정보가 없는 행입니다" : NO_LOCATION_REASON;
}

// --- after a verdict ---------------------------------------------------------

export type AdvanceMode = "next" | "next-unreviewed" | "stay";
export const ADVANCE_MODES: readonly AdvanceMode[] = ["next", "next-unreviewed", "stay"];
export const ADVANCE_LABELS: Record<AdvanceMode, string> = {
  next: "다음 행",
  "next-unreviewed": "다음 미판정 행",
  stay: "그대로",
};
export const ADVANCE_STORAGE_KEY = "rapidtriage.verdictAdvance";

function readAdvance(): AdvanceMode {
  const stored = readStored(ADVANCE_STORAGE_KEY);
  return ADVANCE_MODES.includes(stored as AdvanceMode) ? (stored as AdvanceMode) : "stay";
}

interface VerdictPrefs {
  advance: AdvanceMode;
  setAdvance: (mode: AdvanceMode) => void;
}

export const useVerdictPrefs = create<VerdictPrefs>((set) => ({
  advance: readAdvance(),
  setAdvance: (advance) => {
    writeStored(ADVANCE_STORAGE_KEY, advance);
    set({ advance });
  },
}));

/** Verdicts that move the list on (tags and notes stay on the row). */
const ADVANCING: ReadonlySet<BatchAction> = new Set<BatchAction>([
  "relevant",
  "needs-review",
  "excluded",
  "bookmark",
  "include-in-report",
]);

/** DOM focus is in the viewer (or its drawer): moving the list must not pull it out. */
export function focusInViewer(): boolean {
  const active = typeof document === "undefined" ? null : document.activeElement;
  return active instanceof Element && active.closest(".viewer, #viewer") !== null;
}

/**
 * Move the list after a verdict on `scope`. Runs BEFORE the optimistic patch: the next row is
 * picked by key from the list as it was, so judged rows leaving a filtered list cannot shift the
 * cursor past a row (review P1-2; the grid then follows that key).
 */
function advanceAfter(
  scope: ReviewScope,
  mode: AdvanceMode,
  selectedKeys: readonly string[],
): RowFocusResult {
  if (mode === "stay") return "moved";
  const source = currentRowSource();
  if (!source?.moveFocus) return "moved";
  // A judged selection is done: the next key acts on the next row, not the same batch again.
  // Selected rows the filters hid stay selected (they were not judged).
  if (scope.kind === "selection") {
    const judged = new Set(scope.rows.map((row) => row.rowKey));
    const rest = selectedKeys.filter((key) => !judged.has(key));
    if (rest.length && source.setSelection) source.setSelection(rest);
    else source.clearSelection?.();
  }
  return source.moveFocus({
    after: scope.rows.map((row) => row.rowKey),
    unreviewed: mode === "next-unreviewed",
    domFocus: !focusInViewer(),
  });
}

let keepSelection: (() => void) | null = null;

/**
 * WHY: a verdict on the wrong evidence row reached a report (console walk 2026-12-24). "그대로" with a judged selection: the next key still means the same rows (R, then Shift+R) until the
 * cursor goes to another row. From then on a key acts on the row on screen, not on the judged batch.
 */
function releaseWhenCursorMoves(judged: ReadonlySet<string>): void {
  keepSelection?.();
  const selection = useGridLocalStore.getState().selectedKeys;
  const stop = useJudgeCursor.subscribe((now, before) => {
    if (useGridLocalStore.getState().selectedKeys !== selection) stop();
    else if (now.choices !== before.choices) {
      stop();
      // WHY: Shift+arrow over evidence rows moves the cursor and then extends the selection: only an untouched one is released.
      queueMicrotask(() => {
        const current = useGridLocalStore.getState();
        if (current.selectedKeys === selection)
          current.release([...selection].filter((key) => !judged.has(key)));
      });
    }
  });
  keepSelection = stop;
}

const sameKeys = (a: ReadonlySet<string>, b: ReadonlySet<string>) =>
  a.size === b.size && [...a].every((key) => b.has(key));

/**
 * WHY: a case DB on a slow disk answers after seconds. By then the examiner may have let the ticks go or chosen
 * another evidence row; the cursor and the ticks put back late would be judged by the next key.
 */
function untouchedSinceNow(): () => boolean {
  const { choices } = useJudgeCursor.getState();
  const { selectedKeys } = useGridLocalStore.getState();
  return () =>
    useJudgeCursor.getState().choices === choices &&
    sameKeys(useGridLocalStore.getState().selectedKeys, selectedKeys);
}

/** Said when the list stopped at its loaded end (more rows exist below). */
export const UNLOADED_END = "불러온 마지막 행: 아래로 스크롤해 더 불러오기";

/** Why the list did not move after a verdict ("" when it moved). */
export function advanceStopText(result: RowFocusResult, mode: AdvanceMode): string {
  if (result === "moved") return "";
  if (mode === "next-unreviewed") {
    return result === "unloaded"
      ? "불러온 행 중 미판정 없음: 아래로 스크롤해 더 불러오기"
      : "다음 미판정 행 없음";
  }
  return result === "unloaded" ? UNLOADED_END : "마지막 행";
}

// --- verdict labels ----------------------------------------------------------

const VERDICT_LABELS: Partial<Record<BatchAction, string>> = {
  relevant: "관련 있음",
  "needs-review": "재검토",
  excluded: "제외",
  bookmark: "북마크",
  "include-in-report": "보고서 포함",
  "clear-review": "판정 해제",
  "remove-from-report": "보고서 포함 해제",
};

export function verdictLabel(action: BatchAction, tag?: string): string {
  if (action === "tag") return tag ? `태그 '${tag}'` : "태그";
  return VERDICT_LABELS[action] ?? action;
}

const VERDICT_KEYS: Partial<Record<string, string>> = {
  relevant: KEY_MAP.markRelevant,
  "needs-review": KEY_MAP.markNeedsReview,
  excluded: KEY_MAP.markExcluded,
  bookmark: KEY_MAP.bookmark,
};

/** The key of a verdict (R / I / X / B): the registered review.mark.* key, else KEY_MAP's. */
export function verdictShortcut(action: string): string | undefined {
  return getCommand(`review.mark.${action}`)?.shortcut ?? VERDICT_KEYS[action];
}

// --- undo stack --------------------------------------------------------------

interface UndoEntry {
  runId: string;
  action: BatchAction;
  label: string;
  /** Row snapshots taken before the verdict. */
  before: GridRow[];
  /**
   * Per row of `before`, the version the verdict stored (`ApplyResult.versions`): Z expects it, so
   * a row someone else changed since conflicts instead of being overwritten (review P1-1).
   */
  written?: ExpectedVersions;
  /** The list's focused row when the verdict was given (Z returns there). */
  focusKey: string | null;
  /** WHY: a verdict on picked rows goes back to those rows; the cursor row was never judged. */
  picked?: string[];
  /**
   * A barrier, not a batch: a verdict written through the conflict prompt has no snapshot Z could
   * trust, so Z stops here (says why) instead of undoing an older batch (review P2-2).
   */
  blocked?: string;
}

export const CONFLICT_WRITE_UNDO_REASON = "충돌 창에서 저장한 판정은 Z로 되돌릴 수 없습니다";

/**
 * WHY: a write that changed nothing on a row has no verdict of its own: undoing it would take back the older one, perhaps
 * another examiner's. Z skips such rows, and says so when no row is left.
 */
function undoable(
  label: string,
  before: GridRow[],
  written: ExpectedVersions | undefined,
  unchanged: readonly number[] = [],
): Pick<UndoEntry, "before" | "written" | "blocked"> {
  const changed = <T>(values: readonly T[]) => values.filter((_, index) => !unchanged.includes(index));
  const rows = changed(before);
  if (rows.length === 0) return { before: [], blocked: `${label}: 이미 있던 표시라 되돌릴 것이 없습니다` };
  return { before: rows, ...(written ? { written: changed(written) } : {}) };
}

/** "lee가 바꾼 2건은 그대로 둠": rows Z left because their mark changed since and the examiner kept it. */
export function keptByOthersText(kept: readonly ReviewConflict[]): string {
  if (kept.length === 0) return "";
  const names = [...new Set(kept.map((c) => reviewerLabel(c.current.status_by || c.current.reviewer)))];
  const who = names.length > 1 ? `${names[0]} 외 ${names.length - 1}명` : (names[0] ?? "다른 검토자");
  return `${withSubject(who)} 바꾼 ${kept.length.toLocaleString("ko-KR")}건은 그대로 둠`;
}

/** Last verdict batches, newest last; Z pops one. */
export const UNDO_LIMIT = 20;

interface UndoState {
  entries: UndoEntry[];
  push: (entry: UndoEntry) => void;
  pop: () => UndoEntry | undefined;
  clear: () => void;
  dropRun: (runId: string) => void;
}

export const useVerdictUndo = create<UndoState>((set, get) => ({
  entries: [],
  push: (entry) => set({ entries: [...get().entries, entry].slice(-UNDO_LIMIT) }),
  pop: () => {
    const entries = get().entries;
    const last = entries.at(-1);
    if (last) set({ entries: entries.slice(0, -1) });
    return last;
  },
  clear: () => set({ entries: [] }),
  dropRun: (runId) => set({ entries: get().entries.filter((entry) => entry.runId !== runId) }),
}));

const REFUSED: ReadonlySet<number> = new Set([400, 404, 409, 422]);

export const NOTHING_TO_UNDO_REASON = "되돌릴 판정이 없습니다";

/** Why Z cannot run: nothing recorded for the open run. */
export function undoDisabledReason(runId: string | null): string | undefined {
  if (!runId) return NO_RUN_REASON;
  const last = useVerdictUndo.getState().entries.at(-1);
  return last && last.runId === runId ? undefined : NOTHING_TO_UNDO_REASON;
}

function snapshot(row: GridRow): GridRow {
  return { ...row, tags: [...row.tags], fields: { ...row.fields } };
}

async function refresh(queryClient: QueryClient | null, runId: string): Promise<void> {
  await queryClient?.invalidateQueries({ predicate: (query) => query.queryKey.includes(runId) });
}

let writeChain: Promise<unknown> = Promise.resolve();

/**
 * Verdict and undo writes go out one at a time: each pins the versions it expects when it is sent,
 * so a key pressed before the previous write answered (R, K, X on one row) expects the version
 * that write stored, not the one before it (a 409 against the examiner's own verdict otherwise).
 * The list moves at once; only the requests queue.
 */
function queued<T>(runId: string, seen: number, write: () => Promise<T>): Promise<T> {
  const guarded = () => {
    refuseReplacedRun(runId, seen);
    return write();
  };
  const next = writeChain.then(guarded, guarded);
  writeChain = next.catch(() => undefined);
  return trackReviewWrite(runId, next);
}

function tell(text: string): void {
  announce(text);
  useAppStore.getState().showNotice(text);
}

// --- running -----------------------------------------------------------------

/** Why a verdict key cannot run now (no run, no row, a row without a review location). */
export function verdictDisabledReason(
  action: MarkAction | "tag",
  ctx: Pick<CommandContext, "runId" | "selectedRowKeys">,
): string | undefined {
  if (!ctx.runId) return NO_RUN_REASON;
  const scope = reviewScope(ctx);
  if (scope.kind === "none") return noScopeReason(scope);
  for (const row of scope.rows) {
    const reason = verdictRowReason(row, action);
    if (reason) return scope.kind === "selection" ? `선택한 행 중 ${reason}` : reason;
  }
  return undefined;
}

export interface VerdictResult {
  scope: ReviewScope;
  /** The announced sentence. */
  text: string;
}

/**
 * Apply `action` to `reviewScope()` — the one write path of the verdict keys, the batch bar, the
 * row menu and the viewer header buttons. Optimistic on the list, rolled back on failure.
 */
export async function runVerdict(
  queryClient: QueryClient | null,
  action: BatchAction,
  options: {
    tag?: string;
    advance?: boolean;
    ctx?: Pick<CommandContext, "selectedRowKeys" | "runId">;
    /** WHY: the evidence rows as they were at the key press, when something was awaited since. */
    scope?: ReviewScope;
  } = {},
): Promise<VerdictResult> {
  const scope = options.scope ?? reviewScope(options.ctx);
  if (scope.kind === "none" || !scope.runId) throw new Error(noScopeReason(scope));
  const runId = scope.runId;
  const source = currentRowSource();
  const before = scope.rows.map(snapshot);
  const focusKey =
    scope.kind === "row"
      ? (scope.rows[0]?.rowKey ?? null)
      : (source?.getFocusedRow()?.rowKey ?? useAppStore.getState().focusedRowKey);
  const keys = scope.rows.map((row) => row.rowKey);
  const selectedKeys = [...(options.ctx?.selectedRowKeys ?? useAppStore.getState().selectedRowKeys)];
  const mode = useVerdictPrefs.getState().advance;
  const moves = options.advance !== false && ADVANCING.has(action);
  // Pick the next row by key before the patch can take judged rows out of the list (P1-2).
  const moved: RowFocusResult = moves ? advanceAfter(scope, mode, selectedKeys) : "moved";
  if (moves && mode === "stay" && scope.kind === "selection") releaseWhenCursorMoves(new Set(keys));
  if (moves && scope.kind === "row") source?.judged?.(keys);
  const rollback = source?.patchRows?.(keys, optimisticPatch(action, options.tag)) ?? (() => {});
  const seen = replacementsOf(runId);
  const untouched = untouchedSinceNow();
  let result: ApplyResult;
  try {
    result = await queued(runId, seen, () =>
      applyReviewAction(runId, scope.rows, action, options.tag ? { tag: options.tag } : {}),
    );
  } catch (error) {
    rollback();
    keepSelection?.();
    // The write failed: the selection and the cursor go back too, so the analyst retries the same
    // rows (review P3-3).
    if (moves && mode !== "stay" && untouched()) {
      if (scope.kind === "selection") source?.setSelection?.(selectedKeys);
      if (focusKey) source?.moveFocus?.({ key: focusKey, domFocus: !focusInViewer() });
    }
    // Refused (409): whatever the conflict prompt then writes ("내 판정으로 바꾸기", or the rows
    // that did not conflict) is outside this batch, so Z must not reach past it (review P2-2).
    if (error instanceof ReviewConflictError) {
      const conflicted = error.conflicts.length;
      void error.choice.then((choice) => {
        if (choice === "keep" && conflicted >= scope.rows.length) return;
        useVerdictUndo.getState().push({
          runId,
          action,
          label: verdictLabel(action, options.tag),
          before: [],
          focusKey: null,
          blocked: CONFLICT_WRITE_UNDO_REASON,
        });
      });
    }
    throw error;
  }
  if (replacementsOf(runId) === seen) {
    useVerdictUndo.getState().push({
      runId,
      action,
      label: verdictLabel(action, options.tag),
      ...undoable(verdictLabel(action, options.tag), before, result.versions, result.unchanged),
      focusKey,
      ...(scope.kind === "selection" ? { picked: keys } : {}),
    });
  }
  const count = scope.rows.length.toLocaleString("ko-KR");
  const tail = ["Z 되돌리기", hiddenSelectionText(scope.hidden), advanceStopText(moved, mode)].filter(
    Boolean,
  );
  const text = `${verdictLabel(action, options.tag)} ${count}건 · ${tail.join(" · ")}${storeNotice(result)}`;
  tell(text);
  await refresh(queryClient, runId);
  return { scope, text };
}

/** WHY: Z undoes a digit key like a verdict, so the tag of an evidence row is written on the same way. */
export async function toggleTag(
  queryClient: QueryClient | null,
  tag: CaseTag,
  { runId, row }: ContextRow,
): Promise<void> {
  const before = [snapshot(row)];
  const seen = replacementsOf(runId);
  const stored = await toggleCaseTagOnContextRow(tag, { runId, row });
  if (stored && replacementsOf(runId) === seen)
    useVerdictUndo.getState().push({
      runId,
      action: "tag",
      label: verdictLabel("tag", tag.name),
      ...undoable(
        verdictLabel("tag", tag.name),
        before,
        stored.version === undefined ? undefined : [stored.version],
        stored.unchanged ? [0] : [],
      ),
      focusKey: row.rowKey,
    });
  // WHY: evidence: the row shows the stored tag by now, so a press during the reload takes it back instead of being lost.
  await refresh(queryClient, runId);
}

/**
 * Z: put the last verdict batch back (status / report flag / tags as they were). Each row expects
 * the version the verdict wrote; a row another examiner changed since opens the conflict prompt,
 * and "그대로 두기" leaves it (announced). The entry is used up either way: a second Z never
 * retries over a kept change (review P1-1).
 */
export async function undoLastVerdict(queryClient: QueryClient | null): Promise<string> {
  // WHY: a verdict still on its way is the last one; before it is noted, Z would take back an older one on another evidence row.
  const { runId } = useAppStore.getState().route;
  const untouched = untouchedSinceNow();
  if (runId) await reviewWritesSettled(runId);
  const entry = useVerdictUndo.getState().pop();
  if (!entry) throw new Error(NOTHING_TO_UNDO_REASON);
  if (entry.blocked) {
    tell(entry.blocked);
    return entry.blocked;
  }
  const source = currentRowSource();
  const byKey = new Map(entry.before.map((row) => [row.rowKey, row]));
  const rollback =
    source?.patchRows?.([...byKey.keys()], (row) => {
      const before = byKey.get(row.rowKey);
      return before ? restoredPatch(before, entry.action)(row) : row;
    }) ?? (() => {});
  const seen = replacementsOf(entry.runId);
  let kept: ReviewConflict[];
  try {
    ({ kept } = await queued(entry.runId, seen, () =>
      restoreReviewState(entry.runId, entry.before, entry.action, entry.written),
    ));
  } catch (error) {
    rollback();
    // WHY: refused because the evidence row changed since, it is refused every time; the entry goes, and Z reaches the verdict before.
    if (error instanceof ApiError && REFUSED.has(error.status))
      throw new Error(
        `${entry.label} 판정 뒤에 같은 행이 다시 바뀌어 되돌리지 않았습니다. 행을 확인하고 직접 고치세요`,
      );
    if (replacementsOf(entry.runId) === seen) useVerdictUndo.getState().push(entry);
    throw error;
  }
  // Back to the row that was judged, so the right key can follow at once.
  const { picked } = entry;
  if (untouched()) {
    if (entry.focusKey && (!picked || picked.includes(entry.focusKey)))
      source?.moveFocus?.({ key: entry.focusKey, domFocus: !focusInViewer() });
    if (picked?.some((key) => source?.isShown?.(key))) source?.setSelection?.(picked);
  }
  const undone = entry.before.length - kept.length;
  const text = [`되돌림: ${entry.label} ${undone.toLocaleString("ko-KR")}건`, keptByOthersText(kept)]
    .filter(Boolean)
    .join(" · ");
  tell(text);
  await refresh(queryClient, entry.runId);
  return text;
}
