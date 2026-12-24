/**
 * The one line every review mark goes through, and what Z takes back from it.
 *
 * `recordMark` wraps each write that marks rows, whichever screen made it: writes go out one at a
 * time, and each leaves one entry, so the newest entry is always the last mark. A mark Z cannot put
 * back (earlier state unknown, spread to rows nobody listed, written by the conflict prompt) leaves
 * a `blocked` entry: Z stops there and says why, instead of undoing an older verdict behind it.
 * The separate viewer window has no Z of its own: its entries go to the main window (`setMarkRelay`).
 */

import { create } from "zustand";
import type { GridRow } from "../../contracts/collection";
import { type BatchAction, optimisticPatch, restoredPatch } from "../grid/reviewActions/marks";
import { markAddress, reviewTargetOf } from "../grid/reviewActions/rowTargets";
import { type ExpectedVersions, ReviewConflictError } from "../grid/reviewActions/write";
import { currentVersion, resolvePin } from "./markVersions";

export interface UndoEntry {
  runId: string;
  action: BatchAction;
  label: string;
  /** Row snapshots taken before the mark. */
  before: GridRow[];
  /**
   * Per row of `before`, the version the mark stored (`ApplyResult.versions`): Z expects it, so a
   * row someone else changed since conflicts instead of being overwritten (review P1-1).
   */
  written?: ExpectedVersions;
  /** The list's focused row when the mark was given (Z returns there). */
  focusKey: string | null;
  /** Why Z cannot put this mark back; it also never reaches past it (review P2-2). */
  blocked?: string;
}

export const CONFLICT_WRITE_UNDO_REASON = "충돌 창에서 저장한 판정은 Z로 되돌릴 수 없습니다";
export const UNKNOWN_STATE_UNDO_REASON = "목록의 행 없이 한 표시는 이전 상태를 몰라 Z로 되돌릴 수 없습니다";
export const PROPAGATED_UNDO_REASON = "같은 해시 행에 전파한 태그는 Z로 되돌릴 수 없습니다";
export const NOTHING_TO_UNDO_REASON = "되돌릴 판정이 없습니다";
export const NOT_SAVED_UNDO_REASON = "방금 한 표시가 저장되지 않아 되돌릴 것이 없습니다";

/** Marks kept, newest last. */
export const UNDO_LIMIT = 20;

interface UndoState {
  entries: UndoEntry[];
  /** Marks still being saved, per run: Z waits for them. */
  saving: Readonly<Record<string, number>>;
  push: (entry: UndoEntry) => void;
  /** Take the newest entry when it belongs to `runId`. */
  pop: (runId: string) => UndoEntry | undefined;
  clear: () => void;
}

export const useVerdictUndo = create<UndoState>((set, get) => ({
  entries: [],
  saving: {},
  push: (entry) => set({ entries: [...get().entries, entry].slice(-UNDO_LIMIT) }),
  pop: (runId) => {
    const entries = get().entries;
    const last = entries.at(-1);
    if (last?.runId !== runId) return undefined;
    set({ entries: entries.slice(0, -1) });
    return last;
  },
  clear: () => {
    rowStates.clear();
    set({ entries: [] });
  },
}));

/** Why Z cannot run: nothing recorded, and nothing being saved, for the open run. */
export function undoReason(runId: string): string | undefined {
  const { entries, saving } = useVerdictUndo.getState();
  return entries.at(-1)?.runId === runId || saving[runId] ? undefined : NOTHING_TO_UNDO_REASON;
}

// --- the line ----------------------------------------------------------------

let line: Promise<unknown> = Promise.resolve();
let inLine = 0;

/**
 * Marks and undos go out one at a time: each pins the versions it expects when it is sent, so a key
 * pressed before the previous write answered (R, K, X on one row) expects the version that write
 * stored, not the one before it (a 409 against the examiner's own verdict otherwise). The list
 * moves at once; only the requests queue.
 */
function queued<T>(work: () => Promise<T>): Promise<T> {
  // An empty line starts at once: what the write says first (케이스 DB 준비 중…) is not delayed.
  const next = inLine === 0 ? work() : line.then(work, work);
  inLine += 1;
  const leave = () => {
    inLine -= 1;
  };
  line = next.then(leave, leave);
  return next;
}

interface Save {
  runId: string;
  settled: boolean;
  recorded: boolean;
}
/** The newest mark, until a Z has claimed it. */
let lastSave: Save | null = null;

function countSaving(runId: string, step: 1 | -1): void {
  useVerdictUndo.setState(({ saving }) => ({
    saving: { ...saving, [runId]: Math.max(0, (saving[runId] ?? 0) + step) },
  }));
}

/** Queue `work`; the entry it hands to `record` is on the stack before the next in line starts. */
function tracked<T>(runId: string, work: (record: (entry: UndoEntry) => void) => Promise<T>): Promise<T> {
  const save: Save = { runId, settled: false, recorded: false };
  lastSave = save;
  countSaving(runId, 1);
  const settle = relay?.(runId);
  let entry: UndoEntry | null = null;
  return queued(async () => {
    try {
      return await work((made) => {
        entry = made;
        save.recorded = true;
        if (!settle) useVerdictUndo.getState().push(made);
      });
    } finally {
      save.settled = true;
      countSaving(runId, -1);
      settle?.(entry);
    }
  });
}

/** Opens a place in the main window's line; the returned function fills it (null = not saved). */
export type MarkRelay = (runId: string) => (entry: UndoEntry | null) => void;
let relay: MarkRelay | null = null;

/** The viewer window hands its marks to the main window's line. */
export function setMarkRelay(next: MarkRelay | null): void {
  relay = next;
}

/** A mark the viewer window is saving: it keeps its place in this window's line. */
export function recordRemoteMark(runId: string, saved: Promise<UndoEntry | null>): void {
  void tracked(runId, async (record) => {
    const entry = await saved;
    if (entry) record(entry);
  });
}

// --- what a row was before -----------------------------------------------------

/**
 * The state this console last gave a row. A row on screen can be older than that (the list reloads
 * after the answer): taking it as "before" would make Z write the state of two marks ago.
 */
interface RowState {
  /** What this console's marks replaced: a row without a version that still shows one of them is old. */
  replaced: Set<string>;
  now: GridRow;
  version: number | undefined;
}
const rowStates = new Map<string, RowState>();
const stateKey = (runId: string, row: GridRow) => `${runId}|${row.rowKey}`;
const shownState = (row: GridRow) =>
  JSON.stringify([row.reviewStatus, row.fields.includeInReport === true, row.tags]);

function knownVersion(runId: string, row: GridRow): number | undefined {
  const target = reviewTargetOf(row);
  return target ? currentVersion(runId, markAddress(target)) : undefined;
}

function snapshot(runId: string, row: GridRow): GridRow {
  const copy = { ...row, tags: [...row.tags], fields: { ...row.fields } };
  const state = rowStates.get(stateKey(runId, row));
  if (!state) return copy;
  const drawn = row.fields.markVersion;
  const target = reviewTargetOf(row);
  let stale: boolean;
  if (typeof drawn === "number" && target && state.version !== undefined) {
    const now = resolvePin(runId, markAddress(target), drawn);
    stale = now !== drawn && now === state.version;
  } else stale = state.replaced.has(shownState(row));
  if (!stale) return copy;
  const { now } = state;
  copy.fields.includeInReport = now.fields.includeInReport === true;
  return { ...copy, reviewStatus: now.reviewStatus, tags: [...now.tags] };
}

function rememberState(runId: string, before: GridRow, now: GridRow): void {
  const key = stateKey(runId, before);
  const replaced = new Set(rowStates.get(key)?.replaced).add(shownState(before));
  replaced.delete(shownState(now));
  rowStates.set(key, {
    replaced,
    now,
    version: knownVersion(runId, before),
  });
}

// --- marking and undoing ---------------------------------------------------------

interface MarkRecord {
  runId: string;
  /** The rows as they were before any optimistic patch. */
  rows: readonly GridRow[];
  action: BatchAction;
  label: string;
  /** What the mark does to a row (default: the action's own patch). */
  patch?: (row: GridRow) => GridRow;
  focusKey?: string | null;
  /** Set when Z cannot put the mark back. */
  blocked?: string;
}

/** Run one write that marks rows and record it for Z. Every such write goes through here. */
export function recordMark<T extends object>(
  mark: MarkRecord,
  write: () => Promise<T & { versions?: ExpectedVersions }>,
): Promise<T> {
  const { runId, action, label, focusKey = null } = mark;
  const blocked =
    mark.blocked ??
    (mark.rows.some((row) => row.fields.reviewStateUnknown === true) ? UNKNOWN_STATE_UNDO_REASON : undefined);
  const barrier = (reason: string): UndoEntry => ({
    runId,
    action,
    label,
    before: [],
    focusKey: null,
    blocked: reason,
  });
  return tracked(runId, async (record) => {
    const before = mark.rows.map((row) => snapshot(runId, row));
    try {
      const result = await write();
      if (blocked) {
        for (const row of mark.rows) rowStates.delete(stateKey(runId, row));
        record(barrier(blocked));
        return result;
      }
      for (const row of before) rememberState(runId, row, (mark.patch ?? optimisticPatch(action))(row));
      const { versions } = result;
      record({ runId, action, label, before, ...(versions ? { written: versions } : {}), focusKey });
      return result;
    } catch (error) {
      // Refused (409): whatever the conflict prompt then writes ("내 판정으로 바꾸기", or the rows
      // that did not conflict) is outside this mark.
      if (error instanceof ReviewConflictError) {
        const conflicted = error.conflicts.length;
        void error.choice.then((choice) => {
          if (choice === "keep" && conflicted >= mark.rows.length) return;
          for (const row of mark.rows) rowStates.delete(stateKey(runId, row));
          recordRemoteMark(runId, Promise.resolve(barrier(CONFLICT_WRITE_UNDO_REASON)));
        });
      }
      throw error;
    }
  });
}

/**
 * Take back the last mark of `runId`, after any mark still being saved. `restore` writes it (a
 * blocked entry is handed over too, to say why); when it fails the entry stays for another Z. A mark
 * that turned out not saved is what this Z meant: the verdict before it is left alone.
 */
export function undoLastMark<T>(runId: string, restore: (entry: UndoEntry) => Promise<T>): Promise<T> {
  const meant = lastSave && !lastSave.settled && lastSave.runId === runId ? lastSave : null;
  lastSave = null;
  return queued(async () => {
    if (meant && !meant.recorded) throw new Error(NOT_SAVED_UNDO_REASON);
    const entry = useVerdictUndo.getState().pop(runId);
    if (!entry) throw new Error(NOTHING_TO_UNDO_REASON);
    try {
      const result = await restore(entry);
      for (const row of entry.before) {
        const now = rowStates.get(stateKey(runId, row))?.now;
        if (now) rememberState(runId, now, restoredPatch(row, entry.action)(now));
      }
      return result;
    } catch (error) {
      useVerdictUndo.getState().push(entry);
      throw error;
    }
  });
}
