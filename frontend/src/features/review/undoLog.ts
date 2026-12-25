/**
 * WHY: verdict undo: The one ordered line every review mark goes through, and what Z takes back from it.
 *
 * A mark takes its place (an `Item`) when its key is pressed, whichever screen it came from, and
 * keeps it while it is saved. Z pairs, at its own key press, with the newest item no other Z has, and
 * acts once that item is answered: put it back, say it was not saved, or say why it cannot be put
 * back (earlier state unknown, spread to rows nobody listed, answer lost). It never slides down to an
 * older mark. Writes and undos go out one at a time, in the order they were pressed; reloading lists
 * is not part of the line. The separate viewer window has no Z of its own: its marks take their
 * place in the main window's line (`setMarkRelay`).
 */

import type { GridRow } from "../../contracts/collection";
import { type BatchAction, optimisticPatch, restoredPatch } from "../grid/reviewActions/marks";
import { markAddress, reviewTargetOf } from "../grid/reviewActions/rowTargets";
import { refuseReplacedRun, replacementsOf } from "../grid/reviewActions/store";
import { type ExpectedVersions, ReviewConflictError } from "../grid/reviewActions/write";
import { currentVersion, resolvePin, trackReviewWrite } from "./markVersions";

export interface UndoEntry {
  runId: string;
  action: BatchAction;
  label: string;
  /** WHY: verdict undo: The rows as they were stored before the mark, and as it left them. */
  before: GridRow[];
  after: GridRow[];
  /**
   * WHY: verdict undo: Per row of `before`, the version the mark stored (`ApplyResult.versions`): Z expects it, so a
   * row someone else changed since conflicts instead of being overwritten (review P1-1).
   */
  written?: ExpectedVersions;
  /** WHY: verdict undo: The list's focused row when the mark was given (Z returns there). */
  focusKey: string | null;
  /** WHY: verdict undo: Why Z cannot put this mark back; it also never reaches past it (review P2-2). */
  blocked?: string;
}

export const CONFLICT_WRITE_UNDO_REASON = "충돌 창에서 저장한 판정은 Z로 되돌릴 수 없습니다";
export const UNKNOWN_STATE_UNDO_REASON = "목록의 행 없이 한 표시는 이전 상태를 몰라 Z로 되돌릴 수 없습니다";
export const PROPAGATED_UNDO_REASON = "같은 해시 행에 전파한 태그는 Z로 되돌릴 수 없습니다";
export const NOTHING_TO_UNDO_REASON = "되돌릴 판정이 없습니다";
export const NOT_SAVED_UNDO_REASON = "방금 한 표시가 저장되지 않아 되돌릴 것이 없습니다";

export const ANSWER_LOST_UNDO_REASON =
  "뷰어 창이 닫혀 마지막 표시가 저장됐는지 알 수 없습니다. 그 행을 확인하세요";
export const NEWER_UNDO_FAILED_REASON = "더 나중 판정을 되돌리지 못해 이전 판정은 그대로 두었습니다";

export const UNDO_LIMIT = 20;

/** WHY: verdict undo: `undefined`: being saved · `null`: not saved · `blocked`: saved or unknown, Z cannot put it back. */
type Outcome = UndoEntry | null | undefined;

interface Item {
  runId: string;
  outcome: Outcome;
  answered: Promise<void>;
  answer: (outcome: UndoEntry | null) => void;
  /** WHY: verdict undo: Row keys the mark touches (empty while another window has not said). */
  keys: readonly string[];
  claimed: boolean;
}

let items: Item[] = [];

function addItem(runId: string, keys: readonly string[]): Item {
  let release = () => {};
  const answered = new Promise<void>((resolve) => {
    release = resolve;
  });
  const settle = relay?.(runId);
  const item: Item = {
    runId,
    keys,
    outcome: undefined,
    answered,
    claimed: false,
    answer: (outcome) => {
      if (item.outcome !== undefined) return;
      item.outcome = outcome;
      if (outcome === null || settle) items = items.filter((other) => other !== item);
      const saved = items.filter((other) => other.outcome && !other.claimed);
      if (saved.length > UNDO_LIMIT) items = items.filter((other) => other !== saved[0]);
      settle?.(outcome);
      release();
    },
  };
  items = [...items, item];
  return item;
}

function newestOf(runId: string): Item | undefined {
  return items.filter((item) => item.runId === runId && !item.claimed).at(-1);
}

/** WHY: verdict undo: Why Z cannot run: no mark of the open run is saved or being saved. */
export function undoReason(runId: string): string | undefined {
  return newestOf(runId) ? undefined : NOTHING_TO_UNDO_REASON;
}

/** WHY: verdict undo: Tests: the marks Z can still reach, oldest first (`undefined`: being saved). */
export function undoEntries(): Outcome[] {
  return items.map((item) => item.outcome);
}

/** WHY: verdict undo: after a re-import another record can sit where a mark of `runId` was made: Z reaches none of them. */
export function dropRunMarks(runId: string): void {
  items = items.filter((item) => item.runId !== runId);
  for (const key of rowStates.keys()) if (key.startsWith(`${runId}|`)) rowStates.delete(key);
}

export function resetUndoLog(): void {
  items = [];
  tail = null;
  busyRows.clear();
  rowStates.clear();
}

/**
 * WHY: verdict undo: Marks and undos go out one at a time: each pins the versions it expects when it is sent, so a key
 * pressed before the previous write answered (R, K, X on one row) expects the version that write
 * stored, not the one before it (a 409 against the examiner's own verdict otherwise). The list
 * moves at once; only the requests wait for their turn.
 */
interface Turn {
  /** WHY: verdict undo: Null: nothing is ahead, start at once (what the write says first is not delayed). */
  ahead: Promise<void> | null;
  /** WHY: verdict undo: Rows a write or undo ahead still touches: what the screen shows for them may never be stored. */
  unsettled: ReadonlySet<string>;
  leave: () => void;
}

let tail: Promise<void> | null = null;
const busyRows = new Map<string, number>();
const stateKey = (runId: string, rowKey: string) => `${runId}|${rowKey}`;

function takeTurn(runId: string, rowKeys: readonly string[]): Turn {
  const keys = rowKeys.map((key) => stateKey(runId, key));
  const ahead = tail;
  const unsettled = new Set(keys.filter((key) => busyRows.has(key)));
  for (const key of keys) busyRows.set(key, (busyRows.get(key) ?? 0) + 1);
  let open = () => {};
  const mine = new Promise<void>((resolve) => {
    open = resolve;
  });
  tail = mine;
  // WHY: verdict undo: The list of stored marks is not read until the marks and undos in the line are answered.
  void trackReviewWrite(runId, mine);
  let left = false;
  const leave = () => {
    if (left) return;
    left = true;
    for (const key of keys) {
      const count = (busyRows.get(key) ?? 0) - 1;
      if (count > 0) busyRows.set(key, count);
      else busyRows.delete(key);
    }
    if (tail === mine) tail = null;
    open();
  };
  return { ahead, unsettled, leave };
}

/** WHY: verdict undo: Opens a place in the main window's line; the returned function answers it (null = not saved). */
export type MarkRelay = (runId: string) => (entry: UndoEntry | null) => void;
let relay: MarkRelay | null = null;

/** WHY: verdict undo: The viewer window hands its marks to the main window's line. */
export function setMarkRelay(next: MarkRelay | null): void {
  relay = next;
}

function barrier(runId: string, action: BatchAction, label: string, blocked: string): UndoEntry {
  return { runId, action, label, before: [], after: [], focusKey: null, blocked };
}

/**
 * WHY: verdict undo: A mark the viewer window is saving takes its place here. The returned function answers it:
 * its entry, null when it was not saved, nothing when the window went away without saying.
 */
export function recordRemoteMark(runId: string): (entry?: UndoEntry | null) => void {
  const item = addItem(runId, []);
  const turn = takeTurn(runId, []);
  const seen = replacementsOf(runId);
  return (entry = barrier(runId, "tag", "", ANSWER_LOST_UNDO_REASON)) => {
    if (replacementsOf(runId) === seen)
      entry?.before.forEach((row, index) => {
        const after = entry.after[index];
        if (after) rememberState(runId, row, after);
      });
    item.answer(entry);
    turn.leave();
  };
}

/**
 * WHY: verdict undo: The stored state this console last knew of a row it marked. A row on screen can differ: older (the
 * list reloads after the answer), or ahead of the store (a mark drawn at once and then not saved).
 * Taking it as "before" would make Z write a state the row never had, or had two marks ago.
 */
interface RowState {
  now: GridRow;
  /** WHY: verdict undo: The version of `now`: a row on screen that stands for the same version has the same state. */
  version: number | undefined;
  /** WHY: verdict undo: Without versions (case.json): what this console's marks replaced. A row still showing one is old. */
  replaced: Set<string>;
}
const rowStates = new Map<string, RowState>();
const shownState = (row: GridRow) =>
  JSON.stringify([row.reviewStatus, row.fields.includeInReport === true, row.tags]);

/** WHY: verdict undo: The version the row on screen stands for, after this console's own writes since. */
function drawnVersion(runId: string, row: GridRow): number | undefined {
  const target = reviewTargetOf(row);
  if (!target) return undefined;
  const drawn = row.fields.markVersion;
  return typeof drawn === "number"
    ? resolvePin(runId, markAddress(target), drawn)
    : currentVersion(runId, markAddress(target));
}

/** WHY: verdict undo: `row` with its stored verdict, report flag and tags. */
function storedRow(runId: string, row: GridRow, unsettled: boolean): GridRow {
  const copy = { ...row, tags: [...row.tags], fields: { ...row.fields } };
  const state = rowStates.get(stateKey(runId, row.rowKey));
  if (!state) return copy;
  const known =
    unsettled ||
    (state.version === undefined
      ? state.replaced.has(shownState(row))
      : state.version === drawnVersion(runId, row));
  if (!known) return copy;
  const { now } = state;
  if (now.fields.includeInReport === undefined) delete copy.fields.includeInReport;
  else copy.fields.includeInReport = now.fields.includeInReport;
  return { ...copy, reviewStatus: now.reviewStatus, tags: [...now.tags] };
}

function rememberState(runId: string, before: GridRow, now: GridRow): void {
  const key = stateKey(runId, before.rowKey);
  const replaced = new Set(rowStates.get(key)?.replaced).add(shownState(before));
  replaced.delete(shownState(now));
  rowStates.set(key, { now, version: drawnVersion(runId, before), replaced });
}

function forgetStates(runId: string, rows: readonly GridRow[]): void {
  for (const row of rows) rowStates.delete(stateKey(runId, row.rowKey));
}

/** WHY: verdict undo: A mark's place in the line, taken at the key press. */
export interface MarkPlace {
  readonly item: Item;
  readonly turn: Turn;
  /** WHY: verdict undo: `replacementsOf` the run at the key press: a mark of an earlier import is not written. */
  readonly seen: number;
  /** WHY: verdict undo: `recordMark` has it: it answers the item. */
  taken: boolean;
  /** WHY: verdict undo: Nothing was written (no effect once taken). */
  cancel: () => void;
}

/** WHY: verdict undo: For a mark that has to look something up before it can be written: take the place first. */
export function reserveMark(runId: string, rows: readonly GridRow[]): MarkPlace {
  const keys = rows.map((row) => row.rowKey);
  const item = addItem(runId, keys);
  const turn = takeTurn(runId, keys);
  const place: MarkPlace = {
    item,
    turn,
    seen: replacementsOf(runId),
    taken: false,
    cancel: () => {
      if (place.taken) return;
      item.answer(null);
      turn.leave();
    },
  };
  return place;
}

interface MarkRecord {
  runId: string;
  rows: readonly GridRow[];
  action: BatchAction;
  label: string;
  /** WHY: verdict undo: What the mark does to a row (default: the action's own patch). */
  patch?: (row: GridRow) => GridRow;
  focusKey?: string | null;
  /** WHY: verdict undo: Set when Z cannot put the mark back. */
  blocked?: string;
  /** WHY: verdict undo: Taken earlier with `reserveMark` for the same rows. */
  place?: MarkPlace;
}

/** WHY: verdict undo: Run one write that marks rows and record it for Z. Every such write goes through here. */
export async function recordMark<T extends object>(
  mark: MarkRecord,
  write: () => Promise<T & { versions?: ExpectedVersions }>,
): Promise<T> {
  const { runId, rows, action, label, focusKey = null } = mark;
  const place = mark.place ?? reserveMark(runId, rows);
  place.taken = true;
  const { item, turn, seen } = place;
  const blocked =
    mark.blocked ??
    (rows.some((row) => row.fields.reviewStateUnknown === true) ? UNKNOWN_STATE_UNDO_REASON : undefined);
  try {
    if (turn.ahead) await turn.ahead;
    refuseReplacedRun(runId, seen);
    const before = rows.map((row) => storedRow(runId, row, turn.unsettled.has(stateKey(runId, row.rowKey))));
    // WHY: verdict undo: Marks pressed while this one is being saved start from here when it is not saved.
    if (!blocked) for (const row of before) rememberState(runId, row, row);
    const result = await write();
    if (replacementsOf(runId) !== seen) {
      item.answer(null);
      return result;
    }
    if (blocked) {
      forgetStates(runId, rows);
      item.answer(barrier(runId, action, label, blocked));
      return result;
    }
    const after = before.map(mark.patch ?? optimisticPatch(action));
    before.forEach((row, index) => {
      rememberState(runId, row, after[index] ?? row);
    });
    const { versions } = result;
    item.answer({
      runId,
      action,
      label,
      before,
      after,
      ...(versions ? { written: versions } : {}),
      focusKey,
    });
    return result;
  } catch (error) {
    if (error instanceof ReviewConflictError) {
      // WHY: verdict undo: Refused (409): the examiner now chooses in the conflict prompt. What it writes ("내 판정으로 바꾸기", or the rows that did not conflict) is outside this mark; the item keeps its place.
      const conflicted = error.conflicts.length;
      void error.choice.then((choice) => {
        forgetStates(runId, rows);
        const nothing = choice === "keep" && conflicted >= rows.length;
        item.answer(nothing ? null : barrier(runId, action, label, CONFLICT_WRITE_UNDO_REASON));
      });
    } else item.answer(null);
    throw error;
  } finally {
    turn.leave();
  }
}

/**
 * WHY: verdict undo: Take back the newest mark of `runId` as of this call, once it is answered. `restore` writes it (a
 * blocked entry is handed over too, to say why); when that fails the mark stays for another Z, and a
 * Z already waiting for an older mark does not go past it.
 */
export async function undoLastMark(
  runId: string,
  restore: (entry: UndoEntry) => Promise<{ text: string; kept: number }>,
): Promise<string> {
  const item = newestOf(runId);
  if (!item) throw new Error(NOTHING_TO_UNDO_REASON);
  item.claimed = true;
  const turn = takeTurn(runId, item.keys);
  const seen = replacementsOf(runId);
  try {
    if (turn.ahead) await turn.ahead;
    if (item.outcome === undefined) await item.answered;
    refuseReplacedRun(runId, seen);
    const entry = item.outcome;
    if (!entry) throw new Error(NOT_SAVED_UNDO_REASON);
    const newer = items.slice(items.indexOf(item) + 1);
    if (newer.some((other) => other.runId === runId && other.outcome))
      throw new Error(NEWER_UNDO_FAILED_REASON);
    const { text, kept } = await restore(entry);
    items = items.filter((other) => other !== item);
    if (replacementsOf(runId) !== seen) return text;
    if (kept > 0) forgetStates(runId, entry.before);
    else
      entry.before.forEach((row, index) => {
        const now = rowStates.get(stateKey(runId, row.rowKey))?.now ?? entry.after[index] ?? row;
        rememberState(runId, now, restoredPatch(row, entry.action)(now));
      });
    return text;
  } finally {
    // WHY: verdict undo: Put back: the item is gone. Not put back: another Z may take it.
    item.claimed = false;
    turn.leave();
  }
}
