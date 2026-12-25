/**
 * Digit keys 1–9 (AXIOM E3): each toggles the case tag bound to that digit in 태그 관리 on the
 * row in context (viewer target / focused grid row or tile — the same row R/X/I/B act on). The
 * tag goes by its case_tag id (a rename never re-creates it); pressing the key again on a row
 * that carries the tag takes it off. The system tags 우선순위 1–5 hold keys 1–5 by default, so
 * the keys keep their meaning until the examiner rebinds them. Before the run has a case DB
 * there are no tags yet: 1–5 then still add 우선순위 n by name (the mark creates the DB and tag).
 */

import type { QueryClient } from "@tanstack/react-query";
import { announce } from "../../a11y";
import { type CaseTag, postTagBatch } from "../../api/reviewTools";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { useAppStore } from "../../state/store";
import {
  applyReviewAction,
  notifyReviewApplied,
  refuseReplacedRun,
  rememberWrite,
  replacementsOf,
  reviewTargetOf,
  storeNotice,
  verdictLabel,
} from "../grid/reviewActions";
import { targetAsGridRow } from "../viewer/reviewTarget";
import { currentReviewer } from "./author";
import { currentRowSource } from "./rowSource";
import { loadCaseTags, tagHandle, useCaseTagStore } from "./tagStore";
import { type MarkPlace, recordMark, reserveMark } from "./undoLog";

/** Built-in name of digit n's fallback tag (same as commands/review.ts priorityTag). */
const priorityTag = (level: number) => `우선순위 ${level}`;

export const TAG_KEY_DIGITS = [1, 2, 3, 4, 5, 6, 7, 8, 9] as const;
/** Digits that also have a built-in fallback tag (우선순위 n). */
const FALLBACK_LEVELS = 5;
export const NO_LOCATOR_REASON = "출처 위치를 알 수 없는 행에는 태그를 붙일 수 없습니다";

export function unboundKeyReason(digit: number): string {
  return `단축키 ${digit}에 지정된 태그가 없습니다. 태그 관리에서 지정하세요`;
}

/** Disabled reason of a digit key from the loaded tags (undefined while unknown). */
export function tagKeyReason(runId: string | null, digit: number): string | undefined {
  if (!runId) return undefined;
  const state = useCaseTagStore.getState();
  if (state.runId !== runId || state.status !== "ready") return undefined;
  if (!state.exists) return digit <= FALLBACK_LEVELS ? undefined : unboundKeyReason(digit);
  return state.tags.some((tag) => tag.shortcut === digit) ? undefined : unboundKeyReason(digit);
}

/** What a digit applies in this run (loads the tags first): the bound tag, or the 우선순위 name. */
async function resolveTagKey(runId: string, digit: number): Promise<{ tag?: CaseTag; name: string }> {
  let exists = false;
  let bound: CaseTag | undefined;
  try {
    const tags = await loadCaseTags(runId);
    exists = useCaseTagStore.getState().exists;
    bound = tags.find((tag) => tag.shortcut === digit);
  } catch {
    exists = false;
  }
  if (bound) return { tag: bound, name: bound.name };
  if (!exists && digit <= FALLBACK_LEVELS) return { name: priorityTag(digit) };
  throw new Error(unboundKeyReason(digit));
}

/** The row a tag key acts on, taken when the key is pressed. */
export interface ContextRow {
  target: ViewerTarget;
  row: GridRow;
}

export const NO_CONTEXT_ROW_REASON = "표시할 행이 없습니다. 그리드에서 행을 선택하세요";

/**
 * The context row now (viewer target and its grid row). A digit key captures it before it waits
 * for the tag bindings: moving the cursor meanwhile must not move the tag to the new row.
 */
export function captureContextRow(): ContextRow | null {
  const state = useAppStore.getState();
  const target = state.viewerTarget;
  if (!target) return null;
  return { target, row: state.viewerRow ?? targetAsGridRow(target) };
}

/** WHY: verdict marks: (run, row, digit) presses in flight. */
const inflight = new Set<string>();

/** The tags of `row` after adding / removing `name` (case-insensitive, order kept). */
export function toggledTags(tags: readonly string[], name: string, add: boolean): string[] {
  const key = name.toLocaleLowerCase();
  const kept = tags.filter((tag) => tag.toLocaleLowerCase() !== key);
  return add ? [...kept, name] : kept;
}

/**
 * WHY: verdict marks: Digit `digit` on `context` (captured when the key was pressed): toggles the case tag bound to it, or
 * adds 우선순위 n by name before the case has tags; says and shows the result once. The mark takes its
 * place in the undo line before the bindings load. A press of the same digit on the same row while one
 * is in flight is ignored.
 */
export async function pressTagKey(
  queryClient: QueryClient | null,
  digit: number,
  context: ContextRow,
): Promise<void> {
  const { target, row } = context;
  const { runId } = target;
  const flightKey = `${runId}|${row.rowKey}|${digit}`;
  if (inflight.has(flightKey)) return;
  inflight.add(flightKey);
  const place = reserveMark(runId, [row]);
  try {
    const { tag, name } = await resolveTagKey(runId, digit);
    const text = tag
      ? await toggleCaseTag(tag, runId, row, place)
      : `태그 '${name}': 1건 처리했습니다${storeNotice(
          await applyReviewAction(runId, [row], "tag", { tag: name, surface: "shortcut", place }),
        )}`;
    announce(text);
    useAppStore.getState().showNotice(text);
  } finally {
    place.cancel();
    inflight.delete(flightKey);
  }
  // WHY: evidence: the row shows the stored tag by now, so a press during the reload takes it back instead of being lost.
  await queryClient?.invalidateQueries({ predicate: (query) => query.queryKey.includes(runId) });
}

/**
 * WHY: verdict marks: Add or remove (by id) is decided from the tags on screen at the key press; after the POST those tags
 * are patched at once (viewer row and the list's cached row), so a second press before the refetch
 * lands toggles back correctly.
 */
async function toggleCaseTag(tag: CaseTag, runId: string, row: GridRow, place: MarkPlace): Promise<string> {
  const reviewTarget = reviewTargetOf(row);
  if (!reviewTarget) throw new Error(NO_LOCATOR_REASON);
  const has = row.tags.some((name) => name.toLocaleLowerCase() === tag.name.toLocaleLowerCase());
  const patch = (current: GridRow): GridRow => ({
    ...current,
    tags: toggledTags(current.tags, tag.name, !has),
  });
  const label = has ? `${verdictLabel("tag", tag.name)} 해제` : verdictLabel("tag", tag.name);
  await recordMark({ runId, rows: [row], action: "tag", label, patch, place }, async () => {
    const handle = await tagHandle(runId);
    refuseReplacedRun(runId, place.seen);
    const result = await postTagBatch(handle, runId, [reviewTarget], {
      ...(has ? { remove_tag_ids: [tag.id] } : { tag_ids: [tag.id] }),
      reviewer: currentReviewer(),
    });
    // The version this write stored: a decision right after it (before the review map reloads)
    // must not conflict with this console's own tag (review P3-2).
    const [written] = rememberWrite(runId, { marks: result.marks });
    return written ? { versions: [written.version] } : {};
  });
  const now = useAppStore.getState();
  // WHY: verdict marks: Another case opened meanwhile can show a row with the same key.
  if (now.route.runId === runId && replacementsOf(runId) === place.seen) {
    if (now.viewerRow && now.viewerRow.rowKey === row.rowKey)
      useAppStore.setState({ viewerRow: patch(now.viewerRow) });
    currentRowSource()?.patchRows?.([row.rowKey], patch);
  }
  notifyReviewApplied(runId);
  return has ? `태그 '${tag.name}' 해제: 1건 처리했습니다` : `태그 '${tag.name}': 1건 처리했습니다`;
}

/** Tests. */
export function resetTagKeyFlights(): void {
  inflight.clear();
}
