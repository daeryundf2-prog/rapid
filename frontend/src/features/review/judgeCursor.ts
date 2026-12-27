/**
 * WHY: a verdict on an evidence row the examiner did not choose is the worst review defect. The cursor's row is judged
 * only while it is a choice: not after the last ticked row was let go, and not while its row is missing from the list.
 */
import { create } from "zustand";
import { rowKeyOf } from "../../state/slices/selection";
import { useAppStore } from "../../state/store";

interface JudgeCursor {
  /** WHY: both name the evidence row the viewer showed then; another row opened in the viewer is a new choice. */
  letGoOn: string | null;
  lostOn: string | null;
  /** WHY: counts the examiner's own row choices: only those release judged rows, never a refresh after a verdict. */
  choices: number;
  listState: string;
  /** WHY: a screen without a list has no evidence row to judge, so the hint is read again when a list comes or goes. */
  lists: number;
  mainScope: { label: string; reason?: string } | null;
}

export const useJudgeCursor = create<JudgeCursor>(() => ({
  letGoOn: null,
  lostOn: null,
  choices: 0,
  listState: "",
  lists: 0,
  mainScope: null,
}));

function viewerRowKey(): string {
  const target = useAppStore.getState().viewerTarget;
  return target ? `${target.runId}|${rowKeyOf(target.ref)}` : "";
}

export function letCursorGo(): void {
  useJudgeCursor.setState({ letGoOn: viewerRowKey() });
}

export function forgetLetGo(): void {
  if (useJudgeCursor.getState().letGoOn !== null) useJudgeCursor.setState({ letGoOn: null });
}

export function setCursorLost(lost: boolean): void {
  const lostOn = lost ? viewerRowKey() : null;
  if (useJudgeCursor.getState().lostOn !== lostOn) useJudgeCursor.setState({ lostOn });
}

/** WHY: a chosen row that is still loading is a choice, but the viewer shows another evidence row until it arrives. */
export function cursorChosen(loaded = true): void {
  const { choices } = useJudgeCursor.getState();
  useJudgeCursor.setState({ choices: choices + 1, ...(loaded ? { letGoOn: null, lostOn: null } : {}) });
}

export function cursorResting(): boolean {
  const { letGoOn, lostOn } = useJudgeCursor.getState();
  const key = viewerRowKey();
  return letGoOn === key || lostOn === key;
}

/** WHY: the list may put another evidence row in the viewer by itself; that is not a choice, so a let-go cursor stays so. */
export function publishUnchosen(publish: () => void): void {
  const letGo = useJudgeCursor.getState().letGoOn === viewerRowKey();
  publish();
  if (letGo) letCursorGo();
}

export function noteListChange(): void {
  useJudgeCursor.setState(({ lists }) => ({ lists: lists + 1 }));
}

export function noteListState(listState: string): void {
  if (useJudgeCursor.getState().listState !== listState) useJudgeCursor.setState({ listState });
}
