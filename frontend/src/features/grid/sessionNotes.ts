import { useSyncExternalStore } from "react";
import type { ExpectedVersions } from "./reviewActions";

/** Notes saved in this session (the grid row snapshot does not refetch), keyed run|collection|kind|locator. */
const notes = new Map<string, string>();
const listeners = new Set<() => void>();
let version = 0;

export function noteKey(runId: string, ref: { collection: string; kind?: string; locator: string }): string {
  return `${runId}|${ref.collection}|${ref.kind ?? ""}|${ref.locator}`;
}

export function setSessionNote(key: string, note: string): void {
  notes.set(key, note);
  version++;
  for (const listener of listeners) listener();
}

/** WHY: provenance: what an examiner typed on an evidence row and did not save, with the version of the note it answers. */
const drafts = new Map<string, NoteDraft>();
export interface NoteDraft {
  readonly pin: ExpectedVersions;
  readonly text: string;
}

function warnBeforeLeaving(event: BeforeUnloadEvent): void {
  event.preventDefault();
}

export function keepNoteDraft(key: string, draft: NoteDraft | null): void {
  if (draft) drafts.set(key, draft);
  else drafts.delete(key);
  if (drafts.size) window.addEventListener("beforeunload", warnBeforeLeaving);
  else window.removeEventListener("beforeunload", warnBeforeLeaving);
}

export const noteDraft = (key: string): NoteDraft | undefined => drafts.get(key);

export function forgetSessionNotes(runId: string): void {
  for (const key of notes.keys()) if (key.startsWith(`${runId}|`)) notes.delete(key);
  for (const key of [...drafts.keys()]) if (key.startsWith(`${runId}|`)) keepNoteDraft(key, null);
  version++;
  for (const listener of listeners) listener();
}

export function getSessionNote(key: string): string | undefined {
  return notes.get(key);
}

export function useSessionNote(key: string): string | undefined {
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    () => version,
    () => version,
  );
  return notes.get(key);
}
