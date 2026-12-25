import { useSyncExternalStore } from "react";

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

/** The run was imported again: another record can sit at the locator a note was saved for. */
export function forgetSessionNotes(runId: string): void {
  for (const key of notes.keys()) if (key.startsWith(`${runId}|`)) notes.delete(key);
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
