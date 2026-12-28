import { useSyncExternalStore } from "react";
import type { GridRow } from "../../contracts/collection";

/** Notes saved in this session (the grid row snapshot does not refetch), keyed run|collection|kind|locator. */
const notes = new Map<string, { text: string; version?: number }>();
const listeners = new Set<() => void>();
let version = 0;

export function noteKey(runId: string, ref: { collection: string; kind?: string; locator: string }): string {
  return `${runId}|${ref.collection}|${ref.kind ?? ""}|${ref.locator}`;
}

export function setSessionNote(key: string, note: string, markVersion?: number): void {
  notes.set(key, { text: note, version: markVersion });
  version++;
  for (const listener of listeners) listener();
}

export function forgetSessionNotes(runId: string): void {
  for (const key of notes.keys()) if (key.startsWith(`${runId}|`)) notes.delete(key);
  version++;
  for (const listener of listeners) listener();
}

export function sessionDraft(key: string, row?: GridRow | null) {
  const saved = notes.get(key);
  const seen = row?.fields.markVersion;
  if (!saved || (typeof seen === "number" && (saved.version === undefined || saved.version <= seen)))
    return undefined;
  return saved;
}

export function getSessionNote(key: string, row?: GridRow | null): string | undefined {
  return sessionDraft(key, row)?.text;
}

export function useSessionNote(key: string, row?: GridRow | null): string | undefined {
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    () => version,
    () => version,
  );
  return getSessionNote(key, row);
}
