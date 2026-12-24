/**
 * Whole artifact records the viewer loaded (`fetchArtifactRecord`): one request per record,
 * shared by the full details of an artifact row and the source record of a timeline event.
 */

import { useEffect, useRef, useSyncExternalStore } from "react";
import { fetchArtifactRecord, type RawRow } from "../../api/collections";

type RecordEntry =
  | { status: "loading" }
  | { status: "loaded"; raw: RawRow | null }
  | { status: "failed"; error: string };

const MAX_CACHED = 64;
const entries = new Map<string, RecordEntry>();
const listeners = new Set<() => void>();
const SEP = "\u0000";

// WHY: a re-import can put a different artifact at the same kind and record index.
export function artifactRecordKey(
  runId: string,
  kind: string,
  index: number | string,
  revision: string | null,
): string {
  return [runId, kind, index, JSON.stringify(revision)].join(SEP);
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function put(key: string, entry: RecordEntry): void {
  entries.delete(key);
  entries.set(key, entry);
  for (const [oldest, value] of entries) {
    if (entries.size <= MAX_CACHED) break;
    if (value.status !== "loading") entries.delete(oldest);
  }
  for (const listener of listeners) listener();
}

export function resetArtifactRecords(runId?: string): void {
  for (const key of entries.keys()) {
    if (runId === undefined || key.startsWith(runId + SEP)) entries.delete(key);
  }
  for (const listener of listeners) listener();
}

export function cachedArtifactRecord(key: string): RawRow | null {
  const entry = entries.get(key);
  return entry?.status === "loaded" ? entry.raw : null;
}

/** Request the record behind `key` unless it is on its way, or loaded and not asked for again. */
export function loadArtifactRecord(key: string, again = false): void {
  const current = entries.get(key);
  if (current?.status === "loading" || (current?.status === "loaded" && !again)) return;
  const pending: RecordEntry = { status: "loading" };
  put(key, pending);
  const [run, kind, index] = key.split(SEP) as [string, string, string];
  fetchArtifactRecord(run, kind, Number(index)).then(
    (raw) => {
      // WHY: replacing only the JSONL can start a new request under this exact key.
      if (entries.get(key) === pending) put(key, { status: "loaded", raw });
    },
    (error: unknown) => {
      if (entries.get(key) !== pending) return;
      put(key, { status: "failed", error: error instanceof Error ? error.message : String(error) });
    },
  );
}

/** The record behind `key`, requested when it is not there yet. */
export function useArtifactRecord(key: string | null): RecordEntry | undefined {
  const entry = useSyncExternalStore(subscribe, () => (key ? entries.get(key) : undefined));
  const previousKey = useRef<string | null>(null);
  useEffect(() => {
    // WHY: a JSONL re-import can clear the entry while this row stays open with the same key.
    if (key && (!entry || key !== previousKey.current)) loadArtifactRecord(key);
    previousKey.current = key;
  }, [key, entry]);
  return entry;
}
