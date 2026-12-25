/**
 * The decoded artifact record a timeline event points at (design-viewer-keys F18).
 *
 * Timeline rows are list-view events: `details.source_record` names the artifact row they came
 * from ({output: "artifacts_browser", row_index: 2}) but the event itself carries no URL, title
 * or visit count. The viewer loads that artifact record once (`fetchArtifactRecord`, the same
 * request the full-record loader uses) and shows it first — the decoded record, then hex.
 */

import { useMemo } from "react";
import type { GridRow } from "../../contracts/collection";
import type { Route } from "../../router";
import { useArtifactRunRevision } from "../../state/hooks";
import { artifactRunRevision } from "../../state/slices/runs";
import { useAppStore } from "../../state/store";
import { artifactsCollection } from "../grid/columns/artifacts";
import { isRecord } from "../grid/columns/common";
import { artifactRecordKey, cachedArtifactRecord, useArtifactRecord } from "./artifactRecordCache";
import { artifactRowRoute } from "./pivots";

export interface SourceRecordRef {
  kind: string;
  index: number;
  /** "artifacts_browser" as the event names it. */
  output: string;
  route: Route;
}

/** The artifact row a timeline event points at, or null (other rows, no `source_record`). */
export function sourceRecordRef(row: GridRow | null, runId: string | null): SourceRecordRef | null {
  if (!row || !runId || row.ref.collection !== "timeline") return null;
  const source = row.fields.sourceRecord;
  if (!isRecord(source)) return null;
  const route = artifactRowRoute(runId, source.output, source.row_index);
  const locator = route?.row?.locator ?? "";
  const index = Number(/\/(\d+)$/.exec(locator)?.[1]);
  if (!route?.kind || !Number.isInteger(index)) return null;
  return { kind: route.kind, index, output: String(source.output), route };
}

export interface SourceRecordState {
  ref: SourceRecordRef;
  status: "loading" | "loaded" | "missing" | "failed";
  /** The decoded artifact record as a grid row (artifacts collection mapping). */
  row: GridRow | null;
  error?: string;
}

/** The event's source artifact record (loading → loaded), or null for rows without one. */
export function useSourceRecord(row: GridRow | null, runId: string | null): SourceRecordState | null {
  const ref = useMemo(() => sourceRecordRef(row, runId), [row, runId]);
  const revision = useArtifactRunRevision(ref ? runId : null);
  const entry = useArtifactRecord(
    ref && runId ? artifactRecordKey(runId, ref.kind, ref.index, revision) : null,
  );
  return useMemo(() => {
    if (!ref) return null;
    if (!entry || entry.status === "loading") return { ref, status: "loading", row: null };
    if (entry.status === "failed") return { ref, status: "failed", row: null, error: entry.error };
    if (!entry.raw) return { ref, status: "missing", row: null };
    const mapped = artifactsCollection.mapRow(entry.raw, ref.index, {
      ref: { id: "artifacts", kind: ref.kind },
    });
    return { ref, status: "loaded", row: mapped };
  }, [ref, entry]);
}

/** The loaded source record of a timeline row, read synchronously (pivot keys, citation). */
export function cachedSourceRow(row: GridRow | null, runId: string | null): GridRow | null {
  const ref = sourceRecordRef(row, runId);
  if (!ref || !runId) return null;
  const revision = artifactRunRevision(useAppStore.getState(), runId);
  const raw = cachedArtifactRecord(artifactRecordKey(runId, ref.kind, ref.index, revision));
  return raw && artifactsCollection.mapRow(raw, ref.index, { ref: { id: "artifacts", kind: ref.kind } });
}
