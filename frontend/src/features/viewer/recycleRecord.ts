import { fetchRecycleRecord } from "../../api/viewer";
import type { GridRow } from "../../contracts/collection";
import { useArtifactRunRevision } from "../../state/hooks";
import { isRecord } from "../grid/columns/common";
import { artifactRecordKey, useArtifactRecord } from "./artifactRecordCache";
import { useAsync } from "./useAsync";

export const RECYCLE_TYPE = "recycle-bin-entry";

type Fields = Record<string, unknown>;

interface RecycleRecord {
  index: string;
  details: Fields;
}

/** WHY: provenance: a mark or a search hit of a record holds a part of its fields; only the artifact row says what is left. */
function recordOf(row: GridRow): RecycleRecord | null {
  if (row.ref.collection !== "artifacts" || row.artifactType !== RECYCLE_TYPE) return null;
  const details = isRecord(row.fields.details) ? row.fields.details : row.fields;
  const cut = Array.isArray(row.fields.detailsOmitted) && row.fields.detailsOmitted.length > 0;
  if (cut && !details.recycle_body_status) return null;
  // WHY: format: a search hit names the path that was deleted, not the $I file.
  const index = typeof details.source_path === "string" ? details.source_path : "";
  return { index: index || (row.sourcePath ?? ""), details };
}

function artifactIndex(row: GridRow): string | undefined {
  const pointers = [row.ref.locator, row.fields.pointer];
  return pointers.map((at) => /^\/artifacts\/(\d+)$/.exec(String(at))?.[1]).find(Boolean);
}

/** WHY: provenance: the Recycle Bin record a row is, is a mark of, or is the file of; `null` when it is none, `undefined` while it is read. */
export function useRecycleRecord(row: GridRow, runId: string): RecycleRecord | null | undefined {
  const own = recordOf(row);
  const revision = useArtifactRunRevision(runId);
  const at = artifactIndex(row);
  const exactKey = !own && at && row.ref.kind ? artifactRecordKey(runId, row.ref.kind, at, revision) : null;
  const entry = useArtifactRecord(exactKey);
  const raw = entry?.status === "loaded" && entry.raw?.artifact_type === RECYCLE_TYPE ? entry.raw : null;
  const waiting = exactKey !== null && (!entry || entry.status === "loading");
  const path = row.sourcePath ?? "";
  const byPath = useAsync(own || raw || waiting ? null : `${runId}|${path}`, (signal) =>
    fetchRecycleRecord(runId, path, signal),
  );
  if (own) return own;
  if (raw) return { index: String(raw.path), details: isRecord(raw.details) ? raw.details : {} };
  if (waiting || byPath.status === "idle" || byPath.status === "loading") return undefined;
  return byPath.data;
}
