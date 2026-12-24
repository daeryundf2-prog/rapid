/**
 * Full artifact record for the viewer.
 *
 * The grid pages artifacts with `view=list` (api/app/list_view.py): a row's `details` keeps
 * every flat field the grid reads but leaves out the nested parser profiles / manifests and
 * names them in `details_omitted` (GridRow `fields.detailsOmitted`). The viewer shows the
 * whole record, so for such a row it loads the record once (`fetchArtifactRecord`; one request
 * per record, shared by every viewer component) and swaps the full `details` in. Until then,
 * or when that request fails, `useFullRecordStatus` says what is missing: the record section
 * shows it (with 다시 시도 after a failure) and the record JSON cannot be copied, so a partial
 * record is never presented or copied as the whole one.
 */

import { useMemo } from "react";
import type { GridRow } from "../../contracts/collection";
import { useArtifactRunRevision } from "../../state/hooks";
import { isRecord } from "../grid/columns/common";
import { artifactRecordKey, loadArtifactRecord, useArtifactRecord } from "./artifactRecordCache";

type Details = Record<string, unknown>;

/** What the viewer's row still lacks while its full record is not loaded. */
export interface FullRecordStatus {
  /** `details` keys the list row leaves out (`key` or `key.member`). */
  omitted: string[];
  status: "loading" | "failed";
  error?: string;
  /** Request the record again (after a failure). */
  retry: () => void;
}

export const FULL_RECORD_MISSING = "서버가 이 레코드를 돌려주지 않았습니다";
export const PARTIAL_COPY_REASON = "전체 레코드를 불러온 뒤 복사할 수 있습니다.";

export function fullRecordKey(
  row: GridRow | null,
  runId: string | null,
  revision: string | null = null,
): string | null {
  if (!row || !runId || row.ref.collection !== "artifacts" || !row.ref.kind) return null;
  const omitted = row.fields.detailsOmitted;
  if (!Array.isArray(omitted) || omitted.length === 0) return null;
  const match = /^\/artifacts\/(\d+)$/.exec(row.ref.locator);
  return match?.[1] ? artifactRecordKey(runId, row.ref.kind, match[1], revision) : null;
}

/** `row` with the record's full `details` (and no `detailsOmitted`). */
export function withFullDetails(row: GridRow, details: Details): GridRow {
  const { detailsOmitted: _omitted, ...fields } = row.fields;
  return { ...row, fields: { ...fields, details } };
}

function useDetails(row: GridRow | null, runId: string | null) {
  const revision = useArtifactRunRevision(row?.ref.collection === "artifacts" ? runId : null);
  const key = fullRecordKey(row, runId, revision);
  const entry = useArtifactRecord(key);
  const details = entry?.status === "loaded" && isRecord(entry.raw?.details) ? entry.raw.details : null;
  return { key, entry, details };
}

/** The row with its full record once loaded (the list row meanwhile, and for every other row). */
export function useFullRecordRow(row: GridRow | null, runId: string | null): GridRow | null {
  const { details } = useDetails(row, runId);
  return useMemo(() => (row && details ? withFullDetails(row, details) : row), [row, details]);
}

/** What `row` still lacks (null when it is a whole record or its full record is loaded). */
export function useFullRecordStatus(row: GridRow | null, runId: string | null): FullRecordStatus | null {
  const { key, entry, details } = useDetails(row, runId);
  return useMemo(() => {
    if (!key || !row || details) return null;
    const raw = row.fields.detailsOmitted;
    const omitted = Array.isArray(raw) ? raw.map(String) : [];
    const retry = () => loadArtifactRecord(key, true);
    if (!entry || entry.status === "loading") return { omitted, status: "loading", retry };
    const error = entry.status === "failed" ? entry.error : FULL_RECORD_MISSING;
    return { omitted, status: "failed", error, retry };
  }, [key, row, entry, details]);
}
