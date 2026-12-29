import { isEvidenceNumber } from "../../../../utils/exactNumber";
import { preciseTimeOf } from "../../../../utils/time";
import { str, strOrNull } from "../common";
import { COPY_IN_EARLIER_RESULTS } from "../fileTimes";

/** Row time = first of these details keys. Same order as the server's `sort=timestamp` (plan §4.1). */
export const TIME_KEYS = [
  "timestamp",
  // Coding-agent transcripts (agent-* rows) carry only this normalized time (ai_agent_records.Source.row).
  "timestamp_utc",
  "time",
  "time_created",
  "last_run_at",
  "last_run_time",
  "last_modified",
  "modified_at",
  "key_last_written_at",
  "last_written_at",
  "event_time",
  "normalized_time",
  "created_at",
  "target_modified_at",
  "sent_at",
  "received_at",
];

/**
 * Row time: the first non-empty scalar among TIME_KEYS (lists / objects are skipped), read from its
 * 100 ns sibling (`<key>_100ns`: EVTX, LNK, DestList) when that is the same instant -- the server's
 * `sort=timestamp` rule, so the cell, tooltip, selection CSV and sort keep every FILETIME tick.
 */
export function artifactRowTime(details: Record<string, unknown>): string | null {
  const key = artifactTimeKey(details);
  return key ? preciseTimeOf(details, key, strOrNull(details[key]) ?? "") : null;
}

/** WHY: schema: what a reader must know about a file time stands beside its field (`<key>_timezone`, `<key>_origin`). */
export function artifactTimeKey(details: Record<string, unknown>): string | null {
  const scalar = (value: unknown) => typeof value === "string" || isEvidenceNumber(value);
  return TIME_KEYS.find((key) => scalar(details[key]) && strOrNull(details[key])) ?? null;
}

/**
 * WHY: provenance: up to 2026-12-26 most collectors wrote the time of the file they read, a copy, as `modified_at`; only these
 * types read theirs inside the evidence (artifacts/generic/documents.py, windows/search_index, office_backstage.py).
 */
const RECORDED_MODIFIED = /^(?:document-|windows-search-(?!edb-file$|db$)|office-backstage-item$|browser-)/;

export function rowTimeOrigin(type: string | null, details: Record<string, unknown>): string | null {
  const origin = strOrNull(details[`${artifactTimeKey(details)}_origin`]);
  if (origin) return origin;
  return isEarlierCopyTime(type, details) ? COPY_IN_EARLIER_RESULTS : null;
}

function isEarlierCopyTime(type: string | null, details: Record<string, unknown>): boolean {
  // WHY: provenance: a uwp-package names the kind of its folder time and an archived export the time in its archive.
  if (strOrNull(details.timestamp_kind) || strOrNull(details.archive_entry_modified_at)) return false;
  const time = artifactRowTime(details);
  if (!time) return false;
  // WHY: schema: "history_file_modified_at", "wlan_profile_modified_at": the collector took the timestamp from the file itself.
  if (time === strOrNull(details.timestamp) && /_modified_at$/.test(str(details.timestamp_source)))
    return true;
  return time === strOrNull(details.modified_at) && !RECORDED_MODIFIED.test(type ?? "");
}
