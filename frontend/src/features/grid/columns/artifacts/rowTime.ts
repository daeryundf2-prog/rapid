import { isEvidenceNumber } from "../../../../utils/exactNumber";
import { preciseTimeOf } from "../../../../utils/time";
import { str, strOrNull } from "../common";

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
];

/**
 * Row time: the first non-empty scalar among TIME_KEYS (lists / objects are skipped), read from its
 * 100 ns sibling (`<key>_100ns`: EVTX, LNK, DestList) when that is the same instant -- the server's
 * `sort=timestamp` rule, so the cell, tooltip, selection CSV and sort keep every FILETIME tick.
 */
export function artifactRowTime(details: Record<string, unknown>): string | null {
  for (const key of TIME_KEYS) {
    const value = details[key];
    if (typeof value !== "string" && !isEvidenceNumber(value)) continue;
    const text = strOrNull(value);
    if (text) return preciseTimeOf(details, key, text);
  }
  return null;
}

/**
 * WHY: provenance: most collectors write the time of the file they read, a copy on this PC, as `modified_at`; only these
 * types read theirs inside the evidence (artifacts/generic/documents.py, windows/search_index, office_backstage.py).
 */
const RECORDED_MODIFIED = /^(?:document-|windows-search-(?!edb-file$|db$)|office-backstage-item$|browser-)/;

export function isCopyRowTime(type: string | null, details: Record<string, unknown>): boolean {
  // WHY: provenance: a uwp-package names the kind of its folder time and an archived export the time in its archive.
  if (strOrNull(details.timestamp_kind) || strOrNull(details.archive_entry_modified_at)) return false;
  const time = artifactRowTime(details);
  if (!time) return false;
  // WHY: schema: "history_file_modified_at", "wlan_profile_modified_at": the collector took the timestamp from the file itself.
  if (time === strOrNull(details.timestamp) && /_modified_at$/.test(str(details.timestamp_source)))
    return true;
  return time === strOrNull(details.modified_at) && !RECORDED_MODIFIED.test(type ?? "");
}
