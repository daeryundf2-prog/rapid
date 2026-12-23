import { preciseTimeOf } from "../../../../utils/time";
import { strOrNull } from "../common";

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
    if (typeof value !== "string" && typeof value !== "number") continue;
    const text = strOrNull(value);
    if (text) return preciseTimeOf(details, key, text);
  }
  return null;
}
