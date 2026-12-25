import { TIME_KEYS } from "../../../../utils/evidenceZone";
import { preciseTimeOf } from "../../../../utils/time";
import { strOrNull } from "../common";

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
