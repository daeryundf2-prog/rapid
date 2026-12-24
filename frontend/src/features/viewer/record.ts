/**
 * Decoded artifact records (F2): read a GridRow's decoded fields and find the
 * byte range the record came from, so hex opens at the record instead of offset 0.
 *
 * Field names follow the artifact JSONL rows (`details` object), e.g.
 * eventlog-event: timestamp, event_id, record_id, provider_name, computer,
 * user_name, event_message, evtx_record_offset, evtx_record_size,
 * evtx_record_sha256, evtx_chunk_index, caution_labels, evtx_*_status;
 * kakaotalk: source_offset; shellbags: cell_offset/hbin_offset; prefetch:
 * last_run_at, run_count, prefetch_parse_status …
 */

import type { GridRow } from "../../contracts/collection";
import { shownValue } from "../../state/evidenceView";
import { clipValue } from "../../utils/flatValue";

export interface RecordField {
  key: string;
  /** Display text, clipped to MAX_VALUE_CHARS (with "…" when cut). */
  value: string;
  /** Full flat text: search, copy and "전체 보기" use this, never `value`. */
  full: string;
  /** True when `value` is a clip of `full`. */
  truncated: boolean;
  /** The original value, for structured rendering (nested objects, hash bundles, lists). */
  raw?: unknown;
  /** The key is a direct `details` key (artifact rows): it can be promoted to a grid column. */
  fromDetails?: boolean;
}

export function makeRecordField(key: string, raw: unknown, fromDetails = false): RecordField {
  const full = shownValue(raw);
  const value = clipValue(full);
  return { key, value, full, truncated: value !== full, raw, ...(fromDetails ? { fromDetails } : {}) };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The decoded fields of a row: `fields.details` (S3 artifacts mapping) merged over the other fields. */
export function recordFields(row: GridRow | null): Record<string, unknown> {
  if (!row) return {};
  const { details, ...rest } = row.fields;
  const merged: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(rest)) {
    if (key === "artifact_record") continue;
    merged[key] = value;
  }
  if (isRecord(details)) Object.assign(merged, details);
  // Channel lives in event_tags ("channel:application") for EVTX rows.
  if (merged.channel === undefined && Array.isArray(merged.event_tags)) {
    const tag = merged.event_tags.find((item) => typeof item === "string" && item.startsWith("channel:"));
    if (typeof tag === "string") merged.channel = tag.slice("channel:".length);
  }
  return merged;
}

function num(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value) && value >= 0) return value;
  if (typeof value === "string" && /^(0x[0-9a-f]+|\d+)$/i.test(value.trim())) {
    const parsed = Number(value.trim());
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
  }
  return null;
}

const EVTX_FILE_HEADER = 0x1000;
const EVTX_CHUNK_SIZE = 0x10000;

/** Byte range of the decoded record inside its source file, when the row carries one. */
export function recordByteRange(row: GridRow | null): { offset: number; length?: number } | null {
  const fields = recordFields(row);
  const pairs: Array<[string, string[]]> = [
    ["evtx_record_offset", ["evtx_record_size"]],
    ["record_offset", ["record_size", "record_length"]],
    ["source_offset", ["source_length", "record_size", "length"]],
    ["chunk_offset", ["chunk_size"]],
    ["offset", ["length", "size"]],
  ];
  for (const [offsetKey, lengthKeys] of pairs) {
    if (offsetKey === "source_offset" && fields.source_offset_unit === "line") continue;
    const offset = num(fields[offsetKey]);
    if (offset === null) continue;
    const length = lengthKeys.map((key) => num(fields[key])).find((value) => value !== null && value > 0);
    return length ? { offset, length } : { offset };
  }
  const chunk = num(fields.evtx_chunk_index);
  if (chunk !== null) return { offset: EVTX_FILE_HEADER + chunk * EVTX_CHUNK_SIZE, length: EVTX_CHUNK_SIZE };
  return null;
}
