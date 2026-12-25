/**
 * WHY: evidence time: Which zone an offset-free time of a record is in, for every reader of the console. Pure, without
 * the store or React; the rules of `rapidtriage/core/evidence_zone.py` `field_time_zone` over the same
 * declarations (`declaredTimeZones.json`, written from TIMELINE_FIELD_MAP; tests/test_time_readings.py keeps it equal).
 */

import type { GridRow } from "../contracts/collection";
import declaredTimeZones from "./declaredTimeZones.json";
import { WALL_CLOCK_ZONES } from "./time";

type Details = Record<string, unknown>;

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

/** WHY: evidence time: Artifact type -> field path -> zone; in a list when the row's `timestamp_timezone` label replaces it. */
const DECLARED = declaredTimeZones as Record<string, Record<string, string | string[]>>;

/**
 * WHY: evidence time: these parser fields hold a wall clock whose zone the source never records (SetupAPI log, NetworkList
 * SYSTEMTIME, task XML, installer dates, saved-picture names). They are read so in a record whose type has no declaration for them.
 */
const WALL_CLOCK_FIELDS: ReadonlySet<string> = new Set([
  "first_install_at",
  "install_at",
  "install_date",
  "first_connected_at",
  "last_connected_at",
  "detected_at",
  "registration_date",
  "download_time",
  "event_time",
  "normalized_time",
]);

/** WHY: `timezone_status` of a calendar row whose start / end text kept its local wall clock (artifacts/email_pst.py parse_ics_time). */
const LOCAL_CALENDAR_STATUS: ReadonlySet<string> = new Set(["floating", "unconverted"]);

function label(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

/** WHY: evidence time: What the record says about the field itself: its own label, or its place among the times without a zone. */
function ownZone(details: Details, key: string): string | null {
  const own = label(details[`${key}_timezone`]);
  if (own) return own;
  // WHY: LibreOffice and some PDF writers store the author's local clock without an offset; document rows list those fields.
  const open = details.timestamps_without_zone;
  // WHY: evidence time: `*_local_at` (the local visit time of an Internet Explorer history row) is a local clock by its name.
  return (Array.isArray(open) && open.includes(key)) || key.endsWith("_local_at") ? "local-unknown" : null;
}

function declaredZones(type: string | null | undefined): Array<[string, string | string[]]> {
  return type && Object.hasOwn(DECLARED, type) ? Object.entries(DECLARED[type] ?? {}) : [];
}

/** WHY: evidence time: The zone the timeline's field map declares for `key`: null for declared UTC, undefined when it declares nothing. */
function declaredZone(
  details: Details,
  type: string | null | undefined,
  key: string,
): string | null | undefined {
  const fields = declaredZones(type);
  let hits = fields.filter(([path]) => path === key);
  // WHY: evidence time: A `timestamp` without a label takes the zone of the declared field it repeats.
  if (!hits.length && key === "timestamp")
    hits = fields.filter(([path]) => details[path] !== undefined && details[path] === details.timestamp);
  const zones = new Set(
    hits.map(([path, zone]) => {
      const own = label(details[`${path}_timezone`]);
      if (own) return own;
      return typeof zone === "string" ? zone : (label(details.timestamp_timezone) ?? zone[0] ?? "");
    }),
  );
  if (zones.size !== 1) return undefined;
  const [zone] = zones;
  return zone === "UTC" ? null : zone || "local-unknown";
}

/**
 * WHY: evidence time: Zone label of the offset-free time `value` of field `key` (a path when nested) in a record of `type`; null when it reads as UTC.
 * WHY: a wall-clock timestamp without a recorded zone has no UTC instant; the record's own label keeps it from being converted.
 */
export function detailTimeZone(
  details: Details,
  type: string | null | undefined,
  key: string,
  value: unknown,
): string | null {
  const name = key.split(".").at(-1) ?? key;
  const own = ownZone(details, name);
  if (own) return own;
  if (key.startsWith("fs_")) return label(details.fs_timezone);
  const row = label(details.timestamp_timezone);
  if (row && value === details.timestamp) return row;
  const declared = declaredZone(details, type, key);
  if (declared !== undefined) return declared;
  if (WALL_CLOCK_FIELDS.has(name)) return "local-unknown";
  if (
    (key === "start" || key === "end") &&
    typeof details.timezone_status === "string" &&
    LOCAL_CALENDAR_STATUS.has(details.timezone_status)
  )
    return "local-unknown";
  return row && Object.hasOwn(WALL_CLOCK_ZONES, row) ? row : null;
}

/** WHY: evidence time: the timeline names its zone; another row's time is one of its fields, and that field's zone is the row's. */
export function rowTimeZone(row: Pick<GridRow, "fields" | "timestamp" | "artifactType">): string | null {
  const zone = label(row.fields.tsZone);
  if (zone) return zone;
  const raw = row.fields.details;
  const details = typeof raw === "object" && raw !== null && !Array.isArray(raw) ? (raw as Details) : {};
  // WHY: evidence time: The row time is the first of TIME_KEYS that has a value (artifactRowTime); another field with the same text says nothing about it.
  const key = [...TIME_KEYS, ...Object.keys(details)].find((name) => details[name] === row.timestamp);
  if (!row.timestamp) return null;
  if (key === undefined) return label(details.timestamp_timezone);
  return detailTimeZone(details, row.artifactType, key, row.timestamp);
}
