/**
 * Which zone an offset-free time of a record is in, for every reader of the console. Pure, without
 * the store or React; mirrors `rapidtriage/core/evidence_zone.py` `field_time_zone`.
 */

import type { GridRow } from "../contracts/collection";
import { WALL_CLOCK_ZONES } from "./time";

type Details = Record<string, unknown>;

/**
 * WHY: these parser fields hold a wall clock whose zone the source never records (SetupAPI log, NetworkList
 * SYSTEMTIME, task XML, installer dates, saved-picture names); core/timeline/field_map.py TIMELINE_FIELD_MAP
 * declares the same fields `local-unknown`. Offset-free text in them is not a UTC timestamp.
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

/** What the record says about the field itself: its own label, or its place among the times without a zone. */
function ownZone(details: Details, key: string): string | null {
  const own = label(details[`${key}_timezone`]);
  if (own) return own;
  // WHY: LibreOffice and some PDF writers store the author's local clock without an offset; document rows list those fields.
  const open = details.timestamps_without_zone;
  // `*_local_at` (the local visit time of an Internet Explorer history row) is a local clock by its name.
  return (Array.isArray(open) && open.includes(key)) || key.endsWith("_local_at") ? "local-unknown" : null;
}

/** WHY: a wall-clock timestamp without a recorded zone has no UTC instant; the record's own label keeps it from being converted. */
export function detailTimeZone(details: Details, key: string, value: unknown): string | null {
  const own = ownZone(details, key);
  if (own) return own;
  if (value === details.timestamp) {
    const zone = label(details.timestamp_timezone);
    if (zone) return zone;
  }
  if (WALL_CLOCK_FIELDS.has(key)) return "local-unknown";
  if (
    (key === "start" || key === "end") &&
    typeof details.timezone_status === "string" &&
    LOCAL_CALENDAR_STATUS.has(details.timezone_status)
  )
    return "local-unknown";
  const row = label(details.timestamp_timezone);
  return row && Object.hasOwn(WALL_CLOCK_ZONES, row) ? row : null;
}

/** WHY: the timeline names its zone, other artifacts name `timestamp_timezone`, and some only show it by the field the timestamp came from. */
export function rowTimeZone(row: Pick<GridRow, "fields" | "timestamp">): string | null {
  const zone = label(row.fields.tsZone);
  if (zone) return zone;
  const raw = row.fields.details;
  const details = typeof raw === "object" && raw !== null && !Array.isArray(raw) ? (raw as Details) : {};
  const declared = label(details.timestamp_timezone);
  if (declared || !row.timestamp) return declared;
  for (const key of Object.keys(details)) {
    if (details[key] !== row.timestamp) continue;
    const own = ownZone(details, key) ?? (WALL_CLOCK_FIELDS.has(key) ? "local-unknown" : null);
    if (own) return own;
  }
  return null;
}
