import type { GridRow } from "../../../contracts/collection";
import { flatValue } from "../../../utils/flatValue";
import { parseInstant } from "../../../utils/time";
import { artifactTypeLabel } from "../../filters/typeLabels";
import { typeValueLabel } from "../../flags/catalog";
import { detailTimeZone } from "../../grid/columns/common";
import { isCopyTimeField } from "../../grid/columns/fileTimes";
import { sheetForRow } from "./catalog";
import { isRecord, present } from "./fieldValues";
import { fieldLabel } from "./keyLabels";
import { HIDDEN_KEYS, isGovernanceKey, isProvenanceKey, LOOSE_TIME_KINDS, provenanceRank } from "./keys";
import type { FieldDef, FieldFormat, FieldSheet } from "./model";

export interface SheetEntry {
  /** The key shown (for derived values: the source, e.g. "event_data.TargetLogonId"). */
  key: string;
  label: string;
  raw: unknown;
  format: FieldFormat;
  /** Aliases of this fact present on the record and not shown (tooltip). */
  aliases: string[];
  timeKind?: string;
  /** Direct `details` key (artifact rows): it can be promoted to a grid column. */
  fromDetails: boolean;
  /** Derived from another field (EventData, a nested object). */
  derived?: boolean;
  /** An expected field the record does not carry ("레코드에 없음"). */
  missing?: boolean;
  /**
   * Korean reading of the raw value (catalogue `value_labels`, or an artifact-type name for
   * `source_artifact_type`); the raw value stays in the tooltip.
   */
  valueLabel?: string;
}

export interface RecordLayout {
  sheet: FieldSheet;
  core: SheetEntry[];
  /** Name/value table under 핵심 (EVTX EventData, registry values). */
  table: { key: string; label: string; rows: Array<{ name: string; value: unknown }> } | null;
  provenance: SheetEntry[];
  other: SheetEntry[];
  governance: SheetEntry[];
}

/** Every flat record field of a row: `fields.details` merged over the grid fields. */
export function layoutFields(row: GridRow | null): Record<string, unknown> {
  if (!row) return {};
  const { details, ...rest } = row.fields;
  const merged: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(rest)) {
    // WHY: Omission notices and case-DB review marks are listing metadata, not fields of the source record.
    if (key === "artifact_record" || key === "detailsOmitted" || key === "reviewMark") continue;
    merged[key] = value;
  }
  if (isRecord(details)) Object.assign(merged, details);
  if (merged.channel === undefined && Array.isArray(merged.event_tags)) {
    const tag = merged.event_tags.find((item) => typeof item === "string" && item.startsWith("channel:"));
    if (typeof tag === "string") merged.channel = tag.slice("channel:".length);
  }
  // The grid's timestamp (first TIME_KEYS value) when the record has none of its own.
  if (merged.timestamp === undefined && row.timestamp && row.ref.collection !== "artifacts") {
    merged.timestamp = row.timestamp;
  }
  return merged;
}

function keysOf(def: FieldDef): readonly string[] {
  return typeof def.key === "string" ? [def.key] : def.key;
}

const foldText = (value: unknown): string => flatValue(value).replace(/\s+/g, " ").trim().toLowerCase();

/** WHY: two keys with the same text (`eventId`, `event_id`) are one evidence value under two names. */
function sameText(a: unknown, b: unknown): boolean {
  const x = foldText(a);
  return x !== "" && x === foldText(b);
}

/** WHY: the grid summary restates or clips a record value; only then may the source record hide it as a duplicate. */
function restates(summary: unknown, value: unknown): boolean {
  const [x, y] = [foldText(summary), foldText(value)];
  if (!x || !y) return false;
  // The grid summary is a clip of the message (leading "k=v |" segments dropped).
  const strip = (s: string) => s.replace(/…$/, "").replace(/^(?:\s*\w+=[^|]*\|)+\s*/, "");
  return x === y || strip(y).startsWith(strip(x)) || strip(x).startsWith(strip(y));
}

/**
 * WHY: an alias is hidden and named "같은 값", so one record value that only begins like another (100 of 1000 bytes, "admin" and
 * "administrator", a `.crdownload` path) must stay visible. Times match to the second; a `_preview` is covered by the text it cuts.
 */
function sameFact(def: FieldDef, shown: unknown, key: string, value: unknown): boolean {
  if (sameText(shown, value)) return true;
  if (key.endsWith("_preview")) return foldText(shown).startsWith(foldText(value));
  if (def.format !== "time") return false;
  const [a, b] = [parseInstant(flatValue(shown)), parseInstant(flatValue(value))];
  return a !== null && b !== null && Math.floor(a.getTime() / 1000) === Math.floor(b.getTime() / 1000);
}

/** WHY: a wall-clock timestamp without a recorded zone has no UTC instant; the record's own label keeps it from being converted. */
export function fieldTimeZone(fields: Record<string, unknown>, key: string, value: unknown): string | null {
  const own = detailTimeZone(fields, key.split(".").at(-1) ?? key, value);
  if (own) return own;
  return value === fields.timestamp && typeof fields.tsZone === "string" && fields.tsZone
    ? fields.tsZone
    : null;
}

/** Grid summary keys that duplicate a record key: [grid key, record keys it restates]. */
const GRID_ALIASES: Array<[string, readonly string[]]> = [
  ["eventId", ["event_id"]],
  ["detail", ["message", "rendered_message", "event_message", "event_description", "summary", "title"]],
  ["matchedRules", ["rule", "rule_title", "rule_name"]],
  ["confidence", ["parser_confidence"]],
];

type Fields = Record<string, unknown>;

function restatedKeys(fields: Fields, details: Fields): Map<string, string> {
  const suppressed = new Map<string, string>();
  // Grid summary fields restating a record key are aliases of it.
  for (const [gridKey, recordKeys] of GRID_ALIASES) {
    if (!present(fields[gridKey]) || Object.hasOwn(details, gridKey)) continue;
    const twin = recordKeys.find((key) => present(fields[key]) && restates(fields[gridKey], fields[key]));
    if (twin) suppressed.set(gridKey, twin);
  }
  // A flat sha256 equal to the container hash bundle's sha256 is the same fact.
  const bundle = isRecord(fields.source_hashes) ? fields.source_hashes : null;
  if (
    bundle &&
    present(fields.sha256) &&
    String(fields.sha256).toLowerCase() === String(bundle.sha256 ?? "").toLowerCase()
  ) {
    suppressed.set("sha256", "source_hashes");
  }
  return suppressed;
}

function coreEntry(
  def: FieldDef,
  fields: Fields,
  details: Fields,
  used: Set<string>,
  suppressed: Map<string, string>,
): SheetEntry | null {
  const keys = keysOf(def);
  const format = def.format ?? "text";
  const timeKind = def.timeKind ? { timeKind: def.timeKind } : {};
  const hit = keys.find((key) => !used.has(key) && !suppressed.has(key) && present(fields[key]));
  if (hit) {
    const aliases = keys.filter(
      (key) => key !== hit && present(fields[key]) && sameFact(def, fields[hit], key, fields[key]),
    );
    for (const key of [hit, ...aliases]) used.add(key);
    for (const key of aliases) suppressed.set(key, hit);
    return {
      key: hit,
      label:
        hit === "source_file_mtime" && !isCopyTimeField(fields, hit)
          ? "파일 수정 시각(증거에 기록된 시각)"
          : def.label,
      raw: fields[hit],
      format,
      aliases,
      ...timeKind,
      fromDetails: Object.hasOwn(details, hit),
    };
  }
  const derived = def.derive?.(fields);
  if (derived && present(derived.value)) {
    return {
      key: derived.from,
      label: def.label,
      raw: derived.value,
      format,
      aliases: [],
      ...timeKind,
      fromDetails: false,
      derived: true,
    };
  }
  if (!def.expectWhen?.(fields)) return null;
  return {
    key: keys[0] as string,
    label: def.label,
    raw: null,
    format,
    aliases: [],
    fromDetails: false,
    missing: true,
  };
}

function sheetTable(sheet: FieldSheet, fields: Fields): RecordLayout["table"] {
  if (!sheet.table) return null;
  for (const key of sheet.table.key) {
    const rows = tableRows(fields[key]);
    if (rows) return { key, label: sheet.table.label, rows };
  }
  return null;
}

function tellApart(all: readonly SheetEntry[], renamed: readonly SheetEntry[]): void {
  const uses = new Map<string, number>();
  for (const entry of all) uses.set(entry.label, (uses.get(entry.label) ?? 0) + 1);
  for (const entry of renamed) {
    if ((uses.get(entry.label) ?? 0) > 1) entry.label = `${entry.label} (${entry.key})`;
  }
}

export function recordLayout(row: GridRow | null): RecordLayout {
  const sheet = sheetForRow(row);
  const fields = layoutFields(row);
  const details = row && isRecord(row.fields.details) ? row.fields.details : {};
  const used = new Set<string>();
  const suppressed = restatedKeys(fields, details);
  const core: SheetEntry[] = [];
  for (const def of sheet.core) {
    const entry = coreEntry(def, fields, details, used, suppressed);
    if (entry) core.push(entry);
  }

  const table = sheetTable(sheet, fields);
  // Native EVTX rows also copy System/EventData names to the top level (TargetUserName …):
  // a top-level key restating a table row is that row, shown once (in the table).
  if (table) {
    used.add(table.key);
    const byName = new Map(table.rows.map((r) => [r.name.toLowerCase(), r.value] as const));
    for (const [key, value] of Object.entries(fields)) {
      if (used.has(key) || suppressed.has(key)) continue;
      const twin = byName.get(key.toLowerCase());
      if (twin !== undefined && sameText(twin, value)) suppressed.set(key, table.key);
    }
  }

  const provenance: SheetEntry[] = [];
  const other: SheetEntry[] = [];
  const governance: SheetEntry[] = [];
  for (const [key, raw] of Object.entries(fields)) {
    if (used.has(key) || suppressed.has(key) || HIDDEN_KEYS.has(key) || !present(raw)) continue;
    const entry: SheetEntry = {
      key,
      label:
        key === "source_file_mtime" && !isCopyTimeField(fields, key)
          ? "파일 수정 시각(증거에 기록된 시각)"
          : fieldLabel(key),
      raw,
      format: LOOSE_TIME_KINDS[key] ? "time" : "text",
      ...(LOOSE_TIME_KINDS[key] ? { timeKind: LOOSE_TIME_KINDS[key] } : {}),
      aliases: [],
      fromDetails: Object.hasOwn(details, key),
    };
    if (isGovernanceKey(key)) governance.push(entry);
    else if (isProvenanceKey(key)) provenance.push(entry);
    else other.push(entry);
  }
  // Aliases are named on the shown entry (tooltip), so nothing is silently dropped.
  const evidence = [...core, ...provenance, ...other];
  for (const [alias, shown] of suppressed) {
    const target = evidence.find((entry) => entry.key === shown);
    if (target && !target.aliases.includes(alias)) target.aliases.push(alias);
  }
  provenance.sort((a, b) => provenanceRank(a.key) - provenanceRank(b.key));
  const all = [...evidence, ...governance];
  for (const entry of all) {
    const reading = valueReading(row?.artifactType, entry.key, entry.raw);
    if (reading) entry.valueLabel = reading;
  }
  // Two keys outside the sheet that read the same label ("앱 이름" for application_name and
  // app_name) carry their raw key in the visible text (review B2-8).
  tellApart(all, [...provenance, ...other, ...governance]);
  return { sheet, core, table, provenance, other, governance };
}

/** Korean reading of one record value (r2 console fix M7): catalogue `value_labels`, type names. */
function valueReading(
  artifactType: string | null | undefined,
  key: string,
  raw: unknown,
): string | undefined {
  if ((key === "source_artifact_type" || key === "source_type") && typeof raw === "string" && raw) {
    const label = artifactTypeLabel(raw);
    if (label) return label;
  }
  const mapped = typeValueLabel(artifactType, key, raw);
  return mapped && mapped !== String(raw) ? mapped : undefined;
}

/** Name/value rows of an EventData-like map or a registry `values` list; null when it is neither. */
function tableRows(value: unknown): Array<{ name: string; value: unknown }> | null {
  if (isRecord(value)) {
    const entries = Object.entries(value);
    return entries.length ? entries.map(([name, v]) => ({ name, value: v })) : null;
  }
  if (Array.isArray(value) && value.length && value.every(isRecord)) {
    return value.map((item, index) => {
      const record = item as Record<string, unknown>;
      const name =
        flatValue(record.name ?? record.value_name ?? record.Name ?? `#${index + 1}`) || "(기본값)";
      return { name, value: record };
    });
  }
  return null;
}

/** The record identifier for citations: the sheet's id keys, else the row locator. */
export function recordIdentifier(row: GridRow | null): { label: string; value: string } | null {
  if (!row) return null;
  const sheet = sheetForRow(row);
  const fields = layoutFields(row);
  for (const key of sheet.recordId ?? []) {
    if (present(fields[key])) {
      const label =
        key === "record_id" || key === "event_record_id"
          ? "EventRecordID"
          : /^(key|key_path|source_key_path)$/.test(key)
            ? "키 경로"
            : fieldLabel(key);
      return { label, value: flatValue(fields[key]) };
    }
  }
  return null;
}
