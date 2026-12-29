/**
 * Family columns (viewer-families plan U-F3): the catalogue (`GET /api/meta/families`, bundled
 * fallback until it loads) gives each artifact family its core columns in examiner order and its
 * auxiliary columns ("카탈로그 보조 열"). Time columns carry their timestamp kind (`ts_kind`) as a
 * chip in the cell ($SI/$FN, LNK source/target, key LastWrite vs value time …).
 *
 * KIND_COLUMNS (artifacts.ts) stays the fallback for kinds the catalogue does not claim exactly
 * once (mixed kinds such as windows-system).
 */

import { createElement } from "react";
import type { GridRow } from "../../../contracts/collection";
import { shownValue } from "../../../state/evidenceView";
import { currentRun } from "../../../state/slices/runs";
import { useAppStore } from "../../../state/store";
import { isEvidenceNumber } from "../../../utils/exactNumber";
import { clipValue, flatValue } from "../../../utils/flatValue";
import { formatGridTime, preciseTimeOf, utcTicksOf } from "../../../utils/time";
import { timestampKindLabel } from "../../../utils/timeKinds";
import { deriveColumn, missingText } from "../../derived/derivedFields";
import { riskFlagsText } from "../../filters/riskFlagLabels";
import { artifactTypeLabel } from "../../filters/typeLabels";
import {
  type CatalogColumn,
  type CatalogFamily,
  columnValueLabel,
  familyForType,
  getCatalog,
} from "../../flags/catalog";
import { FlagCell } from "../../flags/FlagCell";
import { flagSortValue, flagsAccessibleName, rowFlags } from "../../flags/flags";
import { eventLevelLabel, logonTypeLabel, severityLabel } from "../../viewer/fieldFormat";
import { EVENT_DATA_KEYS } from "../../viewer/fieldSheets";
import type { ColumnSpec } from "../types";
import {
  cellTime,
  currentTimezone,
  detailTimeZone,
  type EvidenceTimeCell,
  evidenceTimeColumnParts,
  exactBytes,
  formatBytes,
  hexOffset,
  isRecord,
  rowTimeZone,
  sourceTicksOf,
  strOrNull,
  TIME_MIN_WIDTH,
} from "./common";
import { fileTimeKey, isCopyTime, isCopyTimeField, recordsFileTimes, withFileTime } from "./fileTimes";
import { folderName, MAIL_TIME_HINT, mailTimeKind, mailTimeMeaning, mailTimeZone, peopleText } from "./mail";
import { shownPathCell } from "./PathCell";

const TS_KIND_LABELS: Record<string, string> = {
  logged: "기록 시각",
  "password-last-set": "암호 변경",
  event: "이벤트 시각",
  mft: "MFT 변경",
  last: "마지막",
  first: "최초",
  password: "암호 변경",
  account: "계정 생성",
  server: "서버 시각",
  target: "대상 파일 시각",
  // older spellings (families mock / earlier servers)
  first_seen: "최초 확인",
  last_run: "최근 실행",
  key_lastwrite: "키 마지막 기록",
  read: "읽음",
  capture: "촬영",
  printed: "인쇄",
  last_connect: "마지막 연결",
};

/** Korean name of a timestamp kind; an unknown id reads "시각 종류: <id>" rather than bare English. */
export function tsKindLabel(kind: string): string {
  const own = TS_KIND_LABELS[kind] ?? TS_KIND_LABELS[kind.replace(/-/g, "_")];
  if (own) return own;
  // The parsers' / timeline's kinds (cloud-upload, cache-created, saved …): utils/timeKinds.
  const shared = timestampKindLabel(kind);
  return shared && shared !== kind ? shared : `시각 종류: ${kind}`;
}

/**
 * Timestamp kind of a row's `timestamp_label` (parsers that write a label but no
 * `timestamp_kind`: PCA, registry depth). PCA's PcaAppLaunchDic is a run time, PcaGeneralDb an
 * event, the Compatibility Assistant Store / Persisted key a key LastWrite.
 */
export const TIMESTAMP_LABEL_KINDS: Readonly<Record<string, string>> = {
  last_run: "run",
  run: "run",
  pca_event: "pca-event",
  last_written: "last-written",
  last_written_mru_head: "last-written",
  key_last_written: "last-written",
  last_connected: "last-connected",
  first_connected: "first-connected",
  last_opened: "last-opened",
  created: "created",
  modified: "modified",
  accessed: "accessed",
};

/** The row's own timestamp kind: `timestamp_kind`, else its `timestamp_label` read as a kind. */
export function rowTimestampKind(details: Record<string, unknown>): string | undefined {
  const own = details.timestamp_kind;
  if (typeof own === "string" && own) return own;
  const label = details.timestamp_label;
  if (typeof label !== "string" || !label) return undefined;
  return TIMESTAMP_LABEL_KINDS[label] ?? TIMESTAMP_LABEL_KINDS[label.replace(/-/g, "_")];
}

/**
 * The timestamp kind of a time cell: the row's own `timestamp_kind` (or `timestamp_label`) for the
 * generic `timestamp` column (a cache entry falls back from the response to the created /
 * last-used time, a cloud event is an upload or a delete, a PCA row is a run or a PCA event …),
 * else the catalogue column's `ts_kind`.
 */
export function cellTsKind(
  def: CatalogColumn,
  details: Record<string, unknown>,
  from: string,
): string | undefined {
  if (def.format !== "time") return undefined;
  if (def.key === "sent_at") return mailTimeKind(details, from);
  if (from === "timestamp" || def.key === "timestamp") {
    const own = rowTimestampKind(details);
    if (own) return own;
  }
  return def.ts_kind;
}

/** Column id of a catalogue column (same `d:` space as KIND_COLUMNS: promoted keys dedupe on it). */
export function familyColumnId(key: string): string {
  return `d:${key}`;
}

function detailsOf(row: { fields: Record<string, unknown> }): Record<string, unknown> {
  return isRecord(row.fields.details) ? row.fields.details : {};
}

function present(value: unknown): boolean {
  return (
    value !== undefined && value !== null && value !== "" && !(Array.isArray(value) && value.length === 0)
  );
}

/**
 * One candidate key: a top-level key, `event_data.X` (any EVTX EventData container) or a dotted
 * path; a numeric part indexes a list (`last_run_times.0` = Prefetch's most recent run).
 */
export function readKey(details: Record<string, unknown>, key: string): unknown {
  if (!key.includes(".")) return details[key];
  const [head, ...rest] = key.split(".");
  const containers = head === "event_data" ? EVENT_DATA_KEYS : [head as string];
  for (const name of containers) {
    let value: unknown = details[name];
    for (const part of rest) {
      if (Array.isArray(value) && /^\d+$/.test(part)) value = value[Number(part)];
      else value = isRecord(value) ? value[part] : undefined;
    }
    if (present(value)) return value;
  }
  return undefined;
}

/** First present value among the column's key and aliases, with the key it came from. */
export function readColumn(
  details: Record<string, unknown>,
  def: Pick<CatalogColumn, "key" | "aliases">,
): { value: unknown; from: string } | null {
  if (def.key === "sent_at" && def.aliases?.includes("timestamp") && present(details.timestamp)) {
    return { value: details.timestamp, from: "timestamp" };
  }
  for (const key of [def.key, ...(def.aliases ?? [])]) {
    const value = readKey(details, key);
    if (present(value)) return { value, from: key };
  }
  return null;
}

/**
 * Numeric-only ids in a person / conversation column (KakaoTalk `chat_id`, `user_id` without a
 * resolved name, r2 console fix m11): the tooltip and the chat view add this hint.
 */
export const UNRESOLVED_NAME_HINT = "(이름 미해석)";
const NAME_KEYS: ReadonlySet<string> = new Set([
  "sender",
  "recipient",
  "author",
  "conversation_title",
  "conversation_id",
  "chat_id",
  "chat_room",
  "author_id",
]);

/** True for a bare numeric id (5+ digits) where a name is expected. */
export function isUnresolvedNameId(value: unknown): boolean {
  return (typeof value === "string" || isEvidenceNumber(value)) && /^-?\d{5,}$/.test(String(value).trim());
}

function nameColumn(def: CatalogColumn): boolean {
  return NAME_KEYS.has(def.key) || (def.semantic ?? "").startsWith("person");
}

/**
 * Korean reading of a raw catalogue value: `value_labels` (발신/수신/불명 for every app's raw
 * spelling, r2 console fix M7) or an artifact-type name (`format: artifact_type`); undefined = none.
 */
export function catalogValueReading(def: CatalogColumn, value: unknown): string | undefined {
  const mapped = columnValueLabel(def, value);
  if (mapped) return mapped;
  if (def.format === "artifact_type" && typeof value === "string" && value) {
    return artifactTypeLabel(value) ?? undefined;
  }
  return undefined;
}

/**
 * Prefetch volume table (`volumes` / `volume_candidates`): "장치 · 일련번호 · 생성 시각" per volume
 * (creation time in the display timezone), volumes separated by "; ".
 */
export function prefetchVolumesText(value: unknown): string {
  const list = Array.isArray(value) ? value : [value];
  return list
    .map((item) => {
      if (!isRecord(item)) return flatValue(item);
      const created = item.volume_created_at;
      return [
        flatValue(item.volume_device_path ?? item.device_path ?? ""),
        item.volume_serial_number ? `VSN ${flatValue(item.volume_serial_number)}` : "",
        typeof created === "string" && created ? `생성 ${formatGridTime(created, currentTimezone())}` : "",
      ]
        .filter(Boolean)
        .join(" · ");
    })
    .filter(Boolean)
    .join("; ");
}

/** WHY: the EXIF format writes a date with colons and no zone ("2026:04:24 09:30:00"). */
const EXIF_TIME = /^(\d{4}):(\d{2}):(\d{2}) (\d{2}:\d{2}:\d{2})$/;

interface ColumnHit {
  value: unknown;
  from: string;
  zone?: string;
}

/**
 * WHY: provenance: the zone (OffsetTimeOriginal) and the fraction of an EXIF time are fields of their own; the collector
 * joins them in `timestamp` and `datetime_*_iso` (artifacts/media/exif_profile.py), so the same clock there is this time.
 */
function readShown(details: Record<string, unknown>, def: CatalogColumn): ColumnHit | null {
  const hit = readColumn(details, def);
  const written = typeof hit?.value === "string" ? EXIF_TIME.exec(hit.value) : null;
  if (!hit || !written) return hit;
  const clock = `${written[1]}-${written[2]}-${written[3]}T${written[4]}`;
  const profile = isRecord(details.exif_gps_profile) ? details.exif_gps_profile : {};
  const joined =
    hit.from === "exif_datetime_digitized"
      ? [profile.datetime_digitized_iso]
      : [details.timestamp, profile.datetime_original_iso];
  const value = joined.find((time) => typeof time === "string" && time.startsWith(clock)) ?? clock;
  return { value, from: hit.from, ...(utcTicksOf(value)?.offset ? {} : { zone: "exif-local" }) };
}

/** WHY: outputs made before mail records named the source zone of their timestamps carry no label; an offset-free mail time is still a wall clock. */
function columnTimeZone(def: CatalogColumn, details: Record<string, unknown>, hit: ColumnHit): string | null {
  return (
    detailTimeZone(details, hit.from, hit.value) ??
    (def.key === "sent_at" ? mailTimeZone(hit.value) : null) ??
    hit.zone ??
    null
  );
}

function runSlotText(status: unknown, slot: number): string {
  const known = Array.isArray(status) ? status[slot] : undefined;
  return known === "unreadable" ? "(읽지 못한 실행 시각)" : known === "empty" ? "(빈 칸)" : "(시각 없음)";
}

/** WHY: a cell clips long text to `max`, but the selection CSV is evidence and passes Infinity for the whole value. */
function displayValue(
  def: CatalogColumn,
  value: unknown,
  sourceZone: string | null = null,
  max = 300,
  slotStatus?: unknown,
): string {
  const reading = catalogValueReading(def, value);
  if (reading) return reading;
  if (def.format === "time" && (typeof value === "string" || typeof value === "number")) {
    return formatGridTime(value, currentTimezone(), sourceZone);
  }
  // A list of times (Prefetch's 8 run times): each in the display timezone, never raw UTC.
  if (def.format === "time" && Array.isArray(value)) {
    return clipValue(
      value
        .filter((item) => typeof item === "string" || isEvidenceNumber(item))
        .map((item, slot) =>
          item === ""
            ? runSlotText(slotStatus, slot)
            : formatGridTime(typeof item === "bigint" ? String(item) : item, currentTimezone()),
        )
        .join(", "),
      300,
    );
  }
  if (def.format === "prefetch_volumes") return clipValue(prefetchVolumesText(value), max);
  if (def.format === "hex" && isEvidenceNumber(value)) return hexOffset(value);
  if (def.format === "bytes" && isEvidenceNumber(value)) return formatBytes(value);
  if (def.format === "logon_type" || def.format === "logonType")
    return logonTypeLabel(value) || flatValue(value);
  if (def.format === "eventLevel") return eventLevelLabel(value) || flatValue(value);
  if (def.format === "detectionSeverity") return severityLabel(value) || flatValue(value);
  // A list of attachment / item objects reads as their names, not JSON.
  if (Array.isArray(value) && value.some(isRecord)) {
    const names = value
      .map((item) =>
        isRecord(item)
          ? flatValue(item.name ?? item.filename ?? item.file_name ?? item.path ?? item.url ?? "") ||
            (item.value !== undefined && item.count !== undefined
              ? `${flatValue(item.value)} ${flatValue(item.count)}`
              : "")
          : flatValue(item),
      )
      .filter(Boolean);
    if (names.length) return clipValue(names.join(", "), max);
  }
  return clipValue(shownValue(value), max);
}

/** Formats shown in the mono face (ids, hashes, SIDs, paths, URLs). */
const MONO_FORMATS: ReadonlySet<string> = new Set(["mono", "hex", "sid", "path", "url", "prefetch_volumes"]);

/**
 * A display-only catalogue column (`derive:`, axiom-adoption §3.2): computed from the row's own
 * fields, never sorted by the server; a value the parser cannot give reads "없음 — <사유>".
 */
function derivedCatalogColumn(def: CatalogColumn & { derive: string }, aux: boolean): ColumnSpec {
  const read = (row: GridRow) => deriveColumn(def.derive, detailsOf(row), row.artifactType ?? "");
  const text = (row: GridRow) => {
    const hit = read(row);
    if (!hit) return "";
    return "missing" in hit ? missingText(hit.missing) : hit.value;
  };
  return {
    id: familyColumnId(def.key),
    header: def.label,
    width: def.width ?? 150,
    minWidth: 60,
    presets: aux ? [] : ["analysis", "axiom"],
    fieldKeys: [],
    value: (row) => {
      const hit = read(row);
      return hit && !("missing" in hit) ? hit.value : null;
    },
    format: text,
    tooltip: (row) => {
      const hit = read(row);
      if (!hit) return "";
      if ("missing" in hit) return missingText(hit.missing);
      return hit.detail ? `${hit.value} (${hit.detail})` : hit.value;
    },
    render: (row) => {
      const hit = read(row);
      if (!hit) return createElement("span", { className: "grid-cell-empty", "aria-hidden": true }, "—");
      if ("missing" in hit)
        return createElement("span", { className: "grid-cell-missing" }, missingText(hit.missing));
      return createElement("span", { className: "grid-cell-text" }, hit.value);
    },
  };
}

/**
 * Order and selection CSV of a catalogue time column (the analysis preset's 시각(기록) …), like the
 * generic 시각 column: the value's 100 ns sibling (EVTX `timestamp_100ns`), every fraction digit,
 * the exact UTC text, the FILETIME with its basis and the zone status. A list of times (Prefetch
 * run times) has no single instant and keeps its display text.
 */
function catalogTimeParts(
  def: CatalogColumn,
  read: (row: GridRow) => ColumnHit | null,
): Pick<ColumnSpec, "compare" | "exportFormat" | "exportExtras" | "sourceZone"> {
  const cell = (row: GridRow): EvidenceTimeCell | null => {
    const hit = read(row);
    if (!hit || typeof hit.value !== "string" || !hit.value.trim()) return null;
    const details = detailsOf(row);
    // WHY: the source FILETIME gives the 100 ns digits of the row's `timestamp` only.
    const own = hit.from === "timestamp";
    const ticks = own ? (details.timestamp_utc_ticks ?? details.timestamp_filetime) : null;
    return {
      value: preciseTimeOf(details, hit.from, hit.value),
      sourceZone: columnTimeZone(def, details, hit),
      sourceTicks: sourceTicksOf(ticks),
    };
  };
  const parts = evidenceTimeColumnParts(cell, {
    utc: `${def.label} UTC 원문`,
    filetime: `${def.label} FILETIME`,
    zone: `${def.label} 시간대 상태`,
    assumed: `${def.label} 가정 환산 UTC (근거)`,
  });
  return {
    compare: parts.compare,
    sourceZone: parts.sourceZone,
    exportFormat: (row) => {
      if (cell(row)) return parts.exportFormat(row);
      const hit = read(row);
      return hit ? displayValue(def, hit.value) : "";
    },
    exportExtras: parts.exportExtras,
  };
}

const SHORT_VALUES: Readonly<Record<string, (value: string) => string>> = {
  to: peopleText,
  folder: folderName,
};
const MAIL_FALLBACK_LABELS: Readonly<Record<string, string>> = { cc: "참조(CC)", bcc: "숨은 참조(BCC)" };

function mailColumn(def: CatalogColumn): ColumnSpec {
  const column = catalogColumn(def);
  const read = (row: GridRow) => readColumn(detailsOf(row), def);
  const hint = def.key === "sent_at" ? MAIL_TIME_HINT : def.label;
  const base: ColumnSpec = { ...column, sortHint: hint };
  if (def.key === "sent_at") {
    return {
      ...base,
      sortKey: "timestamp",
      tooltip: (row) => {
        const hit = read(row);
        if (!hit) return "";
        const details = detailsOf(row);
        return `${displayValue(def, hit.value, columnTimeZone(def, details, hit))} · ${mailTimeMeaning(details, hit.from)}`;
      },
    };
  }
  const short = SHORT_VALUES[def.key];
  const whole = (row: GridRow) => shownValue(read(row)?.value ?? "");
  return {
    ...base,
    ...(short ? { format: (row: GridRow) => short(whole(row)), exportFormat: whole } : {}),
    tooltip: (row) => {
      const from = MAIL_FALLBACK_LABELS[read(row)?.from ?? ""];
      return from ? `${from}: ${whole(row)}` : whole(row);
    },
  };
}

/** Grid column of one catalogue column. `aux` columns start hidden (열 선택 › 카탈로그 보조 열). */
export function catalogColumn(def: CatalogColumn, aux = false): ColumnSpec {
  if (def.derive) return derivedCatalogColumn({ ...def, derive: def.derive }, aux);
  const column = plainColumn(def, aux);
  if (!def.fileTime && def.format !== "time") return column;
  return withFileTime(column, (row) => {
    const details = detailsOf(row);
    const hit = readColumn(details, def);
    return hit ? fileTimeKey(details, hit.from, def.fileTime) : null;
  });
}

function plainColumn(def: CatalogColumn, aux: boolean): ColumnSpec {
  const numeric = def.format === "number" || def.format === "bytes";
  const sortable = !def.key.includes(".");
  const read = (row: { fields: Record<string, unknown> }) => readShown(detailsOf(row), def);
  const tsKind = def.format === "time" ? def.ts_kind : undefined;
  const shown = (row: GridRow, hit: ColumnHit) =>
    displayValue(
      def,
      hit.value,
      columnTimeZone(def, detailsOf(row), hit),
      undefined,
      detailsOf(row).last_run_time_slot_status,
    );
  return {
    id: familyColumnId(def.key),
    header: def.label,
    width: def.width ?? (def.format === "time" ? 170 : def.format === "path" ? 260 : 150),
    minWidth: def.format === "time" ? TIME_MIN_WIDTH : def.format === "path" ? 110 : 60,
    presets: aux ? [] : ["analysis", "axiom"],
    ...(MONO_FORMATS.has(def.format ?? "") ? { mono: true } : {}),
    ...(numeric ? { align: "right" as const, filterKind: "number" as const } : {}),
    ...(def.format === "time" ? { filterKind: "time" as const, zoneInHeader: true } : {}),
    ...(sortable ? { sortKey: `details.${def.key}` } : {}),
    ...(sortable && def.aliases?.length ? { sortHint: `${def.label} 정렬 (${def.key} 기준)` } : {}),
    fieldKeys: [def.key, ...(def.aliases ?? [])].filter((key) => !key.includes(".")),
    value: (row) => {
      const hit = read(row);
      if (!hit) return null;
      // 위험 표시는 기계 코드 목록이다: 읽을 수 있는 이름으로 바꾼다(모르는 값은 원문 그대로).
      if (def.key === "risk_flags" && Array.isArray(hit.value)) {
        return riskFlagsText(hit.value.map((item) => String(item)));
      }
      return isEvidenceNumber(hit.value) ? hit.value : shownValue(hit.value);
    },
    format: (row) => {
      const hit = read(row);
      return hit ? shown(row, hit) : "";
    },
    tooltip: (row) => {
      const hit = read(row);
      if (!hit) return "";
      const text = shown(row, hit);
      const rowKind = cellTsKind(def, detailsOf(row), hit.from) ?? tsKind;
      const kind = rowKind ? ` · ${tsKindLabel(rowKind)}(${rowKind})` : "";
      // The raw value stays readable behind a Korean reading ("발신 (원래 값: outgoing)").
      const raw = catalogValueReading(def, hit.value) ? ` (원래 값: ${flatValue(hit.value)})` : "";
      const hint = nameColumn(def) && isUnresolvedNameId(hit.value) ? ` ${UNRESOLVED_NAME_HINT}` : "";
      const full = `${text}${raw}${hint}${kind}`;
      return hit.from === def.key ? full : `${full}: ${hit.from}`;
    },
    ...(def.format === "time"
      ? catalogTimeParts(def, read)
      : {
          exportFormat: (row) => {
            const hit = read(row);
            if (!hit) return "";
            if (def.format === "bytes" && isEvidenceNumber(hit.value)) return exactBytes(hit.value);
            return displayValue(def, hit.value, null, Number.POSITIVE_INFINITY);
          },
        }),
    ...(def.format === "path"
      ? {
          render: (row: GridRow) => {
            const hit = read(row);
            return shownPathCell(hit ? displayValue(def, hit.value) : "");
          },
        }
      : {}),
    ...(tsKind
      ? {
          render: (row) => {
            const hit = read(row);
            if (!hit)
              return createElement("span", { className: "grid-cell-empty", "aria-hidden": true }, "—");
            const rowKind = cellTsKind(def, detailsOf(row), hit.from) ?? tsKind;
            return createElement(
              "span",
              { className: "ts-cell" },
              // Korean chip (기록 · 생성 · 마지막 …); the ts_kind id is in the tooltip.
              createElement(
                "span",
                { className: "ts-kind-chip", title: `${tsKindLabel(rowKind)} (${rowKind})` },
                tsKindLabel(rowKind),
              ),
              createElement("span", { className: "grid-cell-text" }, cellTime(shown(row, hit))),
            );
          },
        }
      : {}),
  };
}

/** 특이사항 column (U-F4): grade chips; server sort `sort=flags` (grade first). */
export function flagsColumn(presets: ColumnSpec["presets"] = ["analysis", "compact", "axiom"]): ColumnSpec {
  return {
    id: "flags",
    header: "특이사항",
    width: 170,
    minWidth: 90,
    presets,
    filterKind: "none",
    sortKey: "flags",
    sortHint: "특이사항 정렬 (등급 우선)",
    value: (row) => {
      const flags = rowFlags(row);
      return flags.length ? flagSortValue(flags) : null;
    },
    format: (row) => {
      const flags = rowFlags(row);
      return flags.length ? flags.map((f) => `${f.grade} ${f.label}`).join(", ") : "";
    },
    tooltip: (row) => {
      const flags = rowFlags(row);
      return flags.length ? flagsAccessibleName(flags) : "";
    },
    render: (row) => createElement(FlagCell, { row }),
  };
}

export interface FamilyLayoutParts {
  title: ColumnSpec;
  review: ColumnSpec;
  type: ColumnSpec;
  /** Columns kept after the catalogue ones, off by default (generic time, summary, parser …). */
  rest: ColumnSpec[];
}

/**
 * A family's default layout: leading time column(s) · 항목 · 특이사항 · the other core columns in
 * catalogue order · 선별 · 유형 chip, then the auxiliary columns (hidden) and the rest.
 */
export function familyLayout(family: CatalogFamily, parts: FamilyLayoutParts): ColumnSpec[] {
  if (family.id === "email") return mailLayout(family, parts);
  const core = family.core_columns.map((def) => catalogColumn(def));
  const lead: ColumnSpec[] = [];
  while (core.length && family.core_columns[lead.length]?.format === "time" && lead.length < 1) {
    lead.push(core.shift() as ColumnSpec);
  }
  const coreIds = new Set([...lead, ...core].map((c) => c.id));
  const aux = family.aux_columns.map((def) => catalogColumn(def, true)).filter((c) => !coreIds.has(c.id));
  const taken = new Set([...coreIds, ...aux.map((c) => c.id)]);
  return [
    ...lead,
    parts.title,
    flagsColumn(),
    ...core,
    parts.review,
    parts.type,
    ...aux,
    ...parts.rest.filter((c) => !taken.has(c.id) && c.id !== "flags"),
  ];
}

const MAIL_MIN_WIDTHS: Readonly<Record<string, number>> = {
  sent_at: 150,
  from: 84,
  to: 104,
  attachment_count: 52,
};

/** WHY: 항목 already reads the subject of a mail artifact, so it stands in the place of the subject column. */
function mailLayout(family: CatalogFamily, parts: FamilyLayoutParts): ColumnSpec[] {
  const core = family.core_columns.flatMap((def): ColumnSpec[] => {
    const column = mailColumn(def);
    if (def.key === "subject") {
      const { sortKey, fieldKeys } = column;
      return [{ ...parts.title, minWidth: 130, sortKey, fieldKeys }, flagsColumn()];
    }
    return [{ ...column, minWidth: MAIL_MIN_WIDTHS[def.key] ?? column.minWidth }];
  });
  const taken = new Set(core.map((c) => c.id));
  const aux = family.aux_columns.map((def) => catalogColumn(def, true)).filter((c) => !taken.has(c.id));
  for (const column of aux) taken.add(column.id);
  return [...core, parts.review, parts.type, ...aux, ...parts.rest.filter((c) => !taken.has(c.id))];
}

/** 사람을 가리키는 semantic 태그(누가): 계정 · 사람 · 자격 증명 (MONO_FORMATS 와 같은 꼴). */
const WHO_SEMANTICS: ReadonlySet<string> = new Set([
  "account",
  "person",
  "person_sender",
  "person_recipient",
  "credential",
]);
/** 실행된 것(무엇을): 경로 · 주소 semantic 과 명령줄 계열 키. */
const WHAT_SEMANTICS: ReadonlySet<string> = new Set(["path", "url"]);
const COMMAND_KEY = /(^|_)(command|command_line|cmdline)(_|$)/;

/**
 * 조사 질문별 core 열 등급 (낮을수록 좁은 폭에서 오래 남는다): 언제(시각) > 무엇(파생 요약) >
 * 누가(계정) > 무엇을(경로·명령줄) > 메시지 > 어디(장치·IP) > 그 밖(카탈로그 순서 그대로).
 * semantic 태그가 없는 열은 서로의 상대 순서를 바꾸지 않으므로, 식별자 열(레코드 ID …)은
 * 카탈로그 순서 그대로 뒤에 남아 계정·명령줄보다 먼저 숨는다.
 */
function coreColumnRank(def: CatalogColumn): number {
  if (def.format === "time") return 0;
  if (def.derive) return 1;
  if (WHO_SEMANTICS.has(def.semantic ?? "")) return 2;
  if (WHAT_SEMANTICS.has(def.semantic ?? "") || COMMAND_KEY.test(def.key)) return 3;
  if (def.semantic === "device") return 5;
  return 6;
}

/** 이벤트 로그 레이아웃이 기본 열로 두는 메시지 열(artifacts.ts); 다른 패밀리에서는 숨어 있다. */
const MESSAGE_COLUMN_ID = "detail";
const MESSAGE_COLUMN_RANK = 4;

/**
 * Priority of a family layout (responsive hiding, empty columns go first): 항목 > 특이사항 >
 * core 열을 증거 가치 순으로(coreColumnRank, 같은 등급이면 카탈로그 순서) > 선별 > 유형.
 */
export function familyWidthPriority(family: CatalogFamily): string[] {
  const namesSubject = family.core_columns.some((def) => def.key === "subject_user_name");
  const ranked = family.core_columns.map((def, index) => ({
    id: familyColumnId(def.key),
    rank: namesSubject && def.key === "user_name" ? 3.5 : coreColumnRank(def),
    index,
  }));
  ranked.push({ id: MESSAGE_COLUMN_ID, rank: MESSAGE_COLUMN_RANK, index: ranked.length });
  ranked.sort((a, b) => a.rank - b.rank || a.index - b.index);
  return ["title", "flags", ...ranked.map((column) => column.id), "review", "type"];
}

/** Column ids of a family's auxiliary columns (열 선택 › 카탈로그 보조 열 모두 추가/제거). */
export function auxColumnIds(family: CatalogFamily): string[] {
  const core = new Set(family.core_columns.map((def) => familyColumnId(def.key)));
  return family.aux_columns.map((def) => familyColumnId(def.key)).filter((id) => !core.has(id));
}

// ---- mixed-family grids (U-F8): four summary columns with label-above-value cells ----------

export interface SummaryEntry {
  label: string;
  value: string;
  /** WHY: a timestamp without a source zone needs the room for its 현지(미확정) mark. */
  zone?: string | null;
}

const COPY_TIME_LABEL = "사본 시각";

/** Up to three non-time catalogue facts of the row's own family, in catalogue order. */
function rowFacts(row: GridRow): { facts: SummaryEntry[]; time: SummaryEntry | null } {
  const family = familyForType(row.artifactType);
  const details = detailsOf(row);
  const facts: SummaryEntry[] = [];
  let time: SummaryEntry | null = null;
  for (const def of family?.core_columns ?? []) {
    if (def.derive) {
      const derived = deriveColumn(def.derive, details, row.artifactType ?? "");
      if (derived && !("missing" in derived) && facts.length < 3)
        facts.push({ label: def.label, value: derived.value });
      continue;
    }
    const hit = readShown(details, def);
    if (!hit) continue;
    const zone = columnTimeZone(def, details, hit);
    const value = displayValue(def, hit.value, zone, undefined, details.last_run_time_slot_status).trim();
    if (!value) continue;
    if (def.format === "time") {
      if (time) continue;
      const key = fileTimeKey(details, hit.from, def.fileTime);
      const copied =
        (key && isCopyTimeField(details, key)) || (isCopyTime(row) && strOrNull(hit.value) === row.timestamp);
      const label = def.ts_kind ? tsKindLabel(def.ts_kind) : def.label;
      time = { label: copied ? COPY_TIME_LABEL : label, value, zone };
    } else if (facts.length < 3) facts.push({ label: def.label, value });
  }
  if (!time && row.timestamp) {
    const zone = rowTimeZone(row);
    time = {
      label: isCopyTime(row) ? COPY_TIME_LABEL : "시각",
      value: formatGridTime(row.timestamp, currentTimezone(), zone),
      zone,
    };
  }
  return { facts, time };
}

/**
 * Memo shared by the four cells of one row, keyed by the display timezone and the catalogue in
 * effect too: rows keep their identity when either changes, the facts must not.
 */
const factsCache = new WeakMap<GridRow, { key: string; facts: ReturnType<typeof rowFacts> }>();
function factsOf(row: GridRow): ReturnType<typeof rowFacts> {
  const recorded = recordsFileTimes(currentRun(useAppStore.getState()));
  const key = `${currentTimezone()}|${getCatalog().version}|${recorded}`;
  const hit = factsCache.get(row);
  if (hit && hit.key === key) return hit.facts;
  const facts = rowFacts(row);
  factsCache.set(row, { key, facts });
  return facts;
}

/** Label over value; a time value hides the zone its header names (`cellTime`). */
function twoLine(entry: SummaryEntry | null | undefined, time = false) {
  if (!entry) return createElement("span", { className: "grid-cell-empty", "aria-hidden": true }, "—");
  return createElement(
    "span",
    { className: "sum-cell" },
    createElement("span", { className: "sum-label" }, entry.label),
    createElement("span", { className: "sum-value" }, time ? cellTime(entry.value) : entry.value),
  );
}

function summaryColumn(
  id: string,
  header: string,
  pick: (row: GridRow) => SummaryEntry | null | undefined,
  width: number,
  options: { time?: boolean } = {},
): ColumnSpec {
  const text = (row: GridRow) => {
    const entry = pick(row);
    return entry ? `${entry.label}: ${entry.value}` : "";
  };
  return {
    id,
    header,
    width,
    minWidth: options.time ? TIME_MIN_WIDTH : 120,
    presets: ["analysis", "compact", "axiom"],
    filterKind: "text",
    stacked: true,
    ...(options.time ? { zoneInHeader: true, sourceZone: (row: GridRow) => pick(row)?.zone ?? null } : {}),
    value: (row) => pick(row)?.value ?? null,
    format: text,
    tooltip: text,
    render: (row) => twoLine(pick(row), options.time),
  };
}

/**
 * 날짜 및 시각 · 주요 · 지원 · 추가 세부 정보 (rows of several families in one grid). The time comes
 * first: the mixed layout leads with it like the generic 시각 · 유형 · 항목 one, so a narrow grid
 * never pushes the examiner's most-used column behind the horizontal scroll.
 */
export function mixedSummaryColumns(): ColumnSpec[] {
  return [
    summaryColumn("sum:time", "날짜 및 시각", (row) => factsOf(row).time, 170, { time: true }),
    summaryColumn("sum:main", "주요 세부 정보", (row) => factsOf(row).facts[0], 220),
    summaryColumn("sum:support", "지원 세부 정보", (row) => factsOf(row).facts[1], 180),
    summaryColumn("sum:extra", "추가 세부 정보", (row) => factsOf(row).facts[2], 180),
  ];
}
