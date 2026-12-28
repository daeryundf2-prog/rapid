import { createElement, type ReactNode } from "react";
import type { ChipStatus } from "../../../components/StatusChip";
import { ZoneTime } from "../../../components/ZoneTime";
import type { CollectionId, GridRow, ReviewStatus } from "../../../contracts/collection";
import type { RowRef } from "../../../contracts/rowRef";
import { shownName, shownPath } from "../../../state/evidenceView";
import { runEvidenceTimezone } from "../../../state/hooks";
import { currentRun } from "../../../state/slices/runs";
import { useAppStore } from "../../../state/store";
import { isEvidenceNumber } from "../../../utils/exactNumber";
import {
  assumedUtcCandidates,
  compareEvidenceSortKeys,
  type EvidenceSortKey,
  evidenceSortKey,
  evidenceTimeTooltip,
  exactEvidenceTime,
  formatGridTime,
  WALL_CLOCK_ZONES,
  zoneShort,
  zoneStatusLabel,
} from "../../../utils/time";
import type { CellValue, ColumnSpec } from "../types";
import { pathCell } from "./PathCell";
import { reviewStatusCell } from "./StatusCells";

/** Effective display timezone (URL tz > preference > evidence > local); useCollectionQuery re-renders the grid on change. */
export function currentTimezone(): string {
  const s = useAppStore.getState();
  return s.route.tz ?? s.timezone ?? runEvidenceTimezone(currentRun(s)) ?? "local";
}

/**
 * A `render` time cell under a `zoneInHeader` header: `text` with the header's zone name hidden
 * from the eye (kept for copy and screen readers, `ZoneTime`).
 */
export function cellTime(text: string): ReactNode {
  return createElement(ZoneTime, { text, zone: zoneShort(currentTimezone(), new Date()) });
}

/**
 * WHY: these parser fields hold a wall clock whose zone the source never records (SetupAPI log, NetworkList
 * SYSTEMTIME, task XML, installer dates, saved-picture names); core/timeline.py TIMELINE_FIELD_MAP declares
 * the same fields `local-unknown`. Offset-free text in them is not a UTC timestamp.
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

/**
 * WHY: the server gives a file's modified time the value the evidence keeps for the file and says so; without that it is the time
 * of the file the collector read, which for a file taken out of an image can be the time of the analysis.
 */
export function isCopyFileTime(details: Record<string, unknown>, key: string): boolean {
  if (key === "source_file_mtime") return details.source_file_mtime_origin !== "evidence";
  if (key !== "timestamp" && (key !== "modified_at" || details.modified_at !== details.timestamp))
    return false;
  return timestampIsOfFile(details) && details.timestamp_origin !== "evidence";
}

/** WHY: many artifact rows have no time of their own and say in `timestamp_source` that `timestamp` is their file's modified time (core/file_times.py). */
function timestampIsOfFile(details: Record<string, unknown>): boolean {
  const source = str(details.timestamp_source);
  if (source) return /^(?!target_).*_modified_at$/.test(source) && !details.archive_entry_modified_at;
  return details.timestamp_label === "modified" && details.timestamp === details.modified_at;
}

/** WHY: a wall-clock timestamp without a recorded zone has no UTC instant; the record's own label keeps it from being converted. */
export function detailTimeZone(details: Record<string, unknown>, key: string, value: unknown): string | null {
  const own = strOrNull(details[`${key}_timezone`]);
  if (own) return own;
  if (value === details.timestamp) {
    const zone = strOrNull(details.timestamp_timezone);
    if (zone) return zone;
  }
  if (WALL_CLOCK_FIELDS.has(key)) return "local-unknown";
  if ((key === "start" || key === "end") && LOCAL_CALENDAR_STATUS.has(str(details.timezone_status)))
    return "local-unknown";
  const row = strOrNull(details.timestamp_timezone);
  return row && Object.hasOwn(WALL_CLOCK_ZONES, row) ? row : null;
}

/** WHY: the timeline names its zone, other artifacts name `timestamp_timezone`, and some only show it by the wall-clock field the timestamp came from. */
export function rowTimeZone(row: GridRow): string | null {
  const zone = str(row.fields.tsZone);
  if (zone) return zone;
  const details = isRecord(row.fields.details) ? row.fields.details : {};
  const declared = strOrNull(details.timestamp_timezone);
  if (declared || !row.timestamp) return declared;
  for (const key of WALL_CLOCK_FIELDS) if (details[key] === row.timestamp) return "local-unknown";
  return null;
}

export function sourceTicksOf(value: unknown): string | number | null {
  if (typeof value === "bigint") return String(value);
  return typeof value === "string" || typeof value === "number" ? value : null;
}

/** Source FILETIME ticks of a row's time: decimal text when the source kept it, else the raw value. */
export function rowSourceTicks(row: GridRow): string | number | null {
  const details = isRecord(row.fields.details) ? row.fields.details : {};
  return (
    sourceTicksOf(row.fields.tsTicks) ??
    sourceTicksOf(details.timestamp_utc_ticks) ??
    sourceTicksOf(details.timestamp_filetime)
  );
}

function pick(record: Record<string, unknown>, keys: string[]): unknown {
  for (const key of keys)
    if (record[key] !== undefined && record[key] !== null && record[key] !== "") return record[key];
  return undefined;
}

/**
 * Evidence-info fields for MetaView (복구 방법/삭제 여부/위치): flat keys plus the raw record
 * under `recoveryInfo`. (`fields.recovery` stays the short kind string used by the column.)
 */
export function recoveryFields(record: unknown): Record<string, unknown> {
  if (!isRecord(record) || Object.keys(record).length === 0) return {};
  return {
    recoverySourceId: pick(record, [
      "source_id",
      "recovery_source_id",
      "candidate_kind",
      "method",
      "recovery_method",
    ]),
    deletionState: pick(record, [
      "deletion_state",
      "deleted",
      "is_deleted",
      "allocation_state",
      "deleted_state",
    ]),
    sourceOffset: pick(record, ["source_offset", "offset", "page_offset", "start_offset"]),
    recoveryInfo: record,
  };
}

export function str(value: unknown): string {
  if (value == null) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "bigint" || typeof value === "boolean")
    return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return "";
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function strOrNull(value: unknown): string | null {
  const text = str(value).trim();
  return text ? text : null;
}

export function baseName(path: string | null | undefined): string {
  if (!path) return "";
  const trimmed = path.replace(/[\\/]+$/, "");
  return shownName(trimmed.split(/[\\/]/).pop() || trimmed, path);
}

export function formatBytes(value: unknown): string {
  if (!isEvidenceNumber(value)) return "";
  if (value < 1024) return `${value} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let size = Number(value) / 1024;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[unit]}`;
}

/** WHY: "1.2 MB" cannot be matched against another tool's record; the selection CSV adds the exact byte count of the evidence. */
export function exactBytes(value: unknown): string {
  const text = formatBytes(value);
  return isEvidenceNumber(value) && value >= 1024 ? `${text} (${value} B)` : text;
}

export function hexOffset(value: unknown): string {
  if (!isEvidenceNumber(value) || value < 0) return str(value);
  const whole = typeof value === "bigint" ? value : Math.floor(value);
  return `0x${whole.toString(16).toUpperCase()}`;
}

export function joinList(value: unknown): string {
  return Array.isArray(value) ? value.map(str).filter(Boolean).join(", ") : str(value);
}

export function sha256Of(...candidates: unknown[]): string | null {
  for (const candidate of candidates) {
    const text = strOrNull(candidate);
    if (text && /^[0-9a-f]{64}$/i.test(text)) return text.toLowerCase();
  }
  return null;
}

export function toReviewStatus(status: unknown, includeInReport?: unknown): ReviewStatus | null {
  const value = str(status);
  if (value === "relevant") return "relevant";
  if (value === "needs-review") return "needs-review";
  if (value === "excluded" || value === "not-relevant") return "excluded";
  if (includeInReport === true) return "include-in-report";
  return null;
}

export const REVIEW_LABELS: Record<ReviewStatus, string> = {
  relevant: "관련 있음",
  "needs-review": "재검토",
  excluded: "제외",
  "include-in-report": "보고서 포함",
};

/** The row's verdict (F2): the review status, else a 북마크/bookmark tag. Shown as the verdict glyph
 *  wherever a row appears (grid select column, cards, thumbnails, chat), never as a tint. */
export function rowMark(row: GridRow): { id: ChipStatus; label: string } | null {
  if (row.reviewStatus) return { id: row.reviewStatus, label: REVIEW_LABELS[row.reviewStatus] };
  if (row.tags.some((tag) => tag === "북마크" || tag === "bookmark"))
    return { id: "bookmark", label: "북마크" };
  return null;
}

export function makeRef(collection: CollectionId, locator: string, kind?: string): RowRef {
  return kind ? { collection, kind, locator } : { collection, locator };
}

export function makeRow(
  ref: RowRef,
  base: Partial<Omit<GridRow, "rowKey" | "ref" | "fields">> & { title: string },
  fields: Record<string, unknown> = {},
): GridRow {
  return {
    // Artifact locators are kind-local ("/artifacts/0" exists in every kind): the kind is part of
    // the key, or rows of different kinds collide as React keys and leave stale overlapping rows.
    rowKey: ref.kind ? `${ref.collection}:${ref.kind}:${ref.locator}` : `${ref.collection}:${ref.locator}`,
    ref,
    sourcePath: null,
    timestamp: null,
    artifactType: null,
    provider: null,
    sha256: null,
    reviewStatus: null,
    tags: [],
    ...base,
    fields,
  };
}

/** WHY: a time cut before its seconds ("2024-04-01 10:…") is not the evidence's time. */
export const TIME_MIN_WIDTH = 142;

/** Shared columns so widths and labels stay uniform across collections. */
export const col = {
  title(header = "항목", width = 280): ColumnSpec {
    return {
      id: "title",
      header,
      width,
      minWidth: 120,
      presets: ["analysis", "compact", "source"],
      value: (r) => r.title,
    };
  },
  /** 경로: the whole path, its end (two folders + file name) kept and the middle elided (F28). */
  path(width = 360, presets: ColumnSpec["presets"] = ["analysis", "source"]): ColumnSpec {
    return {
      id: "path",
      header: "경로",
      width,
      // The middle truncation (folder … file name) needs room: never narrower than 200px.
      minWidth: 200,
      presets,
      value: (r) => (r.sourcePath ? shownPath(r.sourcePath) : null),
      render: (r) => pathCell(r.sourcePath, r.fields.deletion === "deleted"),
    };
  },
  timestamp(width = 170, presets: ColumnSpec["presets"] = ["analysis", "compact"]): ColumnSpec {
    return {
      id: "timestamp",
      header: "시각",
      width,
      presets,
      value: (r) => r.timestamp,
      format: (r) => (r.timestamp ? formatGridTime(r.timestamp, currentTimezone(), rowTimeZone(r)) : ""),
      zoneInHeader: true,
      // Integer 100 ns ticks, never the text (".000001" would sort before ".0000007").
      ...evidenceTimeColumnParts(
        (r) =>
          r.timestamp
            ? { value: r.timestamp, sourceZone: rowTimeZone(r), sourceTicks: rowSourceTicks(r) }
            : null,
        { utc: "시각 UTC 원문", filetime: "FILETIME", zone: "시간대 상태", assumed: "가정 환산 UTC (근거)" },
      ),
    };
  },
  review(): ColumnSpec {
    return {
      id: "review",
      header: "판정",
      width: 96,
      presets: ["analysis", "source"],
      value: (r) => r.reviewStatus,
      format: (r) => (r.reviewStatus ? REVIEW_LABELS[r.reviewStatus] : ""),
      render: reviewStatusCell,
    };
  },
  sha256(): ColumnSpec {
    return {
      id: "sha256",
      header: "SHA-256",
      width: 200,
      mono: true,
      presets: ["source"],
      value: (r) => r.sha256,
    };
  },
  field(
    id: string,
    header: string,
    width: number,
    presets: ColumnSpec["presets"],
    pick: (r: GridRow) => CellValue,
    extra: Partial<ColumnSpec> = {},
  ): ColumnSpec {
    return { id, header, width, presets, value: pick, ...extra };
  },
};

/** One cell's evidence time: the value as read, its source zone label and its source FILETIME. */
export interface EvidenceTimeCell {
  value: string;
  sourceZone: string | null;
  sourceTicks: string | number | null;
}

/**
 * Order, tooltip and selection CSV of an evidence-time column (the generic 시각 column and every
 * catalogue time column such as the analysis preset's 시각(기록)): integer 100 ns order with
 * undetermined-zone wall clocks apart, every source fraction digit, the exact UTC text, the
 * FILETIME with its basis, the zone status and the assumed-zone conversion of a wall clock.
 */
export function evidenceTimeColumnParts(
  read: (row: GridRow) => EvidenceTimeCell | null,
  headers: { utc: string; filetime: string; zone: string; assumed: string },
): Required<Pick<ColumnSpec, "compare" | "tooltip" | "exportFormat" | "exportExtras" | "sourceZone">> {
  const exact = (row: GridRow) => {
    const cell = read(row);
    return cell
      ? exactEvidenceTime(cell.value, currentTimezone(), {
          sourceZone: cell.sourceZone,
          rawFiletime: cell.sourceTicks,
        })
      : null;
  };
  const keys = new WeakMap<GridRow, EvidenceSortKey | null>();
  const keyOf = (row: GridRow) => {
    if (!keys.has(row)) {
      const cell = read(row);
      keys.set(row, cell ? evidenceSortKey(cell.value, cell.sourceZone, cell.sourceTicks) : null);
    }
    return keys.get(row) ?? null;
  };
  return {
    sourceZone: (row) => read(row)?.sourceZone ?? null,
    compare: (a, b) => {
      const ka = keyOf(a);
      const kb = keyOf(b);
      if (!ka || !kb) return ka === kb ? 0 : ka ? -1 : 1;
      return compareEvidenceSortKeys(ka, kb);
    },
    // Full evidence reading (local · zone · exact UTC · FILETIME) on hover.
    tooltip: (row) => {
      const cell = read(row);
      return cell
        ? evidenceTimeTooltip(cell.value, currentTimezone(), cell.sourceTicks, cell.sourceZone)
        : "";
    },
    // The CSV keeps every fraction digit and never gives an undetermined wall clock a zone.
    exportFormat: (row) => exact(row)?.display ?? read(row)?.value ?? "",
    exportExtras: [
      { header: headers.utc, value: (row) => exact(row)?.exactUtc ?? "" },
      { header: headers.filetime, value: (row) => exact(row)?.filetime ?? "" },
      {
        header: headers.zone,
        value: (row) => {
          const reading = exact(row);
          return reading ? zoneStatusLabel(reading.zoneStatus) : "";
        },
      },
      {
        header: headers.assumed,
        value: (row) => {
          const reading = exact(row);
          const zone = runEvidenceTimezone(currentRun(useAppStore.getState()));
          return reading?.wallClock ? assumedUtcText(reading.wallClock, zone) : "";
        },
      },
    ],
  };
}

/**
 * CSV text of a wall clock converted under the evidence zone: the one UTC instant, both instants
 * of a repeated hour, or why a wall clock inside a daylight-saving gap has none.
 */
export function assumedUtcText(wallClock: string, zone: string | null | undefined): string {
  const candidates = assumedUtcCandidates(wallClock, zone);
  if (!candidates) return "";
  const basis = `가정: 증거 시간대 ${zone}`;
  if (candidates.length === 1) return `${candidates[0]} (${basis})`;
  if (candidates.length === 0) return `환산 불가: 일광절약시간 전환으로 없는 현지 시각 (${basis})`;
  return `${candidates.join(" 또는 ")}: 일광절약시간 해제로 두 번 있는 현지 시각, 후보 ${candidates.length}개 (${basis})`;
}

export function fieldStr(row: GridRow, key: string): string {
  return str(row.fields[key]);
}
