import {
  type ColumnFilter,
  hasRecordFields,
  RECORD_FIELD_KEYS,
  RECORD_FIELD_LABELS,
  type RecordFieldFilters,
  type RecordFieldKey,
  type ReviewStatus,
} from "../../../contracts/collection";
import { shownPath } from "../../../state/evidenceView";
import { formatTimeRange, type TimezoneChoice } from "../../../utils/time";
import { CARVE_KINDS } from "../../analysis/analysisForm";
import { kindLabel } from "../../derived/tables";
import { familyById } from "../../flags/catalog";
import { ruleLabel } from "../../flags/flags";
import { FAMILY_FILTER_COLUMN, UNCLASSIFIED_FAMILY } from "../../views/artifactFamilyRows";
import { contentTypeLabel } from "../contentTypes";
import { clockLabel, hasClock, orderedRange, parseGeo, timeWindow } from "../rowConditions";
import { CHANNEL_FILTER_COLUMN, CHANNEL_GROUP_FILTER_COLUMN, parseChannelFilterValue } from "./partition";
import type { FilterState } from "./state";

// --- chips -------------------------------------------------------------------

export type FilterKey =
  | "range"
  | "status"
  | "type"
  | "tag"
  | "ext"
  | "path"
  | "note"
  | "flag"
  | "flagGrade"
  | "field"
  | "column"
  | "clock"
  | "partial"
  | "content"
  | "geo"
  | "family";

export interface FilterChip {
  key: FilterKey;
  /** Item inside a multi-value filter (undefined for range/path). */
  value?: string;
  label: string;
}

/** Korean names of the event-log channel groups (core/eventlog_channels.py GROUP_LABELS). */
export const CHANNEL_GROUP_LABELS: Readonly<Record<string, string>> = {
  security: "보안",
  system: "시스템",
  application: "응용 프로그램",
  powershell: "PowerShell",
  defender: "Windows Defender",
  firewall: "방화벽(이벤트 채널)",
  "task-scheduler": "작업 스케줄러",
  storage: "스토리지",
  "user-pnp": "사용자 PNP",
  "office-alerts": "Office Alerts",
  rdp: "원격 데스크톱",
  services: "서비스(SCM)",
  other: "기타 채널",
  none: "채널 없음",
};

/** Korean names of the ntfs-meta row sources (`details.source`, R3 §3.3). */
export const ANALYSIS_SOURCE_LABELS: Readonly<Record<string, string>> = {
  mft: "MFT",
  usn: "USN 저널",
  "timestamp-mismatch": "타임스탬프 불일치",
  "timestamp-mismatch-system": "타임스탬프 불일치(운영체제·프로그램 폴더)",
  "logfile-transaction": "$LogFile 트랜잭션",
  "volume-information": "NTFS 볼륨 정보",
};

/** Korean readings of the carve rows' `details.recovery_method`. */
export const RECOVERY_METHOD_LABELS: Readonly<Record<string, string>> = {
  carved: "카빙",
  parsed: "파싱됨",
  rejected: "거부됨(오탐)",
};

/** WHY: the carve rows' `details.deletion_state` says where the bytes of the match lie; these are its Korean readings. */
export const CARVED_FROM_LABELS: Readonly<Record<string, string>> = {
  allocated: "삭제되지 않은 파일 안",
  deleted: "삭제된 파일 안",
  "unallocated-candidate": "미할당 영역",
  unknown: "확인 안 됨",
};

export const INDICATOR_KIND_LABELS: Readonly<Record<string, string>> = {
  phone: "전화번호",
  mail: "메일 주소",
  address: "우편 주소",
  md5: "MD5",
  sha1: "SHA-1",
  sha256: "SHA-256",
  path: "파일 경로",
  artifact: "아티팩트 이름",
};

/**
 * Server filters that have no grid column (tree-node views: 이벤트 로그 채널, 타임스탬프 불일치,
 * 복구됨(카빙)): shown as removable chips, else they would narrow the rows invisibly.
 */
export const HIDDEN_FILTER_COLUMNS: readonly string[] = [
  FAMILY_FILTER_COLUMN,
  CHANNEL_GROUP_FILTER_COLUMN,
  CHANNEL_FILTER_COLUMN,
  "f:source",
  "f:in_use",
  "f:signature_kind",
  "f:recovery_method",
  "f:deletion_state",
  "f:indicator_kind",
];

export interface ChipLabelOptions {
  columnLabel?: (id: string) => string;
  /** Channel group id → Korean label (`/tree` `channel_groups[].label`); CHANNEL_GROUP_LABELS otherwise. */
  channelGroupLabels?: Readonly<Record<string, string>>;
  /** Display zone of the 시간 chip (the grid's zone); browser local when unset. */
  timezone?: TimezoneChoice;
  typeLabel?: (type: string) => string | null;
}

/**
 * WHY: A minute caption can imply timestamps the range omitted, e.g. a cursor span at 14:10:27.
 * Show seconds for sub-minute boundaries in the display zone; keep unreadable bounds as written.
 */
export function timeRangeText(
  from: string | undefined,
  to: string | undefined,
  tz: TimezoneChoice = "local",
): string {
  const range = orderedRange(from, to);
  const fromMs = range.from ? Date.parse(range.from) : null;
  const toMs = range.to ? Date.parse(range.to) : null;
  if (Number.isNaN(fromMs) || Number.isNaN(toMs))
    return `${range.from?.replace("T", " ") ?? "…"} ~ ${range.to?.replace("T", " ") ?? "…"}`;
  const { until } = timeWindow(range.from, range.to);
  const seconds = (fromMs !== null && fromMs % 60_000 !== 0) || (until !== null && until % 60_000 !== 0);
  // WHY: The inclusive minute timestamp "14:16" includes seconds through 14:16:59.
  return formatTimeRange(fromMs, seconds && until !== null ? until - 1 : toMs, tz, { seconds });
}

function listText(names: string[], unit: string): string {
  return names.length > 3
    ? `${names.slice(0, 2).join(", ")} 외 ${names.length - 2}개 ${unit}`.trim()
    : names.join(", ");
}

/** Chip label of a hidden server filter (HIDDEN_FILTER_COLUMNS); null for any other column. */
export function hiddenFilterLabel(filter: ColumnFilter, options: ChipLabelOptions = {}): string | null {
  const commaValues = filter.value
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  switch (filter.col) {
    case FAMILY_FILTER_COLUMN: {
      const names = parseChannelFilterValue(filter.value).map((id) =>
        id === UNCLASSIFIED_FAMILY ? "미분류" : (familyById(id)?.label ?? id),
      );
      return `계열 ${listText(names, "계열")}`;
    }
    case CHANNEL_GROUP_FILTER_COLUMN: {
      const names = parseChannelFilterValue(filter.value).map(
        (id) => options.channelGroupLabels?.[id] ?? CHANNEL_GROUP_LABELS[id] ?? id,
      );
      return `채널 ${listText(names, "그룹")}`;
    }
    case CHANNEL_FILTER_COLUMN:
      return `채널 ${listText(parseChannelFilterValue(filter.value), "채널")}`;
    case "f:source":
      return `출처 ${commaValues.map((value) => ANALYSIS_SOURCE_LABELS[value] ?? value).join("·")}`;
    case "f:in_use":
      return filter.value.trim() === "true"
        ? "사용 중인 레코드"
        : filter.value.trim() === "false"
          ? "삭제된 레코드"
          : `사용 중 ${filter.value}`;
    case "f:signature_kind":
      return `서명 종류 ${listText(
        commaValues.map((value) => CARVE_KINDS.find((choice) => choice.id === value)?.label ?? value),
        "종류",
      )}`;
    case "f:recovery_method":
      return `복구 방법 ${commaValues.map((value) => RECOVERY_METHOD_LABELS[value] ?? value).join("·")}`;
    case "f:deletion_state":
      return `찾은 곳 ${commaValues.map((value) => CARVED_FROM_LABELS[value] ?? value).join("·")}`;
    case "f:indicator_kind":
      return `지표 종류 ${commaValues.map((value) => INDICATOR_KIND_LABELS[value] ?? value).join("·")}`;
    default:
      return null;
  }
}

function columnFilterId(filter: ColumnFilter): string {
  return `${filter.col}${filter.op}${filter.value}`;
}

export function activeChips(
  filters: FilterState,
  statusLabel: (s: ReviewStatus) => string,
  options: ChipLabelOptions = {},
): FilterChip[] {
  const chips: FilterChip[] = [];
  if (filters.from || filters.to)
    chips.push({ key: "range", label: `시간 ${timeRangeText(filters.from, filters.to, options.timezone)}` });
  for (const s of filters.statuses) chips.push({ key: "status", value: s, label: `상태 ${statusLabel(s)}` });
  for (const t of filters.types)
    chips.push({ key: "type", value: t, label: `유형 ${options.typeLabel?.(t) ?? t}` });
  for (const t of filters.tags) chips.push({ key: "tag", value: t, label: `태그 ${t}` });
  for (const e of filters.ext) chips.push({ key: "ext", value: e, label: `확장자 .${e}` });
  if (filters.path) chips.push({ key: "path", label: `경로 ${shownPath(filters.path)}` });
  if (filters.notes) chips.push({ key: "note", label: "메모 있음" });
  if (filters.flagGrade) chips.push({ key: "flagGrade", label: `특이사항 ${filters.flagGrade} 이상` });
  for (const id of filters.flags ?? [])
    chips.push({ key: "flag", value: id, label: `특이사항 ${ruleLabel(id)}` });
  for (const field of RECORD_FIELD_KEYS) {
    for (const value of filters.fields?.[field] ?? []) {
      chips.push({
        key: "field",
        value: `${field}:${value}`,
        label: `${RECORD_FIELD_LABELS[field]} ${value}`,
      });
    }
  }
  for (const filter of filters.columns ?? []) {
    let label = HIDDEN_FILTER_COLUMNS.includes(filter.col) ? hiddenFilterLabel(filter, options) : null;
    if (!label && options.columnLabel) {
      const op = filter.op === ">" ? " ≥ " : filter.op === "<" ? " ≤ " : " ";
      label = `${options.columnLabel(filter.col)}${op}${filter.value}`;
    }
    if (label) chips.push({ key: "column", value: columnFilterId(filter), label });
  }
  if (hasClock(filters)) chips.push({ key: "clock", label: clockLabel(filters) });
  if (filters.partial) chips.push({ key: "partial", label: "부분 결과만" });
  for (const id of filters.content ?? [])
    chips.push({ key: "content", value: id, label: `콘텐츠 ${contentTypeLabel(id)}` });
  const box = parseGeo(filters.geo);
  if (box) {
    const lat = ((box[0] + box[2]) / 2).toFixed(3);
    const lon = ((box[1] + box[3]) / 2).toFixed(3);
    chips.push({ key: "geo", label: `위치 ${lat}, ${lon} 부근` });
  }
  if (filters.family?.length) chips.push({ key: "family", label: familyChipLabel(filters.family) });
  return chips;
}

export function removeChip(filters: FilterState, chip: FilterChip): FilterState {
  switch (chip.key) {
    case "range":
      return { ...filters, from: undefined, to: undefined };
    case "status":
      return { ...filters, statuses: filters.statuses.filter((s) => s !== chip.value) };
    case "type":
      return { ...filters, types: filters.types.filter((t) => t !== chip.value) };
    case "tag":
      return { ...filters, tags: filters.tags.filter((t) => t !== chip.value) };
    case "ext":
      return { ...filters, ext: filters.ext.filter((e) => e !== chip.value) };
    case "path":
      return { ...filters, path: "" };
    case "note":
      return { ...filters, notes: false };
    case "flag":
      return { ...filters, flags: (filters.flags ?? []).filter((id) => id !== chip.value) };
    case "flagGrade":
      return { ...filters, flagGrade: undefined };
    case "field": {
      const at = (chip.value ?? "").indexOf(":");
      const field = (chip.value ?? "").slice(0, at) as RecordFieldKey;
      const value = (chip.value ?? "").slice(at + 1);
      const rest = (filters.fields?.[field] ?? []).filter((item) => item !== value);
      const fields: RecordFieldFilters = { ...filters.fields, [field]: rest.length ? rest : undefined };
      if (!rest.length) delete fields[field];
      return { ...filters, fields: hasRecordFields(fields) ? fields : undefined };
    }
    case "column":
      return {
        ...filters,
        columns: (filters.columns ?? []).filter((filter) => columnFilterId(filter) !== chip.value),
      };
    case "clock":
      return { ...filters, weekdays: undefined, hours: undefined, offhours: undefined };
    case "partial":
      return { ...filters, partial: undefined };
    case "content": {
      const rest = (filters.content ?? []).filter((id) => id !== chip.value);
      return { ...filters, content: rest.length ? rest : undefined };
    }
    case "geo":
      return { ...filters, geo: undefined };
    case "family":
      return { ...filters, family: undefined };
  }
}

export function familyChipLabel(family: readonly string[]): string {
  const name = (key: string) => (key === "files" ? "파일" : key === "docs" ? "문서" : kindLabel(key));
  return family.length <= 3 ? `계열 ${family.map(name).join(", ")}` : `계열 ${family.length}개`;
}
