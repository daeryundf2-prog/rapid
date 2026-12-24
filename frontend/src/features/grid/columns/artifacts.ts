import { fetchArtifactsPage, locateArtifactRow } from "../../../api/collections";
import { clipValue, flatValue } from "../../../utils/flatValue";
import { exactEvidenceTime, formatGridTime, preciseTimeOf } from "../../../utils/time";
import { riskFlagsText } from "../../filters/riskFlagLabels";
import { artifactTypeLabel } from "../../filters/typeLabels";
import { type CatalogFamily, familyById, familyForKind, familyForTypes, ruleById } from "../../flags/catalog";
import { parseFlags } from "../../flags/flags";
import { kindsForCategory } from "../../tree/categories";
import type { CollectionDef, ColumnSpec } from "../types";
import {
  AGENT_ROLE_KO,
  eventMessage,
  recordHighlight,
  registryCellKindLabel,
  summarizeArtifact,
} from "./artifactSummary";
import {
  col,
  currentTimezone,
  detailTimeZone,
  exactBytes,
  fieldStr,
  formatBytes,
  isRecord,
  makeRef,
  makeRow,
  recoveryFields,
  sha256Of,
  str,
  strOrNull,
} from "./common";
import { familyLayout, familyWidthPriority, flagsColumn, mixedSummaryColumns } from "./families";
import { mismatchDirectionLabel } from "./files";
import { typeChipCell } from "./StatusCells";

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

/** An ISO 8601 date-time as the parsers write it ("2026-10-13T01:51:39.506937+00:00"). */
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/;

/** Reason on headers of list-valued columns (the server sorts scalars only). */
export const SORT_LIST_REASON = "목록 값은 전체 정렬을 지원하지 않습니다";

/** eventlog message keys in display order (the summary shows the first present one). */
export const EVENT_MESSAGE_KEYS = ["message", "rendered_message", "event_message"];

/** 유형: a chip (the web-log node filters on it server-side, `artifact_type=`). */
const typeColumn = col.field("type", "유형", 160, ["analysis", "compact"], (r) => r.artifactType, {
  render: typeChipCell,
  // The chip reads the Korean type name; the hover keeps the exact artifact_type id.
  tooltip: (r) => {
    const id = r.artifactType ?? "";
    const label = id ? artifactTypeLabel(id) : null;
    return label ? `${label} (${id})` : id;
  },
});
const eventColumns = [
  col.field("eventId", "이벤트ID", 90, ["analysis", "compact"], (r) => fieldStr(r, "eventId"), {
    sortKey: "details.event_id",
    fieldKeys: ["event_id"],
  }),
  col.field("channel", "채널", 120, ["analysis", "compact"], (r) => fieldStr(r, "channel")),
];
const messageColumn = col.field(
  "detail",
  "메시지",
  420,
  ["analysis"],
  (r) =>
    r.artifactType === "eventlog-event" ? eventMessage(detailsOf(r), "message") : fieldStr(r, "detail"),
  {
    fieldKeys: EVENT_MESSAGE_KEYS,
    // The grid picks the first of these present in the loaded rows (the key the cells show first).
    sortCandidates: EVENT_MESSAGE_KEYS,
    sortHintFor: messageSortHint,
    sortKey: "details.event_message",
    sortHint: messageSortHint("event_message"),
  },
);

/** WHY: a verified native preview may omit its generated header in the cell; sorting uses the source evidence field. */
export function messageSortHint(key: string): string {
  return key === "event_message" ? "메시지 정렬 (원문 event_message 기준)" : `메시지 정렬 (${key} 기준)`;
}
const detailColumn = col.field("detail", "내용", 320, ["analysis"], (r) => fieldStr(r, "detail"));
/** Kind layouts keep the summary column, off by default (the kind columns carry the detail). */
const quietDetailColumn: ColumnSpec = { ...detailColumn, presets: [] };
/** Server-sorted on `timestamp` (first TIME_KEYS value, the same rule as the server). */
const timeColumn: ColumnSpec = { ...col.timestamp(170), sortKey: "timestamp" };
const tail = [
  // WHY: the parser id ("windows-registry") names the collector, not evidence; it stays in the 원본 preset and the column menu.
  col.field("provider", "파서", 130, ["source"], (r) => r.provider),
  col.field("rules", "탐지 규칙", 160, ["source"], (r) => fieldStr(r, "matchedRules")),
  col.field("supported", "지원", 70, ["source"], (r) => (r.fields.supported === false ? "미지원" : "")),
  col.path(420, ["source"]),
  col.sha256(),
];

// ---- kind columns (plan artifact-columns §4.3) ---------------------------------

export interface KindColumnDef {
  header: string;
  /**
   * details keys; the first non-empty one is shown. The server sorts on the first key (several keys:
   * the sort button names it, "실행 파일 정렬 (executable_hint 기준)").
   */
  keys: string[];
  width?: number;
  /** Custom value (e.g. width×height); still sorted on the first key unless `unsortable`. */
  get?: (details: Record<string, unknown>) => unknown;
  /** Truly computed (a list element, several keys combined): no server sort. */
  unsortable?: boolean;
  /** The value is a list in live data: no server sort (reason SORT_LIST_REASON). */
  list?: boolean;
  /** Display text from the read value (default: flat text / bytes). */
  display?: (value: unknown, details: Record<string, unknown>) => string;
  /** Cell tooltip (default: the display text). */
  tooltip?: (details: Record<string, unknown>) => string;
  bytes?: boolean;
  mono?: boolean;
  number?: boolean;
  /** ISO timestamp: shown in the display timezone, filtered from/to. */
  time?: boolean;
  /** Presets the column is visible in (default analysis + axiom). */
  presets?: ColumnSpec["presets"];
}

function detailsOf(row: { fields: Record<string, unknown> }): Record<string, unknown> {
  return isRecord(row.fields.details) ? row.fields.details : {};
}

function firstValue(details: Record<string, unknown>, keys: string[]): unknown {
  for (const key of keys) {
    const v = details[key];
    if (v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && v.length === 0)) return v;
  }
  return undefined;
}

/** Column over one (or the first present of several) `details` keys; server-sorted on the first key. */
export function kindColumn(def: KindColumnDef): ColumnSpec {
  const read = (row: { fields: Record<string, unknown> }) =>
    def.get ? def.get(detailsOf(row)) : firstValue(detailsOf(row), def.keys);
  const sortable = !def.unsortable && !def.list;
  const first = def.keys[0] as string;
  const named = sortable && (def.keys.length > 1 || def.get !== undefined);
  const zoneOf = (row: { fields: Record<string, unknown> }, value: unknown) => {
    const details = detailsOf(row);
    return detailTimeZone(details, def.keys.find((key) => details[key] === value) ?? first, value);
  };
  return {
    id: `d:${def.keys[0]}`,
    header: def.header,
    width: def.width ?? 150,
    minWidth: 60,
    presets: def.presets ?? ["analysis", "axiom"],
    ...(def.mono ? { mono: true } : {}),
    ...(def.time
      ? {
          filterKind: "time" as const,
          ...(def.display ? {} : { zoneInHeader: true }),
          sourceZone: (row) => zoneOf(row, read(row)),
        }
      : def.number || def.bytes
        ? { filterKind: "number" as const }
        : {}),
    ...(def.number || def.bytes ? { align: "right" as const } : {}),
    ...(sortable ? { sortKey: `details.${first}` } : {}),
    ...(named ? { sortHint: `${def.header} 정렬 (${first} 기준)` } : {}),
    ...(def.list ? { unsortableReason: SORT_LIST_REASON } : {}),
    fieldKeys: def.keys,
    value: (row) => {
      const v = read(row);
      // 계열 열과 같은 처리: 위험 표시는 읽을 수 있는 이름으로.
      if (first === "risk_flags" && Array.isArray(v)) {
        return riskFlagsText(v.map((item) => String(item)));
      }
      return typeof v === "number" ? v : flatValue(v);
    },
    format: (row) => {
      const v = read(row);
      if (def.display) return def.display(v, detailsOf(row));
      if (def.bytes && typeof v === "number") return formatBytes(v);
      // Time columns — and any ISO date-time value — read in the display zone (viewer redesign §2).
      if (
        (def.time && (typeof v === "string" || typeof v === "number")) ||
        (typeof v === "string" && ISO_DATETIME.test(v))
      ) {
        return formatGridTime(v, currentTimezone(), zoneOf(row, v));
      }
      return clipValue(flatValue(v), 300);
    },
    // WHY: a cell rounds sizes, drops fraction digits and cuts text at 300 characters; the selection CSV is an evidence record and writes the whole value.
    ...(def.display
      ? {}
      : {
          exportFormat: (row) => {
            const v = read(row);
            if (def.bytes && typeof v === "number") return exactBytes(v);
            if (
              (def.time && (typeof v === "string" || typeof v === "number")) ||
              (typeof v === "string" && ISO_DATETIME.test(v))
            )
              return (
                exactEvidenceTime(v, currentTimezone(), { sourceZone: zoneOf(row, v) })?.display ??
                flatValue(v)
              );
            return flatValue(v);
          },
        }),
    ...(def.tooltip
      ? { tooltip: (row) => (def.tooltip as (d: Record<string, unknown>) => string)(detailsOf(row)) }
      : {}),
  };
}

const firstOfList = (key: string) => (details: Record<string, unknown>) => {
  const list = details[key];
  return Array.isArray(list) ? list[0] : list;
};

export { registryCellKindLabel };

const REG_VALUE_TYPES: Record<number, string> = {
  0: "REG_NONE",
  1: "REG_SZ",
  2: "REG_EXPAND_SZ",
  3: "REG_BINARY",
  4: "REG_DWORD",
  5: "REG_DWORD_BIG_ENDIAN",
  6: "REG_LINK",
  7: "REG_MULTI_SZ",
  8: "REG_RESOURCE_LIST",
  11: "REG_QWORD",
};

/** 세부: value cells "REG_SZ · 24 B", key cells "하위키 2 · 값 5". */
export function registryCellDetail(details: Record<string, unknown>): string {
  const kind = registryCellKindLabel(details.cell_kind);
  if (kind === "값") {
    const t = details.value_type;
    const type = typeof t === "number" ? (REG_VALUE_TYPES[t] ?? `유형 ${t}`) : str(t);
    const size = details.value_data_size;
    return [type, typeof size === "number" ? `${size.toLocaleString("ko-KR")} B` : ""]
      .filter(Boolean)
      .join(" · ");
  }
  if (kind === "키") {
    const sub = details.subkey_count;
    const values = details.value_count;
    return [typeof sub === "number" ? `하위키 ${sub}` : "", typeof values === "number" ? `값 ${values}` : ""]
      .filter(Boolean)
      .join(" · ");
  }
  return str(details.value_type);
}

/** "REG_SZ · 24 B" for value cells, else the value type / cell kind as written. */
function registryValueKind(details: Record<string, unknown>): string {
  const detail = registryCellDetail(details);
  if (detail) return detail;
  const t = details.value_type;
  return typeof t === "number" ? (REG_VALUE_TYPES[t] ?? `유형 ${t}`) : flatValue(t);
}

/** First volume of a prefetch row: the reference's device path, else volumes[0] (device · serial). */
function prefetchVolume(details: Record<string, unknown>): string {
  if (typeof details.volume_device_path === "string" && details.volume_device_path) {
    return details.volume_device_path;
  }
  const first = Array.isArray(details.volumes) ? details.volumes[0] : undefined;
  if (!isRecord(first)) return "";
  return [flatValue(first.volume_device_path), flatValue(first.volume_serial_number)]
    .filter(Boolean)
    .join(" · ");
}

const SAM_COLUMNS: KindColumnDef[] = [
  {
    header: "계정",
    keys: ["user_name", "user_name_candidate", "group_name", "group_name_candidate"],
    width: 180,
  },
  {
    header: "RID",
    keys: ["rid", "rid_decimal", "alias_rid_decimal"],
    width: 80,
    number: true,
    tooltip: (d) => {
      const dec = flatValue(d.rid ?? d.rid_decimal ?? d.alias_rid_decimal);
      const hex = flatValue(d.rid_hex || d.alias_rid_hex);
      return [dec, hex ? `(${hex})` : "", flatValue(d.sid)].filter(Boolean).join(" ");
    },
  },
  { header: "마지막 로그온", keys: ["last_logon_at"], width: 190, time: true },
  { header: "로그온 수", keys: ["logon_count"], width: 90, number: true },
  {
    header: "역할",
    keys: ["candidate_role", "account_type_hint", "well_known_account_ko"],
    width: 140,
    presets: [],
  },
  {
    header: "마지막 기록",
    keys: ["key_last_written_at", "last_written_at"],
    width: 190,
    time: true,
    presets: [],
  },
];

/** The same columns in the mixed kind grid: in the column menu, never a blank default column. */
const onDemand = (columns: KindColumnDef[]): KindColumnDef[] =>
  columns.map((column) => ({ ...column, presets: [] }));

/**
 * 파일 시그니처 불일치 전용 열 (rapidtriage/artifacts/windows/filesystem.py:996 의 레코드가 쓰는
 * 키: detected_signature_kind 1010 · expected_extensions · mismatch_direction · source_size 1007 ·
 * risk_flags). `windows-filesystem` 의 한 유형만 쓰므로 kind 기본 열에서는 내리고(아래
 * KIND_COLUMNS), 유형 필터로 이 유형을 볼 때만 보여준다 — 카탈로그에 이 유형의 패밀리가 없어
 * TYPE_FAMILY_COLUMNS 가 산다. 수정(modified_at)은 이 레코드가 쓰지 않는 키라 여기 없다.
 */
const FILE_SIGNATURE_COLUMNS: KindColumnDef[] = [
  { header: "감지 서명", keys: ["detected_signature_kind"], width: 130 },
  { header: "기대 확장자", keys: ["expected_extensions"], width: 140, list: true },
  // Same `mismatch_direction` as files.json `file_signature` (files 시그니처 column).
  {
    header: "불일치 방향",
    keys: ["mismatch_direction"],
    width: 170,
    display: (value) => (typeof value === "string" ? mismatchDirectionLabel(value) : ""),
    tooltip: (d) => (typeof d.mismatch_direction === "string" ? d.mismatch_direction : ""),
  },
  { header: "크기", keys: ["source_size"], width: 100, bytes: true },
  { header: "위험", keys: ["risk_flags"], width: 220, list: true },
];

/**
 * 섞인 `windows-os-account` 격자의 기본 열: 어떤 유형이든 "무엇에 대한 행인지"(계정·서비스·권한·
 * 비밀·장치 이름)와 "어느 레지스트리 키에서 나왔는지"를 읽는다. 키 이름은 수집기에서 확인한 것이다
 * (rapidtriage/artifacts/windows/os_account.py: service_name·key 698·699, device_id·friendly_name
 * 730·733, privilege 912, secret_name 808, group_name 1012, SAM 계정은 user_name·key_path 3440-3500).
 */
const OS_ACCOUNT_COLUMNS: KindColumnDef[] = [
  {
    header: "계정·대상",
    keys: [
      "user_name",
      "user_name_candidate",
      "group_name",
      "group_name_candidate",
      "service_name",
      "display_name",
      "privilege",
      "secret_name",
      "friendly_name",
      "device_id",
    ],
    width: 220,
  },
  // 1440px 격자에 기본 열 여덟 개가 들어가는 폭 (KIND_COLUMNS 배치는 폭 우선순위 숨김을 쓰지 않는다).
  { header: "키", keys: ["key", "key_path"], width: 240, mono: true },
  { header: "위험", keys: ["risk_flags"], width: 180, list: true },
  // SAM 전용 열은 열 선택 메뉴로 (계정 열은 위 계정·대상 이 같은 user_name 을 먼저 읽으므로 뺀다:
  // 두 열이 같은 id `d:user_name` 을 쓰게 된다).
  ...onDemand(SAM_COLUMNS.filter((column) => column.header !== "계정")),
];

/**
 * Column sets of artifact-type families (viewer redesign §7): used when the grid's 유형 filter
 * selects types of one family only (tree nodes such as 다운로드 · USB · SAM 계정 · 예약 작업).
 */
export const TYPE_FAMILY_COLUMNS: Record<string, { types: readonly string[]; columns: KindColumnDef[] }> = {
  "browser-visit": {
    types: ["browser-visit", "browser-history"],
    columns: [
      { header: "URL", keys: ["url"], width: 360 },
      { header: "제목", keys: ["title"], width: 220 },
      { header: "방문 수", keys: ["visit_count"], width: 80, number: true },
      { header: "전환", keys: ["transition_core", "transition"], width: 110 },
    ],
  },
  "browser-download": {
    types: ["browser-download"],
    columns: [
      { header: "URL", keys: ["source_url", "url", "tab_url"], width: 320 },
      { header: "대상 경로", keys: ["target_path", "current_path"], width: 280 },
      { header: "크기", keys: ["total_bytes", "received_bytes"], width: 100, bytes: true },
      { header: "상태", keys: ["state_name", "state"], width: 100 },
    ],
  },
  // WHY: the USB question opens USB devices together with MountedDevices (registry evidence of the same drives); one layout for both reads 제조사·제품·시리얼·연결 시각·드라이브 (usb_vendor·usb_product·usb_serial_number on MountedDevices rows, registry.py) instead of the generic key-path columns.
  usb: {
    types: ["windows-usb-device", "registry-usb", "windows-mounted-device"],
    columns: [
      { header: "장치명", keys: ["friendly_name", "product", "usb_product"], width: 220 },
      { header: "제조사", keys: ["vendor", "usb_vendor"], width: 120 },
      { header: "제품", keys: ["product", "usb_product"], width: 160 },
      { header: "시리얼", keys: ["serial_number", "usb_serial_number"], width: 180, mono: true },
      { header: "최초 설치", keys: ["first_install_at"], width: 190, time: true },
      { header: "마지막 연결", keys: ["last_arrival_at"], width: 190, time: true },
      { header: "마지막 분리", keys: ["last_removal_at"], width: 190, time: true },
      { header: "드라이브", keys: ["drive_letters", "drive_letter"], width: 90, list: true },
      {
        header: "VID/PID",
        keys: ["vid", "pid"],
        width: 120,
        mono: true,
        get: (d) => [flatValue(d.vid), flatValue(d.pid)].filter(Boolean).join("/"),
        presets: [],
      },
      { header: "키 경로", keys: ["usb_key_path", "key_path", "key"], width: 320, mono: true, presets: [] },
    ],
  },
  sam: {
    types: [
      "windows-sam-account",
      "windows-sam-account-candidate",
      "windows-sam-group",
      "windows-sam-group-candidate",
    ],
    columns: SAM_COLUMNS,
  },
  task: {
    types: ["task-scheduler-task"],
    columns: [
      { header: "작업 경로", keys: ["task_uri"], width: 260 },
      { header: "명령", keys: ["command", "command_line"], width: 280, mono: true },
      { header: "작성자", keys: ["author"], width: 140 },
      { header: "트리거", keys: ["trigger_types"], width: 160, list: true },
    ],
  },
  "wmi-persistence": {
    types: ["wmi-persistence-candidate", "wmi-repository-file"],
    columns: [
      { header: "표식 종류", keys: ["marker_kind"], width: 190 },
      { header: "클래스 표식", keys: ["marker_class", "entry_name"], width: 220, mono: true },
      { header: "원본 오프셋", keys: ["source_offset"], width: 120, mono: true },
      { header: "WQL 질의 후보", keys: ["wql_candidates"], width: 300, mono: true, list: true },
      { header: "명령/경로 후보", keys: ["command_candidates"], width: 300, mono: true, list: true },
      { header: "신뢰도", keys: ["parser_confidence"], width: 110 },
    ],
  },
};

/**
 * The catalogue family of the grid (viewer-families U-F3): the one family of the 유형 filter's
 * types, else the one family claiming the kind. Mixed kinds have none (KIND_COLUMNS fallback).
 */
export function resolveArtifactFamily(
  kind: string | undefined,
  types?: readonly string[],
): CatalogFamily | undefined {
  return familyForTypes(types) ?? (types?.length ? undefined : familyForKind(kind));
}

// WHY: a one-rule 특이사항 list (no kind, no 유형) holds only rows of that rule's catalogue family, so the family's evidence columns (사진: GPS 위도·경도) replace the mixed summary cells; the rows, filters and counts stay exactly the server's.
export function artifactColumnTypes(
  kind: string | undefined,
  types: readonly string[] | undefined,
  flags: readonly string[] | undefined,
): readonly string[] | undefined {
  if (kind || types?.length || flags?.length !== 1) return types;
  const family = familyById(ruleById(flags[0] as string)?.family ?? "");
  return family?.types.length ? family.types : types;
}

/** The type family every selected type belongs to (one family only), else undefined. */
export function artifactTypeFamily(types: readonly string[] | undefined): string | undefined {
  if (!types?.length) return undefined;
  const catalogued = familyForTypes(types);
  if (catalogued) return `catalog:${catalogued.id}`;
  for (const [family, def] of Object.entries(TYPE_FAMILY_COLUMNS)) {
    if (types.every((type) => def.types.includes(type))) return family;
  }
  return undefined;
}

/** Korean reading of a messenger row's `direction` (every app's raw spelling). */
export const MESSENGER_DIRECTION_KO: Readonly<Record<string, string>> = {
  outgoing: "발신",
  sent: "발신",
  out: "발신",
  발신: "발신",
  incoming: "수신",
  received: "수신",
  in: "수신",
  수신: "수신",
  unknown: "불명",
  불명: "불명",
};

/**
 * 코딩 에이전트 사용 기록 (claude-code · codex-cli · gemini-cli · omp-pi · editor-chat): one row is one
 * transcript turn (ai_agent_records.Source.row). The examiner's question is "which prompt produced
 * which answer", so 본문 (the message / tool text) is a default column beside 역할 · 도구 · 모델;
 * 명령 · 세션 · 작업 폴더 stay one click away in the column menu.
 */
const AI_AGENT_COLUMNS: KindColumnDef[] = [
  {
    header: "역할",
    keys: ["role"],
    width: 90,
    display: (value) => AGENT_ROLE_KO[String(value ?? "").toLowerCase()] ?? String(value ?? ""),
    tooltip: (details) => (details.role ? `원래 값: ${String(details.role)}` : ""),
  },
  { header: "본문", keys: ["text"], width: 420 },
  { header: "도구", keys: ["tool_name"], width: 140 },
  { header: "모델", keys: ["model"], width: 150 },
  { header: "명령", keys: ["command_line"], width: 280, mono: true, presets: [] },
  { header: "세션", keys: ["session_id"], width: 200, mono: true, presets: [] },
  { header: "작업 폴더", keys: ["cwd"], width: 220, presets: [] },
];

export const KIND_COLUMNS: Record<string, KindColumnDef[]> = {
  eventlog: [
    { header: "레벨", keys: ["level"], width: 80 },
    { header: "컴퓨터", keys: ["computer"], width: 160 },
    { header: "사용자", keys: ["user_name"], width: 140 },
  ],
  // 코딩 에이전트 사용 기록: every agent kind writes the same transcript row shape.
  "claude-code": AI_AGENT_COLUMNS,
  "codex-cli": AI_AGENT_COLUMNS,
  "gemini-cli": AI_AGENT_COLUMNS,
  "omp-pi": AI_AGENT_COLUMNS,
  "editor-chat": AI_AGENT_COLUMNS,
  // The three remaining agent kinds (rapidtriage/core/ai_agent_kinds.py) write the same row shape
  // and were left out: their rows showed the JSONL file name with no 시각.
  "agent-mcp": AI_AGENT_COLUMNS,
  "cataly-hub": AI_AGENT_COLUMNS,
  "dori-state": AI_AGENT_COLUMNS,
  // Prefetch: 실행 파일 · 실행 횟수 · 최근 실행 · 볼륨.
  "windows-prefetch": [
    { header: "실행 파일", keys: ["executable_hint", "header_executable_name"], width: 200 },
    { header: "실행 횟수", keys: ["run_count"], width: 90, number: true },
    { header: "최근 실행", keys: ["last_run_at"], width: 190, time: true },
    {
      header: "볼륨",
      keys: ["volume_device_path", "volumes"],
      width: 220,
      get: prefetchVolume,
      unsortable: true,
      mono: true,
    },
    { header: "참조 경로", keys: ["referenced_path"], width: 320, presets: [] },
    // prefetch-reference rows (most of the kind) carry coverage_status, not the parse status.
    { header: "파싱 상태", keys: ["prefetch_parse_status", "coverage_status"], width: 120, presets: [] },
  ],
  // Registry: 키 경로 · 값 이름 · 값 종류 · 마지막 기록 (the hive cell details stay one click away).
  "windows-registry": [
    {
      header: "키 경로",
      keys: ["key", "key_path", "source_key_path", "usb_key_path"],
      width: 320,
      mono: true,
    },
    { header: "값 이름", keys: ["value_name", "name", "value_names"], width: 200 },
    {
      header: "값 종류",
      keys: ["value_type", "cell_kind", "value_data_size", "subkey_count", "value_count"],
      width: 150,
      get: registryValueKind,
      unsortable: true,
    },
    {
      header: "마지막 기록",
      keys: ["key_last_written_at", "last_written_at", "usb_key_last_written_at"],
      width: 190,
      time: true,
    },
    { header: "하이브", keys: ["hive_name", "hive_hint"], width: 120, presets: [] },
    { header: "셀 오프셋", keys: ["cell_offset"], width: 100, number: true, mono: true, presets: [] },
  ],
  // ShellBags: 경로 · MRU · 키 기록 시각.
  "windows-shellbags": [
    {
      header: "경로",
      keys: ["shell_path", "folder_path", "shellbag_path_candidates"],
      width: 320,
      get: (d) => firstValue(d, ["shell_path", "folder_path"]) ?? firstOfList("shellbag_path_candidates")(d),
      unsortable: true,
    },
    { header: "MRU", keys: ["mru_position"], width: 70, number: true },
    { header: "키 기록 시각", keys: ["key_last_written_at", "last_written_at"], width: 190, time: true },
    { header: "키 경로", keys: ["key_path", "source_key_path", "key"], width: 260, presets: [] },
    { header: "신뢰도", keys: ["parser_confidence"], width: 90, presets: [] },
  ],
  // LNK / Jump List: 대상 · 대상 수정 · 볼륨 시리얼 · 머신 ID.
  "recent-files": [
    { header: "대상", keys: ["target_path", "destlist_path", "entry_hint"], width: 300 },
    { header: "대상 수정", keys: ["target_modified_at"], width: 190, time: true },
    { header: "볼륨 시리얼", keys: ["volume_serial_number"], width: 120, mono: true },
    { header: "머신 ID", keys: ["tracker_machine_id", "destlist_hostname"], width: 140, mono: true },
    { header: "대상 크기", keys: ["target_file_size"], width: 100, bytes: true, presets: [] },
    { header: "파싱 상태", keys: ["lnk_parse_status"], width: 120, presets: [] },
    { header: "작업 폴더", keys: ["working_dir"], width: 200, presets: [] },
  ],
  "windows-execution": [
    { header: "실행 경로", keys: ["executable_path"], width: 300 },
    { header: "프로그램", keys: ["program_name"], width: 180 },
    { header: "게시자", keys: ["publisher"], width: 160 },
    { header: "버전", keys: ["version"], width: 100 },
    { header: "SHA-1", keys: ["sha1"], width: 200, mono: true },
    { header: "키 기록", keys: ["key_last_written_at"], width: 170 },
  ],
  // 섞인 kind (rapidtriage/artifacts/windows/system.py 가 25가지 유형을 같은 kind 로 쓴다): 앱 ·
  // 앱 경로 · 오류 모듈 · 이벤트 시각 · 보고서 ID 는 wer-report 한 유형만 쓰는 키라서(system.py:4427
  // → normalized_wer_report system.py:5981-5999) 나머지 예약 작업 · Defender · 방화벽 · Recall ·
  // UWP · 웹셸 행에서는 전부 공백이었다. 기본 열은 거의 모든 유형이 쓰는 키만 남긴다: 크기·수정
  // (source_details system.py:4501-4508, 파일 mtime), 위험(risk_flags — 예약 작업 4045, 프린트
  // 스풀러 298, BITS 821·859, USB setupapi 1104, Wi-Fi 1353, Defender 정책 4099 …).
  // WER 행은 유형 필터(오류 보고)를 걸면 카탈로그 wer 패밀리 열(application_name · application_path ·
  // fault_module_name · event_time core, report_id aux)로 그대로 나온다.
  "windows-system": [
    { header: "크기", keys: ["source_size"], width: 100, bytes: true },
    { header: "수정", keys: ["modified_at"], width: 170 },
    { header: "위험", keys: ["risk_flags"], width: 220, list: true },
    { header: "앱", keys: ["application_name"], width: 180, presets: [] },
    { header: "앱 경로", keys: ["application_path"], width: 320, presets: [] },
    { header: "오류 모듈", keys: ["fault_module_name"], width: 160, presets: [] },
    { header: "이벤트 시각", keys: ["event_time"], width: 170, presets: [] },
    { header: "보고서 ID", keys: ["report_id"], width: 220, mono: true, presets: [] },
  ],
  "macos-unified-log": [
    { header: "이벤트 유형", keys: ["event_type"], width: 110 },
    { header: "프로세스", keys: ["process"], width: 180 },
    { header: "하위 시스템", keys: ["subsystem"], width: 180 },
    { header: "범주", keys: ["category"], width: 150 },
    { header: "메시지·진단 사유", keys: ["message", "reason"], width: 360 },
    { header: "원본 오프셋", keys: ["source_offset"], width: 120, number: true, mono: true },
  ],
  // 섞인 kind (rapidtriage/artifacts/windows/os_account.py): SAM 계정 열(계정 · RID · 마지막 로그온 ·
  // 로그온 수)은 windows-sam-* 과 windows-account-lifecycle 만 쓰는 키라, 행 수가 훨씬 많은
  // 서비스 구성(686) · 마운트 장치(717) · 권한 할당(899) · LSA 비밀(795) · 그룹 구성원(999) 행에서는
  // 모두 공백이었다. SAM 전용 열은 유형 필터(SAM 계정 = 카탈로그 sam-account 패밀리, 계정+그룹을
  // 함께 고르면 TYPE_FAMILY_COLUMNS.sam)로 돌아온다.
  "windows-os-account": OS_ACCOUNT_COLUMNS,
  // 섞인 kind (rapidtriage/artifacts/windows/filesystem.py): 행의 대다수는 $MFT 레코드(mft-record,
  // filesystem.py:2048)와 USN 레코드(usn-record, 2221)인데 기본 열 6개 중 3개는 한 유형
  // (file-signature-mismatch)만 쓰는 키였고 크기 · 수정 · 위험도 레코드 행에는 없다. 두 레코드 유형이
  // 모두 쓰는 키를 기본 열로 둔다: file_path(1940 · 2111), deleted_hint(1944 · 2114), reason_flags(2119).
  "windows-filesystem": [
    { header: "대상 경로", keys: ["file_path", "original_path", "target_name"], width: 300 },
    { header: "변경 사유", keys: ["reason_flags", "reason"], width: 180, list: true },
    {
      header: "삭제 추정",
      keys: ["deleted_hint"],
      width: 90,
      get: (d) => (d.deleted_hint === true ? "삭제 추정" : ""),
    },
    ...onDemand(FILE_SIGNATURE_COLUMNS),
    // 파일 단위 행($MFT · $J · $LogFile · 휴지통)만 쓰는 키: 열 선택 메뉴로.
    { header: "수정", keys: ["modified_at"], width: 170, presets: [] },
  ],
  // Browser (all types): the visit columns; downloads etc. via the 유형 filter (TYPE_FAMILY_COLUMNS).
  browser: [
    { header: "URL", keys: ["url", "source_url", "tab_url"], width: 360 },
    { header: "제목", keys: ["title"], width: 220 },
    { header: "방문 수", keys: ["visit_count"], width: 80, number: true },
    { header: "전환", keys: ["transition_core", "transition"], width: 110 },
  ],
  // media-image 의 KIND_COLUMNS 는 지웠다: 이 kind 가 쓰는 유형(media-image · media-video ·
  // media-audio · media-image-unreadable, rapidtriage/artifacts/media.py:341·2302·2336)이 전부
  // 카탈로그 media-image 패밀리에 들어 있어 — kind 를 그 패밀리가 claim 하고, 어떤 유형 조합을
  // 골라도 familyForTypes 가 같은 패밀리를 돌려준다 — 이 목록이 쓰이는 경로가 없었다.
  // Mixed rows (mobile-app / -message / -export-source / -correlation-summary): message text, else the app.
  "mobile-export": [
    {
      header: "메시지·앱",
      keys: ["message_text_preview", "message_text", "candidate_value", "app_name"],
      width: 320,
    },
    { header: "앱", keys: ["source_app_identifier", "service", "package", "candidate_kind"], width: 180 },
    { header: "이벤트 유형", keys: ["event_type"], width: 130 },
    { header: "출처 도구", keys: ["source_tool"], width: 130 },
  ],
  "cloud-export": [
    { header: "서비스", keys: ["service"], width: 140 },
    { header: "이벤트 유형", keys: ["event_type"], width: 140 },
    { header: "클라우드", keys: ["cloud_family"], width: 130 },
  ],
  // 데스크톱 메신저 group (messages · contacts · attachments mixed, r2 console fix m7): the
  // conversation facts every row type shares; 방향 reads 발신/수신/불명.
  "windows-messenger": [
    { header: "앱", keys: ["service", "app"], width: 150 },
    { header: "대화방", keys: ["conversation_title", "conversation_id"], width: 200 },
    { header: "발화자·이름", keys: ["sender", "contact_name", "display_name"], width: 160 },
    {
      header: "방향",
      keys: ["direction"],
      width: 70,
      display: (value) => MESSENGER_DIRECTION_KO[String(value ?? "").toLowerCase()] ?? String(value ?? ""),
      tooltip: (details) => (details.direction ? `원래 값: ${String(details.direction)}` : ""),
    },
    { header: "본문·파일", keys: ["message_text_preview", "message_text", "file_name"], width: 320 },
  ],
  "kakaotalk-windows": [
    { header: "후보 종류", keys: ["candidate_kind"], width: 150 },
    { header: "후보 값", keys: ["candidate_value"], width: 320 },
    { header: "위험 점수", keys: ["risk_score"], width: 90, number: true },
    { header: "원본 오프셋", keys: ["source_offset"], width: 110, number: true, mono: true },
  ],
  // 메일 클라이언트 (email_clients.py): mbox·.eml 메시지가 대부분이고 계정·프로필·저장소 행이
  // 섞인다. 항목 열은 제목(subject)이므로 여기서는 보낸이·받는이·폴더와, TIME_KEYS 에 없어
  // 시각 열이 비던 보낸 시각(email_pst.py L850-851 date/submit_time)을 세운다.
  "email-clients": [
    { header: "보낸 시각", keys: ["date", "submit_time"], width: 180, time: true },
    { header: "보낸이", keys: ["from"], width: 190 },
    { header: "받는이", keys: ["to"], width: 190 },
    { header: "폴더", keys: ["folder"], width: 150 },
    { header: "메일 클라이언트", keys: ["mail_client_label_ko", "mail_client"], width: 130, presets: [] },
  ],
  // macOS 시스템 (macos.py): 격리 이벤트·TCC 권한·launchd·네이티브 재고가 한 kind 에 섞인다.
  // TCC 행의 시각 키는 last_modified_at 이라 TIME_KEYS 의 시각 열에 잡히지 않는다(L421).
  "macos-system": [
    { header: "사용자·소유자", keys: ["user", "owner", "user_name"], width: 130 },
    {
      header: "권한 허용",
      keys: ["allowed"],
      width: 90,
      display: (value) => (value === true ? "허용" : value === false ? "거부" : ""),
      tooltip: (d) => (d.auth_reason ? `사유: ${String(d.auth_reason)}` : ""),
    },
    { header: "권한 기록", keys: ["last_modified_at"], width: 180, time: true },
    { header: "위험", keys: ["risk_flags"], width: 220, list: true },
    { header: "크기", keys: ["size", "source_size"], width: 100, bytes: true, presets: [] },
  ],
  // P2P·토렌트 (p2p.py): 토렌트·전송·공유 파일·검색어·설정이 한 kind 에 섞인다. 올린 바이트는
  // 공유 행위의 근거라 기본 열로 둔다(_transfer_fields L425-426, known.met L610).
  p2p: [
    { header: "클라이언트", keys: ["client_label"], width: 120 },
    { header: "상태", keys: ["state", "reason"], width: 110 },
    { header: "저장 경로", keys: ["save_path", "incoming_dir"], width: 240 },
    { header: "크기", keys: ["total_size", "file_size"], width: 110, bytes: true },
    { header: "올린 바이트", keys: ["uploaded_bytes", "all_time_uploaded_bytes"], width: 110, bytes: true },
  ],
  // 원격 접속 (windows/remote_access.py): .rdp 설정·캐시·레지스트리 접속 대상·타사 원격 제어.
  // 항목 열이 접속 대상/제품이므로 여기서는 역할·사용자·상대 ID 후보·위험.
  "windows-remote-access": [
    { header: "역할", keys: ["artifact_role", "evidence_strength"], width: 170 },
    { header: "사용자", keys: ["user", "username_hint"], width: 130 },
    { header: "상대 ID 후보", keys: ["remote_id_candidates"], width: 150, list: true },
    { header: "위험", keys: ["risk_flags"], width: 200, list: true },
    { header: "파일 수정", keys: ["source_file_mtime"], width: 180, time: true, presets: [] },
  ],
  // 휴대폰과 연결 (windows/phone_link.py): 메시지·통화·연락처·사진·기기 행이 섞인다.
  // 항목 열이 본문/상대/파일 이름이므로 여기서는 방향·대화방·읽음·기기.
  "windows-phone-link": [
    { header: "방향·통화", keys: ["direction_ko", "call_type"], width: 110 },
    { header: "대화방", keys: ["conversation_title", "thread_id"], width: 170 },
    { header: "읽음·상태", keys: ["read_state", "status"], width: 110 },
    { header: "기기", keys: ["device_id"], width: 170 },
    { header: "원본 표", keys: ["source_table"], width: 150, presets: [] },
  ],
  // 메모리 (memory.py): Volatility 출력 행(프로세스·명령줄·네트워크·malfind)과 덤프 지표 행.
  // 항목 열이 프로세스·명령줄·주소이므로 여기서는 플러그인·상태·오프셋·위험.
  "memory-volatility": [
    { header: "플러그인", keys: ["source_plugin"], width: 120 },
    { header: "상태·종류", keys: ["state", "memory_file_kind"], width: 140 },
    { header: "오프셋", keys: ["offset"], width: 130, mono: true },
    { header: "위험", keys: ["risk_flags"], width: 220, list: true },
    { header: "부모 PID", keys: ["ppid"], width: 90, presets: [] },
  ],
  // 카카오톡 (macOS) (kakaotalk_macos.py): 컨테이너 DB 행과 한 건의 요약 행. 항목 열은 증거
  // 기준 상대 경로이므로 여기서는 DB 역할·열기 결과·크기·위험.
  "kakaotalk-macos": [
    { header: "DB 역할", keys: ["database_role"], width: 160 },
    {
      header: "열기 결과",
      keys: ["sqlite_access"],
      width: 180,
      get: (d) => (isRecord(d.sqlite_access) ? d.sqlite_access.open_status : ""),
      unsortable: true,
    },
    { header: "크기", keys: ["source_size"], width: 100, bytes: true },
    { header: "위험", keys: ["risk_flags"], width: 220, list: true },
    { header: "DB 수", keys: ["database_count"], width: 90, number: true, presets: [] },
  ],
  "generic-documents": [
    { header: "항목 수", keys: ["entry_count"], width: 90, number: true },
    { header: "암호화 항목", keys: ["encrypted_entry_count"], width: 100, number: true },
    { header: "크기", keys: ["source_size"], width: 100, bytes: true },
    { header: "수정", keys: ["modified_at"], width: 170 },
    { header: "위험", keys: ["risk_flags"], width: 240, list: true },
  ],
};

/**
 * Generic artifact layout (all artifacts, category nodes, kinds without a layout), visual-polish
 * S4: 시각 · 유형 · 항목 · 경로 · 선별. The summary text stays one click away in the column menu.
 */
const defaultColumns = (): ColumnSpec[] => [
  // Default width = minimum width: 항목 takes the slack (DataGrid fitColumnWidths); a narrow
  // grid hides 경로 → 선별 → 시각 → 유형 instead of truncating everything (ARTIFACT_PRIORITY).
  // 시각 is in 출처 중심 too: a source review still needs the time (review B2-6).
  { ...timeColumn, width: 140, minWidth: 140, presets: ["analysis", "compact", "source"] },
  // 130px: the colour dot + ~14 characters ("cloud-messaging") without an ellipsis.
  { ...typeColumn, width: 130, minWidth: 130 },
  { ...col.title("항목", 220), minWidth: 220 },
  // 특이사항 (U-F4): hidden while no loaded row carries a flag (empty default column, ARTIFACT_PRIORITY).
  flagsColumn(["analysis", "compact"]),
  col.path(200, ["analysis", "source"]),
  { ...col.review(), width: 88, minWidth: 88 },
  quietDetailColumn,
  // 파서 moves to 출처 중심 here: the default shows exactly the five columns above.
  ...tail
    .filter((column) => column.id !== "path")
    .map((column): ColumnSpec => (column.id === "provider" ? { ...column, presets: ["source"] } : column)),
];

/**
 * Mixed-family grid (U-F8, AXIOM's 혼합 아티팩트 격자): every artifact, a category / domain node
 * over several kinds, or a 유형 filter spanning families. Instead of one family's columns, four
 * summary columns whose cells carry their own label above the value (the row's family decides
 * what 주요 / 지원 / 추가 / 시각 are); one family resolves to its catalogue layout instead.
 */
export function isMixedGrid(kind: string | undefined, types?: readonly string[]): boolean {
  if (resolveArtifactFamily(kind, types)) return false;
  return !kind || (types?.length ?? 0) > 1;
}

// 날짜 및 시각 leads (P1, like the generic 시각 · 유형 · 항목 layout): the first column stays in view
// (sticky) however wide the summary columns make the grid, at 1440px beside the viewer and 1024px.
const mixedColumns = (): ColumnSpec[] => {
  const [time, ...summary] = mixedSummaryColumns();
  return [
    time as ColumnSpec,
    { ...typeColumn, width: 130, minWidth: 130 },
    { ...col.title("항목", 220), minWidth: 200 },
    flagsColumn(["analysis", "compact"]),
    ...summary,
    { ...col.review(), width: 88, minWidth: 88 },
    { ...timeColumn, presets: ["source"] },
    col.path(200, ["source"]),
    quietDetailColumn,
    ...tail
      .filter((column) => column.id !== "path")
      .map((column): ColumnSpec => (column.id === "provider" ? { ...column, presets: ["source"] } : column)),
  ];
};

/** Mixed layout priority: 항목 > 날짜 및 시각 > 주요 > 특이사항 > 유형 > 지원 > 추가 > 선별. */
export const MIXED_PRIORITY = [
  "title",
  "sum:time",
  "sum:main",
  "flags",
  "type",
  "sum:support",
  "sum:extra",
  "review",
] as const;

/** Generic artifact layout, highest priority first: 항목 > 특이사항 > 유형 > 시각 > 선별 > 경로. */
export const ARTIFACT_PRIORITY = ["title", "flags", "type", "timestamp", "review", "path"] as const;

/**
 * Responsive layouts: the generic one and every catalogue family layout (empty core columns go
 * first, then the lowest priority by width); KIND_COLUMNS fallbacks keep their own columns.
 */
export function artifactWidthPriority(
  kind: string | undefined,
  types?: readonly string[],
): readonly string[] | undefined {
  const catalogued = resolveArtifactFamily(kind, types);
  if (catalogued) return familyWidthPriority(catalogued);
  if (isMixedGrid(kind, types) && !(kind && KIND_COLUMNS[kind])) return MIXED_PRIORITY;
  if (kind && types?.length && artifactTypeFamily(types)) return undefined;
  return kind && (kind === "eventlog" || KIND_COLUMNS[kind]) ? undefined : ARTIFACT_PRIORITY;
}

/** Default column set of one artifact kind (plan §4.3); other kinds keep the generic set. */
export function artifactColumnsForKind(kind: string | undefined, types?: readonly string[]): ColumnSpec[] {
  const catalogued = resolveArtifactFamily(kind, types);
  if (catalogued) {
    return familyLayout(catalogued, {
      title: col.title("항목", 240),
      review: col.review(),
      type: typeColumn,
      // 이벤트 로그는 메시지 column 을 기본 열로 둔다 (sorts on the key the cells show): 카탈로그
      // core 열만으로는 "누가·무엇을 했는지"가 원문 그대로 보이지 않는다. 실제 카탈로그의 이벤트
      // 레코드 패밀리는 eventlog-event, vitest·Playwright 의 mock 카탈로그는 "eventlog".
      // 좁은 폭에서는 420px 를 다 쓰지 않고 minWidth 까지 줄어든다(familyWidthPriority 의 shrink).
      rest: [
        { ...timeColumn, presets: [] },
        catalogued.id === "eventlog" || catalogued.id === "eventlog-event"
          ? { ...messageColumn, minWidth: 200 }
          : quietDetailColumn,
        // The catalogue sets the examiner's default columns: 파서 stays in 원본 preset / 열 선택.
        ...tail.map((column) => ({ ...column, presets: column.presets.filter((p) => p !== "analysis") })),
      ],
    });
  }
  const family = kind ? artifactTypeFamily(types) : undefined;
  const defs = family ? TYPE_FAMILY_COLUMNS[family]?.columns : kind ? KIND_COLUMNS[kind] : undefined;
  if (kind === "eventlog" && !family) {
    return [
      col.title("이벤트", 320),
      col.review(),
      ...eventColumns,
      ...(defs ?? []).map(kindColumn),
      messageColumn,
      timeColumn,
      typeColumn,
      ...tail,
    ];
  }
  if (!defs) return isMixedGrid(kind, types) ? mixedColumns() : defaultColumns();
  return [
    col.title("항목", 280),
    col.review(),
    ...defs.map(kindColumn),
    // WHY: a kind layout with its own evidence time columns (마지막 연결 …) keeps the generic 시각 off by default; it repeats one of them.
    defs.some((def) => def.time) ? { ...timeColumn, presets: [] } : timeColumn,
    typeColumn,
    quietDetailColumn,
    ...tail,
  ];
}

export const artifactsCollection: CollectionDef = {
  id: "artifacts",
  label: "아티팩트",
  source: "paged",
  fetch: (runId, query, signal) =>
    fetchArtifactsPage(
      runId,
      query.ref.kind,
      query.offset,
      query.limit,
      signal,
      query.pathContains?.trim() || undefined,
      !query.ref.kind && query.ref.category
        ? (available) => kindsForCategory(query.ref.category as string, available)
        : undefined,
      query.ref.kind ? query.sort : undefined,
      query.artifactTypes,
      { ids: query.flags, grade: query.flagGrade, fields: query.fields, conditions: query.rowConditions },
      { names: query.channels, groups: query.channelGroups },
      query.text,
    ),
  mapRow: (raw, index, ctx) => {
    const details = isRecord(raw.details) ? raw.details : {};
    const record = isRecord(raw.artifact_record) ? raw.artifact_record : {};
    const recordSource = isRecord(record.source) ? record.source : {};
    const hashes = isRecord(recordSource.hashes) ? recordSource.hashes : {};
    const kind = strOrNull(raw._kind) ?? ctx.ref.kind ?? "";
    const rowIndex = typeof raw._index === "number" ? raw._index : index;
    const path =
      strOrNull(raw.path) ??
      strOrNull(recordSource.source_path) ??
      (kind === "media-image" || kind === "synthetic-media" ? strOrNull(details.source_path) : null);
    const provider = isRecord(raw.provider) ? strOrNull(raw.provider.name) : strOrNull(raw.provider);
    const artifactType = strOrNull(raw.artifact_type) ?? strOrNull(record.artifact_type);
    const summary = summarizeArtifact(artifactType, details, path);
    return makeRow(
      makeRef("artifacts", `/artifacts/${rowIndex}`, kind || undefined),
      {
        title: summary.title || `아티팩트 ${rowIndex + 1}`,
        sourcePath: path,
        timestamp: artifactRowTime(details),
        artifactType,
        provider,
        sha256: sha256Of(
          hashes.sha256,
          details.sha256,
          isRecord(details.source_hashes) ? details.source_hashes.sha256 : null,
        ),
      },
      {
        kind,
        // WHY: The clickable path and output row ID can differ from the provenance reported by the parser.
        reportSource: recordSource,
        detail: summary.detail,
        eventId: summary.eventId ?? "",
        channel: summary.channel ?? "",
        supported: raw.supported !== false,
        confidence: typeof record.confidence === "number" ? record.confidence : null,
        matchedRules: Array.isArray(raw.matched_rules) ? raw.matched_rules.map(str).join(", ") : "",
        highlight: recordHighlight(details),
        ...recoveryFields(details.recovery),
        // 특이사항 (U-F4): raw API value + the parsed list the cells read.
        ...(Array.isArray(raw.flags) ? { flags: raw.flags, flagList: parseFlags(raw.flags) } : {}),
        details,
        // `view=list` row: the nested `details` keys left out (the viewer loads the full record).
        ...(Array.isArray(raw.details_omitted) && raw.details_omitted.length
          ? { detailsOmitted: raw.details_omitted.map(str) }
          : {}),
      },
    );
  },
  columns: defaultColumns(),
  columnsFor: (ref, types) => artifactColumnsForKind(ref.kind, types),
  widthPriority: (ref, types) => artifactWidthPriority(ref.kind, types),
  locate: (runId, ref, sort, recordIndex, signal) =>
    ref.kind
      ? locateArtifactRow(runId, ref.kind, sort, recordIndex, signal)
      : Promise.resolve({ status: "ready", position: null }),
};

/** details key → header of the kind's DEFAULT column that already shows it (meta tab "열로 표시"). */
export function defaultFieldHeaders(
  kind: string | undefined,
  visibleIds?: readonly string[] | null,
  types?: readonly string[],
): Map<string, string> {
  const out = new Map<string, string>();
  const visible = visibleIds ? new Set(visibleIds) : null;
  for (const column of artifactColumnsForKind(kind, types)) {
    // Only columns actually on screen (current preset + visibility); without a mounted grid the
    // analysis preset decides.
    const shown = visible ? visible.has(column.id) : column.presets.includes("analysis");
    if (!shown) continue;
    for (const key of column.fieldKeys ?? []) if (!out.has(key)) out.set(key, column.header);
  }
  return out;
}
