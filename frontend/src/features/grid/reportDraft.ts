import type { ExportContext } from "../../api/reviewTools";
import type { GridRow } from "../../contracts/collection";
import { citedPath } from "../../state/evidenceView";
import { preciseTimeOf } from "../../utils/time";
import { INDICATOR_KIND_LABELS } from "../filters/filterModel";
import { type CatalogColumn, type CatalogFamily, type FamilyCatalog, familyForType } from "../flags/catalog";
import { flagCitation, isProvisional, rowFlags } from "../flags/flags";
import { CSV_BOM, CSV_MAX_ROWS, csvCell, itemIdOf, parserVersionOf } from "../review/csv";
import { isRecord, REVIEW_LABELS, rowSourceTicks, rowTimeZone, sha256Of } from "./columns/common";
import { omittedAttachments } from "./columns/docs";
import { cellTsKind, readColumn, tsKindLabel } from "./columns/families";
import { fileTimeKey, isCopyTime, isCopyTimeField } from "./columns/fileTimes";
import type { ColumnSpec } from "./types";

const unknown = "미확인";
type Fields = Record<string, unknown>;
type Profile = { name: string; time: string; who: string; what: string };

const message = {
  name: "메신저",
  time: "timestamp",
  who: "sender recipient counterpart conversation_title",
  what: "service message_kind direction message_text_preview deleted_state read_state",
};
const call = {
  name: "통화",
  time: "timestamp",
  who: "contact_name phone_number",
  what: "call_type duration_seconds deleted_state",
};
const browser = {
  name: "웹 기록",
  time: "timestamp",
  who: "user profile",
  what: "url title domain browser visit_count",
};
const usage = {
  name: "앱 사용",
  time: "timestamp",
  who: "user_name user user_sid",
  what: "executable_path program_name run_counter focus_count total_focus_time_ms",
};
// WHY: Mobile subtypes in the raw grid's run catalogue need different evidence fields, so each gets its own profile.
const profiles: Record<string, Profile> = {
  messenger: message,
  "phone-link-message": { ...message, name: "휴대폰 메시지" },
  "phone-link-call": call,
  "mobile-call": call,
  "mobile-message": { ...message, name: "모바일 메시지" },
  "mobile-location": {
    name: "위치 기록",
    time: "timestamp",
    who: "device_name",
    what: "latitude longitude accuracy_meters event_type",
  },
  "location-url-candidate": {
    name: "지도 URL · 실제 위치 아님",
    time: "timestamp",
    who: "user",
    what: "latitude longitude coordinate_basis query origin destination url",
  },
  "browser-visit": browser,
  "browser-history": browser,
  "browser-download": {
    name: "다운로드 기록",
    time: "started_at",
    who: "user profile",
    what: "browser target_path total_bytes state_name opened",
  },
  document: {
    name: "문서 메타데이터",
    time: "created_at",
    who: "author last_modified_by lock_owner",
    what: "document_family page_count word_count encrypted",
  },
  archive: {
    name: "압축 파일 목록",
    time: "source_file_mtime",
    who: "source_path",
    what: "archive_format entry_count encrypted_entry_count nested_archive_entry_count executable_entry_count",
  },
  "file-signature-mismatch": {
    name: "확장자 불일치 후보",
    time: "source_file_mtime",
    who: "source_path",
    what: "actual_extension detected_content_label mismatch_class_label detected_content_basis source_size",
  },
  usb: {
    name: "USB 장치 기록",
    time: "first_install_at",
    who: "friendly_name vendor product",
    what: "vid pid serial_number serial_is_os_generated last_arrival_at last_removal_at drive_letters",
  },
  shortcut: {
    name: "바로가기",
    time: "target_created_at",
    who: "target_path",
    what: "target_file_size drive_type_name volume_label volume_serial_number",
  },
  jumplist: {
    name: "점프 목록",
    time: "destlist_last_modified_at",
    who: "application_name application_id_hash",
    what: "jumplist_kind destlist_path destlist_entry_number destlist_access_count destlist_pinned",
  },
  "eventlog-logon-session": {
    name: "로그온 세션",
    time: "started_at",
    who: "target_domain_name user_name workstation_name",
    what: "logon_id logon_type source_ip duration_seconds session_status",
  },
  "eventlog-detection": {
    name: "이벤트 규칙 적중 후보",
    time: "event_created_at",
    who: "rule_id",
    what: "rule_title severity event_id false_positive_note",
  },
  "cloud-sync": {
    name: "동기화 기록",
    time: "timestamp",
    who: "client_label actor",
    what: "operation_label item_path size sync_state shared deleted",
  },
  "ntfs-timestamp-mismatch": {
    name: "NTFS 시간 불일치 후보",
    time: "si_created_at",
    who: "path",
    what: "entry_number sequence_number reason fn_created_at si_modified_at fn_modified_at",
  },
  "prefetch-reference": {
    name: "프리페치 참조",
    time: "last_run_at",
    who: "executable_hint",
    what: "referenced_path load_order_index run_count",
  },
  "media-image": {
    name: "사진·미디어",
    time: "exif_datetime_original",
    who: "exif_make exif_model",
    what: "exif_status gps_latitude gps_longitude gps_timestamp width height",
  },
  "mobile-app": {
    name: "앱 정보",
    time: "installed_at",
    who: "device_name",
    what: "app_name package_name version deleted_state",
  },
  "mobile-screen-time": {
    name: "앱 사용",
    time: "timestamp",
    who: "device_name",
    what: "app_name duration_seconds event_type",
  },
  execution: usage,
  "prefetch-file": { ...usage, time: "last_run_at", what: "executable_hint run_count" },
  "feature-usage": {
    ...usage,
    time: "key_last_written_at",
    what: "application feature_label count evidence_note",
  },
  "recent-apps": { ...usage, time: "last_run_at", what: "executable_path launch_count" },
  srum: { ...usage, what: "executable_path bytes_sent bytes_received cpu_time" },
  recycle: {
    name: "삭제 흔적",
    time: "deleted_at",
    who: "sid_hint",
    what: "original_path deleted_file_size paired_payload_path",
  },
  mft: {
    name: "파일 시스템",
    time: "timestamp",
    who: "file_path",
    what: "record_number sequence_number in_use deleted_hint reason_flags",
  },
  registry: {
    name: "레지스트리",
    time: "key_last_written_at",
    who: "user_sid",
    what: "hive_hint key name value_type",
  },
  "registry-key-tree-node": {
    name: "레지스트리 키",
    time: "last_written_at",
    who: "user_sid",
    what: "hive_name key_path name",
  },
  "eventlog-event": {
    name: "이벤트 로그",
    time: "event_created_at",
    who: "subject_user_name target_user_name user_name",
    what: "channel event_id provider_name event_label_ko summary_ko",
  },
  "carved-file": {
    name: "카빙",
    time: "timestamp",
    who: "",
    what: "signature_kind status confidence recovery_method rejected_reason",
  },
};

function scalar(v: unknown): string {
  if (typeof v === "string") return v.trim() ? v : "";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "bigint") return String(v);
  if (typeof v === "number" && Number.isFinite(v))
    return Number.isInteger(v) && !Number.isSafeInteger(v) ? "정밀도 미확인" : String(v);
  if (Array.isArray(v)) return v.map(scalar).filter(Boolean).join(", ");
  return "";
}
function pair(label: string, v: unknown) {
  const text = scalar(v);
  return text ? `${label}: ${text}` : "";
}
function join(...parts: string[]) {
  return parts.filter(Boolean).join(" · ");
}
function field(family: CatalogFamily | undefined, key: string) {
  return family?.core_columns.find((c) => c.key === key) ?? family?.aux_columns.find((c) => c.key === key);
}
// WHY: Reusing compact grid hints in a draft could label an AppID as a path, a partial byte count as a total or text as a duration.
const reportAliases: Record<string, readonly string[]> = {
  timestamp: ["msg_time", "sent_at", "visit_time"],
  key_last_written_at: ["last_written_at"],
  event_created_at: ["time_created"],
  exif_datetime_original: ["datetime_original"],
  message_text_preview: ["message_text", "body"],
  service: ["app"],
  channel: ["Channel"],
  event_id: ["eventId", "EventID"],
  provider_name: ["ProviderName", "provider"],
  user_name: ["user"],
  user_sid: ["sid"],
  run_counter: ["run_count"],
  application_id_hash: ["app_id"],
  application_name: ["app_name"],
  destlist_path: ["target_path"],
  key: ["key_path", "source_key_path"],
  hive_hint: ["hive_name", "hive"],
  name: ["value_name", "key_name"],
  sid_hint: ["user_sid"],
  friendly_name: ["device_description", "device_name"],
  serial_number: ["serial", "usb_serial_number"],
  drive_letters: ["drive_letter"],
};
function reportValue(d: Fields, family: CatalogFamily | undefined, key: string, omitted?: unknown) {
  const c = field(family, key);
  if (c?.semantic === "credential") return null;
  // WHY: If recovery or deletion status is unclear, omit the message body so reviewers can check the source record in the viewer.
  if (
    key === "message_text_preview" &&
    ["recovery", "recovered", "recovery_method", "deleted", "deleted_state", "is_deleted"].some((field) => {
      if (Array.isArray(omitted) && omitted.includes(field)) return true;
      const v = d[field];
      return v != null && v !== false && v !== 0 && v !== "" && v !== "active" && v !== "not-deleted";
    })
  )
    return null;
  const aliases = c?.aliases?.filter(
    (a) => reportAliases[key]?.includes(a) && field(family, a)?.semantic !== "credential",
  );
  return readColumn(d, { key, aliases });
}
function facts(d: Fields, family: CatalogFamily | undefined, keys: string, omitted?: unknown) {
  return keys
    .split(" ")
    .filter(Boolean)
    .map((key) => {
      const c = field(family, key);
      const reading = reportValue(d, family, key, omitted);
      const value = scalar(reading?.value);
      return pair(
        c ? timeLabel(c, d, reading?.from) : key,
        value.length > 300 ? `${value.slice(0, 300)}… [발췌]` : value,
      );
    })
    .filter(Boolean)
    .join(" · ");
}
function timeLabel(col: CatalogColumn, d: Fields, from: string | undefined) {
  const key = fileTimeKey(d, from ?? col.key, col.fileTime);
  return key && isCopyTimeField(d, key) ? `${col.label}(사본 기준)` : col.label;
}
function sourceTime(row: GridRow, d: Fields, family: CatalogFamily | undefined, profile?: Profile) {
  const f = row.fields;
  if (!profile && isCopyTime(row)) return "증거 시각 미확인 · 수집 사본 수정 시각 제외";
  const col = profile ? field(family, profile.time) : undefined;
  const reading = profile ? reportValue(d, family, profile.time) : null;
  const raw = scalar(reading?.value);
  const time = reading && raw ? preciseTimeOf(d, reading.from, raw) : profile ? "" : scalar(row.timestamp);
  // WHY: A generic “modified” label hides whether the timestamp belongs to the source or a copy.
  const key = reading && fileTimeKey(d, reading.from, col?.fileTime);
  const kind = col && reading && !key ? cellTsKind(col, d, reading.from) : undefined;
  const label = profile
    ? kind
      ? tsKindLabel(kind)
      : col
        ? timeLabel(col, d, reading?.from)
        : key && isCopyTimeField(d, key)
          ? "파일 수정(사본 기준)"
          : profile.time === "timestamp"
            ? "기록"
            : profile.time
    : scalar(f.timeKinds) ||
      (f.timeKind === "file-mtime" ? "파일 사본 수정" : row.ref.collection === "files" ? "수정" : "기록");
  if (!time) return `${label}: ${unknown}`;
  const zone =
    rowTimeZone(row) ||
    (/[T ]\d{2}:\d{2}.*(?:Z|[+-]\d\d:?\d\d)$/.test(time) ? "원문 오프셋" : "시간대 미확인");
  return join(pair(label, time), zone, pair("ticks", rowSourceTicks(row)));
}
function originalLocator(d: Fields, f: Fields, source: Fields) {
  const image = scalar(f.sourceImage);
  const ntfs = isRecord(f.ntfs) ? f.ntfs : {};
  const basis =
    scalar(d.offset_basis_note) ||
    scalar(d.offset_basis) ||
    (f.kind === "carve" && scalar(d.source_path) ? "출처 파일 내 바이트" : "");
  const offset = source.offset ?? d.source_offset ?? f.sourceOffset ?? d.offset;
  return join(
    pair("이미지", image),
    pair("볼륨 내부", f.volumePath),
    pair("오프셋", offset),
    basis || (scalar(offset) ? "기준 미확인" : ""),
    scalar(offset) ? pair("길이", source.length ?? d.length) : "",
    pair("셀", d.cell_offset),
    pair("키", d.key_path ?? d.source_key_path),
    pair("테이블", d.source_table ?? d.table_name),
    pair("행", d.source_row_id ?? d.rowid ?? d.source_row),
    f.store === "case-db" ? pair("파서의 출처 인덱스", d.source_index) : "",
    pair("레코드", d.record_id ?? d.record_number ?? ntfs.record_number),
    pair("시퀀스", d.sequence_number ?? ntfs.sequence_number),
    pair("메시지 ID", d.message_id),
    pair("휴지통 ID", d.recycle_id),
  );
}
function hashes(row: GridRow, d: Fields, source: Fields) {
  const reported = sha256Of(d.source_sha256, isRecord(d.source_hashes) ? d.source_hashes.sha256 : null);
  const normalized = sha256Of(isRecord(source.hashes) ? source.hashes.sha256 : null);
  // WHY: artifact_store.normalized_hashes can merge file and source hashes, so neither that value nor a recovered slice's digest proves a full-source rehash.
  const digest = sha256Of(row.sha256);
  const scope = row.fields.kind === "carve" ? "카빙 결과" : row.ref.collection === "files" ? "파일" : "목록";
  return join(
    pair("출처 기록", reported),
    pair("정규화 기록", normalized),
    digest && digest !== normalized ? pair(scope, digest) : "",
    !reported && !normalized && !digest ? unknown : "",
    "재계산 안 함",
  );
}
export function draftRow(row: GridRow, runId: string, context?: ExportContext, catalogVersion?: string) {
  const f = row.fields;
  const d = isRecord(f.details) ? f.details : {};
  const source = isRecord(f.reportSource) ? f.reportSource : {};
  const board = row.ref.collection === "review";
  const collection =
    board && f.targetType === "artifact"
      ? "artifacts"
      : board && f.targetType === "file_record"
        ? "files"
        : row.ref.collection;
  const type = row.artifactType ?? "";
  const family = collection === "artifacts" || collection === "analysis" ? familyForType(type) : undefined;
  const profile = family
    ? profiles[family.id === "mobile" || type === "mobile-message" ? type : family.id]
    : undefined;
  const sourceRecord = isRecord(f.sourceRecord) ? f.sourceRecord : {};
  const flags = rowFlags(row).map(
    (flag) =>
      flag.grade +
      " · " +
      flag.label +
      " · " +
      flagCitation(flag) +
      (isProvisional(flag) ? " (검증 필요)" : ""),
  );
  const review = join(
    board ? pair("태그", row.tags) : "",
    row.reviewStatus ? `검토자: ${REVIEW_LABELS[row.reviewStatus]}` : "",
    ...flags,
    pair("일치어", f.keywords),
    pair("지표 신호", f.riskFlags),
    pair("규칙", f.matchedRules),
  );
  let name = profile?.name ?? family?.label ?? collection;
  if (
    (family?.id === "messenger" || family?.id === "phone-link-message" || type === "mobile-message") &&
    [d.service, d.message_kind].some((v) => /^(?:sms|mms)$/i.test(scalar(v)))
  )
    name = "문자";
  let who = profile ? facts(d, family, profile.who) : "";
  let what = profile ? facts(d, family, profile.what, f.detailsOmitted) : "";
  if (collection === "timeline") {
    name = "타임라인";
    if (f.source === "docs" || f.source === "files") {
      who = scalar(f.targetTitle) || row.title;
      what = scalar(f.summary);
    } else {
      // WHY: Artifact timeline text can repeat a recovered body excluded from the approved report fields.
      who = scalar(f.sourceArtifactType);
      what = join(pair("이벤트", type), pair("시각 구분", f.timeKinds));
    }
  } else if (collection === "docs") {
    name = "문서";
    who = row.title;
    what = join(pair("본문 상태", f.textStatus), omittedAttachments(row), pair("미리보기", f.preview));
  } else if (collection === "files") {
    name = "파일";
    who = row.title;
    what = join(
      pair("바이트", f.size),
      pair("할당 상태", f.deletion),
      pair("복구", f.recovery),
      pair("NTFS 수정", f.siModified),
    );
  } else if (collection === "indicators") {
    name = "지표 후보";
    who = row.title;
    what = join(pair("분류", f.classification), pair("건수", f.count), pair("출처 수", f.sourceCount));
  } else if (f.kind === "cross-case" && scalar(d.meaning)) {
    name = "교차 케이스 지표";
    what = join(pair(INDICATOR_KIND_LABELS[scalar(d.kind)] ?? "값", d.indicator), scalar(d.meaning));
  } else if (!profile) {
    // WHY: Without a report profile, exporting free text from an artifact title could expose a recovered message.
    what = join(pair("신뢰도", f.confidence), "전용 요약 없음 · 원문 대조");
  }
  const reportedPath = scalar(source.source_path) || scalar(d.source_path);
  const path = reportedPath || scalar(row.sourcePath);
  const locator = originalLocator(d, f, source);
  return {
    type: join(name, type, scalar(f.sourceArtifactType)),
    time: sourceTime(row, d, family, profile),
    who: who || unknown,
    summary: join(
      what || unknown,
      f.profileUnverified ? "공통 필드 검증 불가 · 원문 확인" : "",
      f.detailsOmitted ? "목록 일부 생략 · 원문 확인" : "",
    ),
    review: review || unknown,
    host:
      scalar(d.computer) ||
      scalar(d.computer_name) ||
      scalar(d.source_host) ||
      scalar(d.device_name) ||
      scalar(d.device_id) ||
      unknown,
    path: path ? citedPath(path, runId) : unknown,
    location: locator || unknown,
    digest: hashes(row, d, source),
    provenance: join(
      `${context?.linked ? "연결 사건" : "사건"}: ${context?.case_number || unknown}`,
      `증거: ${context?.evidence_number || unknown}`,
      board ? pair("사건 DB", context?.case_id) : "",
      `처리 작업: ${runId}`,
      pair("소스 ID", source.source_id),
    ),
    output: join(
      itemIdOf(row),
      board ? pair("산출물 위치", join(scalar(f.sourceCommand), scalar(f.pointer))) : "",
      pair("원행 산출물", sourceRecord.output),
      pair("원행 번호", sourceRecord.row_index),
      pair("목록 경로", row.sourcePath && row.sourcePath !== path ? citedPath(row.sourcePath, runId) : null),
      pair("파서", parserVersionOf(row)),
      pair("계열표", catalogVersion),
    ),
  };
}
const columns = [
  ["type", "유형", 168],
  ["time", "시각·기준", 250],
  ["who", "당사자·대상", 204],
  ["summary", "내용 요약", 370],
  ["review", "검토 표시·규칙 근거", 310],
  ["host", "호스트·기기", 160],
  ["path", "출처 경로(기록값)", 360],
  ["location", "원본 위치(기록값)", 290],
  ["digest", "SHA-256(기록값)", 360],
  ["provenance", "사건·증거·처리 작업", 270],
  ["output", "산출물 행·파서", 310],
] as const;
export function draftColumns(
  runId: string,
  context: ExportContext | undefined,
  catalog: FamilyCatalog,
): ColumnSpec[] {
  // WHY: A row's provenance depends on the run and export context, and its output fields include the catalogue version.
  const cache = new WeakMap<GridRow, ReturnType<typeof draftRow>>();
  return columns.map(([id, header, width]) => ({
    id: `report:${id}`,
    header,
    width,
    presets: [],
    value(row) {
      let record = cache.get(row);
      if (!record) {
        record = draftRow(row, runId, context, catalog.version);
        cache.set(row, record);
      }
      return record[id];
    },
  }));
}
export function draftSelection(rows: readonly GridRow[], keys: ReadonlySet<string>) {
  if (!keys.size) return { reason: "행을 선택하세요", rows: [] };
  if (keys.size > CSV_MAX_ROWS) return { reason: `최대 ${CSV_MAX_ROWS}행까지 선택하세요`, rows: [] };
  const selected = rows.filter((r) => keys.has(r.rowKey));
  if (selected.length !== keys.size || new Set(selected.map((r) => r.rowKey)).size !== keys.size) {
    return { reason: "숨김·미로딩·중복 행 포함 · 선택 범위를 확인하세요", rows: [] };
  }
  return { reason: "", rows: selected };
}
export function draftCsv(rows: readonly GridRow[], specs: readonly ColumnSpec[]) {
  if (!rows.length || rows.length > CSV_MAX_ROWS) throw new RangeError("선택 범위를 확인하세요");
  const line = (values: unknown[]) =>
    values
      .map((value) => {
        // WHY: Spreadsheets may strip leading control characters on CSV import and interpret evidence text as a formula.
        const unsafe = typeof value === "string" && /^[\s\p{Cc}\p{Cf}]*[=+\-@]/u.test(value);
        return csvCell(unsafe ? `'${value}` : value);
      })
      .join(",");
  return (
    CSV_BOM +
    [line(specs.map((c) => c.header)), ...rows.map((r) => line(specs.map((c) => c.value(r))))].join("\r\n") +
    "\r\n"
  );
}
