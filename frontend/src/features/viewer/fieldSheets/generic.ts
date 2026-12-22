import { type FieldDef, t } from "./model";

export const TIMELINE_CORE: FieldDef[] = [
  t(["timestamp"], "시각", "event"),
  { key: ["timeKinds", "tsLabels", "tsKind"], label: "시각 종류" },
  { key: ["eventType"], label: "이벤트", format: "mono" },
  { key: ["sourceArtifactType"], label: "원본 아티팩트 유형", format: "mono" },
  { key: ["source"], label: "출처" },
  { key: ["tsZone"], label: "시간대" },
];

export const INDICATOR_CORE: FieldDef[] = [
  { key: ["value", "indicator"], label: "지표 값", format: "mono" },
  { key: ["type", "indicator_type"], label: "지표 유형" },
  { key: ["severity"], label: "심각도", format: "detectionSeverity" },
  { key: ["rule", "rule_name", "matched_rule"], label: "규칙" },
  { key: ["count", "occurrences"], label: "출현 수", format: "number" },
  { key: ["sources", "source"], label: "출처" },
  t(["first_seen", "timestamp"], "처음 발견", "event"),
];

export const STRING_CANDIDATE_CORE: FieldDef[] = [
  {
    key: ["executable_path", "candidate_value", "decoded_string", "string_value", "value", "path"],
    label: "문자열",
    format: "mono",
  },
  { key: ["evidence_class"], label: "증거 분류" },
  { key: ["source_offset", "string_offset", "offset"], label: "원본 오프셋", format: "hex" },
  { key: ["source_encoding", "encoding"], label: "인코딩" },
  { key: ["sha1_candidates"], label: "SHA-1 후보", format: "mono" },
  { key: ["user_sid"], label: "SID 후보", format: "sid" },
  { key: ["cache_order"], label: "캐시 순서", format: "number" },
  { key: ["timestamp_candidate"], label: "시각 후보" },
  { key: ["nearby_timestamp_candidates"], label: "주변 시각 문자열(연결 미확인)" },
  { key: ["nearby_sid_candidates"], label: "주변 SID 문자열(연결 미확인)", format: "mono" },
  { key: ["nearby_sha1_candidates"], label: "주변 SHA-1 문자열(연결 미확인)", format: "mono" },
  { key: ["nearby_metadata_candidates"], label: "주변 메타데이터 후보" },
  { key: ["string_candidate_total"], label: "후보 수", format: "number" },
];

export const GENERIC_CORE: FieldDef[] = [
  t(["timestamp", "time", "event_time", "normalized_time"], "시각", "event"),
  { key: ["title", "name", "entry_name", "file_name"], label: "이름" },
  {
    key: ["message", "message_text_preview", "message_text", "summary", "description", "detail"],
    label: "내용",
  },
  { key: ["user", "user_name", "account_name"], label: "사용자" },
  { key: ["url"], label: "URL", format: "url" },
  { key: ["target_path", "path"], label: "경로", format: "path" },
  t(["created_at"], "생성", "created"),
  t(["modified_at"], "수정", "modified"),
];
