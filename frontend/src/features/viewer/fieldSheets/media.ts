import { type FieldDef, t } from "./model";

export const KAKAO_CORE: FieldDef[] = [
  { key: ["display_label", "candidate_kind"], label: "후보 종류" },
  { key: ["candidate_value"], label: "후보 값", format: "mono" },
  { key: ["candidate_value_sha256"], label: "후보 값 SHA-256", format: "mono" },
  { key: ["evidence_nature"], label: "증거 성격" },
  { key: ["field_names"], label: "필드" },
  { key: ["values_redacted"], label: "값 가림" },
  { key: ["registry_key_path"], label: "레지스트리 키", format: "path" },
  { key: ["registry_value_name"], label: "레지스트리 값", format: "mono" },
  t(["registry_key_last_written"], "키 마지막 기록", "last-written"),
  { key: ["decoded_strings"], label: "해석된 문자열" },
  { key: ["matched_terms"], label: "일치한 용어" },
  { key: ["path_candidates", "url_candidates"], label: "경로·URL 후보" },
  { key: ["source_offset"], label: "원본 오프셋", format: "hex" },
  { key: ["risk_score"], label: "위험 점수", format: "number" },
];

/**
 * 사진·영상 (media-image · media-video · media-audio): the fields an examiner reads off a picture.
 * The collector fills all of these (artifacts/media.py: build_image_record, image_exif_top_level_fields,
 * media_review_risk_flags); without a sheet they fell into 기타 필드 under their English keys.
 */
export const MEDIA_CORE: FieldDef[] = [
  { key: ["entry_name", "file_name"], label: "파일" },
  { key: ["exif_datetime_original"], label: "촬영 시각(EXIF)", format: "time" },
  // META_LABELS 의 긴 이름을 그대로 쓴다: "사본이면 복사 시각일 수 있음" 은 줄이면 안 되는 경고다.
  {
    key: ["source_file_mtime"],
    label: "파일 수정 시각(파일 시스템 mtime, 분석한 파일 기준 — 사본이면 복사 시각일 수 있음)",
    format: "time",
  },
  { key: ["width"], label: "가로", format: "number" },
  { key: ["height"], label: "세로", format: "number" },
  { key: ["source_size", "file_size"], label: "용량", format: "bytes" },
  { key: ["content_format", "source_format"], label: "형식" },
  { key: ["risk_flags"], label: "위험 표시" },
  { key: ["exif_make"], label: "카메라 제조사" },
  { key: ["exif_model"], label: "카메라 모델" },
  { key: ["exif_lens_model"], label: "렌즈" },
  { key: ["exif_software"], label: "편집 소프트웨어" },
  { key: ["gps_latitude"], label: "위도", format: "number" },
  { key: ["gps_longitude"], label: "경도", format: "number" },
  { key: ["gps_timestamp"], label: "GPS 시각(UTC)", format: "time" },
  { key: ["timestamp_timezone"], label: "시간대 근거" },
  { key: ["decode_status"], label: "디코드 상태" },
  { key: ["visual_classification"], label: "이미지 분류" },
  { key: ["duration_seconds"], label: "재생 시간(초)", format: "number" },
  { key: ["perceptual_hash"], label: "지각 해시 (pHash)", format: "mono" },
  { key: ["similarity_bucket"], label: "유사 묶음", format: "mono" },
];

/**
 * 메신저 대화 (messenger · kakaotalk · phone-link · mobile-message): who said what to whom, when,
 * and whether it was deleted. The catalogue already lists these as the family's own columns; the
 * viewer had no sheet, so a message record opened as a list of English keys.
 */
export const MESSENGER_CORE: FieldDef[] = [
  { key: ["timestamp", "sent_at"], label: "시각", format: "time" },
  { key: ["service", "app_name", "client_label"], label: "서비스" },
  { key: ["conversation_title", "chat_title", "room_name"], label: "대화방" },
  { key: ["sender", "sender_name"], label: "보낸 사람" },
  { key: ["recipient"], label: "받는 사람" },
  // WHY: evidence: the other party of the conversation, who received an outgoing message; never its sender by default.
  { key: ["counterpart"], label: "상대" },
  { key: ["direction"], label: "방향" },
  { key: ["message_text_preview", "message_text", "message"], label: "본문" },
  { key: ["attachments", "attachment_name", "file_name"], label: "첨부" },
  { key: ["deleted_state", "deleted"], label: "삭제 상태" },
  { key: ["read_state"], label: "읽음 상태" },
  { key: ["message_kind"], label: "메시지 종류" },
  { key: ["account", "user", "profile_path"], label: "계정·프로필" },
  { key: ["device_id", "device_name"], label: "장치" },
];

/**
 * 통화·연락처·단말 기록 (mobile-*): a call row's own facts. `duration_seconds` and `call_type`
 * are what separates a missed call from a ten-minute one.
 */
export const MOBILE_CORE: FieldDef[] = [
  { key: ["timestamp"], label: "시각", format: "time" },
  { key: ["event_type"], label: "기록 종류" },
  { key: ["contact_name", "display_name"], label: "상대" },
  { key: ["phone_number", "number", "address"], label: "번호·주소" },
  { key: ["call_type"], label: "통화 구분" },
  { key: ["duration_seconds"], label: "통화 시간(초)", format: "number" },
  { key: ["app_name", "package"], label: "앱" },
  { key: ["latitude"], label: "위도", format: "number" },
  { key: ["longitude"], label: "경도", format: "number" },
  { key: ["deleted_state", "deleted"], label: "삭제 상태" },
];

export const SYNTHETIC_MEDIA_CORE: FieldDef[] = [
  { key: ["entry_name", "file_name"], label: "파일" },
  { key: ["score"], label: "선별 점수", format: "number" },
  { key: ["band_label", "band"], label: "점수 구간" },
  { key: ["verdict"], label: "선별 결과" },
  { key: ["score_semantics"], label: "점수 의미" },
  { key: ["score_guidance"], label: "점수 안내" },
  { key: ["signals"], label: "단서" },
  { key: ["signal_count"], label: "단서 수", format: "number" },
  { key: ["limitations"], label: "한계" },
  { key: ["source_guess"], label: "출처 추정" },
  { key: ["next_checks"], label: "다음 확인" },
  { key: ["scan_status", "scan_error"], label: "스캔 상태" },
  { key: ["scan_file_count"], label: "스캔 파일 수", format: "number" },
  { key: ["unscanned_candidate_count"], label: "미선별 후보 수", format: "number" },
  { key: ["scan_cap_note"], label: "상한 안내" },
];
