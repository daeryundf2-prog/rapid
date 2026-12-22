import { type FieldDef, t } from "./model";

export const PREFETCH_CORE: FieldDef[] = [
  { key: ["executable_hint", "header_executable_name", "filename_executable_hint"], label: "실행 파일" },
  { key: ["run_count"], label: "실행 횟수", format: "number" },
  t("last_run_at", "최근 실행", "run"),
  { key: ["last_run_times"], label: "실행 시각 목록(최대 8)" },
  { key: ["prefetch_hash", "header_prefetch_hash"], label: "프리페치 해시", format: "mono" },
  { key: ["prefetch_version"], label: "버전" },
  { key: ["volumes", "volume_candidates"], label: "볼륨" },
  { key: ["volume_count"], label: "볼륨 수", format: "number" },
  { key: ["referenced_paths"], label: "참조 파일" },
  { key: ["referenced_path_count"], label: "참조 파일 수", format: "number" },
  { key: ["file_reference_candidates"], label: "파일 참조(MFT)" },
  { key: ["declared_file_size"], label: "선언 크기", format: "bytes" },
  { key: ["prefetch_compression"], label: "압축" },
  { key: ["header_executable_name_may_be_truncated"], label: "실행 파일 이름 잘림 가능" },
];

export const PREFETCH_REF_CORE: FieldDef[] = [
  { key: ["referenced_path"], label: "참조 경로", format: "path" },
  { key: ["referenced_file_name"], label: "참조 파일 이름" },
  { key: ["executable_hint", "prefetch_entry_name"], label: "실행 파일" },
  { key: ["volume_device_path"], label: "볼륨 장치 경로", format: "mono" },
  { key: ["load_order_index"], label: "로드 순서", format: "number" },
  { key: ["run_count"], label: "실행 횟수", format: "number" },
  t("last_run_at", "최근 실행", "run"),
];

export const EXECUTION_CORE: FieldDef[] = [
  {
    key: ["executable_path", "decoded_name", "display_path", "driver_path", "shortcut_path", "path"],
    label: "실행 파일 경로",
    format: "path",
  },
  { key: ["device_path"], label: "장치 경로", format: "mono" },
  {
    key: ["program_name", "driver_name", "device_model", "original_file_name", "name"],
    label: "프로그램",
  },
  { key: ["product_name"], label: "제품" },
  { key: ["publisher", "driver_company", "manufacturer"], label: "게시자" },
  { key: ["version", "driver_version", "product_version"], label: "버전" },
  { key: ["sha1", "file_id"], label: "SHA-1(파일)", format: "mono" },
  { key: ["sha1_note"], label: "SHA-1 범위" },
  { key: ["binary_type"], label: "바이너리 유형" },
  { key: ["size_bytes", "size"], label: "파일 크기", format: "bytes" },
  { key: ["run_counter", "run_count"], label: "실행 횟수", format: "number" },
  { key: ["focus_count"], label: "포커스 횟수", format: "number" },
  { key: ["total_focus_time_ms"], label: "포커스 시간(ms)", format: "number" },
  { key: ["cache_order"], label: "캐시 순서", format: "number" },
  { key: ["exec_flag"], label: "실행 플래그" },
  { key: ["packaged_app"], label: "앱 패키지", format: "mono" },
  { key: ["sequence_number"], label: "시퀀스", format: "number" },
  { key: ["user_sid", "sid"], label: "사용자 SID", format: "sid" },
  { key: ["user_name", "user"], label: "사용자" },
  t(["timestamp"], "기록 시각", "event"),
  t(["link_date"], "링크 시각", "created"),
  t(["cache_entry_updated_at"], "캐시 항목 갱신", "event"),
  t(["install_date", "first_install_date"], "설치", "installed"),
  t(["key_last_written_at", "last_written_at"], "키 마지막 기록", "last-written"),
  { key: ["section", "label"], label: "섹션" },
  { key: ["key_name", "guid"], label: "키 이름", format: "mono" },
  { key: ["key_path", "key", "source_key", "source_key_path"], label: "키 경로", format: "path" },
  { key: ["control_set"], label: "ControlSet" },
  { key: ["shortcut_target_path"], label: "바로 가기 대상", format: "path" },
  { key: ["device_instance_id", "container_id"], label: "장치 ID", format: "mono" },
];

export const POWERSHELL_CORE: FieldDef[] = [
  { key: ["command_line", "command"], label: "명령", format: "mono" },
  { key: ["source_index"], label: "줄 순번", format: "number" },
  { key: ["user", "user_name"], label: "사용자" },
  t(["timestamp", "modified_at"], "기록 파일 수정(명령 시각 아님)", "modified"),
];

export const SRUM_CORE: FieldDef[] = [
  { key: ["executable_path", "app_id"], label: "앱", format: "path" },
  { key: ["user"], label: "사용자" },
  { key: ["bytes_sent"], label: "보낸 바이트", format: "bytes" },
  { key: ["bytes_received"], label: "받은 바이트", format: "bytes" },
  { key: ["bytes_total"], label: "합계", format: "bytes" },
  { key: ["interface_luid", "network_profile"], label: "네트워크" },
  { key: ["cpu_time"], label: "CPU 시간" },
  { key: ["srum_table_family"], label: "SRUM 테이블" },
  t(["timestamp"], "기록 시각", "event"),
];

/**
 * 코딩 에이전트 사용 기록 (ai_agent_records.Source.row): one row is one transcript turn. The
 * examiner's question is which prompt produced which answer, so 본문 leads with 역할 · 입력 주체
 * (typed by a human vs written by an agent) above it and the tool call below; the session keys
 * group the turns of one conversation. 본문 longer than the display clip folds behind 전체 보기.
 */
export const AI_AGENT_CORE: FieldDef[] = [
  t(["timestamp_utc", "timestamp"], "시각", "event"),
  { key: ["role"], label: "역할" },
  { key: ["attribution"], label: "입력 주체" },
  { key: ["text"], label: "본문" },
  { key: ["tool_name"], label: "도구" },
  { key: ["command_line"], label: "명령", format: "mono" },
  { key: ["file_paths"], label: "파일 경로" },
  { key: ["model"], label: "모델" },
  { key: ["agent"], label: "에이전트" },
  { key: ["use_count"], label: "제출 횟수" },
  { key: ["reason"], label: "사유" },
  { key: ["session_id"], label: "세션 ID", format: "mono" },
  { key: ["parent_session"], label: "상위 세션 ID", format: "mono" },
  { key: ["call_id"], label: "도구 호출 ID", format: "mono" },
  { key: ["cwd"], label: "작업 폴더", format: "path" },
  { key: ["timestamp_raw"], label: "시각 원문" },
];
