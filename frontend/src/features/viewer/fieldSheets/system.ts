import { fromNested } from "./fieldValues";
import { type FieldDef, t } from "./model";

export const TASK_CORE: FieldDef[] = [
  { key: ["task_uri"], label: "작업 경로", format: "path" },
  { key: ["command", "executable_name"], label: "명령", format: "mono" },
  { key: ["arguments"], label: "인수", format: "mono" },
  { key: ["command_line", "action_preview"], label: "명령줄", format: "mono" },
  { key: ["working_directory"], label: "작업 폴더", format: "path" },
  { key: ["author"], label: "작성자" },
  { key: ["user_id"], label: "실행 계정(UserId)" },
  { key: ["logon_type"], label: "로그온 방식" },
  { key: ["run_level"], label: "실행 수준" },
  { key: ["trigger_types"], label: "트리거" },
  { key: ["trigger_details"], label: "트리거 세부" },
  { key: ["start_boundaries"], label: "시작 시각(트리거)" },
  { key: ["actions"], label: "동작" },
  { key: ["principals"], label: "주체" },
  { key: ["enabled"], label: "사용" },
  { key: ["hidden"], label: "숨김" },
  { key: ["normalized_action"], label: "동작 분류" },
  t(["registration_date"], "등록", "registered", fromNested("task_temporal_profile.registration_date")),
  t(["modified_at"], "작업 파일 수정", "modified"),
];

// hosts 항목 (artifacts/windows/system.py collect_hosts_file). 기본 hosts 는 주석뿐이라
// 항목이 있다는 것 자체가 볼 거리다.
export const HOSTS_CORE: FieldDef[] = [
  { key: ["host_name"], label: "호스트 이름" },
  { key: ["address"], label: "가리키는 주소", format: "mono" },
  { key: ["redirect_kind"], label: "주소 성격" },
  { key: ["host_names"], label: "같은 줄의 이름들" },
  { key: ["raw_line"], label: "원문", format: "mono" },
  { key: ["line_number"], label: "줄 번호" },
  { key: ["entry_count"], label: "항목 수" },
  { key: ["comment_line_count"], label: "주석 줄 수" },
  { key: ["unparsed_line_count"], label: "해석 못 한 줄" },
  { key: ["has_entries"], label: "항목 있음" },
  { key: ["modified_at"], label: "파일 수정", format: "time" },
];

// WMI 구독 영속화 후보 (artifacts/windows/system.py wmi_persistence_candidate_details).
// 오프셋이 먼저다: 분석관은 OBJECTS.DATA 원본을 직접 확인해야 한다.
export const WMI_PERSISTENCE_CORE: FieldDef[] = [
  { key: ["marker_class", "entry_name"], label: "클래스 표식", format: "mono" },
  { key: ["marker_kind"], label: "표식 종류" },
  { key: ["source_offset"], label: "원본 오프셋", format: "mono" },
  { key: ["string_offset"], label: "문자열 시작 오프셋", format: "mono" },
  { key: ["source_encoding"], label: "인코딩" },
  { key: ["marker_text"], label: "표식 문자열", format: "mono" },
  { key: ["wql_candidates"], label: "WQL 질의 후보", format: "mono" },
  { key: ["command_candidates"], label: "명령/경로 후보", format: "mono" },
  { key: ["script_candidates"], label: "스크립트 조각 후보", format: "mono" },
  { key: ["name_candidates"], label: "이름 후보(근접 문자열)" },
  { key: ["url_candidates"], label: "URL 후보", format: "mono" },
  { key: ["property_marker_hits"], label: "구독 속성 이름" },
  { key: ["parser_confidence"], label: "신뢰도" },
  { key: ["marker_classes"], label: "같은 문자열의 클래스 표식" },
  { key: ["nearby_strings"], label: "주변 문자열", format: "mono" },
  { key: ["nearby_string_count"], label: "주변 문자열 수" },
  { key: ["persistence_candidate_total", "string_candidate_total"], label: "영속화 후보 수" },
  { key: ["relative_repository_path"], label: "저장소 내 경로", format: "path" },
  { key: ["coverage_status"], label: "해석 범위" },
  { key: ["scan_bytes"], label: "스캔 바이트" },
  { key: ["scan_truncated"], label: "스캔 잘림" },
  { key: ["binding_reconstructed"], label: "필터–소비자 연결 복원" },
  { key: ["validation_guidance"], label: "검증 안내" },
  t(["modified_at", "timestamp"], "저장소 파일 수정", "modified"),
];

export const WER_CORE: FieldDef[] = [
  { key: ["application_name", "application", "signature_application_name"], label: "앱" },
  { key: ["application_path"], label: "앱 경로", format: "path" },
  { key: ["application_version"], label: "앱 버전" },
  { key: ["event_type_name", "friendly_event_name", "event_type"], label: "이벤트 유형" },
  { key: ["exception_code"], label: "예외 코드", format: "mono" },
  { key: ["exception_offset"], label: "예외 오프셋", format: "mono" },
  { key: ["fault_module_name", "module"], label: "오류 모듈" },
  { key: ["fault_module_path"], label: "오류 모듈 경로", format: "path" },
  { key: ["fault_module_version"], label: "오류 모듈 버전" },
  t(["event_time", "timestamp"], "이벤트 시각", "event"),
  { key: ["event_time_raw"], label: "이벤트 시각(원문)", format: "mono" },
  t(["upload_time"], "업로드", "upload"),
  { key: ["report_id"], label: "보고서 ID", format: "mono" },
  { key: ["bucket_id", "bucket"], label: "버킷", format: "mono" },
  { key: ["cab_id"], label: "CAB ID", format: "mono" },
  { key: ["package_full_name"], label: "패키지" },
  { key: ["problem_signature"], label: "문제 서명" },
  { key: ["report_store"], label: "보고서 저장소" },
];

export const DEFENDER_CORE: FieldDef[] = [
  t(["timestamp"], "시각", "event"),
  { key: ["interesting_entries"], label: "주요 항목" },
  { key: ["entry_count"], label: "항목 수", format: "number" },
  { key: ["interesting_entry_count"], label: "주요 항목 수", format: "number" },
  { key: ["policy_entries"], label: "정책 항목" },
  { key: ["exclusion_entries"], label: "예외(제외) 항목" },
  { key: ["disabled_protection_entries"], label: "꺼진 보호 기능" },
  { key: ["tamper_entries"], label: "변조 방지" },
  t(["modified_at"], "로그 파일 수정", "modified"),
];

export const SYSTEM_LOG_CORE: FieldDef[] = [
  t(["timestamp"], "시각", "event"),
  { key: ["entry_count", "parsed_row_count", "line_count_sampled"], label: "항목 수", format: "number" },
  { key: ["suspicious_line_count", "blocked_count"], label: "의심/차단 수", format: "number" },
  { key: ["sample_entries", "suspicious_line_samples", "parsed_log"], label: "표본 항목" },
  { key: ["request_file_correlation"], label: "요청-파일 상관" },
  t(["modified_at"], "로그 파일 수정", "modified"),
];

export const CRASH_DUMP_CORE: FieldDef[] = [
  { key: ["memory_file_kind"], label: "덤프 종류" },
  { key: ["process_name", "process_image_path"], label: "프로세스", format: "path" },
  { key: ["pid"], label: "PID", format: "mono" },
  t(["dump_time", "timestamp"], "덤프 기록", "event"),
  t(["process_create_time"], "프로세스 생성", "created"),
  { key: ["exception_code", "exception_name"], label: "예외", format: "mono" },
  { key: ["exception_address"], label: "예외 주소", format: "mono" },
  { key: ["exception_thread_id"], label: "예외 스레드", format: "mono" },
  { key: ["os_version"], label: "OS 버전" },
  { key: ["processor_architecture"], label: "아키텍처" },
  { key: ["module_count"], label: "모듈 수", format: "number" },
  { key: ["indicator_pivots"], label: "지표 후보" },
  { key: ["environment_variables"], label: "환경 변수" },
  { key: ["minidump"], label: "미니덤프 구조" },
];
