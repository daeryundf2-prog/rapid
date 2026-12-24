import { flatValue } from "../../../utils/flatValue";
import { eventSummaryKo, fieldOf } from "../../derived/derivedFields";
import { fromEventData, fromNested, isLogonEvent } from "./fieldValues";
import { type FieldDef, t } from "./model";

// WHY: evidence: S-1-0-0 (Nobody) fills the unused side of an event; it is no account.
const NULL_SID = "S-1-0-0";
const SID_NAMES: Record<string, readonly string[]> = {
  TargetUserName: ["TargetUserSid", "TargetSid"],
  SubjectUserName: ["SubjectUserSid"],
};

// WHY: evidence: the SID must come from the same side of the event as the account shown as 사용자.
const accountSid: NonNullable<FieldDef["derive"]> = (fields) => {
  const names = SID_NAMES[flatValue(fields.user_name_source)] ?? [
    "TargetUserSid",
    "SubjectUserSid",
    "UserSid",
  ];
  for (const name of names) {
    const hit = fromEventData(name)(fields);
    if (hit && flatValue(hit.value) !== NULL_SID) return hit;
  }
  return null;
};

export const EVENT_CORE: FieldDef[] = [
  { key: ["event_id", "eventId", "EventID"], label: "이벤트 ID", format: "mono" },
  { key: "event_label_ko", label: "한글 이벤트명" },
  { key: ["level", "Level"], label: "레벨", format: "eventLevel" },
  { key: ["provider_name", "ProviderName", "provider"], label: "제공자" },
  { key: ["channel", "Channel"], label: "채널" },
  { key: ["computer", "Computer"], label: "컴퓨터" },
  {
    // Korean summary sentence (axiom-adoption §3.2): a template over the record's own fields.
    key: "summary_ko",
    label: "요약 문장",
    derive: (fields) =>
      fieldOf(fields, "event_id", "eventId", "EventID")
        ? { value: eventSummaryKo(fields), from: "summary_ko" }
        : null,
  },
  { key: ["user_name", "user"], label: "사용자" },
  {
    key: ["user_sid", "sid", "subject_user_sid"],
    label: "사용자 SID",
    format: "sid",
    derive: accountSid,
  },
  { key: ["record_user_sid"], label: "기록한 계정 SID", format: "sid" },
  { key: "subject_user_name", label: "주체 사용자", derive: fromEventData("SubjectUserName") },
  { key: "target_user_name", label: "대상 사용자", derive: fromEventData("TargetUserName") },
  { key: "target_domain_name", label: "대상 도메인", derive: fromEventData("TargetDomainName") },
  {
    key: ["logon_id", "target_logon_id", "subject_logon_id"],
    label: "로그온 ID",
    format: "mono",
    derive: fromEventData("TargetLogonId", "SubjectLogonId", "LogonId"),
    expectWhen: isLogonEvent,
  },
  {
    key: "logon_type",
    label: "로그온 유형",
    format: "logonType",
    derive: fromEventData("LogonType"),
    expectWhen: isLogonEvent,
  },
  { key: ["logon_process_name"], label: "로그온 프로세스", derive: fromEventData("LogonProcessName") },
  {
    key: ["authentication_package_name"],
    label: "인증 패키지",
    derive: fromEventData("AuthenticationPackageName"),
  },
  {
    key: ["source_ip", "ip_address"],
    label: "출발지 IP",
    format: "mono",
    derive: fromEventData("IpAddress", "SourceAddress", "ClientAddress"),
    expectWhen: isLogonEvent,
  },
  { key: ["source_port"], label: "출발지 포트", derive: fromEventData("IpPort", "SourcePort") },
  { key: ["workstation_name"], label: "워크스테이션", derive: fromEventData("WorkstationName") },
  { key: ["destination_ip", "destination_hostname"], label: "목적지", format: "mono" },
  { key: ["destination_port"], label: "목적지 포트" },
  { key: ["status_code"], label: "상태 코드", format: "mono", derive: fromEventData("Status") },
  { key: ["failure_reason"], label: "실패 사유", derive: fromEventData("FailureReason", "SubStatus") },
  {
    key: ["process_name", "new_process_name", "image"],
    label: "프로세스",
    format: "path",
    derive: fromEventData("NewProcessName", "ProcessName", "Image"),
  },
  { key: ["process_id"], label: "프로세스 ID", format: "mono" },
  { key: ["process_id_source"], label: "프로세스 ID 출처" },
  { key: ["record_process_id"], label: "기록한 프로세스 ID", format: "mono" },
  { key: ["thread_id"], label: "스레드 ID", format: "mono" },
  { key: ["command_line"], label: "명령줄", format: "mono", derive: fromEventData("CommandLine") },
  {
    key: ["parent_process_name"],
    label: "부모 프로세스",
    format: "path",
    derive: fromEventData("ParentProcessName", "ParentImage"),
  },
  {
    key: ["parent_command_line"],
    label: "부모 명령줄",
    format: "mono",
    derive: fromEventData("ParentCommandLine"),
  },
  {
    key: ["script_block_text"],
    label: "스크립트 블록",
    format: "mono",
    derive: fromEventData("ScriptBlockText"),
  },
  { key: ["service_name"], label: "서비스 이름", derive: fromEventData("ServiceName") },
  {
    key: ["service_file_name", "service_image_path", "image_path"],
    label: "서비스 경로",
    format: "path",
    derive: fromEventData("ImagePath", "ServiceFileName"),
  },
  {
    key: ["service_account_name"],
    label: "서비스 계정",
    derive: fromEventData("AccountName", "ServiceAccount"),
  },
  { key: ["task_name"], label: "예약 작업", derive: fromEventData("TaskName") },
  { key: ["share_name", "relative_target_name"], label: "공유/대상", format: "path" },
  {
    key: ["target_object", "query_name", "image_loaded", "url", "remote_name", "local_file"],
    label: "대상 개체",
    format: "mono",
  },
  { key: ["device_instance_id", "device_id"], label: "장치 ID", format: "mono" },
  { key: ["document_name", "printer_name"], label: "인쇄 문서/프린터" },
  t(["event_created_at", "timestamp", "time_created"], "생성 시각", "event"),
  { key: ["record_id", "event_record_id", "EventRecordID"], label: "레코드 ID", format: "mono" },
  { key: ["task"], label: "작업(Task)" },
  { key: ["opcode"], label: "연산 코드(Opcode)" },
  { key: ["keywords"], label: "키워드", format: "mono" },
  {
    key: ["rendered_message", "message", "event_message", "event_description", "detail"],
    label: "렌더된 메시지",
  },
  { key: ["rule"], label: "규칙(이벤트)", derive: fromNested("rule.title") },
  { key: ["evtx_record_state"], label: "레코드 상태" },
  { key: ["evtx_record_id_position"], label: "레코드 번호 위치" },
  { key: ["duplicate_of_live_record"], label: "할당 레코드의 중복" },
  { key: ["event_data_key_status"], label: "EventData 이름 상태" },
  { key: ["timestamp_status"], label: "시각 상태" },
];

export const DETECTION_CORE: FieldDef[] = [
  {
    key: ["rule_title", "rule_name", "matchedRules"],
    label: "탐지 규칙",
    derive: fromNested("rule.title"),
  },
  { key: ["rule_id"], label: "규칙 ID", format: "mono", derive: fromNested("rule.id") },
  {
    key: ["severity", "rule_level"],
    label: "탐지 심각도",
    format: "detectionSeverity",
    derive: fromNested("rule.level"),
  },
  { key: ["mitre_tags"], label: "MITRE ATT&CK", derive: fromNested("rule.mitre_tags") },
  { key: ["rule_description"], label: "규칙 설명", derive: fromNested("rule.description") },
  { key: ["matched_fields"], label: "일치한 필드" },
  { key: ["false_positive_note"], label: "오탐 참고" },
  { key: ["triage_recommendation"], label: "선별 권고" },
  ...EVENT_CORE.filter((def) => def.label !== "규칙(이벤트)"),
  { key: ["rulepack_version"], label: "규칙팩 버전", format: "mono" },
];

export const LOGON_SESSION_CORE: FieldDef[] = [
  { key: ["user_name"], label: "사용자" },
  { key: ["target_domain_name"], label: "도메인" },
  { key: ["logon_id"], label: "로그온 ID", format: "mono" },
  { key: ["logon_type"], label: "로그온 유형", format: "logonType" },
  { key: ["source_ip"], label: "출발지 IP", format: "mono" },
  { key: ["workstation_name"], label: "워크스테이션" },
  { key: ["computer"], label: "컴퓨터" },
  t("started_at", "로그온 시각", "logon-start"),
  t("ended_at", "로그오프 시각", "logon-end"),
  { key: ["duration_seconds"], label: "세션 길이(초)", format: "number" },
  { key: ["session_status"], label: "세션 상태" },
  { key: ["event_ids"], label: "관련 이벤트 ID" },
  { key: ["event_count"], label: "이벤트 수", format: "number" },
  { key: ["events"], label: "이벤트(최대 100)" },
  { key: ["session_key"], label: "세션 키", format: "mono" },
];

export const RECORD_CANDIDATE_CORE: FieldDef[] = [
  { key: ["record_id"], label: "레코드 ID", format: "mono" },
  t(["timestamp"], "시각(헤더)", "event"),
  { key: ["evtx_record_state"], label: "레코드 상태" },
  { key: ["evtx_record_id_position"], label: "레코드 번호 위치" },
  { key: ["duplicate_of_live_record"], label: "할당 레코드의 중복" },
  { key: ["evtx_record_integrity"], label: "무결성" },
  { key: ["evtx_declared_size", "evtx_available_size"], label: "선언 크기", format: "bytes" },
  { key: ["timestamp_status"], label: "시각 상태" },
  { key: ["extracted_strings"], label: "추출 문자열" },
  { key: ["native_indicators"], label: "지표" },
];
