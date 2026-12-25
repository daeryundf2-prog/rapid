import { flatValue } from "../../../../utils/flatValue";
import { AGENT_ROLE_KO, tccAccessLabel } from "../artifactSummary";
import { isRecord } from "../common";
import { firstOfList, firstValue, type KindColumnDef } from "./kindColumn";
import { registryValueKind } from "./registryCells";
import { FILE_SIGNATURE_COLUMNS, SAM_COLUMNS } from "./typeFamilies";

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

/** The same columns in the mixed kind grid: in the column menu, never a blank default column. */
const onDemand = (columns: KindColumnDef[]): KindColumnDef[] =>
  columns.map((column) => ({ ...column, presets: [] }));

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
  "deleted-db-rows": [{ header: "되살린 값", keys: ["recovered_text"], width: 420 }],
  "shadow-copy-records": [
    { header: "옛 기록", keys: ["record_summary"], width: 360 },
    { header: "그때의 파일", keys: ["original_path"], width: 280 },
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
  "mobile-native": [
    {
      header: "내용",
      keys: [
        "message_text_preview",
        "contact_name",
        "phone_number",
        "app_name",
        "ssid",
        "device_name",
        "url",
        "file_name",
      ],
      width: 320,
    },
    {
      header: "상대·식별자",
      keys: ["counterpart", "phone_number", "package", "account_name", "address"],
      width: 200,
    },
    { header: "방향", keys: ["call_type", "direction"], width: 110 },
    { header: "원본 표", keys: ["source_table"], width: 130 },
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
      width: 100,
      display: (value, details) => tccAccessLabel(value ?? details.allowed),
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
  // WHY: evidence rows (artifacts/network_capture): 요청·질의·통신·파일이 한 kind 에 섞인다.
  "network-capture": [
    { header: "보낸 쪽", keys: ["client_address"], width: 140 },
    { header: "받은 쪽", keys: ["server_address"], width: 140 },
    { header: "브라우저·기기", keys: ["user_agent"], width: 260 },
    { header: "암호화", keys: ["encryption"], width: 90 },
    { header: "안내", keys: ["content_note_ko"], width: 240 },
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
