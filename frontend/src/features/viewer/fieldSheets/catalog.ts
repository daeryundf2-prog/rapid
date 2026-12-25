import type { GridRow } from "../../../contracts/collection";
import {
  BROWSER_AUTOFILL_CORE,
  BROWSER_BOOKMARK_CORE,
  BROWSER_COOKIE_CORE,
  BROWSER_DOWNLOAD_CORE,
  BROWSER_EXTENSION_CORE,
  BROWSER_HISTORY_CORE,
  BROWSER_LOGIN_CORE,
  BROWSER_PROFILE_CORE,
  BROWSER_SEARCH_CORE,
  BROWSER_VISIT_CORE,
  BROWSER_WEB_STORAGE_CORE,
  BROWSER_WEB_STORAGE_ORIGIN_CORE,
  FAVICON_CORE,
} from "./browser";
import { DETECTION_CORE, EVENT_CORE, LOGON_SESSION_CORE, RECORD_CANDIDATE_CORE } from "./eventLog";
import {
  AI_AGENT_CORE,
  EXECUTION_CORE,
  POWERSHELL_CORE,
  PREFETCH_CORE,
  PREFETCH_REF_CORE,
  SRUM_CORE,
} from "./execution";
import { EVENT_DATA_KEYS } from "./fieldValues";
import {
  DOCUMENT_CORE,
  FILE_CORE,
  INDX_CORE,
  MFT_CORE,
  SHADOW_COPY_RECORD_CORE,
  SIGNATURE_MISMATCH_CORE,
  SQLITE_DELETED_RECORD_CORE,
  VSS_CATALOG_CORE,
  VSS_FILE_CORE,
  VSS_SHADOW_COPY_CORE,
  ZONE_CORE,
} from "./files";
import { GENERIC_CORE, INDICATOR_CORE, STRING_CANDIDATE_CORE, TIMELINE_CORE } from "./generic";
import { MAIL_CORE } from "./mail";
import { KAKAO_CORE, MEDIA_CORE, MESSENGER_CORE, MOBILE_CORE, SYNTHETIC_MEDIA_CORE } from "./media";
import type { FieldSheet } from "./model";
import {
  MOUNTED_CORE,
  PERSISTENCE_CORE,
  REGISTRY_CORE,
  SAM_ACCOUNT_CORE,
  SAM_GROUP_CORE,
  SERVICE_CORE,
  SYSTEM_INFO_CORE,
  TIMEZONE_CORE,
  USB_CORE,
} from "./registry";
import { JUMPLIST_CORE, LNK_CORE, RDP_CORE, RECYCLE_CORE, SHELLBAG_CORE, THUMBCACHE_CORE } from "./shell";
import {
  CRASH_DUMP_CORE,
  DEFENDER_CORE,
  HOSTS_CORE,
  SYSTEM_LOG_CORE,
  TASK_CORE,
  WER_CORE,
  WMI_PERSISTENCE_CORE,
} from "./system";

export const FIELD_SHEETS: readonly FieldSheet[] = [
  {
    id: "eventlog-detection",
    label: "이벤트 로그 탐지",
    types: ["eventlog-detection"],
    core: DETECTION_CORE,
    table: { key: EVENT_DATA_KEYS, label: "EventData" },
    recordId: ["record_id", "event_record_id"],
  },
  {
    id: "eventlog-logon-session",
    label: "로그온 세션",
    types: ["eventlog-logon-session"],
    core: LOGON_SESSION_CORE,
    recordId: ["session_key", "logon_id"],
  },
  {
    id: "eventlog-record-candidate",
    label: "EVTX 레코드 후보",
    types: ["eventlog-record-candidate"],
    core: RECORD_CANDIDATE_CORE,
    recordId: ["record_id"],
  },
  {
    id: "eventlog-event",
    label: "이벤트 로그",
    types: ["eventlog-event"],
    kinds: ["eventlog"],
    core: EVENT_CORE,
    table: { key: EVENT_DATA_KEYS, label: "EventData" },
    recordId: ["record_id", "event_record_id"],
  },
  {
    id: "prefetch-file",
    label: "프리페치",
    types: ["prefetch-file", "prefetch-invalid-content"],
    kinds: ["windows-prefetch"],
    core: PREFETCH_CORE,
    recordId: ["prefetch_hash"],
  },
  {
    id: "prefetch-reference",
    label: "프리페치 참조 파일",
    types: ["prefetch-reference"],
    core: PREFETCH_REF_CORE,
  },
  {
    id: "shortcut",
    label: "바로 가기(LNK)",
    types: [
      "recent-shortcut",
      "shell-shortcut",
      "recent-shortcut-invalid-content",
      "shell-shortcut-invalid-content",
    ],
    kinds: ["recent-files"],
    core: LNK_CORE,
  },
  {
    id: "jumplist",
    label: "점프 목록",
    types: ["jumplist-entry", "jumplist-automatic", "jumplist-custom"],
    core: JUMPLIST_CORE,
    recordId: ["destlist_entry_number", "application_id_hash"],
  },
  {
    id: "shellbag",
    label: "셸백",
    prefixes: ["shellbag"],
    kinds: ["windows-shellbags"],
    core: SHELLBAG_CORE,
    recordId: ["key_path", "node_key_path", "key", "source_key_path"],
  },
  {
    id: "usb",
    label: "USB 장치",
    types: [
      "windows-usb-device",
      "registry-usb",
      "usb-setupapi-device-install-candidate",
      "usb-setupapi-device",
    ],
    core: USB_CORE,
    recordId: ["serial_number", "usb_key_path", "key", "key_path"],
  },
  {
    id: "mounted-device",
    label: "마운트된 장치",
    types: ["windows-mounted-device"],
    core: MOUNTED_CORE,
    recordId: ["key_path", "key"],
  },
  {
    id: "service",
    label: "서비스",
    types: ["windows-service-config"],
    core: SERVICE_CORE,
    recordId: ["key_path", "key"],
  },
  {
    id: "timezone",
    label: "표준 시간대",
    types: ["windows-timezone"],
    core: TIMEZONE_CORE,
    recordId: ["key_path", "key"],
  },
  {
    id: "system-info",
    label: "시스템 정보",
    types: [
      "windows-control-set",
      "windows-computer-name",
      "windows-network-interface",
      "windows-os-version",
      "windows-profile-list-entry",
      "windows-installed-program",
    ],
    core: SYSTEM_INFO_CORE,
    recordId: ["key_path", "key"],
  },
  {
    id: "persistence",
    label: "자동 실행",
    types: ["registry-persistence-entry", "registry-run-key"],
    core: PERSISTENCE_CORE,
    table: { key: ["values"], label: "값" },
    recordId: ["key_path", "key"],
  },
  {
    id: "sam-account",
    label: "SAM 계정",
    types: ["windows-sam-account", "windows-sam-account-candidate"],
    core: SAM_ACCOUNT_CORE,
    recordId: ["sid", "rid", "rid_decimal"],
  },
  {
    id: "sam-group",
    label: "SAM 그룹",
    types: ["windows-sam-group", "windows-sam-group-candidate", "windows-group-membership"],
    core: SAM_GROUP_CORE,
    recordId: ["group_sid", "sid", "rid"],
  },
  {
    id: "registry",
    label: "레지스트리",
    prefixes: ["registry-"],
    kinds: ["windows-registry"],
    core: REGISTRY_CORE,
    table: { key: ["values"], label: "값" },
    recordId: ["key", "key_path", "source_key_path"],
  },
  {
    id: "execution",
    label: "실행 흔적",
    prefixes: ["amcache-", "shimcache-", "bam-", "userassist-"],
    kinds: ["windows-execution"],
    core: EXECUTION_CORE,
    table: { key: ["values"], label: "값" },
    recordId: ["key_path", "key", "source_key"],
  },
  {
    id: "browser-visit",
    label: "브라우저 방문",
    types: ["browser-visit", "mobile-browser"],
    core: BROWSER_VISIT_CORE,
    recordId: ["source_row_id", "url_id"],
  },
  {
    id: "browser-download",
    label: "브라우저 다운로드",
    types: ["browser-download"],
    core: BROWSER_DOWNLOAD_CORE,
    recordId: ["source_row_id", "guid"],
  },
  {
    id: "browser-history",
    label: "브라우저 방문 기록",
    types: ["browser-history", "browser-history-downloads", "macos-browser-history-downloads"],
    kinds: ["browser"],
    core: BROWSER_HISTORY_CORE,
    recordId: ["source_row_id"],
  },
  {
    id: "browser-cookie",
    label: "쿠키",
    types: ["browser-cookie"],
    core: BROWSER_COOKIE_CORE,
    recordId: ["source_row_id"],
  },
  {
    id: "browser-login",
    label: "저장된 로그인",
    types: ["browser-login"],
    core: BROWSER_LOGIN_CORE,
    recordId: ["source_row_id"],
  },
  {
    id: "browser-search",
    label: "검색어",
    types: ["browser-search"],
    core: BROWSER_SEARCH_CORE,
    recordId: ["source_row_id"],
  },
  {
    id: "browser-bookmark",
    label: "북마크",
    types: ["browser-bookmark"],
    core: BROWSER_BOOKMARK_CORE,
    recordId: ["guid"],
  },
  {
    id: "browser-extension",
    label: "브라우저 확장",
    types: ["browser-extension"],
    core: BROWSER_EXTENSION_CORE,
    recordId: ["extension_id"],
  },
  {
    id: "browser-autofill",
    label: "자동완성",
    types: ["browser-autofill", "browser-autofill-address", "browser-credit-card"],
    core: BROWSER_AUTOFILL_CORE,
  },
  {
    id: "browser-web-storage",
    label: "웹 저장소 항목",
    types: ["browser-web-storage-entry"],
    core: BROWSER_WEB_STORAGE_CORE,
    recordId: ["source_offset", "leveldb_sequence"],
  },
  {
    id: "browser-web-storage-origin",
    label: "웹 저장소 출처 요약",
    types: ["browser-web-storage-origin"],
    core: BROWSER_WEB_STORAGE_ORIGIN_CORE,
    recordId: ["origin"],
  },
  {
    id: "document",
    label: "문서 메타데이터",
    types: ["document-metadata-risk", "document-lock-owner"],
    core: DOCUMENT_CORE,
  },
  { id: "task", label: "예약 작업", types: ["task-scheduler-task"], core: TASK_CORE, recordId: ["task_uri"] },
  {
    id: "wmi-persistence",
    label: "WMI 구독 영속화",
    types: ["wmi-persistence-candidate", "wmi-repository-file"],
    core: WMI_PERSISTENCE_CORE,
    recordId: ["marker_class", "entry_name"],
  },
  { id: "wer", label: "오류 보고(WER)", types: ["wer-report"], core: WER_CORE, recordId: ["report_id"] },
  { id: "defender", label: "Defender", prefixes: ["defender-"], core: DEFENDER_CORE },
  {
    id: "hosts",
    label: "hosts 항목",
    types: ["hosts-entry", "hosts-file"],
    core: HOSTS_CORE,
    recordId: ["host_name"],
  },
  {
    id: "favicon",
    label: "사이트 아이콘",
    types: ["browser-favicon-mapping"],
    core: FAVICON_CORE,
    recordId: ["page_url"],
  },
  {
    id: "thumbcache",
    label: "썸네일·아이콘 캐시 항목",
    types: ["thumbcache-entry"],
    core: THUMBCACHE_CORE,
    recordId: ["entry_hash"],
  },
  {
    id: "file-signature-mismatch",
    label: "확장자-내용 불일치",
    types: ["file-signature-mismatch"],
    core: SIGNATURE_MISMATCH_CORE,
  },
  {
    // 세 유형 모두 브라우저 프로필에서 나오고 보는 키가 겹친다: 한 시트로 충분하다.
    id: "browser-profile",
    label: "브라우저 프로필·세션",
    types: ["browser-profile-account", "browser-session-tab", "browser-omnibox-shortcut", "browser-top-site"],
    core: BROWSER_PROFILE_CORE,
  },
  {
    id: "zone",
    label: "Zone.Identifier",
    types: ["zone-identifier", "ads-stream-candidate"],
    core: ZONE_CORE,
  },
  {
    id: "system-log",
    label: "시스템 로그",
    types: ["firewall-log", "web-server-log"],
    core: SYSTEM_LOG_CORE,
  },
  {
    id: "crash-dump",
    label: "크래시 덤프",
    types: ["crash-dump-indicators"],
    prefixes: ["memory-"],
    core: CRASH_DUMP_CORE,
  },
  { id: "kakaotalk", label: "카카오톡 후보", prefixes: ["kakaotalk-windows-"], core: KAKAO_CORE },
  {
    id: "string-candidate",
    label: "문자열 후보",
    suffixes: ["-string-candidate", "-strings"],
    core: STRING_CANDIDATE_CORE,
  },
  { id: "summary", label: "요약(집계)", suffixes: ["-summary", "-scan-summary"], core: GENERIC_CORE },
  {
    id: "synthetic-media",
    label: "합성 미디어 선별",
    prefixes: ["synthetic-media"],
    kinds: ["synthetic-media"],
    core: SYNTHETIC_MEDIA_CORE,
  },
  // 사진·영상: the kind the examiner opens most, and it had no sheet at all.
  {
    id: "media",
    label: "사진·영상",
    types: [
      "media-image",
      "media-video",
      "media-audio",
      "media-image-unreadable",
      "mobile-media",
      "cloud-photo",
    ],
    kinds: ["media-image", "media-player"],
    core: MEDIA_CORE,
  },
  {
    id: "mail",
    label: "메일",
    types: ["email-message", "cloud-mail"],
    core: MAIL_CORE,
    recordId: ["message_id"],
  },
  // 메신저 대화: 카카오톡·Teams·Slack·Discord·전화 연결, and the mobile export's messages.
  {
    id: "messenger",
    label: "메신저 대화",
    types: ["chat-message", "messenger-attachment", "mobile-message", "kakaotalk-shared-picture"],
    prefixes: ["phone-link-message", "messenger-", "cloud-message"],
    kinds: ["windows-messenger", "windows-phone-link", "cloud-export"],
    core: MESSENGER_CORE,
  },
  // 통화·연락처: a call row says who, how long and which way.
  {
    id: "mobile",
    label: "통화·단말 기록",
    types: ["mobile-call", "mobile-contact", "mobile-app-usage", "phone-link-call", "phone-link-contact"],
    kinds: ["mobile-export", "mobile-native", "android-apk"],
    core: MOBILE_CORE,
  },
  {
    id: "powershell",
    label: "PowerShell 기록",
    types: ["powershell-history-command"],
    core: POWERSHELL_CORE,
  },
  { id: "rdp", label: "원격 데스크톱", prefixes: ["rdp-"], core: RDP_CORE },
  {
    id: "recycle",
    label: "휴지통",
    types: ["recycle-bin-entry"],
    core: RECYCLE_CORE,
    recordId: ["recycle_id"],
  },
  { id: "srum", label: "SRUM", prefixes: ["srum-"], core: SRUM_CORE },
  {
    id: "mft",
    label: "MFT/USN",
    types: ["mft-record", "mft-file", "usn-record"],
    core: MFT_CORE,
    recordId: ["record_number", "usn"],
  },
  {
    id: "indx",
    label: "디렉터리 인덱스 ($I30)",
    types: ["indx-slack-entry", "indx-allocated-entry", "indx-file"],
    core: INDX_CORE,
    recordId: ["record_number"],
  },
  {
    id: "vss-shadow-copy",
    label: "볼륨 쉐도 복사본",
    types: ["vss-shadow-copy"],
    core: VSS_SHADOW_COPY_CORE,
    recordId: ["store_identifier"],
  },
  {
    id: "vss-file",
    label: "쉐도 복사본의 옛 파일",
    types: ["vss-file"],
    core: VSS_FILE_CORE,
    recordId: ["mft_record_number"],
  },
  {
    id: "shadow-copy-record",
    label: "쉐도 복사본에만 있는 기록",
    types: ["shadow-copy-record"],
    core: SHADOW_COPY_RECORD_CORE,
  },
  {
    id: "sqlite-deleted-record",
    label: "지워진 DB 행",
    types: ["sqlite-deleted-record"],
    core: SQLITE_DELETED_RECORD_CORE,
    recordId: ["rowid"],
  },
  {
    id: "vss-store-catalog",
    label: "볼륨 쉐도 카탈로그",
    types: ["vss-store-catalog"],
    core: VSS_CATALOG_CORE,
  },
  {
    id: "ai-agent",
    label: "코딩 에이전트 사용 기록",
    prefixes: ["agent-"],
    kinds: ["claude-code", "codex-cli", "gemini-cli", "omp-pi", "editor-chat"],
    core: AI_AGENT_CORE,
    recordId: ["call_id", "session_id"],
  },
];

/** Sheets of non-artifact collections (files · timeline · indicators). */
const COLLECTION_SHEETS: Record<string, FieldSheet> = {
  files: { id: "file", label: "파일", core: FILE_CORE },
  docs: { id: "generic", label: "문서", core: GENERIC_CORE },
  timeline: { id: "timeline", label: "타임라인 이벤트", core: TIMELINE_CORE },
  indicators: { id: "indicator", label: "지표", core: INDICATOR_CORE },
};

const GENERIC_SHEET: FieldSheet = { id: "generic", label: "레코드", core: GENERIC_CORE };

/** The sheet of an artifact type (exact type, then prefix/suffix, then the grid kind); null = generic. */
export function sheetForType(type: string | null | undefined, kind?: string): FieldSheet | null {
  const ty = type ?? "";
  if (ty) {
    // "-string-candidate" first: the string scans of amcache/bam/shimcache are not their families.
    const suffixed = FIELD_SHEETS.find((sheet) => sheet.suffixes?.some((s) => ty.endsWith(s)));
    if (suffixed) return suffixed;
    const exact = FIELD_SHEETS.find((sheet) => sheet.types?.includes(ty));
    if (exact) return exact;
    const prefixed = FIELD_SHEETS.find((sheet) => sheet.prefixes?.some((p) => ty.startsWith(p)));
    if (prefixed) return prefixed;
  }
  if (kind) return FIELD_SHEETS.find((sheet) => sheet.kinds?.includes(kind)) ?? null;
  return null;
}

export function sheetForRow(row: GridRow | null): FieldSheet {
  if (!row) return GENERIC_SHEET;
  const collection = row.ref.collection;
  if (collection !== "artifacts" && COLLECTION_SHEETS[collection]) {
    return COLLECTION_SHEETS[collection] as FieldSheet;
  }
  return sheetForType(row.artifactType, row.ref.kind) ?? GENERIC_SHEET;
}
