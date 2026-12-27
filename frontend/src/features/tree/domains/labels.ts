/** Amcache inventory types (execution.py AMCACHE_EXTENDED_SECTIONS, parser-quality r2) → Korean. */
export const AMCACHE_TYPE_LABELS: Readonly<Record<string, string>> = {
  "amcache-schema-row": "응용 프로그램 파일",
  "amcache-driver-binary": "드라이버 바이너리",
  "amcache-driver-package": "드라이버 패키지",
  "amcache-device-pnp": "PnP 장치",
  "amcache-device-container": "장치 컨테이너",
  "amcache-application-shortcut": "응용 프로그램 바로 가기",
  "amcache-device-census": "DeviceCensus 시스템 정보",
};
export const AMCACHE_EVIDENCE_TYPES = Object.keys(AMCACHE_TYPE_LABELS);

/** Registry network types (r3 O1 registry_depth.py) → Korean. */
export const REGISTRY_NETWORK_TYPE_LABELS: Readonly<Record<string, string>> = {
  "registry-network-share": "네트워크 공유·매핑 드라이브",
  "registry-network-profile": "네트워크 프로필(NetworkList)",
  "registry-wlan-profile": "무선 연결 이력(WLAN)",
};
export const REGISTRY_NETWORK_TYPES = Object.keys(REGISTRY_NETWORK_TYPE_LABELS);

/** R5 L2: SSH / PuTTY / WinSCP row types (devices › SSH·파일 전송). */
export const SSH_TYPE_LABELS: Readonly<Record<string, string>> = {
  "ssh-known-host": "알려진 호스트",
  "ssh-authorized-key": "허용 공개키",
  "ssh-client-session": "접속 설정·세션",
  "ssh-key-file": "키 파일",
  "ssh-server-config": "OpenSSH 서버 설정",
};
export const SSH_FILE_TYPES = Object.keys(SSH_TYPE_LABELS);

/** Desktop messenger row types (artifacts/windows/messenger.py, plan r2-communication §3.1) → Korean. */
export const DESKTOP_MESSENGER_TYPE_LABELS: Readonly<Record<string, string>> = {
  "chat-message": "메신저 대화",
  "chat-app-inventory": "메신저 앱 목록",
  "chat-contact": "메신저 연락처",
  "chat-parse-error": "메신저 처리 오류",
  "chat-unlinked-row": "연결되지 않은 메신저 행",
  "chat-attachment": "메신저 첨부",
};
/**
 * Evidence types of the group node: 앱 목록 (per-app inventory, r2 console fix m4) and 처리 오류
 * are detail children, never in the total.
 */
export const DESKTOP_MESSENGER_EVIDENCE_TYPES = [
  "chat-message",
  "chat-contact",
  "chat-attachment",
  "chat-unlinked-row",
];

/** KakaoTalk (Windows) row types (kakaotalk_windows.py / kakaotalk_messages.py) → Korean. */
export const KAKAOTALK_WINDOWS_TYPE_LABELS: Readonly<Record<string, string>> = {
  "kakaotalk-message": "카카오톡(Windows) 메시지",
  "kakaotalk-shared-picture": "카카오톡(Windows) 공유 사진",
  "kakaotalk-windows-user-id-candidate": "카카오톡 사용자 ID 후보(레지스트리)",
  "kakaotalk-windows-crypto-material-candidate": "카카오톡 암호 자료 후보(DeviceInfo)",
  "kakaotalk-windows-app-database": "카카오톡 앱 DB",
  "kakaotalk-windows-source-candidate": "카카오톡 원본 후보",
  "kakaotalk-app-inventory": "카카오톡 복호 상태",
  "kakaotalk-windows-correlation-summary": "카카오톡 상관 요약",
};

/** Outlook PST/OST · .eml/.msg · ICS row types (email.py / email_pst.py) → Korean. */
export const EMAIL_TYPE_LABELS: Readonly<Record<string, string>> = {
  "email-message": "메일",
  "email-attachment": "메일 첨부",
  contact: "메일 연락처(Outlook)",
  "calendar-event": "일정(Outlook·ICS)",
  "outlook-contents-table-entry": "폴더 목록에만 남은 메일(PST/OST)",
  "email-mailbox": "메일함 문자열(PST/OST)",
  "email-container-inventory": "메일 컨테이너(PST/OST)",
};
export const EMAIL_EVIDENCE_TYPES = [
  "email-message",
  "email-attachment",
  "contact",
  "calendar-event",
  "outlook-contents-table-entry",
];

// --- R5 L1: communication and media apps ------------------------------------------------------
/** Desktop mail clients (artifacts/email_clients.py: Thunderbird, Windows Mail, Windows Live Mail) → Korean. */
export const MAIL_CLIENT_TYPE_LABELS: Readonly<Record<string, string>> = {
  "email-message": "메일 클라이언트 메일",
  "email-attachment": "메일 클라이언트 첨부",
  contact: "메일 클라이언트 연락처",
  "calendar-event": "메일 클라이언트 일정",
  "email-client-account": "메일 클라이언트 계정",
  "email-client-profile": "메일 클라이언트 프로필",
  "email-client-store": "메일 저장소(ESE) 후보",
  "email-client-parse-error": "메일 클라이언트 처리 오류",
};
/** Evidence types of the 메일 클라이언트 group (profile / store / error rows are detail children). */
export const MAIL_CLIENT_EVIDENCE_TYPES = [
  "email-message",
  "email-attachment",
  "contact",
  "calendar-event",
  "email-client-account",
];
// WHY: these rows share the mailbox row types; the label carries their provenance, a copy in the search index.
export const SEARCH_INDEX_MAIL_LABELS: Readonly<Record<string, string>> = {
  "email-message": "메일 사본(검색 색인)",
  "email-attachment": "메일 첨부 사본(검색 색인)",
};
// WHY: the missing files are a type of their own because the index is the only evidence left of them.
export const SEARCH_INDEX_ITEM_LABELS: Readonly<Record<string, string>> = {
  "windows-search-missing-file": "지금 증거에 없는 파일(검색 색인)",
  "windows-search-indexed-file": "검색 색인의 파일·폴더",
  "windows-search-indexed-page": "검색 색인의 웹 페이지",
  "windows-search-indexed-note": "검색 색인의 메모",
};
/** Phone Link / Your Phone (artifacts/windows/phone_link.py) → Korean. */
export const PHONE_LINK_TYPE_LABELS: Readonly<Record<string, string>> = {
  "phone-link-message": "휴대폰과 연결 문자",
  "phone-link-call": "휴대폰과 연결 통화",
  "phone-link-contact": "휴대폰과 연결 연락처",
  "phone-link-photo": "휴대폰과 연결 사진",
  "phone-link-device": "휴대폰과 연결 기기",
  "phone-link-parse-error": "휴대폰과 연결 처리 오류",
};
export const PHONE_LINK_EVIDENCE_TYPES = [
  "phone-link-message",
  "phone-link-call",
  "phone-link-contact",
  "phone-link-photo",
];
/** Media player recent-play lists (artifacts/windows/media_players.py) → Korean. */
export const MEDIA_PLAYER_TYPE_LABELS: Readonly<Record<string, string>> = {
  "media-player-recent": "미디어 플레이어 재생 기록",
  "media-player-inventory": "미디어 플레이어 인벤토리",
  "media-player-parse-error": "미디어 플레이어 처리 오류",
};

export function pickLabels(
  labels: Readonly<Record<string, string>>,
  types: string[],
): Record<string, string> {
  return Object.fromEntries(types.map((type) => [type, labels[type] ?? type]));
}
