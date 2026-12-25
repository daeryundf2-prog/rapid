/**
 * Korean names of timestamp kinds (`timestamp_kind` / `timestamp_label` / timeline labels —
 * core/timeline.py TIMELINE_FIELD_MAP). Shared by the timeline grid, the record view's time
 * chips and the citation.
 */

export const TIMESTAMP_KIND_LABELS: Readonly<Record<string, string>> = {
  created: "생성",
  modified: "수정",
  accessed: "접근",
  changed: "변경",
  "mft-modified": "MFT 변경",
  // Files timeline events (core/timeline.py FILE_EVENT_FIELDS: fs_changed_at).
  "mft-changed": "MFT 변경",
  event: "이벤트",
  logged: "저널 기록",
  record: "기록",
  run: "실행",
  "last-run": "마지막 실행",
  "last-written": "키 마지막 기록",
  last_written: "키 마지막 기록",
  "last-visited": "마지막 방문",
  visited: "방문",
  visit: "방문",
  "thumbnail-updated": "미리보기 갱신",
  "thumbnail-forced": "미리보기 강제 갱신",
  installed: "설치",
  "install-section-start": "설치 섹션 시작(현지 시각, 시간대 미확정)",
  registered: "등록",
  "first-connected": "최초 연결",
  "last-connected": "마지막 연결",
  // registry.yaml 네트워크 프로필의 first_connected_at 이 쓰는 값. 등록돼 있지 않으면
  // 시각 칩에 "first" 라고 영어로 나온다.
  first: "최초 연결",
  "last-arrival": "마지막 연결",
  "last-removal": "마지막 분리",
  "first-install": "최초 설치",
  "download-start": "다운로드 시작",
  "download-end": "다운로드 완료",
  taken: "촬영",
  // media.yaml / phone_link.yaml 의 EXIF 열. captured 는 DateTimeOriginal(셔터를 누른 때),
  // digitized 는 DateTimeDigitized(필름 스캔 등 디지털이 된 때), gps 는 GPS 수신 시각이다.
  // 셋은 서로 다른 사건이라 같은 "촬영" 으로 묶지 않는다.
  captured: "촬영",
  digitized: "디지털화",
  gps: "GPS 시각",
  "archive-entry-modified": "압축 항목 수정",
  "last-logon": "마지막 로그온",
  "password-last-set": "암호 마지막 변경",
  "last-failed-logon": "마지막 로그온 실패",
  "failed-logon": "로그온 실패",
  "session-record": "로그인·세션 기록",
  "account-expires": "계정 만료",
  "target-created": "대상 생성",
  "target-modified": "대상 수정",
  "target-accessed": "대상 접근",
  "last-used": "마지막 사용",
  // R3 O1: Office MRU open time, PCA (Program Compatibility Assistant) event time.
  "last-opened": "마지막 열기",
  "pca-event": "PCA 이벤트",
  "last-updated": "마지막 갱신",
  expires: "만료",
  "event-time": "이벤트",
  upload: "업로드",
  started: "시작",
  ended: "종료",
  "logon-start": "로그온 시작",
  "logon-end": "로그오프",
  "last-modified": "마지막 수정",
  "last-accessed": "마지막 접근",
  "key-last-written": "키 마지막 기록",
  observed: "관측",
  // Filesystem / registry / system (core/timeline.py TIMELINE_FIELD_MAP).
  "si-created": "SI 생성",
  "si-modified": "SI 수정",
  "si-mft-modified": "SI MFT 변경",
  "si-accessed": "SI 접근",
  "fn-created": "FN 생성",
  "fn-modified": "FN 수정",
  "fn-accessed": "FN 접근",
  "fn-mft-modified": "FN MFT 변경",
  "file-modified": "파일 수정",
  "volume-created": "볼륨 생성",
  "usn-change": "USN 변경",
  // macOS LSQuarantineEvent (artifacts/macos.py extract_quarantine_rows): when the app
  // downloaded/received the file and macOS attached the quarantine flag.
  "quarantine-added": "내려받음(격리 등록)",
  "hive-last-written": "하이브 마지막 기록",
  "last-written-recovered": "키 마지막 기록(복구)",
  "item-created": "항목 생성",
  "item-modified": "항목 수정",
  "item-accessed": "항목 접근",
  "destlist-last-modified": "점프 목록 마지막 수정",
  "indexed-created": "색인 생성",
  "indexed-modified": "색인 수정",
  "indexed-accessed": "색인 접근",
  "srum-record": "SRUM 기록",
  "os-installed": "OS 설치",
  "account-created": "계정 생성",
  "password-set": "암호 설정",
  logon: "로그온",
  logoff: "로그오프",
  deleted: "삭제",
  disabled: "사용 안 함 설정",
  crash: "크래시",
  "process-created": "프로세스 생성",
  "memory-dump-written": "메모리 덤프 작성",
  "message-residue": "메모리 메시지 잔존",
  notification: "알림",
  "note-created": "메모 생성",
  "note-updated": "메모 수정",
  "gps-fix": "GPS 측위",
  // Browser (R2 browser depth, cache, WebCache).
  "download-started": "다운로드 시작",
  "download-ended": "다운로드 완료",
  "search-url-last-visited": "검색 URL 마지막 방문",
  "ai-usage-visited": "AI 서비스 방문",
  "bookmark-added": "북마크 추가",
  added: "추가",
  navigated: "이동",
  "profile-created": "프로필 생성",
  "profile-last-active": "프로필 마지막 활동",
  "cookie-created": "쿠키 생성",
  "cookie-accessed": "쿠키 접근",
  "login-created": "로그인 정보 생성",
  "login-used": "로그인 정보 사용",
  "cache-request": "캐시 요청",
  "cache-response": "캐시 응답",
  "cache-created": "캐시 생성",
  "cache-last-used": "캐시 마지막 사용",
  "cache-stored": "캐시 저장",
  // Favicons: 아이콘을 받아온 때이지 페이지를 본 때가 아니다.
  "favicon-updated": "아이콘 갱신",
  "favicon-requested": "아이콘 요청",
  // Web storage (Local Storage / Session Storage / IndexedDB) keeps no per-entry
  // time: the row's time is the store file's mtime.
  "source-file-modified": "원본 파일 수정",
  // Messenger / e-mail (R2 communication).
  sent: "발신",
  received: "수신",
  message: "메시지",
  call: "통화",
  // WHY: artifact kinds: Phone databases read directly (artifacts/mobile_native).
  recorded: "기록",
  downloaded: "내려받음",
  uninstalled: "앱 삭제",
  "last-seen": "마지막으로 봄",
  trashed: "휴지통으로 옮김",
  located: "위치 기록",
  edited: "편집",
  server: "서버 수신",
  start: "시작",
  end: "종료",
  // Agent hub lanes and requests (artifacts/ai_agent_cataly.py), dori lanes and backlog items
  // (artifacts/ai_agent_dori.py).
  opened: "열림",
  closed: "닫힘",
  "status-changed": "상태 변경",
  reported: "레인 보고",
  checkpoint: "체크포인트",
  "cost-recorded": "사용량 기록",
  worklog: "워크로그",
  lesson: "교훈 기록",
  queued: "전달 대기 등록",
  "delivery-attempted": "전달 시도",
  "root-posted": "스레드 첫 메시지",
  "reply-seen": "마지막으로 본 답글",
  reviewed: "리뷰 판정",
  paused: "일시 정지",
  migrated: "세션 이전",
  // AI coding-agent transcripts (artifacts/ai_agents.py).
  "tool-call": "도구 호출",
  "tool-result": "도구 결과",
  // agent-log rows (timeline.py maps them to "written", not journald's "logged").
  written: "에이전트 로그",
  // herdr layouts and agent-detection checks (artifacts/ai_agent_herdr.py).
  "layout-preserved": "패널 배치 사본 보관",
  "detection-checked": "감지 규칙 확인",
  // Orca Bots cloud profile and session file (artifacts/ai_agent_orca.py).
  linked: "계정 연결",
  "session-saved": "세션 저장",
  // KakaoTalk shared picture: the time is read from the file name (local time, zone unknown).
  saved: "저장(파일 이름)",
  // Cloud sync (cloud_sync.py: f"cloud-{operation}" over OPERATION_LABELS, plus item times).
  "cloud-upload": "클라우드 업로드",
  "cloud-download": "클라우드 다운로드",
  "cloud-delete": "클라우드 삭제",
  "cloud-rename": "클라우드 이름 변경",
  "cloud-share": "클라우드 공유",
  "cloud-unshare": "클라우드 공유 해제",
  "cloud-sign-in": "클라우드 계정 로그인",
  "cloud-sign-out": "클라우드 계정 로그아웃",
  "local-change": "PC에서 변경 감지",
  "transfer-started": "동기화 시작",
  "cloud-modified": "클라우드 수정",
  "cloud-viewed": "클라우드 열람",
  "cloud-shared-with-me": "나와 공유됨",
  // DriveFS local copy times (timeline.py cloud-sync-file).
  "sync-local-created": "로컬 사본 생성",
  "local-created": "로컬 사본 생성",
  "local-accessed": "로컬 사본 접근",
  "sync-local-accessed": "로컬 사본 접근",
  // R5 L3: Google Analytics cookies, P2P (torrent / eMule), adb backup members.
  "ga-current-visit": "GA 현재 방문",
  "ga-previous-visit": "GA 이전 방문",
  "ga-first-visit": "GA 첫 방문",
  "ga-campaign-set": "GA 유입 기록",
  "torrent-created": "토렌트 작성",
  "transfer-added": "전송 추가",
  "transfer-completed": "전송 완료",
  "part-file-date": "임시 파일 날짜",
  "last-shared": "마지막 공유",
  "file-date": "파일 날짜",
  "member-modified": "백업 항목 수정",
  "last-seen-complete": "완전 소스 마지막 확인",
  // Packet captures (artifacts/network_capture).
  "first-packet": "첫 패킷",
  "last-packet": "마지막 패킷",
  "connection-start": "통신 시작",
  "dns-query": "DNS 질의",
  "http-request": "HTTP 요청",
  // Timeline canonical forms (core/timeline.py canonical_label strips the type noun:
  // p2p-transfer "transfer-completed" -> "completed", phone-link-photo "photo-synced" -> "synced",
  // cloud-sync-event "cloud-delete" -> "delete").
  completed: "완료",
  synced: "동기화",
  download: "다운로드",
  delete: "삭제",
  rename: "이름 변경·이동",
  share: "공유",
  "sign-in": "계정 로그인",
  "sign-out": "계정 로그아웃",
  // R5 L3 Phone Link (phone_link.py row timestamp_kind).
  "call-start": "통화 시작",
  "photo-taken": "사진 촬영",
  "photo-synced": "사진 동기화",
};

/**
 * Korean label of a time kind. Numbered run times ("run-3", Prefetch's 8 slots) read
 * "실행 3회차"; other numbered kinds "<label> N"; unknown kinds are returned as written.
 */
export function timestampKindLabel(kind: string): string {
  if (!kind) return "";
  const direct = TIMESTAMP_KIND_LABELS[kind] ?? TIMESTAMP_KIND_LABELS[kind.replace(/_/g, "-")];
  if (direct) return direct;
  const numbered = /^(.*)-(\d+)$/.exec(kind);
  if (numbered?.[1] && TIMESTAMP_KIND_LABELS[numbered[1]]) {
    return numbered[1] === "run"
      ? `실행 ${numbered[2]}회차`
      : `${TIMESTAMP_KIND_LABELS[numbered[1]]} ${numbered[2]}`;
  }
  return kind;
}
