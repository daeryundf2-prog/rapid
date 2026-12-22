import { type FieldDef, t } from "./model";

export const BROWSER_VISIT_CORE: FieldDef[] = [
  t(["timestamp", "visit_time"], "방문 시각", "visited"),
  { key: ["url"], label: "URL", format: "url" },
  { key: ["title"], label: "제목" },
  { key: ["visit_count"], label: "방문 수", format: "number" },
  { key: ["typed_count"], label: "직접 입력 수", format: "number" },
  { key: ["transition_core", "transition"], label: "전환" },
  { key: ["transition_qualifiers"], label: "전환 한정자" },
  { key: ["from_url"], label: "이전 URL", format: "url" },
  { key: ["external_referrer_url"], label: "외부 참조 URL", format: "url" },
  { key: ["visit_duration_seconds", "visit_duration_micros"], label: "머문 시간" },
  { key: ["visit_time_raw"], label: "방문 시각(원문 WebKit)", format: "mono" },
  { key: ["domain"], label: "도메인" },
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
  { key: ["user"], label: "사용자" },
];

export const BROWSER_DOWNLOAD_CORE: FieldDef[] = [
  t(["started_at", "timestamp"], "다운로드 시작", "download-start"),
  t(["ended_at"], "다운로드 완료", "download-end"),
  { key: ["source_url", "url"], label: "URL", format: "url" },
  { key: ["tab_url"], label: "탭 URL", format: "url" },
  { key: ["referrer", "tab_referrer_url", "site_url"], label: "참조 URL", format: "url" },
  { key: ["target_path", "current_path"], label: "대상 경로", format: "path" },
  { key: ["total_bytes", "received_bytes"], label: "크기", format: "bytes" },
  { key: ["state_name", "state"], label: "상태" },
  { key: ["danger_type_name", "danger_type"], label: "위험 판정" },
  { key: ["interrupt_reason"], label: "중단 사유" },
  { key: ["opened"], label: "열림" },
  { key: ["mime_type", "original_mime_type"], label: "MIME" },
  { key: ["url_chain"], label: "URL 체인" },
  t(["last_accessed_at"], "마지막 열람", "last-accessed"),
  { key: ["by_extension_name", "by_extension_id"], label: "확장 프로그램" },
  { key: ["guid"], label: "GUID", format: "mono" },
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
  { key: ["user"], label: "사용자" },
];

export const BROWSER_HISTORY_CORE: FieldDef[] = [
  t(["timestamp"], "마지막 방문", "last-visited"),
  { key: ["url"], label: "URL", format: "url" },
  { key: ["title"], label: "제목" },
  { key: ["visit_count"], label: "방문 수", format: "number" },
  { key: ["typed_count"], label: "직접 입력 수", format: "number" },
  { key: ["hidden"], label: "숨김" },
  { key: ["last_visit_time_raw"], label: "마지막 방문(원문 WebKit)", format: "mono" },
  { key: ["domain"], label: "도메인" },
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
  { key: ["user"], label: "사용자" },
  { key: ["history_count"], label: "방문 기록 수", format: "number" },
  { key: ["download_count"], label: "다운로드 수", format: "number" },
  { key: ["top_domains"], label: "상위 도메인" },
];

export const BROWSER_COOKIE_CORE: FieldDef[] = [
  { key: ["host", "host_key"], label: "호스트" },
  { key: ["name"], label: "쿠키 이름" },
  { key: ["path"], label: "경로" },
  t(["created_at", "timestamp"], "생성", "created"),
  t(["last_accessed_at"], "마지막 접근", "last-accessed"),
  t(["last_updated_at"], "마지막 갱신", "last-updated"),
  t(["expires_at"], "만료", "expires"),
  { key: ["session_cookie"], label: "세션 쿠키" },
  { key: ["is_persistent"], label: "영구 쿠키" },
  { key: ["is_secure"], label: "Secure" },
  { key: ["is_httponly"], label: "HttpOnly" },
  { key: ["samesite"], label: "SameSite" },
  { key: ["value_present"], label: "값 있음" },
  { key: ["value_encrypted"], label: "값 암호화" },
  { key: ["top_frame_site_key"], label: "최상위 사이트" },
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
];

export const BROWSER_LOGIN_CORE: FieldDef[] = [
  { key: ["origin", "action_url", "signon_realm"], label: "사이트", format: "url" },
  { key: ["username", "display_name"], label: "사용자 이름" },
  t(["date_created", "timestamp"], "저장", "created"),
  t(["date_last_used"], "마지막 사용", "last-used"),
  t(["date_password_modified"], "암호 변경", "modified"),
  t(["date_synced"], "동기화", "last-updated"),
  { key: ["times_used"], label: "사용 횟수", format: "number" },
  { key: ["password_stored"], label: "암호 저장됨" },
  { key: ["blacklisted_by_user"], label: "저장 안 함(사용자)" },
  { key: ["federation_url"], label: "연동 URL", format: "url" },
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
];

export const BROWSER_SEARCH_CORE: FieldDef[] = [
  t(["timestamp"], "검색 시각", "visited"),
  { key: ["term", "normalized_term"], label: "검색어" },
  { key: ["url"], label: "URL", format: "url" },
  { key: ["title"], label: "제목" },
  { key: ["search_engine_host"], label: "검색 엔진" },
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
];

export const BROWSER_BOOKMARK_CORE: FieldDef[] = [
  { key: ["name", "title"], label: "제목" },
  { key: ["url"], label: "URL", format: "url" },
  { key: ["folder"], label: "폴더" },
  t(["date_added", "timestamp"], "추가", "created"),
  t(["date_last_used"], "마지막 사용", "last-used"),
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
];

export const BROWSER_EXTENSION_CORE: FieldDef[] = [
  { key: ["name"], label: "확장 이름" },
  { key: ["extension_id"], label: "확장 ID", format: "mono" },
  { key: ["version"], label: "버전" },
  { key: ["description"], label: "설명" },
  { key: ["permissions", "active_api_permissions"], label: "권한" },
  { key: ["state", "disable_reasons"], label: "상태" },
  t(["install_time", "timestamp"], "설치", "installed"),
  t(["last_update_time"], "마지막 갱신", "last-updated"),
  { key: ["from_webstore"], label: "웹 스토어 설치" },
  { key: ["location_name", "location"], label: "설치 출처" },
  { key: ["was_installed_by_default"], label: "기본 설치" },
  { key: ["manifest_path"], label: "매니페스트 경로", format: "path" },
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
];

export const BROWSER_AUTOFILL_CORE: FieldDef[] = [
  { key: ["field_name", "field_id", "name"], label: "입력란" },
  { key: ["domain"], label: "도메인" },
  { key: ["value_preview"], label: "값(마스킹)" },
  { key: ["mask_reason"], label: "마스킹 사유" },
  { key: ["value_length"], label: "값 길이", format: "number" },
  { key: ["value_sha256"], label: "값 SHA-256", format: "mono" },
  { key: ["use_count"], label: "사용 횟수", format: "number" },
  t(["date_created", "timestamp"], "생성", "created"),
  t(["date_last_used"], "마지막 사용", "last-used"),
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
];

// Local Storage / Session Storage / IndexedDB: the value is the evidence, so the
// preview comes right after the key; 원본 파일 + 원본 오프셋 locate the whole value.
export const BROWSER_WEB_STORAGE_CORE: FieldDef[] = [
  { key: ["origin"], label: "출처 (Origin)" },
  { key: ["store_kind"], label: "저장소 종류" },
  { key: ["storage_key", "storage_key_hex"], label: "키" },
  { key: ["value_preview"], label: "값 미리보기" },
  { key: ["value_length"], label: "값 길이", format: "number" },
  { key: ["value_truncated"], label: "값 잘림" },
  { key: ["value_masked"], label: "값 마스킹됨" },
  { key: ["value_redacted"], label: "값 일부 가림" },
  { key: ["mask_reason"], label: "마스킹·가림 사유" },
  { key: ["value_sha256"], label: "값 SHA-256", format: "mono" },
  { key: ["value_encoding"], label: "값 인코딩" },
  { key: ["value_status"], label: "값 상태" },
  { key: ["origin_source"], label: "출처 판별 근거" },
  { key: ["recovery_method"], label: "복구 방식" },
  { key: ["deleted"], label: "삭제 표식" },
  { key: ["source_file"], label: "원본 파일", format: "path" },
  { key: ["source_offset"], label: "원본 오프셋", format: "number" },
  { key: ["entry_offset"], label: "블록 내 오프셋", format: "number" },
  t(["source_file_modified_at", "timestamp"], "원본 파일 수정", "source-file-modified"),
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
];

export const BROWSER_WEB_STORAGE_ORIGIN_CORE: FieldDef[] = [
  { key: ["origin"], label: "출처 (Origin)" },
  { key: ["store_kind"], label: "저장소 종류" },
  { key: ["entry_count"], label: "항목 수", format: "number" },
  { key: ["value_bytes_total"], label: "값 총 바이트", format: "bytes" },
  { key: ["key_samples"], label: "키 표본" },
  { key: ["deleted_count"], label: "삭제 표식 수", format: "number" },
  { key: ["string_scan_entry_count"], label: "문자열 스캔 항목 수", format: "number" },
  { key: ["entries_truncated"], label: "항목 상한 도달" },
  { key: ["files_truncated"], label: "파일 상한 도달" },
  { key: ["files_read"], label: "읽은 파일 수", format: "number" },
  { key: ["notes"], label: "처리 메모" },
  { key: ["store_path"], label: "저장소 경로", format: "path" },
  t(["source_file_modified_at", "timestamp"], "원본 파일 수정", "source-file-modified"),
  { key: ["browser"], label: "브라우저" },
  { key: ["profile"], label: "프로필" },
];

// 사이트 아이콘 (browser.py chromium_favicon_reader). 방문 기록을 지워도 남는다.
// 시각은 아이콘을 받아온 때이지 페이지를 본 때가 아니다.
export const FAVICON_CORE: FieldDef[] = [
  { key: ["page_url"], label: "사이트 주소" },
  { key: ["icon_url"], label: "아이콘 주소" },
  { key: ["favicon_last_updated"], label: "아이콘 받은 시각", format: "time" },
  { key: ["favicon_last_requested"], label: "마지막 요청", format: "time" },
  { key: ["icon_width"], label: "가로" },
  { key: ["icon_height"], label: "세로" },
  { key: ["icon_bitmap_count"], label: "크기 종류 수" },
  { key: ["icon_type"], label: "아이콘 종류" },
  { key: ["parse_note"], label: "해석 비고" },
];

// 브라우저 프로필·세션 (browser.py). 계정과 탭 복원은 서로 다른 행이지만 같은 시트로 충분하다.
export const BROWSER_PROFILE_CORE: FieldDef[] = [
  { key: ["url"], label: "주소 (URL)" },
  { key: ["title"], label: "제목" },
  { key: ["typed_text"], label: "입력한 글자" },
  { key: ["fill_into_edit"], label: "채워진 값" },
  { key: ["number_of_hits"], label: "선택 횟수" },
  { key: ["url_rank"], label: "순위" },
  { key: ["tab_id"], label: "탭 번호", format: "mono" },
  { key: ["navigation_index"], label: "탐색 순번" },
  { key: ["session_kind"], label: "세션 종류" },
  { key: ["session_file"], label: "세션 파일" },
  { key: ["transition_core"], label: "전이 유형" },
  { key: ["account_emails"], label: "계정 메일" },
  { key: ["gaia_name"], label: "계정 이름" },
  { key: ["gaia_id"], label: "계정 ID", format: "mono" },
  { key: ["edge_account_type"], label: "계정 종류(Edge)" },
  { key: ["sync_has_setup_completed"], label: "동기화 설정 완료" },
  { key: ["sync_requested"], label: "동기화 요청" },
  { key: ["sync_keep_everything_synced"], label: "전체 동기화" },
  { key: ["profile_exit_type"], label: "종료 상태" },
  { key: ["parse_note"], label: "해석 비고" },
];
