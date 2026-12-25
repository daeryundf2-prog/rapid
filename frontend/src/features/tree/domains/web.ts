import { a, CLOUD_SYNC_CROSS_NOTE, type DomainDef, run } from "./targets";

export const WEB_DOMAIN: DomainDef = {
  id: "web",
  label: "웹·브라우저",
  icon: "globe",
  nodes: [
    { id: "web-all", label: "브라우저 전체", target: a("browser") },
    {
      id: "web-history",
      label: "히스토리",
      target: a("browser", ["browser-history", "browser-visit"]),
      typeLabels: { "browser-history": "방문 URL", "browser-visit": "방문 기록" },
    },
    {
      id: "web-phone-history",
      label: "휴대폰 방문 기록",
      target: a("mobile-native", ["browser-history", "browser-visit"]),
      typeLabels: { "browser-history": "방문 URL", "browser-visit": "방문 기록" },
    },
    { id: "web-phone-search", label: "휴대폰 검색어", target: a("mobile-native", ["browser-search"]) },
    {
      id: "web-phone-downloads",
      label: "휴대폰 다운로드",
      target: a("mobile-native", ["browser-download"]),
    },
    { id: "web-downloads", label: "다운로드", target: a("browser", ["browser-download"]) },
    {
      id: "web-downloads-macos",
      label: "다운로드(macOS)",
      target: a("macos-system", ["macos-browser-history-downloads"]),
    },
    { id: "web-search", label: "검색어", target: a("browser", ["browser-search"]) },
    {
      id: "web-deleted-rows",
      label: "지워진 DB 행",
      target: a("browser", ["sqlite-deleted-record"]),
      note: "DB에서 지워졌지만 파일의 빈 자리에 남아 있던 행입니다. 지금의 기록이 아니며, 일부 값이 덮어써진 행은 확인할 수 없는 값을 따로 적습니다",
    },
    { id: "web-cookies", label: "쿠키", target: a("browser", ["browser-cookie"]) },
    { id: "web-logins", label: "저장된 로그인", target: a("browser", ["browser-login"]) },
    {
      id: "web-autofill",
      label: "자동완성",
      target: a("browser", ["browser-autofill", "browser-credit-card", "browser-autofill-address"]),
      typeLabels: {
        "browser-autofill": "자동완성 항목",
        "browser-credit-card": "저장된 카드(메타데이터)",
        "browser-autofill-address": "저장된 주소",
      },
    },
    {
      id: "web-bookmarks",
      label: "북마크",
      target: a("browser", ["browser-bookmark", "browser-omnibox-shortcut", "browser-top-site"]),
      typeLabels: {
        "browser-bookmark": "북마크",
        "browser-omnibox-shortcut": "주소창 바로가기",
        "browser-top-site": "자주 가는 사이트",
      },
    },
    { id: "web-sessions", label: "세션", target: a("browser", ["browser-session-tab"]) },
    // 방문 기록을 지워도 Favicons 는 따로 남는다: 지워진 뒤 "어느 사이트에 갔나" 의 마지막 흔적.
    {
      id: "web-favicons",
      label: "사이트 아이콘(기록 삭제 후 잔존)",
      target: a("browser", ["browser-favicon-mapping"]),
    },
    { id: "web-extensions", label: "확장", target: a("browser", ["browser-extension"]) },
    { id: "web-profile", label: "프로필 계정", target: a("browser", ["browser-profile-account"]) },
    {
      id: "web-anomaly",
      label: "이상/오류",
      target: a("browser", ["browser-acquisition-anomaly", "browser-parse-error"]),
      detail: true,
      typeLabels: { "browser-acquisition-anomaly": "취득 이상", "browser-parse-error": "파싱 오류" },
    },
    {
      id: "web-cache",
      label: "IE 기록 파일(WebCache·index.dat)",
      target: a("browser", ["webcachev01-ese-file", "msiecf-file"]),
      typeLabels: {
        "webcachev01-ese-file": "WebCacheV01.dat 파일",
        "msiecf-file": "index.dat 파일(IE 4~9)",
      },
    },
    // r2 M3: decoded Chromium Simple Cache / blockfile / CacheStorage entries and WebCache Content rows.
    { id: "web-cache-entries", label: "캐시 항목", target: a("browser", ["browser-cache-entry"]) },
    // Local Storage / Session Storage / IndexedDB key-value candidates: where a web app
    // keeps login tokens, user ids and cached web mail / messenger bodies.
    {
      id: "web-storage-entries",
      label: "웹 저장소 항목",
      target: a("browser", ["browser-web-storage-entry"]),
    },
    {
      id: "web-storage-origins",
      label: "웹 저장소 출처별 요약",
      target: a("browser", ["browser-web-storage-origin"]),
      detail: true,
    },
    {
      // WebCacheV01 container rows reuse the browser row types: a server-filtered view
      // (`browser=ie-edge-legacy`), counted from `/tree` field_type_counts.browser.
      id: "web-legacy-ie",
      label: "레거시 Edge/IE(WebCache·index.dat)",
      target: {
        ...a("browser", ["browser-history", "browser-cache-entry", "browser-cookie", "browser-download"]),
        cols: ["details.webcache_container"],
        fields: { browser: ["ie-edge-legacy"] },
      },
      typeLabels: {
        "browser-history": "방문 기록(History·MSHist)",
        "browser-cache-entry": "캐시(Content)",
        "browser-cookie": "쿠키(Cookies)",
        "browser-download": "다운로드(iedownload)",
      },
    },
    {
      id: "web-upload-candidates",
      label: "웹메일·웹하드 업로드 후보",
      target: a("browser", ["web-upload-candidate"]),
    },
    {
      id: "web-ai",
      label: "AI 서비스 사용",
      target: a("browser", ["browser-ai-usage", "browser-ai-conversation"]),
      typeLabels: { "browser-ai-usage": "AI 서비스 방문", "browser-ai-conversation": "AI 대화 후보" },
    },
    {
      id: "web-storage",
      label: "저장소 인벤토리",
      target: a("browser", [
        "browser-storage-inventory",
        "browser-cache-inventory",
        "browser-cookie-store-inventory",
        "browser-credential-store-inventory",
        "browser-extension-inventory",
        "browser-session-storage-inventory",
        "browser-sync-inventory",
      ]),
      typeLabels: {
        "browser-storage-inventory": "브라우저 저장소 목록",
        "browser-cache-inventory": "브라우저 캐시 목록",
        "browser-cookie-store-inventory": "쿠키 저장소 목록",
        "browser-credential-store-inventory": "자격 증명 저장소 목록",
        "browser-extension-inventory": "확장 프로그램 목록",
        "browser-session-storage-inventory": "세션 저장소 목록",
        "browser-sync-inventory": "동기화 데이터 목록",
      },
      detail: true,
    },
    {
      // One aggregate row per profile (history + downloads); the timeline uses the rows' own times.
      id: "web-history-downloads",
      label: "히스토리·다운로드 집계",
      target: a("browser", ["browser-history-downloads"]),
      detail: true,
    },
    {
      id: "web-cloud-sync",
      label: "클라우드 저장소 동기화(브라우저 측 DB)",
      target: a("browser", ["desktop-cloud-sync-db", "desktop-cloud-sync-row-candidate"]),
      typeLabels: {
        "desktop-cloud-sync-db": "클라우드 동기화 DB",
        "desktop-cloud-sync-row-candidate": "클라우드 동기화 행 후보",
      },
      note: CLOUD_SYNC_CROSS_NOTE,
    },
    // --- R5 L3: GA cookies, P2P / torrent, URL carving --------------------------------------
    {
      id: "web-analytics-cookies",
      label: "방문 분석 쿠키(Google Analytics)",
      target: a("browser", ["browser-analytics-cookie"]),
      note: "__utma·__utmz·_ga 쿠키의 방문 시각·세션 수·유입 출처·검색어만 보여 줍니다(클라이언트 ID는 저장하지 않음)",
    },
    {
      id: "web-location-urls",
      label: "지도 URL 위치 후보",
      target: a("browser", ["location-url-candidate"]),
      crossRef: true,
    },
    {
      id: "web-p2p",
      label: "P2P·토렌트",
      target: a("p2p"),
      children: [
        { id: "web-p2p-transfers", label: "전송 기록", target: a("p2p", ["p2p-transfer"]), lead: true },
        { id: "web-p2p-torrents", label: "토렌트 파일", target: a("p2p", ["p2p-torrent"]) },
        { id: "web-p2p-shared", label: "eMule 공유·완료 파일", target: a("p2p", ["p2p-shared-file"]) },
        { id: "web-p2p-search", label: "P2P 검색어", target: a("p2p", ["p2p-search-term"]) },
        { id: "web-p2p-config", label: "클라이언트 설정", target: a("p2p", ["p2p-client-config"]) },
        {
          id: "web-p2p-errors",
          label: "읽기 오류",
          target: a("p2p", ["p2p-parse-error"]),
          detail: true,
        },
      ],
    },
    {
      id: "web-network-capture",
      label: "네트워크 캡처(pcap)",
      target: a("network-capture"),
      children: [
        {
          id: "web-network-http",
          label: "HTTP 요청",
          target: a("network-capture", ["network-http-request"]),
          lead: true,
        },
        { id: "web-network-dns", label: "DNS 질의", target: a("network-capture", ["network-dns-query"]) },
        {
          id: "web-network-conversations",
          label: "통신 상대",
          target: a("network-capture", ["network-conversation"]),
        },
        {
          id: "web-network-files",
          label: "캡처 파일",
          target: a("network-capture", ["network-capture-file"]),
        },
      ],
    },
    { id: "web-carved-urls", label: "URL 카빙 후보(페이지 파일·미할당)", target: run("url-carve") },
  ],
};
