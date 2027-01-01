import { AMCACHE_EVIDENCE_TYPES, AMCACHE_TYPE_LABELS, pickLabels, SEARCH_INDEX_ITEM_LABELS } from "./labels";
import { a, CARVED_KINDS, CARVED_LABEL, carved, type DomainDef, PCA_CROSS_NOTE } from "./targets";

export const EXECUTION_DOMAIN: DomainDef = {
  id: "execution",
  label: "실행 흔적",
  icon: "play",
  nodes: [
    { id: "exec-prefetch", label: "Prefetch", target: a("windows-prefetch", ["prefetch-file"]) },
    {
      id: "exec-linux-shell-history",
      label: "Linux 셸 명령 이력",
      target: a("linux-system", ["linux-shell-history"]),
    },
    {
      id: "exec-macos-shell-history",
      label: "macOS 셸 명령 이력",
      target: a("macos-system", ["macos-shell-history"]),
    },
    {
      id: "exec-carved",
      label: `실행 파일(PE) ${CARVED_LABEL}`,
      target: carved([...CARVED_KINDS.executables]),
    },
    {
      id: "exec-prefetch-invalid",
      label: "읽지 못한 Prefetch",
      target: a("windows-prefetch", ["prefetch-invalid-content"]),
    },
    {
      id: "exec-prefetch-refs",
      label: "Prefetch 참조 경로",
      target: a("windows-prefetch", ["prefetch-reference"]),
      detail: true,
    },
    {
      id: "exec-superfetch",
      label: "SuperFetch(Ag*.db)",
      target: a("windows-prefetch", ["superfetch-db"]),
      note: "SysMain이 Prefetch 폴더에 남기는 비공개 포맷 파일입니다. 파일 인벤토리와 경계 있는 문자열 후보만 보여 줍니다",
    },
    {
      id: "exec-superfetch-candidates",
      label: "SuperFetch 경로 후보(증거 아님)",
      target: a("windows-prefetch", ["superfetch-path-candidate"]),
      detail: true,
      nonEvidence: true,
    },
    { id: "exec-all", label: "실행 흔적 전체", target: a("windows-execution") },
    {
      id: "exec-amcache",
      label: "Amcache",
      target: a("windows-execution", AMCACHE_EVIDENCE_TYPES),
      typeLabels: AMCACHE_TYPE_LABELS,
      note: "Windows가 파일을 목록에 올린 기록입니다. 파일이 있었다는 뜻이며, 이것만으로 실행했다고 볼 수 없습니다",
      children: [
        {
          id: "exec-amcache-files",
          label: "응용 프로그램 파일",
          target: a("windows-execution", ["amcache-schema-row"]),
        },
        {
          id: "exec-amcache-drivers",
          label: "드라이버",
          target: a("windows-execution", ["amcache-driver-binary", "amcache-driver-package"]),
          typeLabels: pickLabels(AMCACHE_TYPE_LABELS, ["amcache-driver-binary", "amcache-driver-package"]),
        },
        {
          id: "exec-amcache-devices",
          label: "장치",
          target: a("windows-execution", ["amcache-device-pnp", "amcache-device-container"]),
          typeLabels: pickLabels(AMCACHE_TYPE_LABELS, ["amcache-device-pnp", "amcache-device-container"]),
        },
        {
          id: "exec-amcache-shortcuts",
          label: "바로가기",
          target: a("windows-execution", ["amcache-application-shortcut"]),
        },
        {
          id: "exec-amcache-census",
          label: "센서스",
          target: a("windows-execution", ["amcache-device-census"]),
        },
        {
          id: "exec-amcache-hive",
          label: "하이브 파일",
          target: a("windows-execution", ["amcache-hive", "amcache-inventory-row"]),
          detail: true,
          typeLabels: { "amcache-hive": "Amcache 하이브", "amcache-inventory-row": "기타 인벤토리 행" },
        },
      ],
    },
    {
      id: "exec-shimcache",
      label: "ShimCache(존재 흔적)",
      target: a("windows-execution", ["shimcache-schema-entry"]),
      note: "Windows가 확인한 파일의 목록이며 그 파일을 실행했다는 증거가 아닙니다. 시각은 파일 수정 시각입니다",
    },
    {
      id: "exec-bam",
      label: "UserAssist/BAM",
      target: a("windows-execution", ["bam-schema-entry", "userassist-schema-entry"]),
      typeLabels: { "bam-schema-entry": "BAM", "userassist-schema-entry": "UserAssist" },
    },
    {
      id: "exec-strings",
      label: "문자열 후보(증거 아님)",
      target: a("windows-execution", [
        "amcache-string-candidate",
        "shimcache-string-candidate",
        "bam-string-candidate",
      ]),
      typeLabels: {
        "amcache-string-candidate": "Amcache 문자열 후보",
        "shimcache-string-candidate": "ShimCache 문자열 후보",
        "bam-string-candidate": "BAM 문자열 후보",
      },
      nonEvidence: true,
    },
    // LNK 와 Jump List 항목은 카탈로그에서 서로 다른 계열(shortcut · jumplist)이다. 한 노드에
    // 섞으면 familyForTypes 가 비어 요약 4열로 떨어져, 대상 경로·볼륨 시리얼·머신 ID 가
    // 첫 화면에서 사라진다. 노드를 둘로 나눠 각자 자기 열을 쓴다.
    {
      id: "exec-lnk",
      label: "LNK 바로가기",
      target: a("recent-files", ["recent-shortcut", "shell-shortcut"]),
      typeLabels: {
        "recent-shortcut": "최근 항목 바로가기",
        "shell-shortcut": "바탕화면·시작 메뉴 바로가기",
      },
    },
    {
      id: "exec-jumplist-entries",
      label: "Jump List 항목",
      target: a("recent-files", ["jumplist-entry"]),
      typeLabels: {
        "jumplist-entry": "Jump List 항목",
      },
    },
    {
      id: "exec-jumplist-files",
      label: "Jump List 파일",
      target: a("recent-files", ["jumplist-automatic", "jumplist-custom"]),
      typeLabels: {
        "jumplist-automatic": "자동 Jump List 파일",
        "jumplist-custom": "사용자 지정 Jump List 파일",
      },
      detail: true,
    },
    {
      id: "exec-lnk-invalid",
      label: "비정상 바로가기",
      target: a("recent-files", ["recent-shortcut-invalid-content", "shell-shortcut-invalid-content"]),
      typeLabels: {
        "recent-shortcut-invalid-content": "비정상 최근 항목 바로가기",
        "shell-shortcut-invalid-content": "비정상 바탕화면·시작 메뉴 바로가기",
      },
    },
    { id: "exec-claude-code", label: "Claude Code 사용 기록", target: a("claude-code") },
    { id: "exec-codex-cli", label: "Codex CLI 사용 기록", target: a("codex-cli") },
    { id: "exec-gemini-cli", label: "Gemini CLI 사용 기록", target: a("gemini-cli") },
    { id: "exec-omp-pi", label: "omp·pi·senpi·OmO 사용 기록", target: a("omp-pi") },
    { id: "exec-editor-chat", label: "Cursor·VS Code 대화 기록", target: a("editor-chat") },
    { id: "exec-agent-mcp", label: "코딩 에이전트 MCP 서버 설정", target: a("agent-mcp") },
    { id: "exec-cataly-hub", label: "Cataly 허브 기록", target: a("cataly-hub") },
    { id: "exec-dori-state", label: "dori 레인·워크로그 기록", target: a("dori-state") },
    { id: "exec-herdr-sessions", label: "herdr 패널·세션 기록", target: a("herdr-sessions") },
    { id: "exec-orca-bots", label: "Orca 봇·작업 기록", target: a("orca-bots") },
    { id: "exec-search-index", label: "Windows 검색 색인", target: a("windows-search-index") },
    {
      id: "exec-search-index-items",
      label: "Windows 검색 색인의 파일·웹 페이지·메모",
      target: a("windows-search-index", Object.keys(SEARCH_INDEX_ITEM_LABELS)),
      typeLabels: SEARCH_INDEX_ITEM_LABELS,
      children: [
        {
          id: "exec-search-index-missing",
          label: "지금 증거에 없는 파일",
          target: a("windows-search-index", ["windows-search-missing-file"]),
          note: "검색 색인에는 이름·시각·본문 앞부분이 남았지만 지금 증거의 폴더에는 없는 파일입니다",
        },
        {
          id: "exec-search-index-files",
          label: "색인된 파일·폴더",
          target: a("windows-search-index", ["windows-search-indexed-file"]),
          note: "증거에 그대로 있는 파일과, 있는지 확인하지 못한 파일입니다",
        },
        {
          id: "exec-search-index-pages",
          label: "색인된 웹 페이지",
          target: a("windows-search-index", ["windows-search-indexed-page"]),
        },
        {
          id: "exec-search-index-notes",
          label: "색인된 메모",
          target: a("windows-search-index", ["windows-search-indexed-note"]),
        },
      ],
    },
    {
      id: "exec-powershell",
      label: "PowerShell 히스토리",
      target: a("windows-execution", ["powershell-history-command"]),
    },
    {
      id: "exec-srum",
      label: "SRUM",
      target: a("windows-execution", [
        "srum-network-usage",
        "srum-app-resource-usage",
        "srum-row-candidate",
        "srum-database-file",
      ]),
      typeLabels: {
        "srum-row-candidate": "SRUM 행 후보",
        "srum-database-file": "SRUM 데이터베이스 파일",
      },
    },
    // r3 O1: PCA (text files: windows-execution; Compatibility Assistant\Store: windows-registry) and
    // FeatureUsage. One node per kind; Korean-sorted block.
    {
      id: "exec-feature-usage",
      label: "작업 표시줄 사용(FeatureUsage)",
      target: { ...a("windows-registry", ["execution-feature-usage"]), cols: ["details.user"] },
    },
    {
      id: "exec-recent-apps",
      label: "RecentApps 실행 프로그램",
      target: { ...a("windows-registry", ["recent-apps-entry"]), cols: ["details.user"] },
      note: "Windows 10 1607~1709에서만 기록되는 키입니다. 이후 버전 이미지의 값은 남아 있는 과거 기록입니다",
    },
    {
      id: "exec-recent-apps-items",
      label: "RecentApps 최근 항목",
      target: { ...a("windows-registry", ["recent-apps-item"]), cols: ["details.user"] },
      detail: true,
    },
    {
      id: "exec-pca-files",
      label: "프로그램 호환성 도우미(PCA 기록 파일)",
      target: a("windows-execution", ["execution-pca"]),
      note: PCA_CROSS_NOTE,
    },
    {
      id: "exec-pca-registry",
      label: "프로그램 호환성 도우미(PCA 레지스트리)",
      target: a("windows-registry", ["execution-pca"]),
      note: PCA_CROSS_NOTE,
    },
  ],
};
