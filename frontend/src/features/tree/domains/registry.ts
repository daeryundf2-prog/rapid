import { REGISTRY_NETWORK_TYPE_LABELS, REGISTRY_NETWORK_TYPES } from "./labels";
import { a, type DomainDef, PCA_CROSS_NOTE } from "./targets";

export const REGISTRY_DOMAIN: DomainDef = {
  id: "registry",
  label: "레지스트리",
  icon: "database",
  nodes: [
    {
      id: "reg-explorer",
      label: "레지스트리 탐색기(키·값)",
      target: { collection: "registry" },
      lead: true,
      note: "하이브 → 키 트리, 값 표(형식·데이터·디코딩), 키에서 나온 아티팩트 행으로 이동",
    },
    {
      id: "reg-persistence",
      label: "자동 실행/지속성",
      target: a("windows-registry", ["registry-persistence-entry"]),
    },
    {
      id: "reg-activity",
      label: "사용자 활동(검색어·최근 문서·입력 경로)",
      target: a("windows-registry", ["registry-user-activity"]),
    },
    {
      id: "reg-taskband",
      label: "작업 표시줄 고정 항목(Taskband)",
      target: {
        ...a("windows-registry", ["registry-taskband-pin"]),
        cols: ["details.application", "details.value_name", "details.pin_index", "details.user"],
      },
    },
    {
      id: "reg-taskband-summary",
      label: "작업 표시줄 고정 항목 해석 요약",
      detail: true,
      target: {
        ...a("windows-registry", ["registry-taskband-summary"]),
        cols: [
          "details.value_name",
          "details.decode_status",
          "details.end_status",
          "details.frames_seen",
          "details.pins_decoded",
          "details.undecoded_frames",
        ],
      },
    },
    {
      id: "reg-shellbags",
      label: "ShellBags",
      target: a("windows-shellbags", ["shellbag-entry", "shellbag-hive-summary", "shellbag-key"]),
      typeLabels: {
        "shellbag-entry": "ShellBags 항목",
        "shellbag-hive-summary": "ShellBags 하이브 요약",
        "shellbag-key": "내보낸 키",
      },
    },
    // r3 O1 registry depth (plan r3-os-depth §3.1): Korean-sorted block (Hangul before Latin).
    {
      id: "reg-default-browser",
      label: "기본 브라우저",
      target: a("windows-registry", ["registry-default-browser"]),
    },
    {
      id: "reg-network",
      label: "네트워크·공유·무선",
      target: a("windows-registry", REGISTRY_NETWORK_TYPES),
      typeLabels: REGISTRY_NETWORK_TYPE_LABELS,
      children: [
        {
          id: "reg-network-shares",
          label: "네트워크 공유·매핑 드라이브",
          target: a("windows-registry", ["registry-network-share"]),
        },
        {
          id: "reg-network-profiles",
          label: "네트워크 프로필(NetworkList)",
          target: a("windows-registry", ["registry-network-profile"]),
        },
        {
          id: "reg-network-wlan",
          label: "무선 연결 이력(WLAN)",
          target: a("windows-registry", ["registry-wlan-profile"]),
        },
      ],
    },
    {
      id: "reg-install-state",
      label: "설치 상태(App Paths·MSI)",
      target: a("windows-registry", ["registry-install-state"]),
    },
    {
      id: "reg-known-dlls",
      label: "알려진 DLL(KnownDLLs)",
      target: a("windows-registry", ["registry-known-dll"]),
    },
    {
      id: "reg-office-mru",
      label: "Office 최근 파일(MRU)",
      target: a("windows-registry", ["registry-office-mru"]),
    },
    {
      // Primary node: 실행 흔적 › 프로그램 호환성 도우미(PCA 레지스트리).
      id: "reg-pca",
      label: "프로그램 호환성 도우미(PCA)",
      target: a("windows-registry", ["execution-pca"]),
      crossRef: true,
      note: PCA_CROSS_NOTE,
    },
    {
      id: "reg-keytree",
      label: "키 트리",
      target: a("windows-registry", ["registry-key-tree-node"]),
      detail: true,
    },
    {
      id: "reg-recovery",
      label: "셀 복구",
      target: a("windows-registry", [
        "registry-deleted-cell-candidate",
        "registry-key-recovery-candidate",
        "registry-value-recovery-candidate",
      ]),
      typeLabels: {
        "registry-deleted-cell-candidate": "삭제된 레지스트리 셀 후보",
        "registry-key-recovery-candidate": "레지스트리 키 복구 후보",
        "registry-value-recovery-candidate": "레지스트리 값 복구 후보",
      },
    },
    {
      id: "reg-strings",
      label: "문자열 후보(증거 아님)",
      target: a("windows-registry", ["registry-hive-string-candidate"]),
      nonEvidence: true,
    },
    {
      id: "reg-hives",
      label: "하이브 파일·요약",
      target: a("windows-registry", ["registry-hive", "registry-hive-strings", "registry-summary"]),
      detail: true,
      typeLabels: {
        "registry-hive": "하이브 파일",
        "registry-hive-strings": "하이브 문자열 묶음",
        "registry-summary": "레지스트리 요약",
      },
    },
    // R5 L2: logon banner, Office accounts and Backstage cache.
    {
      id: "reg-logon-banner",
      label: "로그온 배너(법적 고지)",
      target: a("windows-registry", ["registry-logon-banner"]),
    },
    {
      id: "reg-office-identity",
      label: "Office 연결 계정",
      target: a("windows-registry", ["office-identity"]),
    },
    {
      id: "reg-office-backstage",
      label: "Office Backstage 캐시",
      target: a("windows-system", ["office-backstage-item"]),
    },
    { id: "reg-all", label: "레지스트리 전체", target: a("windows-registry"), catchAll: true },
  ],
};
