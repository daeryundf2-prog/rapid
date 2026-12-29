import { a, type DomainDef } from "./targets";

export const OS_DOMAIN: DomainDef = {
  id: "os",
  label: "운영체제·계정",
  icon: "cpu",
  nodes: [
    {
      id: "os-accounts",
      label: "사용자·그룹(SAM)",
      target: a("windows-os-account", [
        "windows-sam-account",
        "windows-sam-group",
        "windows-sam-account-candidate",
        "windows-sam-group-candidate",
      ]),
      typeLabels: {
        "windows-sam-account": "SAM 계정",
        "windows-sam-group": "SAM 그룹",
        "windows-sam-account-candidate": "SAM 계정(reg 내보내기)",
        "windows-sam-group-candidate": "SAM 그룹(reg 내보내기)",
      },
    },
    {
      id: "os-accounts-all",
      label: "OS 계정 전체(하이브·reg 내보내기)",
      target: a("windows-os-account"),
      catchAll: true,
    },
    {
      id: "os-profiles",
      label: "사용자 프로필",
      target: a("windows-os-account", ["windows-user-profile"]),
    },
    { id: "os-system", label: "시스템 정보(Windows)", target: a("windows-system") },
    // hosts 파일: 이름 해석을 가로채는 가장 단순한 수단이고 디스크에 남는다. 기본 윈도우
    // hosts 는 주석뿐이라 항목이 하나라도 있으면 그 자체가 볼 거리다.
    {
      id: "os-hosts-file",
      label: "hosts 파일(이름 해석)",
      target: a("windows-system", ["hosts-entry", "hosts-file"]),
      typeLabels: {
        "hosts-entry": "hosts 항목",
        "hosts-file": "hosts 파일 요약",
      },
    },
    {
      id: "os-sysinfo",
      label: "시스템 정보(레지스트리)",
      target: a("windows-registry", [
        "windows-timezone",
        "windows-computer-name",
        "windows-os-version",
        "windows-control-set",
        "windows-network-interface",
        "windows-profile-list-entry",
        "windows-installed-program",
      ]),
      typeLabels: {
        "windows-timezone": "시간대",
        "windows-computer-name": "컴퓨터 이름",
        "windows-os-version": "OS 버전",
        "windows-control-set": "ControlSet",
        "windows-network-interface": "네트워크 인터페이스",
        "windows-profile-list-entry": "사용자 프로필 목록",
        "windows-installed-program": "설치 프로그램(레지스트리)",
      },
    },
    { id: "os-linux", label: "Linux 시스템", target: a("linux-system") },
    {
      id: "os-linux-users",
      label: "Linux 사용자 계정(passwd)",
      target: a("linux-system", ["linux-user-profile"]),
    },
    {
      id: "os-linux-ssh",
      label: "Linux SSH 키·접속 이력",
      target: a("linux-system", ["linux-ssh-authorized-key", "linux-ssh-known-host"]),
      typeLabels: {
        "linux-ssh-authorized-key": "허용 공개키(authorized_keys)",
        "linux-ssh-known-host": "접속한 호스트(known_hosts)",
      },
    },
    {
      id: "os-linux-containers",
      label: "컨테이너(Docker)",
      target: a("linux-system", ["linux-container-config"]),
    },
    {
      id: "os-linux-sessions",
      label: "Linux 로그인·세션 기록",
      target: {
        ...a("linux-system", ["linux-utmp", "linux-wtmp", "linux-btmp"]),
        cols: [
          "details.user",
          "details.tty",
          "details.host",
          "details.address",
          "details.type_name",
          "details.pid",
          "details.session",
        ],
      },
      typeLabels: {
        "linux-utmp": "현재 세션(utmp)",
        "linux-wtmp": "세션 이력(wtmp)",
        "linux-btmp": "로그인 실패(btmp)",
      },
    },
    {
      id: "os-linux-lastlog",
      label: "사용자별 마지막 로그인(lastlog)",
      target: {
        ...a("linux-system", ["linux-lastlog"]),
        cols: ["details.uid", "details.user", "details.tty", "details.host"],
      },
    },
    {
      id: "os-linux-login-summary",
      label: "Linux 로그인 기록 파싱 요약",
      detail: true,
      target: {
        ...a("linux-system", ["linux-login-accounting-summary"]),
        cols: [
          "details.coverage_status",
          "details.layout",
          "details.rows_emitted",
          "details.damaged_records",
          "details.truncated_records",
          "details.capped",
        ],
      },
    },
    { id: "os-macos", label: "macOS 시스템", target: a("macos-system") },
    {
      id: "os-knowledgec",
      label: "macOS 활동 기록(KnowledgeC)",
      target: a("macos-knowledgec", ["macos-knowledgec-event", "macos-knowledgec-diagnostic"]),
      typeLabels: { "macos-knowledgec-event": "활동 기록", "macos-knowledgec-diagnostic": "수집 진단" },
    },
    {
      id: "os-macos-quarantine",
      label: "macOS 격리 기록(파일 출처)",
      target: a("macos-system", ["macos-quarantine-event"]),
    },
    {
      id: "os-macos-tcc",
      label: "macOS 개인정보 권한(TCC)",
      target: a("macos-system", ["macos-tcc-permission"]),
    },
    {
      id: "os-macos-launch-agent",
      label: "macOS 자동 실행(LaunchAgent)",
      target: a("macos-system", ["macos-launch-agent"]),
    },
    {
      id: "os-macos-login-item",
      label: "macOS 로그인·백그라운드 항목",
      target: a("macos-system", ["macos-login-item"]),
    },
    {
      id: "os-macos-cron",
      label: "macOS 예약 작업(cron)",
      target: a("macos-system", ["macos-cron-entry"]),
    },
    {
      id: "os-macos-install-history",
      label: "macOS 설치 이력",
      target: a("macos-system", ["macos-install-history"]),
    },
    { id: "os-installed", label: "설치 프로그램(Windows)", target: a("windows-system", ["uwp-package"]) },
    {
      id: "os-installed-linux",
      label: "설치 패키지·변경 이력(Linux)",
      target: a("linux-system", ["linux-package", "linux-package-event"]),
      typeLabels: {
        "linux-package": "설치 패키지(dpkg status)",
        "linux-package-event": "패키지 변경 기록(dpkg·apt·dnf 로그)",
      },
    },
    { id: "os-tasks", label: "작업 스케줄러", target: a("windows-system", ["task-scheduler-task"]) },
    // WMI 구독 영속화(T1546.003): OBJECTS.DATA 안 클래스 표식 후보가 먼저, 저장소 파일 인벤토리가 뒤.
    {
      id: "os-wmi-persistence",
      label: "WMI 구독 영속화",
      target: {
        ...a("windows-system", ["wmi-persistence-candidate", "wmi-repository-file"]),
        cols: [
          "details.marker_kind",
          "details.source_offset",
          "details.wql_candidates",
          "details.command_candidates",
          "details.parser_confidence",
          "details.entry_name",
        ],
      },
      typeLabels: {
        "wmi-persistence-candidate": "구독 영속화 후보",
        "wmi-repository-file": "WMI 저장소 파일",
      },
      note: "OBJECTS.DATA에서 찾은 클래스 이름 표식과 그 주변 문자열입니다. 오프셋으로 원본을 확인하고, 필터–소비자 연결은 별도 WMI 파서로 검증하십시오",
    },
    { id: "os-tasks-linux", label: "cron(Linux)", target: a("linux-system", ["linux-cron-entry"]) },
    {
      id: "os-services",
      label: "서비스(Windows)",
      target: a("windows-registry", ["windows-service-config"]),
    },
    {
      id: "os-services-export",
      label: "서비스(reg 내보내기)",
      target: a("windows-os-account", ["windows-service-config"]),
    },
    {
      id: "os-services-linux",
      label: "서비스·타이머(Linux systemd)",
      target: a("linux-system", ["linux-systemd-service", "linux-systemd-timer"]),
      typeLabels: { "linux-systemd-service": "서비스", "linux-systemd-timer": "타이머" },
    },
    { id: "os-wer", label: "WER", target: a("windows-system", ["wer-report"]) },
    {
      id: "os-notifications",
      label: "알림·활동 기록",
      target: a("windows-system", [
        "notification-database",
        "notification-row-candidate",
        "activities-cache-db",
        "activities-cache-row-candidate",
      ]),
      typeLabels: {
        "notification-database": "알림 DB",
        "notification-row-candidate": "알림 행 후보",
        "activities-cache-db": "활동 기록 DB(ActivitiesCache)",
        "activities-cache-row-candidate": "활동 기록 행 후보",
      },
    },
    {
      id: "os-thumbcache",
      label: "썸네일·아이콘 캐시",
      target: a("windows-system", [
        "thumbnail-cache-file",
        "icon-cache-file",
        "thumbcache-entry",
        "thumbnail-cache-entry-candidate",
        "icon-cache-entry-candidate",
        "thumbnail-cache-media-candidate",
        "icon-cache-media-candidate",
      ]),
      typeLabels: {
        "thumbnail-cache-file": "썸네일 캐시 파일",
        "icon-cache-file": "아이콘 캐시 파일",
        "thumbcache-entry": "썸네일 캐시 항목",
        "thumbnail-cache-entry-candidate": "썸네일 캐시 항목 후보",
        "icon-cache-entry-candidate": "아이콘 캐시 항목 후보",
        "thumbnail-cache-media-candidate": "썸네일 캐시 이미지 후보",
        "icon-cache-media-candidate": "아이콘 캐시 이미지 후보",
      },
    },
    {
      // The server tree routes DeviceCensus to 운영체제 (api/app/tree.py); primary: 실행 흔적 › Amcache.
      id: "os-amcache-census",
      label: "Amcache 시스템 정보(DeviceCensus)",
      target: a("windows-execution", ["amcache-device-census"]),
      crossRef: true,
    },
    // R5 L2: startup items, wallpaper, stored-credential presence (registry + file rows).
    {
      id: "os-startup-approved",
      label: "시작 프로그램(StartupApproved)",
      target: a("windows-registry", ["startup-item"]),
    },
    {
      id: "os-startup-folder",
      label: "시작 프로그램(시작프로그램 폴더)",
      target: a("windows-system", ["startup-item"]),
    },
    {
      id: "os-wallpaper-registry",
      label: "바탕 화면 배경(레지스트리)",
      target: a("windows-registry", ["desktop-wallpaper"]),
    },
    {
      id: "os-wallpaper-files",
      label: "바탕 화면 배경 이미지",
      target: a("windows-system", ["desktop-wallpaper"]),
    },
    {
      id: "os-credential-stores",
      label: "저장된 자격 증명(존재만)",
      target: a("windows-system", ["credential-store-presence"]),
      note: "정책상 DPAPI 복호·blob 내용 해석은 하지 않습니다. Credentials·Vault·Protect 파일의 존재·크기·GUID만 보여 줍니다",
    },
  ],
};
