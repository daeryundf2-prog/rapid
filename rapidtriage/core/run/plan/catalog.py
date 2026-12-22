"""Plan groups, tasks, statuses, reasons and messages."""

from __future__ import annotations

from ...ai_agent_kinds import AI_AGENT_LABELS

PLAN_FILE_NAME = "rapidtriage-run-plan.json"
CONTROL_FILE_NAME = "rapidtriage-run-control.json"
PLAN_VERSION = "run-plan-v1"
CONTROL_VERSION = "run-control-v1"
TASK_STATUSES = ("queued", "running", "completed", "partial", "failed", "skipped", "cancelled")
TERMINAL_TASK_STATUSES = frozenset({"completed", "partial", "failed", "skipped", "cancelled"})
MEMORY_RESIDUE_TASK = "kakaotalk-memory"
CONTROL_ACTIONS = ("cancel", "skip", "cancel_all", "finish")
CONTROL_ACTORS = ("web", "cli")
HEARTBEAT_INTERVAL_SECONDS = 15.0
HEARTBEAT_STALE_SECONDS = 90.0
BOOT_ID_TOLERANCE_SECONDS = 120
CONTROL_POLL_SECONDS = 1.0
REPLACE_ATTEMPTS = 20
CONTROL_LOCK_TIMEOUT_SECONDS = 5.0
CONTROL_LOCK_STALE_SECONDS = 30.0

REASON_PRE_RUN = "실행 전 제외"
REASON_EXAMINER = "검사관 요청"
REASON_FOLDER_INPUT = "폴더 입력"
REASON_OPTION_OFF = "옵션 꺼짐"
REASON_CASE_DB_OFF = "케이스 DB 꺼짐"
REASON_FINISH = "마치기 요청"
REASON_CANCEL_ALL = "모두 취소 요청"
REASON_BEFORE_START = "시작 전 취소"
REASON_RUNNING_CANCEL = "실행 중 취소"
REASON_INTERRUPTED = "서버 재시작으로 중단"

MESSAGE_UNKNOWN_GROUP = "알 수 없는 그룹입니다: {}"
MESSAGE_UNKNOWN_TASK = "알 수 없는 태스크입니다: {}"
MESSAGE_UNSKIPPABLE_GROUP = "건너뛸 수 없는 그룹입니다: {}"
MESSAGE_UNSKIPPABLE_TASK = "건너뛸 수 없는 태스크입니다: {}"
MESSAGE_ALREADY_STARTED = "이미 시작된 태스크는 건너뛸 수 없습니다. 취소를 사용하세요"
MESSAGE_ALREADY_FINISHED = "이미 끝난 태스크입니다"
MESSAGE_NOT_CANCELLABLE = "취소할 수 없는 태스크입니다: {}"
MESSAGE_NO_QUEUED = "대기 중인 태스크가 없습니다"
MESSAGE_REPORT_STARTED = "이미 끝난 태스크입니다: 요약·보고서 단계가 시작되어 {} 요청을 적용할 수 없습니다"
MESSAGE_CONTROL_UNREADABLE = "실행 제어 파일을 읽을 수 없어 요청을 기록하지 않았습니다: {}"
MESSAGE_CONTROL_BUSY = "실행 제어 파일이 다른 요청에 잠겨 있습니다. 잠시 후 다시 시도하세요"

# (group id, Korean label, task ids in execution order). Provider groups list
# collector kinds; a kind absent from the run profile moves to ``manifest``.
GROUP_CATALOG: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("prepare", "증거 준비", ("image-extract",)),
    ("fingerprint", "입력 지문", ("fingerprint",)),
    ("os-account", "운영체제·계정·레지스트리", ("windows-os-account", "windows-registry", "windows-shellbags")),
    ("execution", "실행 흔적", ("windows-execution", "windows-prefetch", "recent-files", *AI_AGENT_LABELS)),
    ("eventlog", "이벤트 로그", ("eventlog",)),
    ("filesystem", "파일시스템·검색 색인", ("windows-filesystem", "windows-search-index")),
    ("web", "웹·브라우저", ("browser", "p2p")),
    (
        "messaging",
        "메신저·메일",
        ("email", "kakaotalk-windows", "kakaotalk-macos", "windows-messenger", "mobile-export", "email-clients"),
    ),
    ("cloud", "클라우드", ("cloud-export", "cloud-sync")),
    ("media-docs", "미디어·문서", ("media-image", "generic-documents", "synthetic-media", "media-player")),
    ("remote-system", "원격 접속·시스템", ("windows-remote-access", "windows-system")),
    ("memory", "메모리", ("memory-volatility", MEMORY_RESIDUE_TASK)),
    ("mobile", "모바일 앱", ("android-apk", "windows-phone-link")),
    ("cross-platform", "리눅스·macOS", (
        "linux-system", "linux-journald", "macos-system", "macos-knowledgec", "macos-unified-log",
    )),
    ("manifest", "매니페스트(프로필 밖 공급자)", ("manifest",)),
    ("docs", "문서 검색·색인", ("docs",)),
    ("files", "파일 인벤토리", ("files",)),
    ("carve", "카빙(선택)", ("carve",)),
    ("extract", "추출(선택)", ("docs-extract", "files-extract")),
    ("timeline", "타임라인", ("timeline",)),
    ("indicators", "지표", ("indicators",)),
    ("persist", "케이스 DB", ("persist",)),
    ("triage-flags", "특이사항 규칙", ("triage-flags",)),
    ("derived", "통합 보기", ("derived",)),
    ("report", "요약·보고서·감사", ("report",)),
)
GROUP_LABELS: dict[str, str] = {group_id: label for group_id, label, _ in GROUP_CATALOG}
STAGE_TASK_IDS: frozenset[str] = frozenset(
    {
        "image-extract",
        "fingerprint",
        "manifest",
        "docs",
        "files",
        "carve",
        "docs-extract",
        "files-extract",
        "timeline",
        "indicators",
        "persist",
        "triage-flags",
        "derived",
        "report",
    }
)
PROVIDER_GROUPS: dict[str, str] = {
    task_id: group_id
    for group_id, _label, task_ids in GROUP_CATALOG
    for task_id in task_ids
    if task_id not in STAGE_TASK_IDS
}
# Progress stage name -> plan stage task ids (core/run/__init__.py stages).
STAGE_TASKS: dict[str, tuple[str, ...]] = {
    "prepare": ("image-extract",),
    "fingerprint": ("fingerprint",),
    "manifest": ("manifest",),
    "docs": ("docs",),
    "files": ("files",),
    "carve": ("carve",),
    "extract": ("docs-extract", "files-extract"),
    "timeline": ("timeline",),
    "indicators": ("indicators",),
    "persist": ("persist",),
    "triage-flags": ("triage-flags",),
    "derived": ("derived",),
    "report": ("report",),
}
UNSKIPPABLE_GROUPS = frozenset({"prepare", "fingerprint", "report"})
UNSKIPPABLE_TASKS = frozenset({"image-extract", "fingerprint", "manifest", "report"})
TASK_LABELS: dict[str, str] = {
    "image-extract": "증거 이미지 추출",
    "fingerprint": "입력 지문",
    "manifest": "매니페스트 조립",
    "docs": "문서 검색·색인",
    "files": "파일 인벤토리",
    "carve": "카빙",
    "docs-extract": "문서 추출",
    "files-extract": "파일 추출",
    "timeline": "타임라인",
    "indicators": "지표",
    "persist": "케이스 DB",
    "triage-flags": "특이사항 규칙",
    "derived": "통합 보기",
    "report": "요약·보고서·감사",
    "windows-os-account": "OS 계정",
    "windows-registry": "레지스트리",
    "windows-shellbags": "ShellBags",
    "windows-execution": "실행 흔적(PCA·BAM·Amcache)",
    "windows-prefetch": "Prefetch",
    "recent-files": "최근 파일·LNK",
    "eventlog": "이벤트 로그",
    "windows-filesystem": "파일시스템 기록",
    "windows-search-index": "Windows 검색 색인",
    "browser": "브라우저(캐시·WebCache 포함)",
    **AI_AGENT_LABELS,
    "p2p": "P2P·토렌트(eMule 포함)",
    "email": "이메일(PST·ICS 포함)",
    "kakaotalk-windows": "카카오톡 (Windows)",
    "kakaotalk-macos": "카카오톡 (macOS)",
    "windows-messenger": "데스크톱 메신저 (Windows)",
    "mobile-export": "모바일 내보내기",
    "cloud-export": "클라우드 내보내기",
    "cloud-sync": "클라우드 동기화 클라이언트",
    "media-image": "미디어 이미지",
    "generic-documents": "문서",
    "synthetic-media": "합성 미디어",
    "windows-remote-access": "원격 접속",
    "windows-system": "Windows 시스템",
    "memory-volatility": "메모리 (Volatility)",
    "kakaotalk-memory": "카카오톡 메모리 분석(덤프·hiberfil·pagefile)",
    "android-apk": "Android APK",
    "linux-system": "Linux 시스템",
    "macos-system": "macOS 시스템",
    "macos-knowledgec": "macOS 활동 기록(KnowledgeC)",
    "macos-unified-log": "macOS 통합 로그",
    "linux-journald": "Linux 시스템 저널",
    # R5 L1
    "email-clients": "메일 클라이언트(Thunderbird·Windows 메일)",
    "media-player": "미디어 플레이어 재생 기록",
    "windows-phone-link": "휴대폰과 연결(Phone Link)",
}


class PlanTargetError(ValueError):
    """An unknown or unskippable group/task id (``str(exc)`` is Korean)."""


class ControlFileError(RuntimeError):
    """The control file could not be read or locked; nothing was appended (``str(exc)`` is Korean)."""


# --- catalog -------------------------------------------------------------------


def builtin_provider_kinds() -> list[str]:
    """Every registered collector kind (built-in + plugin) in registry order."""
    from ....artifacts import all_providers
    from ...docs import provider_progress_key

    return [provider_progress_key(provider) for provider in all_providers()]
