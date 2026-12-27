"""Event categories by provider or channel, their families, labels and risk."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence

from ....core.command_terms import term_in
from ....core.eventlog_channels import SCM_PROVIDERS
from .constants import EVTX_NATIVE_PARSER
from .provider_identity import (
    PROVIDER_DEFENDER,
    PROVIDER_EVENTLOG,
    PROVIDER_FIREWALL,
    PROVIDER_MESSAGE_FAMILIES,
    PROVIDER_POWERSHELL,
    PROVIDER_POWERSHELL_CORE,
    PROVIDER_SECURITY_AUDITING,
    PROVIDER_SYSMON,
    PROVIDER_TASK_SCHEDULER,
    PROVIDER_TERMINAL_LSM,
    PROVIDER_TERMINAL_RCM,
    PROVIDER_WMI_ACTIVITY,
    recorded_provider_identity,
    resolved_event_provider,
)
from .values import decoded_event_fields, first_data_text, normalize_key

EVENT_CATEGORY_TABLE: tuple[tuple[tuple[str, ...], tuple[str, ...], dict[str, tuple[str, str]]], ...] = (
    (
        (PROVIDER_SECURITY_AUDITING,),
        ("Security",),
        {
            "4624": ("logon-success", "Authentication success"),
            "4625": ("logon-failure", "Authentication failure"),
            "4634": ("logoff", "Account logoff"),
            "4647": ("user-initiated-logoff", "User initiated logoff"),
            "4648": ("explicit-credential-logon", "Explicit credential logon"),
            "4616": ("system-time-changed", "System time changed"),
            "4672": ("privileged-logon", "Special privileges assigned to new logon"),
            "4688": ("process-created", "Process creation"),
            "4697": ("service-installed", "Service installed"),
            "4698": ("scheduled-task-created", "Scheduled task created"),
            "4699": ("scheduled-task-deleted", "Scheduled task deleted"),
            "4700": ("scheduled-task-enabled", "Scheduled task enabled"),
            "4701": ("scheduled-task-disabled", "Scheduled task disabled"),
            "4702": ("scheduled-task-updated", "Scheduled task updated"),
            "4719": ("audit-policy-changed", "System audit policy changed"),
            "4720": ("user-created", "User account created"),
            "4722": ("user-enabled", "User account enabled"),
            "4724": ("password-reset", "Password reset attempted"),
            "4725": ("user-disabled", "User account disabled"),
            "4726": ("user-deleted", "User account deleted"),
            "4728": ("group-member-added", "Member added to global group"),
            "4732": ("local-group-member-added", "Member added to local group"),
            "4738": ("user-changed", "User account changed"),
            "4739": ("domain-policy-changed", "Domain policy changed"),
            "4740": ("account-locked", "User account locked"),
            "4741": ("computer-created", "Computer account created"),
            "4756": ("universal-group-member-added", "Member added to universal group"),
            "4768": ("kerberos-tgt-request", "Kerberos TGT request"),
            "4769": ("kerberos-service-ticket", "Kerberos service ticket request"),
            "4771": ("kerberos-preauth-failure", "Kerberos pre-authentication failed"),
            "4776": ("credential-validation", "Credential validation"),
            "4778": ("session-reconnected", "Session reconnected to a window station"),
            "4779": ("session-disconnected", "Session disconnected from a window station"),
            "4800": ("workstation-locked", "Workstation locked"),
            "4801": ("workstation-unlocked", "Workstation unlocked"),
            "5140": ("network-share-accessed", "Network share object accessed"),
            "5145": ("network-share-detailed-access", "Detailed file share access checked"),
            "5156": ("firewall-connection-allowed", "Windows Filtering Platform permitted connection"),
            "5158": ("firewall-bind-allowed", "Windows Filtering Platform permitted bind"),
            "6416": ("external-device-recognized", "External device recognized"),
        },
    ),
    (
        (PROVIDER_EVENTLOG,),
        ("Security",),
        {
            "1102": ("audit-log-cleared", "Audit log cleared"),
            "1100": ("eventlog-service-shutdown", "Event logging service shut down"),
            "1104": ("security-log-full", "Security log is full"),
        },
    ),
    ((PROVIDER_EVENTLOG,), ("System",), {"104": ("system-log-cleared", "Event log cleared")}),
    (
        tuple(sorted(SCM_PROVIDERS)),
        ("System",),
        {
            "7045": ("service-installed", "Service installed"),
            "7034": ("service-crashed", "Service terminated unexpectedly"),
            "7036": ("service-state-changed", "Service entered a new state"),
            "7040": ("service-start-type-changed", "Service start type changed"),
        },
    ),
    (
        (PROVIDER_TASK_SCHEDULER,),
        ("Microsoft-Windows-TaskScheduler/Operational",),
        {
            "106": ("scheduled-task-registered", "Task Scheduler task registered"),
            "140": ("scheduled-task-updated", "Task Scheduler task updated"),
            "141": ("scheduled-task-deleted", "Task Scheduler task deleted"),
            "200": ("scheduled-task-started", "Task Scheduler action started"),
            "201": ("scheduled-task-completed", "Task Scheduler action completed"),
        },
    ),
    (
        (PROVIDER_TERMINAL_RCM,),
        ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",),
        {"1149": ("rdp-authentication-succeeded", "Terminal Services user authentication succeeded")},
    ),
    (
        (PROVIDER_TERMINAL_LSM,),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",),
        {
            "21": ("rdp-session-logon", "Terminal Services session logon"),
            "22": ("rdp-shell-start", "Terminal Services shell start"),
            "23": ("rdp-session-logoff", "Terminal Services session logoff"),
            "24": ("rdp-session-disconnected", "Terminal Services session disconnected"),
            "25": ("rdp-session-reconnected", "Terminal Services session reconnected"),
        },
    ),
    (
        (PROVIDER_DEFENDER,),
        ("Microsoft-Windows-Windows Defender/Operational",),
        {
            "1116": ("defender-malware-detected", "Microsoft Defender malware detected"),
            "1117": ("defender-remediation-action", "Microsoft Defender remediation action"),
            "5001": ("defender-realtime-protection-disabled", "Microsoft Defender real-time protection disabled"),
            "5007": ("defender-config-changed", "Microsoft Defender configuration changed"),
        },
    ),
    (
        (PROVIDER_FIREWALL,),
        ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",),
        {
            "2004": ("firewall-rule-added", "Windows Firewall rule added"),
            "2005": ("firewall-rule-modified", "Windows Firewall rule modified"),
            "2006": ("firewall-rule-deleted", "Windows Firewall rule deleted"),
            # Windows 11 22H2+ IDs for the same actions (RuleId/RuleName/ApplicationPath payload).
            "2097": ("firewall-rule-added", "Windows Firewall rule added"),
            "2099": ("firewall-rule-modified", "Windows Firewall rule modified"),
            "2052": ("firewall-rule-deleted", "Windows Firewall rule deleted"),
        },
    ),
    (
        (PROVIDER_WMI_ACTIVITY,),
        ("Microsoft-Windows-WMI-Activity/Operational",),
        {
            "5857": ("wmi-activity", "WMI provider started"),
            "5858": ("wmi-activity-error", "WMI activity error"),
            "5861": ("wmi-permanent-event", "WMI permanent event consumer activity"),
        },
    ),
    (
        # WHY: PowerShell 7 writes the same 4103/4104 EVTX events under its own provider and channel.
        (PROVIDER_POWERSHELL, PROVIDER_POWERSHELL_CORE),
        ("Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"),
        {
            "4103": ("powershell-module", "PowerShell module logging"),
            "4104": ("powershell-script-block", "PowerShell script block"),
        },
    ),
    (
        (PROVIDER_SYSMON,),
        ("Microsoft-Windows-Sysmon/Operational",),
        {
            "1": ("sysmon-process-created", "Sysmon process creation"),
            "3": ("sysmon-network-connection", "Sysmon network connection"),
            "7": ("sysmon-image-loaded", "Sysmon image loaded"),
            "11": ("sysmon-file-created", "Sysmon file created"),
            "13": ("sysmon-registry-value-set", "Sysmon registry value set"),
            "22": ("sysmon-dns-query", "Sysmon DNS query"),
        },
    ),
)


def _event_category_index(position: int) -> dict[tuple[str, str], tuple[str, str]]:
    index: dict[tuple[str, str], tuple[str, str]] = {}
    for entry in EVENT_CATEGORY_TABLE:
        for key in entry[position]:
            normalized = key.casefold() if position == 0 else re.sub(r"[^a-z0-9]", "", key.lower())
            for event_id, value in entry[2].items():
                index.setdefault((normalized, event_id), value)
    return index


EVENT_CATEGORY_BY_PROVIDER = _event_category_index(0)
EVENT_CATEGORY_BY_CHANNEL = _event_category_index(1)
EVENT_CATEGORY_DESCRIPTIONS = {
    category: description for entry in EVENT_CATEGORY_TABLE for category, description in entry[2].values()
}
HIGH_RISK_EVENT_CATEGORIES = frozenset(
    {
        "audit-log-cleared",
        "system-log-cleared",
        "privileged-logon",
        "service-installed",
        "scheduled-task-created",
        "audit-policy-changed",
        "user-created",
        "password-reset",
        "user-deleted",
        "group-member-added",
        "local-group-member-added",
        "universal-group-member-added",
        "powershell-script-block",
        "defender-malware-detected",
        "defender-config-changed",
        "defender-realtime-protection-disabled",
        "wmi-permanent-event",
    }
)
EVENT_CATEGORY_LABELS_KO = {
    "event": "일반 이벤트",
    "logon-success": "로그온 성공",
    "logon-failure": "로그온 실패",
    "logoff": "로그오프",
    "user-initiated-logoff": "사용자 로그오프",
    "explicit-credential-logon": "명시적 자격 증명 로그온",
    "system-time-changed": "시스템 시각 변경",
    "privileged-logon": "특수 권한 로그온",
    "process-created": "프로세스 생성",
    "service-installed": "서비스 설치",
    "service-crashed": "서비스 비정상 종료",
    "service-state-changed": "서비스 상태 변경",
    "service-start-type-changed": "서비스 시작 유형 변경",
    "scheduled-task-created": "예약 작업 생성",
    "scheduled-task-deleted": "예약 작업 삭제",
    "scheduled-task-enabled": "예약 작업 사용",
    "scheduled-task-disabled": "예약 작업 사용 안 함",
    "scheduled-task-updated": "예약 작업 변경",
    "scheduled-task-registered": "예약 작업 등록",
    "scheduled-task-started": "예약 작업 실행 시작",
    "scheduled-task-completed": "예약 작업 실행 완료",
    "audit-policy-changed": "감사 정책 변경",
    "user-created": "계정 생성",
    "user-enabled": "계정 사용",
    "password-reset": "암호 재설정 시도",
    "user-disabled": "계정 사용 안 함",
    "user-deleted": "계정 삭제",
    "group-member-added": "전역 그룹 구성원 추가",
    "local-group-member-added": "로컬 그룹 구성원 추가",
    "user-changed": "계정 변경",
    "domain-policy-changed": "도메인 정책 변경",
    "account-locked": "계정 잠금",
    "computer-created": "컴퓨터 계정 생성",
    "universal-group-member-added": "유니버설 그룹 구성원 추가",
    "kerberos-tgt-request": "Kerberos TGT 요청",
    "kerberos-service-ticket": "Kerberos 서비스 티켓 요청",
    "kerberos-preauth-failure": "Kerberos 사전 인증 실패",
    "credential-validation": "자격 증명 확인",
    "session-reconnected": "세션 재연결",
    "session-disconnected": "세션 연결 끊김",
    "workstation-locked": "워크스테이션 잠금",
    "workstation-unlocked": "워크스테이션 잠금 해제",
    "network-share-accessed": "네트워크 공유 접근",
    "network-share-detailed-access": "네트워크 공유 세부 접근",
    "firewall-connection-allowed": "WFP 연결 허용",
    "firewall-bind-allowed": "WFP 바인드 허용",
    "external-device-recognized": "외부 장치 인식",
    "audit-log-cleared": "보안 로그 삭제",
    "system-log-cleared": "이벤트 로그 삭제",
    "eventlog-service-shutdown": "이벤트 로그 서비스 종료",
    "security-log-full": "보안 로그 가득 참",
    "rdp-authentication-succeeded": "RDP 인증 성공",
    "rdp-session-logon": "RDP 세션 로그온",
    "rdp-shell-start": "RDP 셸 시작",
    "rdp-session-logoff": "RDP 세션 로그오프",
    "rdp-session-disconnected": "RDP 세션 연결 끊김",
    "rdp-session-reconnected": "RDP 세션 재연결",
    "local-session-logon": "로컬 세션 로그온",
    "local-shell-start": "로컬 셸 시작",
    "local-session-logoff": "로컬 세션 로그오프",
    "local-session-disconnected": "로컬 세션 연결 끊김",
    "local-session-reconnected": "로컬 세션 재연결",
    "terminal-session-logon": "세션 로그온(원격·로컬 미확정)",
    "terminal-shell-start": "셸 시작(원격·로컬 미확정)",
    "terminal-session-logoff": "세션 로그오프(원격·로컬 미확정)",
    "terminal-session-disconnected": "세션 연결 끊김(원격·로컬 미확정)",
    "terminal-session-reconnected": "세션 재연결(원격·로컬 미확정)",
    "defender-malware-detected": "Defender 악성코드 탐지",
    "defender-remediation-action": "Defender 조치",
    "defender-realtime-protection-disabled": "Defender 실시간 보호 해제",
    "defender-config-changed": "Defender 설정 변경",
    "firewall-rule-added": "방화벽 규칙 추가",
    "firewall-rule-modified": "방화벽 규칙 변경",
    "firewall-rule-deleted": "방화벽 규칙 삭제",
    "wmi-activity": "WMI 공급자 활동",
    "wmi-activity-error": "WMI 활동 오류",
    "wmi-permanent-event": "WMI 영구 이벤트",
    "powershell-module": "PowerShell 모듈 로깅",
    "powershell-script-block": "PowerShell 스크립트 블록",
    "sysmon-process-created": "Sysmon 프로세스 생성",
    "sysmon-network-connection": "Sysmon 네트워크 연결",
    "sysmon-image-loaded": "Sysmon 이미지 로드",
    "sysmon-file-created": "Sysmon 파일 생성",
    "sysmon-registry-value-set": "Sysmon 레지스트리 값 설정",
    "sysmon-dns-query": "Sysmon DNS 질의",
    "usb-device-event": "USB/PnP 장치 이벤트",
    "wlan-autoconfig-event": "무선랜 이벤트",
    "print-service-event": "인쇄 이벤트",
    "bits-client-event": "BITS 전송 이벤트",
}
EVENT_FAMILY_BY_CATEGORY = {
    "logon-success": "authentication",
    "logon-failure": "authentication",
    "logoff": "authentication",
    "user-initiated-logoff": "authentication",
    "explicit-credential-logon": "authentication",
    "privileged-logon": "authentication",
    "rdp-authentication-succeeded": "remote-access",
    "rdp-session-logon": "remote-access",
    "rdp-session-reconnected": "remote-access",
    "rdp-session-disconnected": "remote-access",
    "rdp-session-logoff": "remote-access",
    "rdp-shell-start": "remote-access",
    "session-reconnected": "authentication",
    "session-disconnected": "authentication",
    "local-session-logon": "authentication",
    "local-shell-start": "authentication",
    "local-session-logoff": "authentication",
    "local-session-disconnected": "authentication",
    "local-session-reconnected": "authentication",
    "terminal-session-logon": "authentication",
    "terminal-shell-start": "authentication",
    "terminal-session-logoff": "authentication",
    "terminal-session-disconnected": "authentication",
    "terminal-session-reconnected": "authentication",
    "service-crashed": "service",
    "service-state-changed": "service",
    "service-start-type-changed": "service",
    "eventlog-service-shutdown": "defense-evasion",
    "security-log-full": "logging",
    "defender-realtime-protection-disabled": "defense-evasion",
    "process-created": "execution",
    "powershell-module": "execution",
    "powershell-script-block": "execution",
    "sysmon-process-created": "execution",
    "service-installed": "persistence",
    "scheduled-task-created": "persistence",
    "scheduled-task-updated": "persistence",
    "scheduled-task-deleted": "persistence",
    "scheduled-task-registered": "persistence",
    "scheduled-task-started": "execution",
    "scheduled-task-completed": "execution",
    "audit-log-cleared": "defense-evasion",
    "system-log-cleared": "defense-evasion",
    "audit-policy-changed": "defense-evasion",
    "defender-config-changed": "defense-evasion",
    "user-created": "account-management",
    "user-enabled": "account-management",
    "user-disabled": "account-management",
    "user-deleted": "account-management",
    "password-reset": "account-management",
    "group-member-added": "account-management",
    "local-group-member-added": "account-management",
    "universal-group-member-added": "account-management",
    "computer-created": "account-management",
    "kerberos-preauth-failure": "authentication",
    "credential-validation": "authentication",
    "sysmon-network-connection": "network",
    "sysmon-dns-query": "network",
    "firewall-connection-allowed": "network",
    "firewall-bind-allowed": "network",
    "firewall-rule-added": "network",
    "firewall-rule-modified": "network",
    "firewall-rule-deleted": "network",
    "network-share-accessed": "file-share",
    "network-share-detailed-access": "file-share",
    "external-device-recognized": "device",
    "usb-device-event": "device",
    "wlan-autoconfig-event": "network",
    "print-service-event": "print",
    "bits-client-event": "network-transfer",
    "defender-malware-detected": "malware",
    "defender-remediation-action": "malware",
    "wmi-activity": "wmi",
    "wmi-activity-error": "wmi",
    "wmi-permanent-event": "persistence",
    "sysmon-registry-value-set": "registry",
    "sysmon-image-loaded": "execution",
}
CHANNEL_FAMILY_HINTS = (
    ("powershell", "powershell"),
    ("sysmon", "sysmon"),
    ("kernelpnp", "device"),
    ("usbstor", "device"),
    ("wlanautoconfig", "wlan"),
    ("wlan", "wlan"),
    ("printservice", "print"),
    ("bitsclient", "bits"),
    # LocalSessionManager logs console and remote sessions alike: its channel family is
    # "session"; only rdp-* categories (non-LOCAL source address) are remote-access.
    ("localsessionmanager", "session"),
    ("terminalservices", "remote-access"),
    ("remoteconnectionmanager", "remote-access"),
    ("taskscheduler", "persistence"),
    ("defender", "defender"),
    ("firewall", "firewall"),
    ("wmi-activity", "wmi"),
    ("security", "security"),
    ("system", "system"),
    ("application", "application"),
)
SUSPICIOUS_TERMS = (
    "powershell -enc",
    "frombase64string",
    "invoke-expression",
    "iex ",
    "rundll32",
    "regsvr32",
    "wmic",
    "bitsadmin",
    "certutil",
    "mimikatz",
    "procdump",
    "vssadmin delete shadows",
    "wevtutil cl",
)


def suspicious_terms(data: Mapping[str, object], command_line: str = "") -> list[str]:
    fields = json.dumps(decoded_event_fields(data), ensure_ascii=False, sort_keys=True, default=str)
    haystack = f"{command_line}\n{fields}".lower()
    return [term for term in SUSPICIOUS_TERMS if term_in(term, haystack)]


def event_risk_score(category: str, terms: list[str], has_rule: bool) -> int:
    score = 0
    if category in HIGH_RISK_EVENT_CATEGORIES:
        score += 40
    if terms:
        score += min(40, len(terms) * 15)
    if has_rule:
        score += 40
    return min(100, score)


def event_category_for(
    event_id: str,
    channel: str,
    provider_name: str = "",
    data: Mapping[str, object] | None = None,
    *,
    provider_guid: str = "",
) -> tuple[str, str]:
    """(category, description) keyed by (provider, EventID); (channel, EventID) only without a provider."""
    provider_key = resolved_event_provider(provider_name, provider_guid)
    channel_key = normalize_key(channel)
    if provider_key or recorded_provider_identity(provider_guid):
        found = EVENT_CATEGORY_BY_PROVIDER.get((provider_key, event_id))
    else:
        found = EVENT_CATEGORY_BY_CHANNEL.get((channel_key, event_id))
    if found is not None:
        category, description = found
        if category.startswith("rdp-") and category != "rdp-authentication-succeeded":
            address = first_data_text(data or {}, "Address", "UserData.Address")
            # LocalSessionManager writes the literal LOCAL for a console session
            # and the client address for a remote one; a row without the field
            # does not say which, so it is neither called remote nor local.
            if address.strip().upper() == "LOCAL":
                category = "local-" + category.removeprefix("rdp-")
                description = description.replace("Terminal Services", "Local console")
            elif not address.strip():
                category = "terminal-" + category.removeprefix("rdp-")
                description = description.replace("Terminal Services", "Terminal session (origin not recorded)")
        return category, description
    # WHY: a provider-specific channel stands in for a missing EVTX provider identity only.
    source = provider_key
    if not source and not recorded_provider_identity(provider_guid):
        source = channel.partition("/")[0].strip().casefold()
    family = PROVIDER_MESSAGE_FAMILIES.get(source)
    # DriverFrameworks-UserMode and Partition/Diagnostic are the connect/disconnect record of a
    # USB device; without them the event log side of a USB question was missing entirely.
    if (
        family in ("kernelpnp", "driverframeworksusermode")
        or source == "usbstor"
        or (family == "partition" and channel_key == "microsoftwindowspartitiondiagnostic")
    ):
        return "usb-device-event", "USB or Plug-and-Play device event"
    if family == "wlanautoconfig":
        return "wlan-autoconfig-event", "WLAN AutoConfig wireless event"
    if family == "printservice":
        return "print-service-event", "PrintService document or queue event"
    if family == "bitsclient":
        return "bits-client-event", "BITS Client transfer event"
    return "event", "Windows event log record"


def event_family_for(category: str) -> str:
    return EVENT_FAMILY_BY_CATEGORY.get(category, category.split("-", 1)[0] if category else "event")


def inferred_event_family(category: str, channel_family_value: str) -> str:
    family = event_family_for(category)
    if family != "event":
        return family
    if channel_family_value in {"powershell", "sysmon"}:
        return "execution"
    if channel_family_value in {"remote-access", "wmi", "defender", "firewall", "session"}:
        return channel_family_value
    return family


def channel_family(channel: str) -> str:
    normalized = normalize_key(channel)
    for needle, family in CHANNEL_FAMILY_HINTS:
        if needle.replace("-", "") in normalized:
            return family
    return "unknown" if not channel else "other"


def event_tags(event_id: str, category: str, family: str, channel_family_value: str, terms: Sequence[str]) -> list[str]:
    tags = [f"family:{family}", f"category:{category}"] if category else [f"family:{family}"]
    if event_id:
        tags.append(f"event-id:{event_id}")
    if channel_family_value and channel_family_value != "unknown":
        tags.append(f"channel:{channel_family_value}")
    tags.extend(f"term:{term}" for term in terms)
    return sorted(set(tags))


def parser_confidence_score(parser: str, source_format: str) -> float:
    if parser == EVTX_NATIVE_PARSER:
        return 0.62
    if parser == "windows-eventlog-xml":
        return 0.9
    if "evtxecmd" in parser:
        return 0.9
    if "hayabusa" in parser or "chainsaw" in parser:
        return 0.85
    if source_format in {"json", "jsonl", "ndjson", "csv"}:
        return 0.78
    return 0.7


def triage_recommendation(category: str, terms: Sequence[str]) -> str:
    family = event_family_for(category)
    if terms:
        return "Review command text, parent/child process context, account, host, and adjacent timeline events."
    if family == "authentication":
        return "Pivot by account, source IP/host, logon type, and nearby failures/successes."
    if family in {"persistence", "wmi"}:
        return "Review created service/task/WMI object, command path, author, and surrounding execution artifacts."
    if family == "remote-access":
        return "Correlate session event with logon records, source address, user, and remote-access artifacts."
    if family in {"defense-evasion", "malware"}:
        return "Prioritize for analyst review and correlate with process, Defender, VSC, and file-system evidence."
    return "Use as a timeline/search pivot and validate source hash, parser, and surrounding events before reporting."
