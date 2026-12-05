from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shlex
import sqlite3
import xml.etree.ElementTree as ET
from collections.abc import Generator, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import BinaryIO
from urllib.parse import unquote_plus

from ...core.audit import compute_sha256
from ...core.collection_index import ChangedDuringCollectionError, open_content
from ...core.forensic_accuracy import build_accuracy_gate
from ...core.models import ArtifactRecord
from ...core.safe_xml import UnsafeXmlError, safe_xml_fromstring
from ...core.source_bytes import (
    changed_source_record,
    read_or_refuse,
    source_bytes,
    source_prefix,
)
from ...core.sqlite_snapshot import database_hashes, sqlite_snapshot_reference
from ...core.wmi import WMI_COMMAND
from .._walk import iter_evidence_paths, sorted_evidence_files
from .antiforensics import collect_bitlocker_recovery_key_files
from .common import (
    build_forensic_review,
    isoformat_from_timestamp,
    open_sqlite_snapshot,
)
from .execution import (
    iter_ascii_string_occurrences,
    iter_utf16le_string_occurrences,
    occurrence_window_lookup,
)
from .system_extras import collect_system_extras
from .thumbcache import DAMAGED_ENTRY_STATUSES as THUMBCACHE_DAMAGED_STATUSES
from .thumbcache import PARSER_VERSION as THUMBCACHE_PARSER_VERSION
from .thumbcache import THUMBCACHE_SCAN_LIMIT, parse_thumbcache_file

PARSER_VERSION = "windows-system-v8"
TASKS_ROOT = ("Windows", "System32", "Tasks")
TASK_SUSPICIOUS_TERMS = (
    "powershell",
    "pwsh",
    "-enc",
    "-encodedcommand",
    "executionpolicy bypass",
    "hidden",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "curl",
    "http://",
    "https://",
)
TASK_USER_WRITABLE_PATH_TERMS = (
    "\\users\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\temp\\",
    "%appdata%",
    "%localappdata%",
    "%temp%",
    "%tmp%",
)
TASK_LOLBINS = {
    "bitsadmin.exe",
    "certutil.exe",
    "cscript.exe",
    "mshta.exe",
    "powershell.exe",
    "pwsh.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "schtasks.exe",
    "wscript.exe",
}
DEFENDER_SUPPORT_ROOT = ("ProgramData", "Microsoft", "Windows Defender", "Support")
DEFENDER_POLICY_SCAN_LIMIT = 1024 * 1024
DEFENDER_POLICY_SUFFIXES = {".reg", ".txt", ".csv"}
DEFENDER_POLICY_PATH_TERMS = (
    "windows defender",
    "microsoft\\windows defender",
    "mppreference",
    "mpcmdrun",
)
DEFENDER_PROTECTION_DISABLE_NAMES = {
    "disableantispyware",
    "disableantivirus",
    "disablerealtimemonitoring",
    "disablebehaviormonitoring",
    "disableioavprotection",
    "disableonaccessprotection",
    "disablescriptscanning",
    "disableblockatfirstseen",
    "disablearchivescanning",
}
DEFENDER_EXCLUSION_NAMES = {
    "exclusionpath",
    "exclusionprocess",
    "exclusionextension",
    "exclusionipaddress",
    "exclusions_paths",
    "exclusions_processes",
    "exclusions_extensions",
    "exclusions_ipaddresses",
}
WMI_REPOSITORY_ROOT = ("Windows", "System32", "wbem", "Repository")
WMI_REPOSITORY_NAMES = {"OBJECTS.DATA", "INDEX.BTR", "MAPPING.VER"}
WMI_REPOSITORY_SUFFIXES = {".MAP", ".BTR", ".DATA"}
WMI_SCAN_LIMIT = 8 * 1024 * 1024
SPOOLER_SCAN_LIMIT = 2 * 1024 * 1024
REMOTE_CONTROL_SCAN_LIMIT = 2 * 1024 * 1024
BITS_QMGR_SCAN_LIMIT = 2 * 1024 * 1024
BITS_QMGR_SQLITE_TABLE_LIMIT = 20
BITS_QMGR_SQLITE_ROW_LIMIT = 100
# Listed SetupAPI devices/entries per row; totals are always counted in full.
SETUPAPI_DEVICE_SAMPLE_LIMIT = 100
RECALL_SCAN_LIMIT = 2 * 1024 * 1024
WIFI_PROFILE_ROOT_MARKER = "programdata/microsoft/wlansvc/profiles/interfaces"
# Quotes and apostrophes delimit device strings in SetupAPI bodies
# (``Parameter = "USB\VID_...\SERIAL"``); they are never part of the ID.
USB_DEVICE_RE = re.compile(r"""(?i)(USBSTOR\\[^\s\]"']+|USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}[^\s\]"']*)""")
USB_VID_PID_RE = re.compile(r"(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})")
SETUPAPI_TIMESTAMP_RE = re.compile(r"(?P<date>\d{4}[/-]\d{2}[/-]\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
REMOTE_CONTROL_TIMESTAMP_RE = re.compile(
    r"(?P<timestamp>\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)"
)
REMOTE_CONTROL_ID_RE = re.compile(
    r"(?i)(?:remote\s*id|client\s*id|peer\s*id|desk\s*id|alias|id)\s*[:=#-]?\s*([A-Z0-9][A-Z0-9 _.-]{4,40})"
)
DEFENDER_REG_VALUE_RE = re.compile(r'^\s*"(?P<name>[^"]+)"\s*=\s*(?P<value>.+?)\s*$')
DEFENDER_PREFERENCE_VALUE_RE = re.compile(
    r"^\s*(?P<name>Exclusion(?:Path|Process|Extension|IpAddress)|Disable[A-Za-z0-9]+|TamperProtection|PUAProtection)\s*[:=]\s*(?P<value>.+?)\s*$",
    re.IGNORECASE,
)
PRINT_DOCUMENT_SUFFIXES = {
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".pdf",
    ".hwp",
    ".hwpx",
    ".txt",
    ".rtf",
    ".csv",
    ".dwg",
}
PRINT_PRINTER_TERMS = ("printer", "laserjet", "officejet", "canon", "epson", "brother", "xerox", "pdf", "xps", "fax")
WMI_PERSISTENCE_TERMS = (
    "__eventfilter",
    "commandlineeventconsumer",
    "activescripteventconsumer",
    "__filtertoconsumerbinding",
    "powershell",
    "wmic",
    "rundll32",
    "regsvr32",
    "mshta",
    "certutil",
)
# WMI 이벤트 구독 영속화 클래스. ``__EventFilter`` (WQL 트리거) + 소비자 +
# ``__FilterToConsumerBinding`` 세 쌍이 전형적인 파일리스 영속화이고, 타이머
# 지시 클래스는 필터를 주기/절대 시각으로 구동한다. CIM 리포지터리의 클래스·
# 속성 이름은 UTF-16LE 로 저장되지만 OBJECTS.DATA 안에는 ASCII 사본도 섞여
# 있어 두 인코딩을 모두 훑는다. 긴 이름을 먼저 둬서 ``CommandLineEventConsumer``
# 가 ``__EventConsumer`` 보다 먼저 잡히게 한다.
WMI_PERSISTENCE_CLASS_MARKERS = (
    ("__FilterToConsumerBinding", "filter-to-consumer-binding"),
    ("__IntervalTimerInstruction", "interval-timer-instruction"),
    ("__AbsoluteTimerInstruction", "absolute-timer-instruction"),
    ("CommandLineEventConsumer", "command-line-consumer"),
    ("ActiveScriptEventConsumer", "active-script-consumer"),
    ("__EventConsumer", "event-consumer-base"),
    ("__EventFilter", "event-filter"),
)
# 위 클래스들에만 나오는 속성 이름(MS WMI 클래스 문서). 클래스 표식 주변에
# 같이 있으면 신뢰도를 올리는 보강 증거로만 쓴다.
WMI_PERSISTENCE_PROPERTY_MARKERS = (
    "CommandLineTemplate",
    "ExecutablePath",
    "RunInteractively",
    "ScriptingEngine",
    "ScriptText",
    "ScriptFileName",
    "KillTimeout",
    "QueryLanguage",
    "EventNamespace",
    "MaintainSecurityContext",
    "IntervalBetweenEvents",
    "SkipIfPassed",
)
WMI_WQL_RE = re.compile(r"(?i)\bSELECT\b\s+.{0,400}?\bFROM\b\s+[A-Za-z_][A-Za-z0-9_]{2,80}")
# WSH/VBScript/JScript 본문에만 나오는 호출 이름(ActiveScriptEventConsumer.ScriptText 조각 추정용).
WMI_SCRIPT_TOKEN_RE = re.compile(
    r"(?i)\b(?:CreateObject|GetObject|ActiveXObject|WScript\.Shell|WScript\.Echo|Shell\.Application"
    r"|Scripting\.FileSystemObject|ExecQuery|ExecNotificationQuery|ExecMethod)\b"
)
WMI_SCRIPT_FILE_RE = re.compile(r'(?i)(?:[a-z]:)?[^:"<>|*?\r\n]+[.](?:vbs|vbe|js|jse|wsf)')
# 클래스 표식 오프셋 기준 앞뒤로 이만큼의 문자열만 같은 레코드 후보로 본다.
WMI_PERSISTENCE_WINDOW_BYTES = 4096
WMI_PERSISTENCE_CANDIDATE_LIMIT = 200
WMI_PERSISTENCE_NEARBY_LIMIT = 24
WMI_PERSISTENCE_PREVIEW_CHARS = 400
WINDOWS_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\\\\|\\device\\)[^\x00\r\n\t\"'<>|]{4,260}")
URL_RE = re.compile(r"(?i)https?://[^\s\x00\"'<>]{4,300}")
IP_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
FIREWALL_LOG_PATHS = (
    ("Windows", "System32", "LogFiles", "Firewall", "pfirewall.log"),
    ("Windows", "System32", "LogFiles", "Firewall", "pfirewall.log.old"),
)
# hosts 와 그 곁의 이름 해석 설정 파일. 경로는 윈도우가 고정으로 쓰는 자리다.
HOSTS_FILE_PATHS = (
    ("Windows", "System32", "drivers", "etc", "hosts"),
    ("Windows", "System32", "drivers", "etc", "hosts.ics"),
)
HOSTS_MAX_LINES = 5000
HOSTS_MAX_ENTRIES = 1000
HOSTS_MAX_NAMES_PER_LINE = 20
WER_ROOTS = (
    ("ProgramData", "Microsoft", "Windows", "WER"),
    ("Users",),
)
WER_REPORT_GRADE_BLOCKERS = [
    "wer-dump-file-correlation-not-implemented",
    "wer-reportqueue-state-validation-not-implemented",
    "wer-cab-metadata-validation-not-implemented",
]
SYSTEM_NATIVE_CAPABILITIES = {
    "task_xml_normalization": True,
    "task_action_trigger_principal_pivots": True,
    "defender_mplog_triage": True,
    "firewall_w3c_log_parsing": True,
    "wer_key_value_normalization": True,
    "wmi_repository_string_pivots": True,
    # 클래스 이름 표식을 파일 오프셋과 함께 찾는 것까지만 한다. 레코드
    # 구조를 읽은 것이 아니므로 native_wmi_repository_decode 는 그대로 False.
    "wmi_persistence_class_marker_scan": True,
    "taskcache_registry_correlation": False,
    "task_security_descriptor_validation": False,
    "defender_event_mpcmdrun_correlation": False,
    "firewall_rule_store_correlation": False,
    "wer_dump_cab_reportqueue_correlation": False,
    "native_wmi_repository_decode": False,
    "wmi_filter_consumer_binding_reconstruction": False,
}
SYSTEM_REPORT_GRADE_BLOCKERS = [
    "task-cache-registry-correlation-not-implemented",
    "task-security-descriptor-validation-not-implemented",
    "task-history-event-correlation-not-implemented",
    "defender-event-and-mpcmdrun-correlation-not-implemented",
    "firewall-rule-store-correlation-not-implemented",
    "wer-dump-cab-reportqueue-correlation-not-implemented",
    "native-wmi-repository-decoding-not-implemented",
    "wmi-filter-consumer-binding-reconstruction-not-implemented",
    "known-answer-system-artifact-corpus-required",
    "windows-system-trusted-artifact-diff-required",
]
SYSTEM_TRUSTED_TOOLS = {
    "velociraptor",
    "chainsaw",
    "hayabusa",
    "autoruns",
    "sysinternals autoruns",
    "task scheduler",
    "mpcmdrun",
    "windows defender",
    "wmi explorer",
}
ZONE_IDENTIFIER_PATTERN = re.compile(r"(?i)(?P<target>.+)(?::Zone\.Identifier|\.Zone\.Identifier)$")
#: ZoneId 숫자의 뜻(URLZONE_*). 숫자만 보여주면 3 이 인터넷이라는 걸 외우게 된다.
ZONE_ID_NAMES_KO = {
    "0": "로컬 컴퓨터",
    "1": "로컬 인트라넷",
    "2": "신뢰할 수 있는 사이트",
    "3": "인터넷",
    "4": "제한된 사이트",
}


def zone_host_file_path(path: Path) -> str:
    """Zone.Identifier 스트림이 붙어 있는 원본 파일의 경로."""
    text = str(path.resolve())
    for suffix in (":Zone.Identifier", ".Zone.Identifier"):
        lowered = text.lower()
        if lowered.endswith(suffix.lower()):
            return text[: -len(suffix)]
    return text


REMOTE_CONTROL_PRODUCTS = {
    "anydesk": ("anydesk", "ad_svc.trace"),
    "teamviewer": ("teamviewer", "connections_incoming", "tvnetwork"),
    "rustdesk": ("rustdesk", "rustdesk.toml", "config/rustdesk"),
    "chrome-remote-desktop": ("chrome remote desktop", "chromoting", "remoting_host"),
    # R5 L2: LogMeIn (Pro/Central, Rescue, Hamachi) -- %ProgramData%\LogMeIn\*.log, LMIGuardian, Program Files\LogMeIn.
    "logmein": ("logmein", "lmiguardian", "lmi_rescue", "lmirescue"),
}
BITS_QMGR_NAMES = {"qmgr0.dat", "qmgr1.dat", "qmgr.db", "qmgr.dat"}
RECALL_DB_NAMES = {"ukg.db", "semantictextstore.sidb", "semanticindex.db", "recall.db"}
RECALL_DB_SUFFIXES = {".db", ".sqlite", ".sqlite3", ".sidb"}
RECALL_SNAPSHOT_SUFFIXES = {".jpg", ".jpeg", ".png", ".webp", ".bmp"}
RECALL_PATH_MARKERS = ("coreaiplatform.00/ukp", "windows/recall", "microsoft/windows/recall")


class WindowsSystemArtifactsProvider:
    collector_kind = "windows-system"
    name = "windows-system-artifacts"
    description = "Windows Task Scheduler, Defender, Firewall, WER, and Zone.Identifier artifacts"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        yield from collect_task_scheduler(root)
        yield from collect_defender_policy_artifacts(root)
        yield from collect_defender_support(root)
        yield from collect_firewall_logs(root)
        yield from collect_wer_reports(root)
        yield from collect_wmi_repository(root)
        yield from collect_print_spooler_artifacts(root)
        yield from collect_bits_qmgr_artifacts(root)
        yield from collect_setupapi_usb_artifacts(root)
        yield from collect_wifi_profile_artifacts(root)
        # Third-party remote-control rows are owned by the windows-remote-access
        # provider (remote_access.py); emitting them here too duplicated every row.
        yield from collect_windows_recall_artifacts(root)
        yield from collect_zone_identifier_ads(root)
        yield from collect_explorer_cache_artifacts(root)
        yield from collect_activity_notification_uwp_artifacts(root)
        yield from collect_webshell_and_server_log_artifacts(root)
        yield from collect_bitlocker_recovery_key_files(root, self.name)
        # R5 L2: startup folders, SSH, Office Backstage, VM, wallets, credential stores, McAfee, wallpaper.
        yield from collect_system_extras(root, self.name)
        # hosts 파일: 이름 해석을 가로채는 가장 단순한 수단이고 디스크에 남는다. 지금까지
        # 어느 수집기도 읽지 않았다.
        yield from collect_hosts_file(root)


def collect_hosts_file(root: Path) -> Iterable[ArtifactRecord]:
    """``drivers\\etc\\hosts`` 의 항목 한 줄에 한 행.

    이름 해석을 가로채는 가장 단순한 수단이다. 악성코드는 보안 제품 도메인을 127.0.0.1 로
    묶고, 사내 유출 사건에서는 외부 호스트를 사설 IP 로 돌린다. 파일은 디스크에 그대로
    남는데 지금까지 어느 수집기도 읽지 않았다.

    기본 윈도우 hosts 는 주석뿐이므로 **항목이 하나라도 있으면 그 자체가 단서**다. 그 사실을
    행에 적는다 — 판정은 하지 않는다.
    """
    for parts in HOSTS_FILE_PATHS:
        path = root.joinpath(*parts)
        if not path.is_file():
            continue
        try:
            stat_result = path.stat()
        except OSError:
            continue
        data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
        if not source_hashes:
            continue
        entries: list[dict[str, object]] = []
        comment_lines = 0
        unparsed_lines = 0
        for index, line in enumerate(decode_lines(data, limit=HOSTS_MAX_LINES)):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                comment_lines += 1
                continue
            parts = stripped.split("#", 1)[0].split()
            if len(parts) < 2:
                unparsed_lines += 1
                continue
            address, *names = parts
            entries.append(
                {
                    "line_number": index + 1,
                    "address": address,
                    "host_names": names[:HOSTS_MAX_NAMES_PER_LINE],
                    "host_name": names[0],
                    "redirect_kind": hosts_redirect_kind(address),
                    "raw_line": stripped[:300],
                }
            )
            if len(entries) >= HOSTS_MAX_ENTRIES:
                break
        source = source_details(path, "hosts-file")
        for entry in entries:
            yield ArtifactRecord(
                provider=WindowsSystemArtifactsProvider.name,
                artifact_type="hosts-entry",
                path=str(path.resolve()),
                supported=True,
                details={
                    **source,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                    "timestamp_label": "modified",
                    "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                    "source_size": len(data),
                    "source_hashes": dict(source_hashes),
                    **entry,
                    "risk_flags": hosts_risk_flags(str(entry["address"]), entry["host_names"]),
                    "validation_guidance": (
                        "hosts 항목은 이름 해석을 바꾼다는 사실만 말한다. 누가 언제 넣었는지는 "
                        "파일 시각·$MFT·$UsnJrnl 과 대조해야 한다."
                    ),
                },
            )
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="hosts-file",
            path=str(path.resolve()),
            supported=True,
            details={
                **source,
                "coverage_status": "parsed",
                "reportability": "triage",
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_label": "modified",
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "source_size": len(data),
                "source_hashes": dict(source_hashes),
                "entry_count": len(entries),
                "comment_line_count": comment_lines,
                "unparsed_line_count": unparsed_lines,
                "scan_truncated": len(entries) >= HOSTS_MAX_ENTRIES,
                # 기본 윈도우 hosts 는 주석만 있다: 항목이 있다는 것 자체가 볼 거리다.
                "has_entries": bool(entries),
                "risk_flags": ["hosts-entries-present"] if entries else [],
                "validation_guidance": (
                    "기본 hosts 는 주석뿐이다. 항목이 있으면 누가 언제 넣었는지 파일 시각과 "
                    "$MFT·$UsnJrnl 로 확인한다."
                ),
            },
        )


def hosts_redirect_kind(address: str) -> str:
    """항목이 어디로 보내는지 — 차단인지 다른 호스트로 돌리는지."""
    value = address.strip().lower()
    if value in {"127.0.0.1", "::1", "0.0.0.0", "0:0:0:0:0:0:0:1"}:
        return "loopback-or-null"
    if value.startswith(("10.", "192.168.", "169.254.")) or any(
        value.startswith(f"172.{octet}.") for octet in range(16, 32)
    ):
        return "private-address"
    return "routable-address"


def hosts_risk_flags(address: str, names: object) -> list[str]:
    flags = ["hosts-entry"]
    kind = hosts_redirect_kind(address)
    if kind == "loopback-or-null":
        flags.append("hosts-blocks-name")
    elif kind == "routable-address":
        # 바깥 주소로 돌리는 항목은 가로채기 후보다.
        flags.append("hosts-redirects-to-routable-address")
    listed = names if isinstance(names, list) else []
    if any(str(name).lower().startswith(("localhost", "::1")) for name in listed):
        flags.append("hosts-default-localhost-entry")
    return sorted(set(flags))


def collect_print_spooler_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in {".spl", ".shd"}:
            continue
        lower = str(path).lower()
        if "spool" not in lower and "printer" not in lower:
            continue
        stat_result = path.stat()
        blob, source_hashes = yield from read_hashed_prefix(path, SPOOLER_SCAN_LIMIT)
        if not source_hashes:
            continue
        strings = unique_strings([*extract_ascii_strings(blob), *extract_utf16_strings(blob)])
        path_candidates = regex_candidates(strings, WINDOWS_PATH_RE)[:20]
        spooler_profile = print_spooler_job_profile(path, strings, path_candidates)
        companion_profile = print_spooler_companion_profile(path, source_hashes["sha256"])
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="print-spooler-job",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "print-spooler-file"),
                "source_hashes": dict(source_hashes),
                "spooler_file_kind": path.suffix.lower().lstrip("."),
                "job_name_hint": path.stem,
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "spooler_file_modified_at",
                "scan_bytes": len(blob),
                "extracted_string_count": len(strings),
                "string_samples": strings[:40],
                "path_candidates": path_candidates,
                "print_spooler_job_profile": spooler_profile,
                "print_spooler_companion_profile": companion_profile,
                "document_name_candidates": spooler_profile["document_name_candidates"],
                "printer_name_candidates": spooler_profile["printer_name_candidates"],
                "user_name_candidates": spooler_profile["user_name_candidates"],
                "coverage_status": "spooler-metadata-pivot-inventory"
                if spooler_profile["document_name_candidates"] or spooler_profile["printer_name_candidates"]
                else "spooler-file-string-inventory",
                "reportability": "triage",
                "parser_confidence": spooler_profile["parser_confidence"],
                "risk_flags": print_spooler_risk_flags(spooler_profile, companion_profile),
                "validation_required": True,
                "validation_guidance": "SPL/SHD file is inventoried with bounded metadata pivots and timestamps. Validate printed document identity, owner, and printer using spool structures, print EVTX, and source document metadata before report-grade claims.",
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "spl-shd-full-binary-structure-decoder-required",
                    "printer-driver-spool-fixture-required",
                    "print-eventlog-correlation-required",
                ],
            },
        )


def print_spooler_job_profile(path: Path, strings: Sequence[str], path_candidates: Sequence[str]) -> dict[str, object]:
    document_names = print_document_name_candidates(strings, path_candidates)
    printer_names = print_printer_name_candidates(strings)
    user_names = print_user_name_candidates(strings, path_candidates)
    return {
        "profile_version": "print-spooler-job-profile-v1",
        "spooler_file_kind": path.suffix.lower().lstrip("."),
        "job_id_hint": path.stem,
        "document_name_candidates": document_names,
        "printer_name_candidates": printer_names,
        "user_name_candidates": user_names,
        "source_path_candidates": list(path_candidates)[:20],
        "values_are_candidates": True,
        "parser_confidence": "medium" if document_names or printer_names else ("low" if strings else "none"),
        "validation_required": True,
        "validation_guidance": (
            "Document, user, and printer values are bounded spool-file pivots. Correlate with PrintService EVTX, "
            "$MFT/$UsnJrnl, source document metadata, and printer driver spool structures before testimony."
        ),
    }


def _find_sibling_file_case_insensitive(base: Path, suffix: str) -> Path | None:
    # Spool files use uppercase extensions on real volumes (.SHD/.SPL); match
    # siblings case-insensitively so pair detection works on case-sensitive
    # filesystems too (Linux CI, mounted evidence trees).
    wanted = (base.name + suffix).lower()
    try:
        for entry in base.parent.iterdir():
            if entry.name.lower() == wanted and entry.is_file():
                return entry
    except OSError:
        return None
    return None


def print_spooler_companion_profile(path: Path, source_sha256: str) -> dict[str, object]:
    base = path.with_suffix("")
    sibling_exts = (".shd", ".spl")
    siblings = []
    present_exts = set()
    for suffix in sibling_exts:
        sibling = _find_sibling_file_case_insensitive(base, suffix)
        if sibling is None:
            continue
        present_exts.add(suffix)
        stat_result = sibling.stat()
        siblings.append(
            {
                "path": str(sibling.resolve()),
                "kind": suffix.lstrip("."),
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "sha256": source_sha256 if sibling.name == path.name else compute_sha256(sibling),
            }
        )
    if present_exts == {".shd", ".spl"}:
        pair_status = "complete-shd-spl-pair"
    elif present_exts == {".shd"}:
        pair_status = "metadata-only-shd"
    elif present_exts == {".spl"}:
        pair_status = "payload-only-spl"
    else:
        pair_status = "orphan-spool-file"
    return {
        "profile_version": "print-spooler-companion-profile-v1",
        "job_id_hint": path.stem,
        "pair_status": pair_status,
        "present_kinds": sorted(ext.lstrip(".") for ext in present_exts),
        "missing_kinds": [ext.lstrip(".") for ext in sibling_exts if ext not in present_exts],
        "siblings": siblings,
        "validation_hint": "Complete print attribution usually needs both SHD metadata and SPL payload plus PrintService EVTX.",
    }


def print_document_name_candidates(strings: Sequence[str], path_candidates: Sequence[str]) -> list[str]:
    candidates: list[str] = []
    for source in [*path_candidates, *strings]:
        value = source.strip().strip("\x00")
        suffix = Path(value.replace("\\", "/")).suffix.lower()
        if suffix not in PRINT_DOCUMENT_SUFFIXES:
            continue
        name = value.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        if name and name not in candidates:
            candidates.append(name)
        if len(candidates) >= 12:
            break
    return candidates


def print_printer_name_candidates(strings: Sequence[str]) -> list[str]:
    candidates: list[str] = []
    for value in strings:
        lowered = value.lower()
        if "\\" in value or "/" in value or len(value) > 160:
            continue
        if any(term in lowered for term in PRINT_PRINTER_TERMS):
            cleaned = value.strip()
            if cleaned and cleaned not in candidates:
                candidates.append(cleaned)
        if len(candidates) >= 12:
            break
    return candidates


def print_user_name_candidates(strings: Sequence[str], path_candidates: Sequence[str]) -> list[str]:
    candidates: list[str] = []
    for path_value in path_candidates:
        match = re.search(r"(?i)\\users\\([^\\/:*?\"<>|]+)", path_value)
        if match:
            candidate = match.group(1)
            if candidate and candidate not in candidates:
                candidates.append(candidate)
    for value in strings:
        if len(candidates) >= 12:
            break
        if "\\" in value or "/" in value or " " in value or not (2 <= len(value) <= 64):
            continue
        if not re.fullmatch(r"[A-Za-z0-9._-]+", value):
            continue
        lowered = value.lower()
        if lowered in {"print", "printer", "spool", "document", "owner"}:
            continue
        if value not in candidates:
            candidates.append(value)
    return candidates[:12]


def print_spooler_risk_flags(
    profile: Mapping[str, object],
    companion_profile: Mapping[str, object] | None = None,
) -> list[str]:
    flags = ["possible-printed-document"]
    if profile.get("document_name_candidates"):
        flags.append("printed-document-name-candidate")
    if profile.get("printer_name_candidates"):
        flags.append("printer-name-candidate")
    if profile.get("user_name_candidates"):
        flags.append("print-owner-candidate")
    pair_status = str((companion_profile or {}).get("pair_status") or "")
    if pair_status:
        flags.append(pair_status)
    return unique_preserve_order(flags)


def remote_control_session_profile(
    product: str,
    strings: Sequence[str],
    urls: Sequence[str],
    ips: Sequence[str],
) -> dict[str, object]:
    session_candidates: list[dict[str, object]] = []
    remote_ids: list[str] = []
    transfer_indicators: list[dict[str, object]] = []
    timestamp_candidates: list[str] = []
    product_terms = tuple(term.lower() for term in REMOTE_CONTROL_PRODUCTS.get(product, (product,)))
    transfer_terms = ("file transfer", "download", "upload", "transferred", "sent file", "received file", "clipboard")
    for value in strings[:300]:
        lowered = value.lower()
        timestamps = [match.group("timestamp") for match in REMOTE_CONTROL_TIMESTAMP_RE.finditer(value)]
        for timestamp in timestamps:
            if timestamp not in timestamp_candidates:
                timestamp_candidates.append(timestamp)
        for match in REMOTE_CONTROL_ID_RE.finditer(value):
            candidate = " ".join(match.group(1).split()).strip(" .:-")
            candidate = re.split(r"(?i)\s+(?:from|to|via|https?|session|connected|file|transfer)\b", candidate, maxsplit=1)[0]
            if candidate and candidate.lower() not in {"session", "client", "remote", "peer"} and candidate not in remote_ids:
                remote_ids.append(candidate)
        line_ips = sorted(set(IP_RE.findall(value)))
        line_urls = [url for url in urls if url in value][:5]
        line_has_product = product in lowered or any(term and term in lowered for term in product_terms)
        line_has_session = any(term in lowered for term in ("session", "connect", "connected", "incoming", "outgoing", "accept", "relay", "remote"))
        line_has_transfer = any(term in lowered for term in transfer_terms)
        if line_has_transfer:
            transfer_indicators.append(
                {
                    "timestamp": timestamps[0] if timestamps else "",
                    "text_preview": value[:240],
                    "ip_candidates": line_ips[:5],
                    "url_candidates": line_urls,
                }
            )
        if line_has_product or line_has_session or timestamps or line_ips:
            session_candidates.append(
                {
                    "timestamp": timestamps[0] if timestamps else "",
                    "text_preview": value[:240],
                    "ip_candidates": line_ips[:5],
                    "url_candidates": line_urls,
                    "has_transfer_terms": line_has_transfer,
                    "confidence": "medium" if timestamps or line_ips else "low",
                }
            )
        if len(session_candidates) >= 40:
            break
    return {
        "profile_version": "third-party-remote-control-session-profile-v1",
        "product": product,
        "session_candidate_count": len(session_candidates),
        "session_candidates": session_candidates,
        "remote_id_candidates": remote_ids[:20],
        "timestamp_candidates": timestamp_candidates[:40],
        "ip_candidates": list(ips)[:50],
        "url_candidates": list(urls)[:50],
        "file_transfer_indicators": transfer_indicators[:20],
        "values_are_candidates": True,
        "validation_required": True,
        "validation_guidance": (
            "Session rows are string/log pivots. Validate product-specific log format, peer identity, transfer state, "
            "and account attribution before reporting remote-control activity."
        ),
    }


def remote_control_risk_flags(product: str, profile: Mapping[str, object]) -> list[str]:
    flags = [f"remote-control:{product}"]
    if profile.get("session_candidates"):
        flags.append("remote-control-session-candidate")
    if profile.get("remote_id_candidates"):
        flags.append("remote-peer-id-candidate")
    if profile.get("file_transfer_indicators"):
        flags.append("remote-control-file-transfer-candidate")
    if profile.get("ip_candidates"):
        flags.append("remote-control-ip-candidate")
    return unique_preserve_order(flags)


def collect_windows_recall_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    emitted = 0
    for path in sorted_evidence_files(root):
        if emitted >= 2000:
            continue
        role = windows_recall_path_role(path)
        if not role:
            continue
        emitted += 1
        if role == "database":
            _, source_hashes = yield from read_hashed_prefix(path, 0)
            if source_hashes:
                yield build_windows_recall_database_record(root, path, source_hashes)
        elif role == "snapshot":
            blob, source_hashes = yield from read_hashed_prefix(path, RECALL_SCAN_LIMIT)
            if source_hashes:
                yield build_windows_recall_snapshot_record(root, path, blob, source_hashes)


def windows_recall_path_role(path: Path) -> str:
    normalized = str(path).lower().replace("\\", "/")
    name = path.name.lower()
    suffix = path.suffix.lower()
    has_known_marker = any(marker in normalized for marker in RECALL_PATH_MARKERS)
    has_coreai_store = "coreaiplatform.00" in normalized and (
        "/ukp/" in normalized or "/imagestore/" in normalized or "/images/" in normalized
    )
    has_recall_label = "recall" in normalized or "screenray" in normalized

    if name in RECALL_DB_NAMES or (
        suffix in RECALL_DB_SUFFIXES and (has_known_marker or has_coreai_store or has_recall_label)
    ):
        return "database"
    if suffix in RECALL_SNAPSHOT_SUFFIXES and (has_coreai_store or has_known_marker or has_recall_label):
        return "snapshot"
    return ""


def build_windows_recall_database_record(root: Path, path: Path, source_hashes: Mapping[str, str]) -> ArtifactRecord:
    stat_result = path.stat()
    schema_inventory = sqlite_schema_inventory(path, max_tables=60, max_columns=100, source_sha256=source_hashes["sha256"])
    semantic_candidates = recall_table_semantic_candidates(schema_inventory)
    details = {
        **source_details(path, "windows-recall-database-candidate"),
        "source_hashes": dict(source_hashes),
        "profile_attribution": windows_user_profile_attribution(path, root=root),
        "size": stat_result.st_size,
        "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
        "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
        "timestamp_source": "recall_database_modified_at",
        "sqlite_schema_inventory": schema_inventory,
        "recall_evidence_profile": {
            "profile_version": "windows-recall-evidence-profile-v1",
            "role": "database",
            "known_store_markers": recall_store_markers(path),
            "sqlite_open_status": schema_inventory.get("open_status", "not-opened"),
            "table_count": schema_inventory.get("table_count", 0),
            "total_row_count": schema_inventory.get("total_row_count", 0),
            "semantic_table_candidates": semantic_candidates,
            "values_redacted": True,
            "protected_store_possible": True,
            "legal_privacy_warning": (
                "Windows Recall/Screenray stores may contain screenshots, OCR text, app/window titles, URLs, "
                "and sensitive on-screen content. Confirm legal authority and Windows protection state before "
                "viewing or reporting row content."
            ),
            "source_viewer_hint": "Open as SQLite/schema inventory first; inspect source DB/snapshots only after scope approval.",
        },
        "coverage_status": "windows-recall-sqlite-schema-inventory"
        if schema_inventory.get("opened_readonly")
        else "windows-recall-database-file-inventory",
        "reportability": "triage",
        "parser_confidence": "medium" if semantic_candidates else "low",
        "risk_flags": recall_database_risk_flags(schema_inventory, semantic_candidates),
        "validation_required": True,
        "validation_guidance": (
            "Recall DB candidate is inventoried with read-only bounded schema metadata only. Validate schema version, "
            "Windows account attribution, snapshot linkage, protected-store state, and source hashes against a real "
            "Windows 11 Recall corpus before using content as evidence."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "real-windows-11-recall-corpus-required",
            "recall-schema-version-diff-required",
            "protected-store-unlock-and-authority-workflow-required",
            "snapshot-ocr-app-window-linkage-required",
            "trusted-parser-or-manual-sqlite-diff-required",
        ],
    }
    return ArtifactRecord(
        provider=WindowsSystemArtifactsProvider.name,
        artifact_type="windows-recall-database",
        path=str(path.resolve()),
        supported=True,
        details=details,
    )


def build_windows_recall_snapshot_record(root: Path, path: Path, blob: bytes, source_hashes: Mapping[str, str]) -> ArtifactRecord:
    stat_result = path.stat()
    strings = unique_strings([*extract_ascii_strings(blob), *extract_utf16_strings(blob)])
    details = {
        **source_details(path, "windows-recall-snapshot-candidate"),
        "source_hashes": dict(source_hashes),
        "profile_attribution": windows_user_profile_attribution(path, root=root),
        "size": stat_result.st_size,
        "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
        "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
        "timestamp_source": "recall_snapshot_modified_at",
        "scan_bytes": len(blob),
        "image_signature": recall_snapshot_signature(blob, path),
        "recall_evidence_profile": {
            "profile_version": "windows-recall-evidence-profile-v1",
            "role": "snapshot",
            "known_store_markers": recall_store_markers(path),
            "values_redacted": True,
            "protected_store_possible": True,
            "legal_privacy_warning": (
                "Recall snapshot candidates can show complete screen contents. Preview only after scope approval, "
                "and cite source hash plus associated DB row when available."
            ),
            "source_viewer_hint": "Use image preview as a sensitive evidence view and correlate with Recall DB row IDs/timestamps.",
        },
        "string_samples": strings[:20],
        "coverage_status": "windows-recall-snapshot-file-inventory",
        "reportability": "triage",
        "parser_confidence": "medium",
        "risk_flags": ["windows-recall-artifact", "windows-recall-snapshot-file", "sensitive-screen-content"],
        "validation_required": True,
        "validation_guidance": (
            "Snapshot candidate is inventoried by path/signature/hash only. Validate DB linkage, timestamp semantics, "
            "account attribution, and acquisition authority before preview/report use."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "snapshot-to-db-linkage-required",
            "real-recall-snapshot-corpus-required",
            "privacy-scope-approval-required",
        ],
    }
    return ArtifactRecord(
        provider=WindowsSystemArtifactsProvider.name,
        artifact_type="windows-recall-snapshot-file",
        path=str(path.resolve()),
        supported=True,
        details=details,
    )


def recall_store_markers(path: Path) -> list[str]:
    normalized = str(path).lower().replace("\\", "/")
    markers: list[str] = []
    if "coreaiplatform.00/ukp" in normalized:
        markers.append("coreaiplatform.00/ukp")
    if "imagestore" in normalized:
        markers.append("imagestore")
    if "screenray" in normalized:
        markers.append("screenray")
    if "recall" in normalized:
        markers.append("recall")
    if path.name.lower() in RECALL_DB_NAMES:
        markers.append(f"known-db-name:{path.name.lower()}")
    return unique_preserve_order(markers)


def recall_table_semantic_candidates(schema_inventory: Mapping[str, object]) -> list[dict[str, object]]:
    tables = schema_inventory.get("tables") if isinstance(schema_inventory.get("tables"), list) else []
    candidates: list[dict[str, object]] = []
    for table in tables:
        if not isinstance(table, Mapping):
            continue
        name = str(table.get("name") or "")
        columns = [str(column) for column in table.get("columns") or []]
        lowered = " ".join([name, *columns]).lower()
        roles = []
        if any(token in lowered for token in ("ocr", "text", "transcript", "semantic")):
            roles.append("ocr-text-or-semantic-store")
        if any(token in lowered for token in ("window", "title", "app", "process", "package")):
            roles.append("app-window-attribution")
        if any(token in lowered for token in ("image", "snapshot", "screenshot", "frame")):
            roles.append("snapshot-linkage")
        if any(token in lowered for token in ("time", "date", "created", "modified", "timestamp")):
            roles.append("timeline")
        if any(token in lowered for token in ("url", "uri", "domain", "web")):
            roles.append("web-context")
        if not roles:
            continue
        candidates.append(
            {
                "table": name,
                "row_count": table.get("row_count"),
                "roles": roles,
                "columns": columns[:20],
            }
        )
    return candidates[:30]


def recall_database_risk_flags(
    schema_inventory: Mapping[str, object],
    semantic_candidates: Sequence[Mapping[str, object]],
) -> list[str]:
    flags = ["windows-recall-artifact", "windows-recall-database"]
    if not schema_inventory.get("opened_readonly"):
        flags.append("recall-db-not-opened")
    role_text = " ".join(
        role
        for candidate in semantic_candidates
        for role in candidate.get("roles", [])
        if isinstance(role, str)
    )
    if "ocr-text-or-semantic-store" in role_text:
        flags.append("recall-ocr-text-store-candidate")
    if "app-window-attribution" in role_text:
        flags.append("recall-app-window-attribution-candidate")
    if "snapshot-linkage" in role_text:
        flags.append("recall-snapshot-linkage-candidate")
    if "web-context" in role_text:
        flags.append("recall-web-context-candidate")
    return unique_preserve_order(flags)


def recall_snapshot_signature(blob: bytes, path: Path) -> dict[str, object]:
    signature = {
        "extension": path.suffix.lower().lstrip("."),
        "header_hex": blob[:16].hex(),
        "recognized": False,
        "format": "unknown",
    }
    if blob.startswith(b"\xff\xd8\xff"):
        signature.update({"recognized": True, "format": "jpeg"})
    elif blob.startswith(b"\x89PNG\r\n\x1a\n"):
        signature.update({"recognized": True, "format": "png"})
    elif blob.startswith(b"RIFF") and b"WEBP" in blob[:16]:
        signature.update({"recognized": True, "format": "webp"})
    elif blob.startswith(b"BM"):
        signature.update({"recognized": True, "format": "bmp"})
    return signature


def remote_control_product_for_path(path: Path) -> str:
    lower = str(path).lower().replace("\\", "/")
    for product, terms in REMOTE_CONTROL_PRODUCTS.items():
        if any(term in lower for term in terms):
            return product
    return ""


def collect_bits_qmgr_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        lower = str(path).lower().replace("\\", "/")
        if path.name.lower() not in BITS_QMGR_NAMES and not (
            "network/downloader" in lower and path.suffix.lower() in {".dat", ".db"}
        ):
            continue
        stat_result = path.stat()
        blob, source_hashes = yield from read_hashed_prefix(path, BITS_QMGR_SCAN_LIMIT)
        if not source_hashes:
            continue
        strings = unique_strings([*extract_ascii_strings(blob), *extract_utf16_strings(blob)])
        urls = regex_candidates(strings, URL_RE)[:30]
        paths = regex_candidates(strings, WINDOWS_PATH_RE)[:30]
        sqlite_profile = bits_qmgr_sqlite_profile(path, blob[:16], source_hashes["sha256"])
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="bits-qmgr-transfer-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "bits-qmgr-file"),
                "source_hashes": dict(source_hashes),
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "qmgr_file_modified_at",
                "scan_bytes": len(blob),
                "url_candidates": urls,
                "path_candidates": paths,
                "extracted_string_count": len(strings),
                "string_samples": strings[:50],
                "bits_qmgr_sqlite_profile": sqlite_profile,
                "coverage_status": "bits-qmgr-sqlite-row-inventory"
                if sqlite_profile.get("opened_readonly")
                else "bits-qmgr-bounded-string-inventory",
                "reportability": "triage",
                "parser_confidence": "high"
                if sqlite_profile.get("row_candidate_count")
                else ("medium" if urls or paths else "low"),
                "risk_flags": bits_qmgr_risk_flags(urls, paths, sqlite_profile),
                "validation_required": True,
                "validation_guidance": (
                    "BITS qmgr file is scanned for transfer pivots. Validate job IDs, owners, retry state, and "
                    "complete URL/path fields with a BITS structure decoder before report-grade exfil/download claims."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "bits-qmgr-structure-decoder-not-implemented",
                    "job-owner-and-state-validation-required",
                    "trusted-bits-parser-diff-required",
                ],
            },
        )
        row_candidates = sqlite_profile.get("row_candidates")
        for candidate in row_candidates if isinstance(row_candidates, list) else []:
            yield ArtifactRecord(
                provider=WindowsSystemArtifactsProvider.name,
                artifact_type="bits-qmgr-sqlite-job-candidate",
                path=str(path.resolve()),
                supported=True,
                details={
                    **source_details(path, "bits-qmgr-sqlite-row"),
                    "source_hashes": dict(source_hashes),
                    "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                    "timestamp_source": "qmgr_file_modified_at",
                    "bits_qmgr_sqlite_row": candidate,
                    "table": candidate.get("table"),
                    "rowid": candidate.get("rowid"),
                    "url_candidates": candidate.get("url_candidates", []),
                    "path_candidates": candidate.get("path_candidates", []),
                    "owner_candidates": candidate.get("owner_candidates", []),
                    "state_candidates": candidate.get("state_candidates", []),
                    "job_id_candidates": candidate.get("job_id_candidates", []),
                    "row_hash": candidate.get("row_hash"),
                    "coverage_status": "bits-qmgr-sqlite-row-candidate",
                    "reportability": "triage",
                    "parser_confidence": "medium",
                    "risk_flags": bits_qmgr_risk_flags(
                        candidate.get("url_candidates", []),
                        candidate.get("path_candidates", []),
                        sqlite_profile,
                    )
                    + ["bits-sqlite-row-candidate"],
                    "validation_required": True,
                    "validation_guidance": (
                        "SQLite-style BITS row is a schema-guided transfer candidate. Validate schema version, job state, "
                        "owner SID/account, retry history, and transfer timestamps with a trusted BITS parser before reporting."
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "bits-qmgr-sqlite-schema-version-validation-required",
                        "job-owner-and-state-validation-required",
                        "trusted-bits-parser-diff-required",
                    ],
                },
            )


def bits_qmgr_sqlite_profile(path: Path, header: bytes, source_sha256: str) -> dict[str, object]:
    """SQLite rows of ``path`` read only from a snapshot of the bytes the caller hashed (``source_sha256``)."""
    profile: dict[str, object] = {
        "profile_version": "bits-qmgr-sqlite-profile-v1",
        "opened_readonly": False,
        "open_status": "not-sqlite-header",
        "table_count": 0,
        "row_candidate_count": 0,
        "row_candidates": [],
        "row_limit": BITS_QMGR_SQLITE_ROW_LIMIT,
        "table_limit": BITS_QMGR_SQLITE_TABLE_LIMIT,
        "values_are_candidates": True,
    }
    if header != b"SQLite format 3\x00":
        return profile
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(path, provenance=provenance) as connection:
            if database_hashes(provenance).get("sha256") != source_sha256:
                profile["open_status"] = "source-changed-during-read"
                return profile
            table_names = [
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
                if safe_sqlite_identifier(str(row[0]))
            ][:BITS_QMGR_SQLITE_TABLE_LIMIT]
            candidates: list[dict[str, object]] = []
            table_profiles = []
            for table_name in table_names:
                columns = sqlite_table_columns(connection, table_name)
                selected = bits_qmgr_candidate_columns(columns)
                table_profiles.append(
                    {
                        "name": table_name,
                        "columns": columns[:80],
                        "candidate_columns": selected,
                        "row_count": sqlite_row_count(connection, table_name),
                    }
                )
                if not selected:
                    continue
                selected_clause = ", ".join(f'"{column}"' for column in selected)
                try:
                    rows = connection.execute(
                        f'SELECT rowid, {selected_clause} FROM "{table_name}" LIMIT ?',
                        (BITS_QMGR_SQLITE_ROW_LIMIT - len(candidates),),
                    ).fetchall()
                except sqlite3.Error:
                    continue
                for row in rows:
                    row_values = {column: stringify_sqlite_value(row[column]) for column in selected}
                    row_text = " ".join(value for value in row_values.values() if value)
                    url_columns = bits_column_values(row_values, ("url", "uri", "remote"))
                    path_columns = bits_column_values(row_values, ("local", "path", "file"))
                    urls = unique_preserve_order([*url_columns, *regex_candidates([row_text], URL_RE)])[:10]
                    paths = unique_preserve_order([*path_columns, *regex_candidates([row_text], WINDOWS_PATH_RE)])[:10]
                    owner_candidates = bits_column_values(row_values, ("owner", "user", "account", "sid"))
                    state_candidates = bits_column_values(row_values, ("state", "status", "priority", "type"))
                    job_id_candidates = bits_column_values(row_values, ("job", "id", "name", "display"))
                    row_hash = hashlib.sha256(
                        json.dumps(
                            {"table": table_name, "rowid": row["rowid"], "values": row_values},
                            ensure_ascii=False,
                            sort_keys=True,
                        ).encode("utf-8")
                    ).hexdigest()
                    candidates.append(
                        {
                            "table": table_name,
                            "rowid": int(row["rowid"]),
                            "columns": selected,
                            "values": row_values,
                            "url_candidates": urls,
                            "path_candidates": paths,
                            "owner_candidates": owner_candidates,
                            "state_candidates": state_candidates,
                            "job_id_candidates": job_id_candidates,
                            "row_hash": row_hash,
                            "citation_text": f"SQLite table {table_name} rowid {row['rowid']}",
                            "source_locator": {
                                "locator_type": "sqlite-table-row",
                                "table": table_name,
                                "rowid": int(row["rowid"]),
                                "columns": selected,
                            },
                        }
                    )
                    if len(candidates) >= BITS_QMGR_SQLITE_ROW_LIMIT:
                        break
                if len(candidates) >= BITS_QMGR_SQLITE_ROW_LIMIT:
                    break
            profile.update(
                {
                    "opened_readonly": True,
                    "open_status": "opened",
                    "table_count": len(table_names),
                    "tables": table_profiles,
                    "row_candidate_count": len(candidates),
                    "row_candidates": candidates,
                    "scan_truncated": len(candidates) >= BITS_QMGR_SQLITE_ROW_LIMIT,
                    "review_profile": {
                        "profile_version": "bits-qmgr-sqlite-review-profile-v1",
                        "review_priority": "high" if any(item.get("url_candidates") for item in candidates) else "normal",
                        "source_viewer_hint": "Open the source DB with the SQLite viewer and jump to table/rowid locators.",
                        "report_use_warning": "BITS SQLite rows are schema-guided candidates until validated against the BITS job format.",
                    },
                }
            )
    except (sqlite3.Error, OSError) as exc:
        profile["open_status"] = "sqlite-open-failed"
        profile["sqlite_error"] = str(exc)[:240]
    return profile


def bits_qmgr_candidate_columns(columns: Sequence[str]) -> list[str]:
    selected: list[str] = []
    priority_terms = (
        "url",
        "uri",
        "remote",
        "local",
        "path",
        "file",
        "job",
        "display",
        "name",
        "owner",
        "user",
        "sid",
        "state",
        "status",
        "priority",
        "time",
        "date",
    )
    for column in columns:
        lowered = column.lower()
        if any(term in lowered for term in priority_terms) and safe_sqlite_identifier(column):
            selected.append(column)
        if len(selected) >= 12:
            break
    return selected


def bits_column_values(row_values: Mapping[str, str], terms: Sequence[str]) -> list[str]:
    values: list[str] = []
    for column, value in row_values.items():
        if not value or not any(term in column.lower() for term in terms):
            continue
        if value not in values:
            values.append(value)
        if len(values) >= 12:
            break
    return values


def stringify_sqlite_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return " ".join(extract_ascii_strings(value)[:5])[:500]
    return " ".join(str(value).split())[:500]


def bits_qmgr_risk_flags(
    urls: Sequence[str],
    paths: Sequence[str],
    sqlite_profile: Mapping[str, object] | None = None,
) -> list[str]:
    flags = ["bits-qmgr-file"]
    if urls:
        flags.append("bits-url-candidate")
    if paths:
        flags.append("bits-local-path-candidate")
    if sqlite_profile and sqlite_profile.get("opened_readonly"):
        flags.append("bits-sqlite-opened")
    if sqlite_profile and sqlite_profile.get("row_candidate_count"):
        flags.append("bits-sqlite-transfer-row-candidate")
    lowered_urls = " ".join(urls).lower()
    if any(term in lowered_urls for term in ("http://", "pastebin", "discord", "mega.", "anonfiles", "transfer")):
        flags.append("possible-suspicious-bits-transfer")
    return flags


def collect_setupapi_usb_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.name.lower() != "setupapi.dev.log":
            continue
        stat_result = path.stat()
        try:
            with open_content(path) as handle:
                log = SetupapiLogRead(handle)
                entries = parse_setupapi_usb_entries(log.lines())
        except ChangedDuringCollectionError:
            yield changed_source_record(WindowsSystemArtifactsProvider.name, path)
            continue
        except OSError:
            continue
        # WHY: after a short read the entries before it are kept, but the digest of those bytes is
        # not the file's: no file digest is cited then.
        source_hashes = {} if log.read_error else {"sha256": log.digest.hexdigest()}
        scanned_bytes = log.scanned
        if not entries:
            continue
        device_ids = sorted({str(entry["device_id"]) for entry in entries if entry.get("device_id")})
        usb_review_profile = setupapi_usb_review_profile(entries)
        validation_checks = {
            "setupapi_log_readable": True,
            "usb_device_ids_present": bool(device_ids),
            "install_context_lines_present": bool(entries),
            "device_profile_built": bool(usb_review_profile.get("device_count")),
            "registry_usbstor_mounteddevices_correlated": False,
        }
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="usb-setupapi-device-install-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "setupapi-dev-log"),
                "source_hashes": dict(source_hashes),
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": entries[0].get("timestamp_hint") or isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "setupapi_context_timestamp" if entries[0].get("timestamp_hint") else "setupapi_log_modified_at",
                "coverage_status": "setupapi-usb-full-log-scan",
                # The window is the whole log, read line by line; a short
                # read (I/O error) is the only way bytes stay unscanned.
                "scan_window_bytes": scanned_bytes,
                "scan_truncated": scanned_bytes < stat_result.st_size,
                "unscanned_bytes": max(0, stat_result.st_size - scanned_bytes),
                "reportability": "triage",
                "device_id_candidates": device_ids[:SETUPAPI_DEVICE_SAMPLE_LIMIT],
                "device_id_count": len(device_ids),
                "usb_device_review_profile": usb_review_profile,
                "install_entries": entries[:SETUPAPI_DEVICE_SAMPLE_LIMIT],
                "install_entry_count": len(entries),
                "risk_flags": setupapi_usb_risk_flags(usb_review_profile),
                "parser_confidence": "high"
                if usb_review_profile.get("serial_number_count")
                else ("medium" if device_ids else "low"),
                "validation_required": True,
                "validation_checks": validation_checks,
                "validation_guidance": (
                    "SetupAPI USB rows identify install-context device IDs. Correlate with USBSTOR, Enum USB, "
                    "MountedDevices, and MFT/USN for first/last connection and drive-letter conclusions."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "usbstor-enum-mounteddevices-correlation-required",
                    "first-last-connect-timestamp-validation-required",
                    "trusted-usb-forensics-diff-required",
                ],
            },
        )
        # One row per device, beside the log-level summary above. The registry row
        # (`windows-usb-device`) is keyed on the serial; a single summary row full of nested
        # profiles could not sit next to it, so SetupAPI's own view of a device never joined the
        # USB family. These rows carry the family's own keys (serial_number · vid · pid · vendor ·
        # product · first/last install context), so the grid, the USB family and 통합 보기's
        # device table tie all three sources together by serial.
        yield from setupapi_usb_device_rows(path, usb_review_profile)


def parse_setupapi_usb_entries(lines: Iterable[str]) -> list[dict[str, object]]:
    """Return USB device mentions with the start time of their own SetupAPI section.

    A section runs from its ``>>>  [header]`` through ``<<<  Section end``. The
    ``Section start`` timestamp follows the header, so entries are dated when the
    section closes; a timestamp never carries over into the next section, and a
    section without a start line leaves its entries undated.

    The caller streams the whole log (``SetupapiLogRead``): a device installed after any fixed
    prefix of a long-lived log is still found.
    """
    entries: list[dict[str, object]] = []
    section: dict[str, object] | None = None
    pending_start = ""

    def close_section() -> None:
        nonlocal section
        if section is None:
            return
        for entry in section["entries"]:
            entry["timestamp_hint"] = section["start"]
            entry["section_start"] = section["start"]
            entry["section_end"] = section["end"]
            entry["section_header_line_number"] = section["header_line_number"]
            entry["timestamp_source"] = "setupapi-section-start" if section["start"] else "setupapi-section-start-missing"
        section = None

    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()
        timestamp_match = SETUPAPI_TIMESTAMP_RE.search(line)
        timestamp = (
            f"{timestamp_match.group('date').replace('/', '-')}T{timestamp_match.group('time')}"
            if timestamp_match
            else ""
        )
        lowered = stripped.lower()
        if stripped.startswith(">>>") and stripped[3:].lstrip().startswith("["):
            close_section()
            section = {"start": pending_start, "end": "", "header_line_number": line_number, "entries": []}
            pending_start = ""
        elif lowered.startswith(">>>") and "section start" in lowered and timestamp:
            if section is not None and not section["start"]:
                section["start"] = timestamp
            else:
                close_section()
                pending_start = timestamp
        elif lowered.startswith("<<<") and "section end" in lowered:
            if section is not None:
                section["end"] = timestamp
            close_section()
            pending_start = ""
        device_match = USB_DEVICE_RE.search(line)
        if not device_match:
            continue
        entry: dict[str, object] = {
            "line_number": line_number,
            "device_id": device_match.group(0).rstrip(".,);]"),
            "device_profile": parse_usb_device_id(device_match.group(0).rstrip(".,);]")),
            "timestamp_hint": "",
            "section_start": "",
            "section_end": "",
            "section_header_line_number": None,
            "timestamp_source": "outside-setupapi-section",
            "context": stripped[:400],
        }
        entries.append(entry)
        if section is not None:
            section["entries"].append(entry)
    close_section()
    return entries


class SetupapiLogRead:
    """One streamed read of a SetupAPI log: its decoded lines, the bytes read and their digest.

    An I/O error mid-read ends the lines (the entries before it are kept) and is kept in
    ``read_error``; a source changed during an indexed collection is not swallowed."""

    def __init__(self, handle: BinaryIO) -> None:
        self.handle = handle
        self.digest = hashlib.sha256()
        self.scanned = 0
        self.read_error = ""

    def lines(self) -> Iterator[str]:
        try:
            for index, raw in enumerate(self.handle):
                self.scanned += len(raw)
                self.digest.update(raw)
                if index == 0:
                    raw = raw.removeprefix(b"\xef\xbb\xbf")
                yield from raw.decode("utf-8", errors="ignore").splitlines()
        except ChangedDuringCollectionError:
            raise
        except OSError as exc:
            self.read_error = str(exc)[:200]


def parse_usb_device_id(device_id: str) -> dict[str, object]:
    normalized = device_id.strip().strip("[]").rstrip(".,);]")
    parts = [part for part in normalized.split("\\") if part]
    lower = normalized.lower()
    vid_pid_match = USB_VID_PID_RE.search(normalized)
    serial_number = parts[-1] if len(parts) >= 3 else ""
    profile: dict[str, object] = {
        "profile_version": "usb-device-id-profile-v1",
        "normalized_device_id": normalized,
        "device_family": parts[0] if parts else "",
        "device_class": "usb-storage" if lower.startswith("usbstor\\") else "usb-device",
        "vendor_id": vid_pid_match.group(1).upper() if vid_pid_match else "",
        "product_id": vid_pid_match.group(2).upper() if vid_pid_match else "",
        "serial_number_candidate": serial_number,
        "serial_number_hash": hashlib.sha256(serial_number.encode("utf-8", errors="ignore")).hexdigest()
        if serial_number
        else "",
        "contains_vid_pid": bool(vid_pid_match),
        "contains_storage_hint": lower.startswith("usbstor\\") or "disk&ven_" in lower,
    }
    if lower.startswith("usbstor\\") and len(parts) >= 2:
        profile.update(parse_usbstor_descriptor(parts[1]))
    return profile


def parse_usbstor_descriptor(descriptor: str) -> dict[str, object]:
    values: dict[str, str] = {}
    for token in descriptor.split("&"):
        if "_" not in token:
            continue
        key, value = token.split("_", 1)
        values[key.lower()] = value.replace("_", " ").strip()
    return {
        "storage_vendor": values.get("ven", ""),
        "storage_product": values.get("prod", ""),
        "storage_revision": values.get("rev", ""),
    }


def setupapi_usb_review_profile(entries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    device_profiles: dict[str, dict[str, object]] = {}
    timestamps: list[str] = []
    for entry in entries:
        timestamp = str(entry.get("timestamp_hint") or "")
        if timestamp:
            timestamps.append(timestamp)
        profile = entry.get("device_profile") if isinstance(entry.get("device_profile"), Mapping) else {}
        device_id = str(entry.get("device_id") or profile.get("normalized_device_id") or "")
        if not device_id:
            continue
        # Windows device instance IDs are case-insensitive: one device logged
        # as ``USB\VID_..`` and ``usb\vid_..`` is still one device. Every
        # spelling is kept as written; the first one names the device.
        existing = device_profiles.setdefault(
            device_id.casefold(),
            {
                **profile,
                "device_id": device_id,
                "device_id_spellings": [],
                "first_timestamp_hint": timestamp,
                "last_timestamp_hint": timestamp,
                "line_numbers": [],
                "install_context_count": 0,
            },
        )
        if device_id not in existing["device_id_spellings"]:
            existing["device_id_spellings"].append(device_id)
        existing["install_context_count"] = int(existing.get("install_context_count") or 0) + 1
        if isinstance(existing.get("line_numbers"), list):
            existing["line_numbers"].append(entry.get("line_number"))
        if timestamp:
            if not existing.get("first_timestamp_hint") or timestamp < str(existing.get("first_timestamp_hint")):
                existing["first_timestamp_hint"] = timestamp
            if not existing.get("last_timestamp_hint") or timestamp > str(existing.get("last_timestamp_hint")):
                existing["last_timestamp_hint"] = timestamp
    # Totals cover every device read; only the listed sample stops at 100.
    all_devices = sorted(device_profiles.values(), key=lambda item: str(item.get("device_id") or "").lower())
    devices = all_devices[:SETUPAPI_DEVICE_SAMPLE_LIMIT]
    serial_count = sum(1 for device in all_devices if device.get("serial_number_candidate"))
    storage_count = sum(1 for device in all_devices if device.get("contains_storage_hint"))
    return {
        "profile_version": "setupapi-usb-review-profile-v1",
        "device_count": len(all_devices),
        "devices_listed": len(devices),
        "devices_truncated": len(all_devices) > len(devices),
        "storage_device_count": storage_count,
        "serial_number_count": serial_count,
        "first_timestamp_hint": min(timestamps) if timestamps else "",
        "last_timestamp_hint": max(timestamps) if timestamps else "",
        "devices": devices,
        "correlation_targets": ["USBSTOR", "Enum\\\\USB", "MountedDevices", "setupapi.dev.log", "$MFT", "$UsnJrnl"],
        "reportability_warning": "SetupAPI proves install-context evidence only; drive-letter and first/last use require registry and timeline correlation.",
    }


def setupapi_usb_device_rows(path: Path, profile: Mapping[str, object]) -> Iterable[ArtifactRecord]:
    """One ``usb-setupapi-device`` row per device SetupAPI installed, in the USB family's own keys.

    The summary row keeps the log-level numbers and the whole profile; these rows are what the
    examiner reads next to the registry's ``windows-usb-device``. Only the listed sample is turned
    into rows (the summary says how many were seen and whether the list was cut).
    """
    devices = profile.get("devices") if isinstance(profile.get("devices"), Sequence) else []
    for device in devices:
        if not isinstance(device, Mapping):
            continue
        serial = str(device.get("serial_number_candidate") or "")
        device_id = str(device.get("device_id") or device.get("normalized_device_id") or "")
        first = str(device.get("first_timestamp_hint") or "")
        last = str(device.get("last_timestamp_hint") or "")
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="usb-setupapi-device",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "setupapi-dev-log"),
                "reportability": "triage",
                "coverage_status": "parsed",
                # The USB family reads these keys, so this row sits beside the registry's.
                "serial_number": serial,
                "vid": str(device.get("vendor_id") or ""),
                "pid": str(device.get("product_id") or ""),
                "vendor": str(device.get("storage_vendor") or ""),
                "product": str(device.get("storage_product") or ""),
                "revision": str(device.get("storage_revision") or ""),
                "device_type": str(device.get("device_class") or ""),
                "usb_instance_id": device_id,
                # SetupAPI records an install context, never a connection: the first one is the
                # first time Windows set the device up on this machine.
                "first_install_at": first,
                "install_at": last,
                "timestamp": first or last,
                "install_context_count": int(device.get("install_context_count") or 0),
                "setupapi_line_numbers": [
                    line for line in (device.get("line_numbers") or []) if isinstance(line, int)
                ][:20],
                "device_id_spellings": device.get("device_id_spellings") or [],
                "evidence_source": "setupapi.dev.log",
                "risk_flags": ["setupapi-usb-device-install"]
                + (["usb-storage-device-candidate"] if device.get("contains_storage_hint") else [])
                + ([] if serial else ["usb-serial-not-in-device-id"]),
                "validation_required": True,
                "validation_guidance": (
                    "SetupAPI 는 설치 맥락만 증명한다. 드라이브 문자와 최초·최종 연결은 "
                    "USBSTOR·Enum\\USB·MountedDevices 와 대조해야 한다."
                ),
            },
        )


def setupapi_usb_risk_flags(profile: Mapping[str, object]) -> list[str]:
    flags = ["setupapi-usb-device-install"]
    if int(profile.get("device_count") or 0) > 1:
        flags.append("multiple-usb-device-candidates")
    if int(profile.get("storage_device_count") or 0) > 0:
        flags.append("usb-storage-device-candidate")
    if int(profile.get("serial_number_count") or 0) > 0:
        flags.append("usb-serial-number-candidate")
    return flags


def collect_wifi_profile_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.suffix.lower() != ".xml":
            continue
        normalized = str(path).lower().replace("\\", "/")
        if WIFI_PROFILE_ROOT_MARKER not in normalized and "wlan" not in path.name.lower():
            continue
        try:
            data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
        except OSError:
            continue
        if not source_hashes:
            continue
        profile = parse_wifi_profile(data)
        if not profile:
            continue
        stat_result = path.stat()
        review_profile = wifi_profile_review_profile(path, profile)
        validation_checks = {
            "profile_xml_parsed": True,
            "ssid_or_profile_name_present": bool(profile.get("ssid") or profile.get("profile_name")),
            "security_fields_present": bool(profile.get("authentication") or profile.get("encryption")),
            "credential_material_redacted": bool(review_profile.get("credential_material_redacted")),
            "connection_time_from_eventlog_correlated": False,
        }
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="wifi-profile",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "wlan-profile-xml"),
                "source_hashes": dict(source_hashes),
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "wlan_profile_modified_at",
                "coverage_status": "wlan-profile-xml-normalized",
                "reportability": "triage",
                **profile,
                "wifi_profile_review_profile": review_profile,
                "risk_flags": wifi_profile_risk_flags(profile, review_profile),
                "parser_confidence": "high"
                if review_profile.get("security_level")
                else ("medium" if validation_checks["ssid_or_profile_name_present"] else "low"),
                "validation_required": True,
                "validation_checks": validation_checks,
                "validation_guidance": (
                    "WLAN profile XML shows configured networks and security settings. Correlate with WLAN-AutoConfig "
                    "EVTX/ETL and registry/network list artifacts before claiming connection time or physical presence."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "wlan-eventlog-connection-correlation-required",
                    "networklist-registry-correlation-required",
                    "trusted-wifi-profile-diff-required",
                ],
            },
        )


def parse_wifi_profile(data: bytes) -> dict[str, object]:
    try:
        root = safe_xml_fromstring(data)
    except (ET.ParseError, UnsafeXmlError):
        return {}
    if local_name(root.tag).lower() != "wlanprofile" and not any(local_name(element.tag).lower() == "ssidconfig" for element in root.iter()):
        return {}
    profile_name = first_text(root, "name")
    ssid = wifi_ssid_name(root) or profile_name
    key_material = first_text(root, "keyMaterial")
    non_broadcast = first_text(root, "nonBroadcast")
    return {
        "profile_name": profile_name,
        "ssid": ssid,
        "ssid_hex": first_text(root, "hex"),
        "connection_type": first_text(root, "connectionType"),
        "connection_mode": first_text(root, "connectionMode"),
        "authentication": first_text(root, "authentication"),
        "encryption": first_text(root, "encryption"),
        "use_one_x": first_text(root, "useOneX"),
        "protected": first_text(root, "protected"),
        "hidden_network": str(non_broadcast).lower() == "true",
        "key_material_present": bool(key_material),
        "key_material_length": len(key_material) if key_material else 0,
        "key_material_redacted": bool(key_material),
        "mac_randomization": {
            "enabled": first_text(root, "enableRandomization"),
            "randomization_seed": first_text(root, "randomizationSeed"),
        },
    }


def wifi_ssid_name(root: ET.Element) -> str:
    for element in root.iter():
        if local_name(element.tag).lower() != "ssid":
            continue
        for child in list(element):
            if local_name(child.tag).lower() == "name" and child.text:
                return child.text.strip()
    return ""


def wifi_profile_review_profile(path: Path, profile: Mapping[str, object]) -> dict[str, object]:
    auth = str(profile.get("authentication") or "").lower()
    encryption = str(profile.get("encryption") or "").lower()
    if auth in {"open", "none"} or encryption in {"none", "wep"}:
        security_level = "weak-or-open"
    elif "wpa3" in auth or "wpa2" in auth or "wpa" in auth:
        security_level = "secured"
    elif auth:
        security_level = "configured"
    else:
        security_level = ""
    interface_guid = ""
    for part in path.parts:
        if part.startswith("{") and part.endswith("}"):
            interface_guid = part
            break
    key_present = bool(profile.get("key_material_present"))
    return {
        "profile_version": "wifi-profile-review-profile-v1",
        "interface_guid": interface_guid,
        "security_level": security_level,
        "credential_material_present": key_present,
        "credential_material_redacted": key_present,
        "credential_material_length": int(profile.get("key_material_length") or 0),
        "enterprise_authentication_candidate": bool(profile.get("use_one_x")) or "802.1x" in auth or "eap" in auth,
        "hidden_network": bool(profile.get("hidden_network")),
        "auto_connect": str(profile.get("connection_mode") or "").lower() == "auto",
        "mac_randomization_enabled": str((profile.get("mac_randomization") or {}).get("enabled") if isinstance(profile.get("mac_randomization"), Mapping) else "").lower() == "true",
        "correlation_targets": ["WLAN-AutoConfig EVTX", "NetworkList registry", "SRUM network rows", "DNS cache", "browser/network artifacts"],
        "reportability_warning": "Profile configuration is not proof of actual connection time without WLAN event/log correlation.",
    }


def wifi_profile_risk_flags(profile: Mapping[str, object], review_profile: Mapping[str, object] | None = None) -> list[str]:
    flags = ["wifi-profile"]
    review_profile = review_profile or {}
    authentication = str(profile.get("authentication") or "").lower()
    encryption = str(profile.get("encryption") or "").lower()
    if authentication in {"open", "none"} or encryption in {"none", "wep"}:
        flags.append("weak-or-open-wifi-profile")
    if review_profile.get("enterprise_authentication_candidate"):
        flags.append("wifi-enterprise-profile")
    elif authentication:
        flags.append("wifi-personal-or-shared-profile")
    if review_profile.get("credential_material_present"):
        flags.append("wifi-credential-material-present-redacted")
    if review_profile.get("hidden_network"):
        flags.append("hidden-wifi-profile")
    if str((profile.get("mac_randomization") or {}).get("enabled") if isinstance(profile.get("mac_randomization"), Mapping) else "").lower() == "true":
        flags.append("wifi-mac-randomization-enabled")
    return unique_preserve_order(flags)


def decode_best_effort(blob: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16le", "cp949", "latin-1"):
        try:
            text = blob.decode(encoding, errors="ignore")
        except LookupError:
            continue
        if text.strip():
            return text
    return ""


def collect_explorer_cache_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        name = path.name.lower()
        if not (name.startswith("thumbcache_") or name.startswith("iconcache_")):
            continue
        if path.suffix.lower() not in {".db", ".dat"}:
            continue
        artifact_type = "thumbnail-cache-file" if name.startswith("thumbcache_") else "icon-cache-file"
        stat_result = path.stat()
        blob, source_hashes = yield from read_hashed_prefix(path, THUMBCACHE_SCAN_LIMIT)
        if not source_hashes:
            continue
        source_sha256 = source_hashes["sha256"]
        signature_profile = explorer_cache_signature_profile(blob)
        cache_profile = parse_thumbcache_file(path.name, blob, stat_result.st_size)
        entry_summary = explorer_cache_entry_summary(cache_profile)
        decoded_entries = int(entry_summary["decoded_image_count"])
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type=artifact_type,
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "windows-explorer-cache"),
                "source_hashes": {"sha256": source_sha256},
                "cache_signature_profile": signature_profile,
                "thumbcache_entry_profile": entry_summary,
                "cache_family": "thumbnail" if artifact_type == "thumbnail-cache-file" else "icon",
                "cache_name": path.name,
                "cache_size_class": entry_summary["size_class"],
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "coverage_status": (
                    "cache-entries-decoded" if decoded_entries else
                    "cache-entries-undecoded" if entry_summary["entry_count"] else "cache-file-inventory"
                ),
                "reportability": "triage",
                "parser_confidence": "medium",
                "validation_required": True,
                "validation_guidance": (
                    "Explorer thumbnail/icon cache file is inventoried for review; decoded cache entries are "
                    "emitted as thumbcache-entry rows. The cache stores no source file path, so entry hashes "
                    "must be matched against thumbcache_idx.db or the Windows.edb System.ThumbnailCacheId "
                    "property, and a trusted thumbnail-cache diff is still required before report-grade "
                    "image-viewing conclusions."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": (
                    ([] if decoded_entries else ["thumbnail-cache-entry-decoder-produced-no-image"])
                    + [
                        "thumbnail-cache-source-path-correlation-required",
                        "thumbnail-cache-known-answer-corpus-required",
                    ]
                ),
            },
        )
        yield from build_explorer_cache_candidate_records(
            path,
            parent_artifact_type=artifact_type,
            signature_profile=signature_profile,
            source_sha256=source_sha256,
        )
        yield from build_thumbcache_entry_records(
            path,
            parent_artifact_type=artifact_type,
            cache_profile=cache_profile,
            source_sha256=source_sha256,
        )


def build_explorer_cache_candidate_records(
    path: Path,
    *,
    parent_artifact_type: str,
    signature_profile: Mapping[str, object],
    source_sha256: str,
) -> Iterable[ArtifactRecord]:
    cache_family = "thumbnail" if parent_artifact_type == "thumbnail-cache-file" else "icon"
    source_path = str(path.resolve())
    entries = signature_profile.get("cache_entry_candidates")
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            offset = explorer_cache_candidate_int(entry.get("offset"))
            length = explorer_cache_candidate_int(entry.get("candidate_length"))
            nearest_media = entry.get("nearest_embedded_media") if isinstance(entry.get("nearest_embedded_media"), Mapping) else {}
            row_hash = explorer_cache_candidate_hash(source_sha256, "entry", entry)
            yield ArtifactRecord(
                provider=WindowsSystemArtifactsProvider.name,
                artifact_type=f"{cache_family}-cache-entry-candidate",
                path=source_path,
                supported=True,
                details={
                    **source_details(path, "windows-explorer-cache-entry"),
                    "source_hashes": {"sha256": source_sha256},
                    "parent_artifact_type": parent_artifact_type,
                    "cache_family": cache_family,
                    "cache_name": path.name,
                    "entry_index": explorer_cache_candidate_int(entry.get("entry_index")),
                    "signature": str(entry.get("signature") or ""),
                    "offset": offset,
                    "candidate_end_offset": explorer_cache_candidate_int(entry.get("candidate_end_offset")),
                    "candidate_length": length,
                    "context_sha256": str(entry.get("context_sha256") or ""),
                    "context_preview_hex": str(entry.get("context_preview_hex") or ""),
                    "nearest_embedded_media": dict(nearest_media) if nearest_media else {},
                    "row_hash": row_hash,
                    "source_locator": {
                        "viewer": "hex",
                        "source_path": source_path,
                        "parent_artifact_type": parent_artifact_type,
                        "offset": offset,
                        "length": length,
                        "source_sha256": source_sha256,
                        "row_hash": row_hash,
                    },
                    "cache_entry_review_profile": {
                        "profile_version": "explorer-cache-entry-review-v1",
                        "decode_status": str(entry.get("decode_status") or "signature-window-candidate"),
                        "embedded_media_nearby": bool(nearest_media),
                        "nearest_media_type": str(nearest_media.get("type") or "") if nearest_media else "",
                        "nearest_media_offset": nearest_media.get("offset") if nearest_media else None,
                        "nearest_media_sha256": str(nearest_media.get("sha256") or "") if nearest_media else "",
                        "reportability": "triage-cache-entry-candidate",
                        "next_validation": [
                            "validate with a dedicated thumbnail/icon cache decoder",
                            "correlate with file open evidence such as LNK, JumpList, ShellBags, MFT, and USN",
                        ],
                    },
                    "risk_flags": unique_preserve_order(
                        [
                            "explorer-cache-entry-candidate",
                            f"{cache_family}-cache-entry-candidate",
                            "embedded-media-near-entry" if nearest_media else "",
                        ]
                    ),
                    "validation_required": True,
                    "validation_guidance": "CMMM signature windows are review pivots, not full thumbnail-cache entry decoding.",
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "thumbnail-cache-entry-structure-decoder-required",
                        "thumbnail-cache-trusted-tool-diff-required",
                    ],
                },
            )
    media_candidates = signature_profile.get("embedded_media_candidates")
    if isinstance(media_candidates, list):
        for index, media in enumerate(media_candidates):
            if not isinstance(media, Mapping):
                continue
            offset = explorer_cache_candidate_int(media.get("offset"))
            length = explorer_cache_candidate_int(media.get("length"))
            row_hash = explorer_cache_candidate_hash(source_sha256, "embedded-media", media)
            yield ArtifactRecord(
                provider=WindowsSystemArtifactsProvider.name,
                artifact_type=f"{cache_family}-cache-media-candidate",
                path=source_path,
                supported=True,
                details={
                    **source_details(path, "windows-explorer-cache-embedded-media"),
                    "source_hashes": {"sha256": source_sha256},
                    "parent_artifact_type": parent_artifact_type,
                    "cache_family": cache_family,
                    "cache_name": path.name,
                    "media_index": index,
                    "media_type": str(media.get("type") or ""),
                    "offset": offset,
                    "end_offset": explorer_cache_candidate_int(media.get("end_offset")),
                    "length": length,
                    "media_sha256": str(media.get("sha256") or ""),
                    "header_hex": str(media.get("header_hex") or ""),
                    "footer_hex": str(media.get("footer_hex") or ""),
                    "extraction_status": str(media.get("extraction_status") or "bounded-candidate"),
                    "row_hash": row_hash,
                    "source_locator": {
                        "viewer": "embedded-media-range",
                        "source_path": source_path,
                        "parent_artifact_type": parent_artifact_type,
                        "offset": offset,
                        "length": length,
                        "media_type": str(media.get("type") or ""),
                        "source_sha256": source_sha256,
                        "row_hash": row_hash,
                    },
                    "cache_media_review_profile": {
                        "profile_version": "explorer-cache-media-review-v1",
                        "bounded_extraction_available": True,
                        "image_content_not_rendered_inline": True,
                        "reportability": "triage-embedded-media-candidate",
                        "next_validation": [
                            "export and hash the candidate range before report inclusion",
                            "correlate with source file path evidence and user activity artifacts",
                        ],
                    },
                    "risk_flags": unique_preserve_order(
                        [
                            "explorer-cache-embedded-media-candidate",
                            f"{cache_family}-cache-media-candidate",
                        ]
                    ),
                    "validation_required": True,
                    "validation_guidance": "Embedded media signatures inside Explorer cache are bounded candidates; confirm with a full cache decoder and source-file correlation.",
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "thumbnail-cache-media-extraction-validation-required",
                        "thumbnail-cache-source-file-correlation-required",
                    ],
                },
            )


def explorer_cache_entry_summary(cache_profile: Mapping[str, object]) -> dict[str, object]:
    """Header-level view of the decoded cache entries, carried on the cache file row."""
    entries = cache_profile.get("entries")
    entry_list = [entry for entry in entries if isinstance(entry, Mapping)] if isinstance(entries, list) else []
    status_counts: dict[str, int] = {}
    format_counts: dict[str, int] = {}
    for entry in entry_list:
        status = str(entry.get("decode_status") or "")
        status_counts[status] = status_counts.get(status, 0) + 1
        data_format = str(entry.get("data_format") or "")
        if data_format:
            format_counts[data_format] = format_counts.get(data_format, 0) + 1
    return {
        "profile_version": "thumbcache-entry-profile-v1",
        "parser": THUMBCACHE_PARSER_VERSION,
        "header_status": str(cache_profile.get("header_status") or ""),
        "format_version": explorer_cache_candidate_int(cache_profile.get("format_version")),
        "format_version_label": str(cache_profile.get("format_version_label") or ""),
        "cache_type": cache_profile.get("cache_type"),
        "cache_type_name": str(cache_profile.get("cache_type_name") or ""),
        "size_class": str(cache_profile.get("size_class") or ""),
        "first_entry_offset": cache_profile.get("first_entry_offset"),
        "first_available_entry_offset": cache_profile.get("first_available_entry_offset"),
        "reported_entry_count": cache_profile.get("reported_entry_count"),
        "entry_count": len(entry_list),
        "entry_limit": explorer_cache_candidate_int(cache_profile.get("entry_limit")),
        "entries_truncated": bool(cache_profile.get("entries_truncated")),
        "scan_bytes": explorer_cache_candidate_int(cache_profile.get("scan_bytes")),
        "scan_truncated": bool(cache_profile.get("scan_truncated")),
        "decoded_image_count": explorer_cache_candidate_int(cache_profile.get("decoded_image_count")),
        "decode_status_counts": status_counts,
        "data_format_counts": format_counts,
        "source_path_recoverable": False,
        "validation_required": True,
    }


def build_thumbcache_entry_records(
    path: Path,
    *,
    parent_artifact_type: str,
    cache_profile: Mapping[str, object],
    source_sha256: str,
) -> Iterable[ArtifactRecord]:
    """One ``thumbcache-entry`` row per decoded cache entry (image bytes stay in memory)."""
    entries = cache_profile.get("entries")
    if not isinstance(entries, list):
        return
    cache_family = "thumbnail" if parent_artifact_type == "thumbnail-cache-file" else "icon"
    source_path = str(path.resolve())
    stat_result = path.stat()
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        data_offset = explorer_cache_candidate_int(entry.get("data_offset"))
        data_size = explorer_cache_candidate_int(entry.get("data_size"))
        entry_hash = str(entry.get("entry_hash") or "")
        identifier = str(entry.get("identifier_string") or "")
        thumbnail_cache_id = str(entry.get("thumbnail_cache_id") or "")
        decode_status = str(entry.get("decode_status") or "")
        decoded = decode_status == "decoded"
        preview = entry.get("thumbnail_preview") if isinstance(entry.get("thumbnail_preview"), Mapping) else {}
        row_hash = explorer_cache_candidate_hash(
            source_sha256,
            "thumbcache-entry",
            {
                "offset": entry.get("entry_offset"),
                "length": entry.get("entry_size"),
                "sha256": entry.get("data_sha256") or entry_hash,
            },
        )
        details: dict[str, object] = {
            **source_details(path, "windows-thumbcache-entry"),
            "source_hashes": {"sha256": source_sha256},
            "parent_artifact_type": parent_artifact_type,
            "cache_family": cache_family,
            "cache_name": path.name,
            "cache_size_class": str(cache_profile.get("size_class") or ""),
            "cache_type_name": str(cache_profile.get("cache_type_name") or ""),
            "format_version": explorer_cache_candidate_int(cache_profile.get("format_version")),
            "format_version_label": str(cache_profile.get("format_version_label") or ""),
            "entry_index": explorer_cache_candidate_int(entry.get("entry_index")),
            "entry_offset": explorer_cache_candidate_int(entry.get("entry_offset")),
            "entry_size": explorer_cache_candidate_int(entry.get("entry_size")),
            "entry_hash": entry_hash,
            "thumbnail_cache_id": thumbnail_cache_id,
            "identifier_string": identifier,
            "identifier_string_size": explorer_cache_candidate_int(entry.get("identifier_string_size")),
            "padding_size": explorer_cache_candidate_int(entry.get("padding_size")),
            "data_offset": data_offset,
            "data_size": data_size,
            "data_format": str(entry.get("data_format") or ""),
            "data_sha256": str(entry.get("data_sha256") or ""),
            "data_header_hex": str(entry.get("data_header_hex") or ""),
            "data_checksum": str(entry.get("data_checksum") or ""),
            "header_checksum": str(entry.get("header_checksum") or ""),
            "decode_status": decode_status,
            "decode_reason": str(entry.get("decode_reason") or ""),
            "decoded": decode_status == "decoded",
            # Cache entries carry no timestamp of their own; the cache file time is the only one.
            "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": None,
            "timestamp_absent_reason": "thumbcache-entry-has-no-embedded-timestamp",
            "source_file_path_known": False,
            "source_file_path_status": "not-stored-in-thumbcache",
            "row_hash": row_hash,
            "source_locator": {
                "viewer": "embedded-media-range",
                "source_path": source_path,
                "parent_artifact_type": parent_artifact_type,
                "offset": data_offset,
                "length": data_size,
                "media_type": str(entry.get("data_format") or ""),
                "source_sha256": source_sha256,
                "row_hash": row_hash,
            },
            "correlation_keys": {
                "entry_hash": entry_hash,
                "thumbnail_cache_id": thumbnail_cache_id,
                "windows_search_edb_property": "System.ThumbnailCacheId",
                "windows_search_edb_artifact_types": ["windows-search-edb-row-candidate", "windows-search-edb-file"],
                "thumbcache_index_file": "thumbcache_idx.db",
            },
            "thumbcache_entry_review_profile": {
                "profile_version": "thumbcache-entry-review-v1",
                "decode_status": decode_status,
                "image_recovered_without_source_file": decode_status == "decoded",
                "preview_inline_only": True,
                "preview_written_to_disk": False,
                "source_path_recoverable": False,
                "reportability": "triage-thumbcache-entry",
                "next_validation": [
                    "match the entry hash against thumbcache_idx.db (IMMM) and Windows.edb System.ThumbnailCacheId",
                    *(["correlate the recovered picture with MFT/USN, LNK, JumpList and ShellBags file evidence"] if decoded else []),
                    "diff against a trusted thumbnail cache tool before report-grade conclusions",
                ],
            },
            "risk_flags": unique_preserve_order(
                [
                    "thumbcache-entry",
                    f"{cache_family}-cache-entry",
                    *(["thumbnail-image-recovered-from-cache"] if decode_status == "decoded" else []),
                    *(["thumbcache-entry-undecoded"] if decode_status != "decoded" else []),
                    *(["thumbcache-entry-damaged"] if decode_status in THUMBCACHE_DAMAGED_STATUSES else []),
                ]
            ),
            "validation_required": True,
            "validation_guidance": (
                "Thumbcache cache entries do not store the original file path: this row proves a thumbnail "
                "existed in the cache, not which file it came from. Match entry_hash / thumbnail_cache_id "
                "against thumbcache_idx.db (IMMM index) or the Windows.edb System.ThumbnailCacheId property, "
                "then corroborate with file-system and shell artifacts. The preview is an inline, bounded "
                "re-encode held in memory; no extracted image is written to disk."
                if decoded else
                "The parser did not establish a thumbnail image at this offset. Inspect the decode reason "
                "and compare the source bytes with a trusted cache parser before drawing conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "thumbnail-cache-source-path-correlation-required",
                "thumbnail-cache-trusted-tool-diff-required",
            ],
        }
        if preview:
            details["thumbnail_preview"] = dict(preview)
        for optional_key in ("decode_error", "decoder", "width", "height", "file_extension"):
            if entry.get(optional_key) not in (None, ""):
                details[optional_key] = entry[optional_key]
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="thumbcache-entry",
            path=source_path,
            supported=decode_status not in THUMBCACHE_DAMAGED_STATUSES and decode_status != "beyond-scan-window",
            details=details,
        )


def explorer_cache_candidate_int(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def explorer_cache_candidate_hash(source_sha256: str, candidate_kind: str, candidate: Mapping[str, object]) -> str:
    payload = {
        "source_sha256": source_sha256,
        "candidate_kind": candidate_kind,
        "offset": candidate.get("offset"),
        "length": candidate.get("candidate_length") or candidate.get("length"),
        "sha256": candidate.get("sha256") or candidate.get("context_sha256"),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def collect_activity_notification_uwp_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    emitted_packages = 0
    for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
        name = path.name.lower()
        if path.is_file() and name in {"activitiescache.db", "wpndatabase.db", "notifications.db"}:
            _, source_hashes = yield from read_hashed_prefix(path, 0)
            if not source_hashes:
                continue
            if name == "activitiescache.db":
                record = build_activity_style_record(
                    path, "activities-cache-db", "connected-devices-activities", source_hashes, root=root
                )
            else:
                record = build_activity_style_record(
                    path, "notification-database", "windows-notifications", source_hashes, root=root
                )
            yield record
            yield from build_activity_style_row_records(record)
        elif path.is_dir() and path.parent.name.lower() == "packages" and "appdata" in str(path).lower():
            if emitted_packages >= 500:
                continue
            emitted_packages += 1
            stat_result = path.stat()
            child_names = safe_child_names(path)
            profile_attribution = windows_user_profile_attribution(path, root=root)
            yield ArtifactRecord(
                provider=WindowsSystemArtifactsProvider.name,
                artifact_type="uwp-package",
                path=str(path.resolve()),
                supported=True,
                details={
                    "parser": "windows-system-artifacts",
                    "parser_version": PARSER_VERSION,
                    "source_path": str(path.resolve()),
                    "source_format": "uwp-package-directory",
                    "package_name": path.name,
                    "package_identity": uwp_package_identity(path.name),
                    "profile_attribution": profile_attribution,
                    "child_names": child_names,
                    "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                    "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                    "coverage_status": "package-directory-inventory",
                    "reportability": "triage",
                    "parser_confidence": "medium",
                    "validation_required": True,
                    "validation_guidance": (
                        "UWP package directory is inventoried for app-activity pivots. App-specific schema parsing, "
                        "ActivitiesCache correlation, and notification DB row decoding are required before report-grade claims."
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "uwp-app-specific-schema-parsers-required",
                        "activities-notifications-correlation-required",
                    ],
                },
            )


def build_activity_style_record(
    path: Path,
    artifact_type: str,
    source_format: str,
    source_hashes: Mapping[str, str],
    *,
    root: Path | None = None,
) -> ArtifactRecord:
    stat_result = path.stat()
    schema_inventory = sqlite_schema_inventory(path, source_sha256=source_hashes["sha256"])
    profile_attribution = windows_user_profile_attribution(path, root=root)
    package_index = uwp_package_index(root) if root else []
    apply_profile_attribution_to_schema_inventory(schema_inventory, profile_attribution)
    apply_uwp_package_correlation_to_schema_inventory(schema_inventory, package_index)
    return ArtifactRecord(
        provider=WindowsSystemArtifactsProvider.name,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details={
            **source_details(path, source_format),
            "source_hashes": dict(source_hashes),
            "profile_attribution": profile_attribution,
            "uwp_package_index_count": len(package_index),
            "sqlite_schema_inventory": schema_inventory,
            "table_count": schema_inventory.get("table_count", 0),
            "total_row_count": schema_inventory.get("total_row_count", 0),
            "size": stat_result.st_size,
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
            "coverage_status": "sqlite-schema-inventory" if schema_inventory.get("opened_readonly") else "database-file-inventory",
            "reportability": "triage",
            "parser_confidence": "medium",
            "validation_required": True,
            "validation_guidance": (
                "Database file is inventoried. Full table/schema decoding, account attribution, and timeline "
                "correlation are required before report-grade Activities/Notifications conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "activities-notifications-native-table-parser-required",
                "known-answer-activities-notifications-corpus-required",
            ],
        },
    )


def build_activity_style_row_records(parent: ArtifactRecord) -> Iterable[ArtifactRecord]:
    details = parent.details
    schema_inventory = details.get("sqlite_schema_inventory")
    if not isinstance(schema_inventory, Mapping) or not schema_inventory.get("opened_readonly"):
        return
    row_artifact_type = activity_style_row_artifact_type(parent.artifact_type)
    if not row_artifact_type:
        return
    source_path = Path(parent.path)
    source_hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    tables = schema_inventory.get("tables")
    if not isinstance(tables, list):
        return
    emitted = 0
    for table in tables:
        if not isinstance(table, Mapping):
            continue
        samples = table.get("normalized_timeline_samples")
        if not isinstance(samples, list):
            continue
        for sample in samples:
            if emitted >= 100:
                return
            if not isinstance(sample, Mapping):
                continue
            emitted += 1
            row_details = activity_style_row_details(
                parent,
                source_path,
                source_hashes,
                table,
                sample,
                row_index=emitted - 1,
            )
            yield ArtifactRecord(
                provider=WindowsSystemArtifactsProvider.name,
                artifact_type=row_artifact_type,
                path=parent.path,
                supported=True,
                details=row_details,
            )


def activity_style_row_artifact_type(parent_artifact_type: str) -> str:
    if parent_artifact_type == "activities-cache-db":
        return "activities-cache-row-candidate"
    if parent_artifact_type == "notification-database":
        return "notification-row-candidate"
    if parent_artifact_type == "windows-search-db":
        return "windows-search-row-candidate"
    return ""


def activity_style_row_details(
    parent: ArtifactRecord,
    source_path: Path,
    source_hashes: Mapping[str, object],
    table: Mapping[str, object],
    sample: Mapping[str, object],
    *,
    row_index: int,
) -> dict[str, object]:
    timeline_type = str(sample.get("timeline_type") or "generic-system-sqlite")
    decoded_text_hint = sample.get("decoded_text_hint") if isinstance(sample.get("decoded_text_hint"), Mapping) else {}
    source_locator = dict(sample.get("source_locator") or {}) if isinstance(sample.get("source_locator"), Mapping) else {}
    schema_inventory = parent.details.get("sqlite_schema_inventory")
    snapshot = schema_inventory.get("source_snapshot") if isinstance(schema_inventory, Mapping) else None
    snapshot = snapshot if isinstance(snapshot, Mapping) else {}
    source_locator.update(
        {
            "source_path": str(source_path.resolve()),
            "source_sha256": source_hashes.get("sha256", ""),
            "source_snapshot_id": snapshot.get("snapshot_id", ""),
            "source_snapshot_files": list(snapshot.get("files") or []),
            "parent_artifact_type": parent.artifact_type,
        }
    )
    review_profile = {
        "profile_version": "windows-activity-row-review-profile-v1",
        "row_index": row_index,
        "timeline_type": timeline_type,
        "has_normalized_time": bool(sample.get("normalized_time")),
        "has_decoded_text_hint": bool(decoded_text_hint.get("preview")),
        "has_app_hint": bool((sample.get("app_preview") or {}).get("preview") if isinstance(sample.get("app_preview"), Mapping) else False),
        "uwp_package_status": (sample.get("uwp_package_correlation") or {}).get("status")
        if isinstance(sample.get("uwp_package_correlation"), Mapping)
        else "",
        "profile_attribution_status": (sample.get("profile_attribution") or {}).get("sid_correlation_status")
        if isinstance(sample.get("profile_attribution"), Mapping)
        else "",
        "source_viewer": "sqlite",
        "review_questions": [
            "Does the app/package match the user action being asserted?",
            "Does EVTX, LNK/JumpList, browser history, MFT/USN, or notification state corroborate this row?",
            "Is the timestamp parse status acceptable for the report wording?",
        ],
        "reportability_warning": "Activity/notification rows are schema-guided candidates until validated against the exact Windows build and source table semantics.",
    }
    risk_flags = ["windows-activity-row-candidate", f"{timeline_type}-timeline-candidate"]
    if sample.get("normalized_time"):
        risk_flags.append("normalized-time-present")
    if decoded_text_hint.get("preview"):
        risk_flags.append("decoded-text-hint-present")
    if review_profile["uwp_package_status"] == "matched":
        risk_flags.append("uwp-package-correlated")
    return {
        "parser": "windows-system-activity-row",
        "parser_version": PARSER_VERSION,
        "source_path": str(source_path.resolve()),
        "source_format": f"{parent.details.get('source_format', 'windows-system-sqlite')}-row",
        "source_hashes": dict(source_hashes),
        "parent_artifact_type": parent.artifact_type,
        "table": str(table.get("name") or sample.get("table") or ""),
        "rowid": sample.get("rowid"),
        "source_snapshot_id": snapshot.get("snapshot_id", ""),
        "source_snapshot_files": list(snapshot.get("files") or []),
        "row_hash": sample.get("row_hash", ""),
        "timeline_type": timeline_type,
        "normalized_time": sample.get("normalized_time"),
        "timestamp": sample.get("normalized_time"),
        "timestamp_source": sample.get("time_column") or "sqlite_timeline_candidate",
        "time_parse_status": sample.get("time_parse_status"),
        "secondary_times": dict(sample.get("secondary_times") or {}) if isinstance(sample.get("secondary_times"), Mapping) else {},
        "app_preview": sample.get("app_preview", {}),
        "text_preview": sample.get("text_preview", {}),
        "decoded_text_hint": decoded_text_hint,
        "id_preview": sample.get("id_preview", {}),
        "profile_attribution": sample.get("profile_attribution", {}),
        "uwp_package_correlation": sample.get("uwp_package_correlation", {}),
        "source_locator": source_locator,
        "activity_row_review_profile": review_profile,
        "coverage_status": "sqlite-timeline-row-candidate",
        "reportability": "triage",
        "parser_confidence": "medium",
        "risk_flags": unique_preserve_order(risk_flags),
        "validation_required": True,
        "validation_guidance": (
            "Row is promoted from a schema-guided Activities/Notifications SQLite timeline sample. Validate table "
            "schema, timestamp semantics, app attribution, and correlated activity before report-grade use."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "activities-notifications-native-table-parser-required",
            "windows-build-specific-schema-validation-required",
            "correlated-activity-validation-required",
        ],
    }


def windows_user_profile_attribution(path: Path, *, root: Path | None = None) -> dict[str, object]:
    resolved_path = path.resolve()
    if root is not None:
        try:
            parts = list(resolved_path.relative_to(root.resolve()).parts)
        except ValueError:
            parts = list(resolved_path.parts)
    else:
        parts = list(resolved_path.parts)
    lowered = [part.lower() for part in parts]
    for index, part in enumerate(lowered):
        if part == "users" and index + 1 < len(parts):
            user_name = parts[index + 1]
            relative_parts = parts[index + 2 :]
            sid_candidates = profile_sid_candidates(root, user_name) if root else []
            profile_root = root / Path(*parts[: index + 2]) if root is not None else Path(*parts[: index + 2])
            return {
                "profile_name": user_name,
                "profile_root": str(profile_root) if index + 2 > 0 else "",
                "relative_path": str(Path(*relative_parts)) if relative_parts else "",
                "attribution_basis": "path-under-users-profile",
                "sid_candidates": sid_candidates,
                "sid": sid_candidates[0]["sid"] if sid_candidates else "",
                "sid_correlation_status": "profilelist-match" if sid_candidates else "profilelist-not-found",
                "confidence": "high" if sid_candidates else "medium",
                "validation_required": True,
            }
    return {
        "profile_name": "",
        "profile_root": "",
        "relative_path": str(path),
        "attribution_basis": "not-under-users-profile",
        "sid_candidates": [],
        "sid": "",
        "sid_correlation_status": "not-applicable",
        "confidence": "low",
        "validation_required": True,
    }


def profile_sid_candidates(root: Path | None, profile_name: str, *, max_files: int = 80, max_bytes: int = 2 * 1024 * 1024) -> list[dict[str, object]]:
    if root is None or not profile_name:
        return []
    profile_token = rf"\\users\\{re.escape(profile_name.lower())}"
    sid_candidates: list[dict[str, object]] = []
    scanned = 0
    for candidate in sorted_evidence_files(root):
        if scanned >= max_files:
            break
        lowered_name = candidate.name.lower()
        lowered_path = str(candidate).lower()
        if not (
            (
                lowered_name.endswith((".reg", ".txt", ".log"))
                or lowered_name in {"software", "software.dat"}
            )
            and any(token in lowered_path for token in ("software", "profilelist", "registry", "system32/config"))
        ):
            continue
        try:
            if candidate.stat().st_size > max_bytes:
                continue
        except OSError:
            continue
        scanned += 1
        try:
            data, candidate_hashes = source_bytes(candidate)
        except OSError:
            continue
        if lowered_name in {"software", "software.dat"}:
            sid_candidates.extend(
                profile_sid_candidates_from_native_blob(data, candidate, candidate_hashes["sha256"], profile_token)
            )
        else:
            text = data.decode("utf-8", errors="replace")
            sid_candidates.extend(profile_sid_candidates_from_text(text, candidate, candidate_hashes["sha256"], profile_token))
    deduped: dict[str, dict[str, object]] = {}
    for item in sid_candidates:
        sid = str(item.get("sid") or "")
        if sid and sid not in deduped:
            deduped[sid] = item
    return list(deduped.values())[:10]


def profile_sid_candidates_from_text(
    text: str, source_path: Path, source_sha256: str, profile_token: str
) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    current_sid = ""
    for line_number, line in enumerate(text.splitlines(), start=1):
        sid_match = re.search(r"ProfileList\\(?P<sid>S-\d-\d+(?:-\d+){1,14})", line, flags=re.IGNORECASE)
        if sid_match:
            current_sid = sid_match.group("sid")
        if "profileimagepath" not in line.lower():
            continue
        normalized_line = line.lower().replace("/", "\\")
        if not current_sid or not re.search(profile_token, normalized_line):
            continue
        candidates.append(
            {
                "sid": current_sid,
                "source_path": str(source_path.resolve()),
                "line_number": line_number,
                "source_sha256": source_sha256,
                "basis": "profilelist-profileimagepath-reg-export",
                "validation_required": True,
            }
        )
    return candidates


def profile_sid_candidates_from_native_blob(
    blob: bytes, source_path: Path, source_sha256: str, profile_token: str
) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    profile_fragment = profile_token.replace("\\\\", "\\")
    for encoding, text in (
        ("utf-16le", blob.decode("utf-16le", errors="ignore")),
        ("latin1", blob.decode("latin1", errors="ignore")),
    ):
        normalized_text = text.replace("\x00", "\n")
        for candidate in profile_sid_candidates_from_text(normalized_text, source_path, source_sha256, profile_token):
            candidate["basis"] = "profilelist-profileimagepath-native-string-scan"
            candidate["encoding"] = encoding
            annotate_native_profile_candidate_offsets(
                candidate,
                original_text=text,
                encoding=encoding,
                profile_fragment=profile_fragment,
            )
            candidates.append(candidate)
        compact_text = re.sub(r"\s+", " ", normalized_text)
        for match in re.finditer(
            r"ProfileList\\(?P<sid>S-\d-\d+(?:-\d+){1,14}).{0,400}?ProfileImagePath.{0,400}?"
            + profile_token,
            compact_text,
            flags=re.IGNORECASE,
        ):
            candidate = {
                "sid": match.group("sid"),
                "source_path": str(source_path.resolve()),
                "line_number": None,
                "source_sha256": source_sha256,
                "basis": "profilelist-profileimagepath-native-string-scan",
                "encoding": encoding,
                "validation_required": True,
            }
            annotate_native_profile_candidate_offsets(
                candidate,
                original_text=text,
                encoding=encoding,
                profile_fragment=profile_fragment,
            )
            candidates.append(candidate)
    return candidates


def annotate_native_profile_candidate_offsets(
    candidate: dict[str, object],
    *,
    original_text: str,
    encoding: str,
    profile_fragment: str,
) -> None:
    sid = str(candidate.get("sid") or "")
    candidate["sid_byte_offset"] = decoded_text_byte_offset(original_text, sid, encoding)
    candidate["profile_path_byte_offset"] = decoded_text_byte_offset(original_text, profile_fragment, encoding)
    candidate["offset_basis"] = "decoded-native-hive-string-offset"


def decoded_text_byte_offset(text: str, needle: str, encoding: str) -> int | None:
    if not needle:
        return None
    index = text.lower().find(needle.lower())
    if index < 0:
        return None
    if encoding == "utf-16le":
        return index * 2
    if encoding == "latin1":
        return index
    return None


def uwp_package_identity(package_name: str) -> dict[str, object]:
    if "_" not in package_name:
        return {"name": package_name, "publisher_id": "", "parse_status": "no-publisher-suffix"}
    name, publisher_id = package_name.rsplit("_", 1)
    return {
        "name": name,
        "publisher_id": publisher_id,
        "parse_status": "name-publisher-split",
    }


def uwp_package_index(root: Path, *, limit: int = 500) -> list[dict[str, object]]:
    packages: list[dict[str, object]] = []
    if root is None:
        return packages
    for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
        if len(packages) >= limit:
            break
        if not path.is_dir() or path.parent.name.lower() != "packages" or "appdata" not in str(path).lower():
            continue
        identity = uwp_package_identity(path.name)
        packages.append(
            {
                "package_name": path.name,
                "identity": identity,
                "source_path": str(path.resolve()),
                "package_name_sha256": hashlib.sha256(path.name.encode("utf-8", errors="replace")).hexdigest(),
            }
        )
    return packages


def apply_profile_attribution_to_schema_inventory(
    schema_inventory: dict[str, object],
    profile_attribution: Mapping[str, object],
) -> None:
    tables = schema_inventory.get("tables")
    if not isinstance(tables, list):
        return
    for table in tables:
        if not isinstance(table, dict):
            continue
        samples = table.get("normalized_timeline_samples")
        if not isinstance(samples, list):
            continue
        for sample in samples:
            if isinstance(sample, dict):
                sample["profile_attribution"] = dict(profile_attribution)


def apply_uwp_package_correlation_to_schema_inventory(
    schema_inventory: dict[str, object],
    package_index: Sequence[Mapping[str, object]],
) -> None:
    tables = schema_inventory.get("tables")
    if not isinstance(tables, list):
        return
    match_count = 0
    for table in tables:
        if not isinstance(table, dict):
            continue
        samples = table.get("normalized_timeline_samples")
        if not isinstance(samples, list):
            continue
        for sample in samples:
            if not isinstance(sample, dict):
                continue
            correlation = correlate_app_preview_to_uwp_package(sample, package_index)
            sample["uwp_package_correlation"] = correlation
            if correlation.get("status") == "matched":
                match_count += 1
    schema_inventory["uwp_package_correlation_summary"] = {
        "profile_version": "uwp-package-correlation-summary-v1",
        "package_index_count": len(package_index),
        "matched_timeline_sample_count": match_count,
        "correlation_status": "matched" if match_count else ("no-matches" if package_index else "no-package-index"),
        "validation_required": True,
    }


def correlate_app_preview_to_uwp_package(
    sample: Mapping[str, object],
    package_index: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    app_preview = sample.get("app_preview") if isinstance(sample.get("app_preview"), Mapping) else {}
    preview = str(app_preview.get("preview") or "").lower() if isinstance(app_preview, Mapping) else ""
    if not preview or not package_index:
        return {
            "status": "not-evaluated" if not preview else "no-package-index",
            "matched_package": "",
            "match_basis": "",
            "validation_required": True,
        }
    for package in package_index:
        package_name = str(package.get("package_name") or "")
        identity = package.get("identity") if isinstance(package.get("identity"), Mapping) else {}
        identity_name = str(identity.get("name") or "") if isinstance(identity, Mapping) else ""
        candidates = [package_name.lower(), identity_name.lower()]
        if any(candidate and candidate in preview for candidate in candidates):
            return {
                "status": "matched",
                "matched_package": package_name,
                "matched_identity_name": identity_name,
                "matched_package_sha256": package.get("package_name_sha256", ""),
                "source_path": package.get("source_path", ""),
                "match_basis": "app-preview-contains-package-identity",
                "validation_required": True,
            }
    return {
        "status": "unmatched",
        "matched_package": "",
        "match_basis": "no-package-identity-in-app-preview",
        "validation_required": True,
    }


def explorer_cache_signature_profile(blob: bytes) -> dict[str, object]:
    blob = blob[: 2 * 1024 * 1024]
    embedded_media_candidates = extract_embedded_media_candidates(blob)
    cache_entry_candidates = explorer_cache_entry_candidates(blob, embedded_media_candidates)
    signatures = {
        "cmmm_count": blob.count(b"CMMM"),
        "jpeg_count": blob.count(b"\xff\xd8\xff"),
        "png_count": blob.count(b"\x89PNG\r\n\x1a\n"),
        "bmp_count": blob.count(b"BM"),
    }
    embedded_offsets = {
        "cmmm": find_signature_offsets(blob, b"CMMM"),
        "jpeg": find_signature_offsets(blob, b"\xff\xd8\xff"),
        "png": find_signature_offsets(blob, b"\x89PNG\r\n\x1a\n"),
        "bmp": find_signature_offsets(blob, b"BM"),
    }
    return {
        "profile_version": "explorer-cache-signature-profile-v1",
        "scan_bytes": len(blob),
        "signatures": signatures,
        "embedded_offsets": embedded_offsets,
        "embedded_media_signature_count": signatures["jpeg_count"] + signatures["png_count"] + signatures["bmp_count"],
        "embedded_media_candidate_count": len(embedded_media_candidates),
        "embedded_media_candidates": embedded_media_candidates,
        "candidate_cache_entry_count": signatures["cmmm_count"],
        "cache_entry_candidate_count": len(cache_entry_candidates),
        "cache_entry_candidates": cache_entry_candidates,
        "entry_decode_status": "cmmm-entry-candidates" if cache_entry_candidates else ("bounded-embedded-media-candidates" if embedded_media_candidates else "signature-only"),
        "validation_required": True,
    }


def explorer_cache_entry_candidates(
    blob: bytes,
    embedded_media_candidates: list[dict[str, object]],
    *,
    limit: int = 25,
) -> list[dict[str, object]]:
    cmmm_offsets = find_signature_offsets(blob, b"CMMM", limit=limit)
    entries: list[dict[str, object]] = []
    for index, offset in enumerate(cmmm_offsets):
        next_offset = cmmm_offsets[index + 1] if index + 1 < len(cmmm_offsets) else min(len(blob), offset + 4096)
        end_offset = max(offset + 4, min(len(blob), next_offset))
        context_end = min(len(blob), offset + 256)
        context = blob[offset:context_end]
        nearest_media = nearest_embedded_media_candidate(offset, embedded_media_candidates)
        entries.append(
            {
                "entry_index": index,
                "signature": "CMMM",
                "offset": offset,
                "candidate_end_offset": end_offset,
                "candidate_length": end_offset - offset,
                "context_sha256": hashlib.sha256(context).hexdigest(),
                "context_preview_hex": context[:64].hex(),
                "nearest_embedded_media": nearest_media,
                "decode_status": "signature-window-candidate",
                "reportability": "triage-cache-entry-candidate",
                "validation_required": True,
            }
        )
    return entries


def nearest_embedded_media_candidate(offset: int, embedded_media_candidates: list[dict[str, object]]) -> dict[str, object] | None:
    nearest: dict[str, object] | None = None
    nearest_distance: int | None = None
    for candidate in embedded_media_candidates:
        candidate_offset = candidate.get("offset")
        if not isinstance(candidate_offset, int):
            continue
        distance = abs(candidate_offset - offset)
        if nearest_distance is None or distance < nearest_distance:
            nearest_distance = distance
            nearest = {
                "type": candidate.get("type"),
                "offset": candidate_offset,
                "length": candidate.get("length"),
                "sha256": candidate.get("sha256"),
                "distance_from_entry": distance,
            }
    return nearest


def extract_embedded_media_candidates(blob: bytes, *, limit: int = 25, max_candidate_bytes: int = 10 * 1024 * 1024) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    for media_type, start, end in iter_embedded_media_ranges(blob):
        if len(candidates) >= limit:
            break
        length = end - start
        if length <= 0 or length > max_candidate_bytes:
            continue
        sample = blob[start:end]
        candidates.append(
            {
                "type": media_type,
                "offset": start,
                "end_offset": end,
                "length": length,
                "sha256": hashlib.sha256(sample).hexdigest(),
                "header_hex": sample[:16].hex(),
                "footer_hex": sample[-16:].hex() if len(sample) >= 16 else sample.hex(),
                "extraction_status": "bounded-candidate",
                "reportability": "triage-preview-candidate",
                "validation_required": True,
            }
        )
    return candidates


def iter_embedded_media_ranges(blob: bytes) -> Iterable[tuple[str, int, int]]:
    for offset in find_signature_offsets(blob, b"\xff\xd8\xff", limit=100):
        end_marker = blob.find(b"\xff\xd9", offset + 3)
        if end_marker > offset:
            yield ("jpeg", offset, end_marker + 2)
    for offset in find_signature_offsets(blob, b"\x89PNG\r\n\x1a\n", limit=100):
        iend = blob.find(b"IEND", offset + 8)
        if iend > offset and iend + 8 <= len(blob):
            yield ("png", offset, iend + 8)
    for offset in find_signature_offsets(blob, b"BM", limit=100):
        if offset + 6 > len(blob):
            continue
        size = int.from_bytes(blob[offset + 2 : offset + 6], "little", signed=False)
        if size >= 14 and offset + size <= len(blob):
            yield ("bmp", offset, offset + size)


def find_signature_offsets(blob: bytes, signature: bytes, *, limit: int = 25) -> list[int]:
    offsets: list[int] = []
    start = 0
    while len(offsets) < limit:
        offset = blob.find(signature, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + max(1, len(signature))
    return offsets


def sqlite_schema_inventory(
    path: Path, *, source_sha256: str, max_tables: int = 40, max_columns: int = 80
) -> dict[str, object]:
    """Bounded schema/row inventory read from a private snapshot of ``path``.

    Only a snapshot of the bytes the caller cites (``source_sha256``) is read, and the SQLite header
    is taken from that same snapshot: other bytes mean the file changed after the caller's read."""
    inventory: dict[str, object] = {
        "profile_version": "windows-system-sqlite-schema-inventory-v1",
        "opened_readonly": False,
        "table_count": 0,
        "total_row_count": 0,
        "tables": [],
        "values_redacted": True,
    }
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(path, provenance=provenance) as connection:
            if database_hashes(provenance).get("sha256") != source_sha256:
                inventory["open_status"] = "source-changed-during-read"
                return inventory
            working_copy = Path(connection.execute("PRAGMA database_list").fetchone()[2])
            with working_copy.open("rb") as handle:
                if handle.read(16) != b"SQLite format 3\x00":
                    inventory["open_status"] = "not-sqlite-header"
                    return inventory
            table_names = [
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ][:max_tables]
            tables = []
            total_rows = 0
            for table_name in table_names:
                columns = sqlite_table_columns(connection, table_name)[:max_columns]
                row_count = sqlite_row_count(connection, table_name)
                if isinstance(row_count, int):
                    total_rows += row_count
                tables.append(
                    {
                        "name": table_name,
                        "columns": columns,
                        "row_count": row_count,
                        "semantic_profile": sqlite_table_semantic_profile(table_name, columns),
                        "redacted_row_samples": sqlite_redacted_row_samples(connection, table_name, columns),
                        "normalized_timeline_samples": sqlite_normalized_timeline_samples(
                            connection,
                            table_name,
                            columns,
                        ),
                    }
                )
            inventory.update(
                {
                    "opened_readonly": True,
                    "open_status": "opened",
                    "table_count": len(table_names),
                    "total_row_count": total_rows,
                    "tables": tables,
                    "semantic_summary": sqlite_semantic_summary(tables),
                    # Rows present only in the WAL are not covered by the database
                    # hash; the inventory names the file set it was read from.
                    "source_snapshot": sqlite_snapshot_reference(provenance),
                }
            )
    except (sqlite3.Error, OSError) as exc:
        inventory["open_status"] = "sqlite-open-failed"
        inventory["sqlite_error"] = str(exc)[:240]
    return inventory


def sqlite_table_columns(connection: sqlite3.Connection, table_name: str) -> list[str]:
    if not safe_sqlite_identifier(table_name):
        return []
    try:
        return [str(row[1]) for row in connection.execute(f'PRAGMA table_info("{table_name}")').fetchall()]
    except sqlite3.Error:
        return []


def sqlite_row_count(connection: sqlite3.Connection, table_name: str) -> int | None:
    if not safe_sqlite_identifier(table_name):
        return None
    try:
        row = connection.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()
        return int(row[0]) if row else None
    except sqlite3.Error:
        return None


def safe_sqlite_identifier(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", value))


# Event-time preference for timeline samples: arrival/creation/start first, then generic
# time/date and update columns; expiry/expiration columns are future deadlines (a
# notification's ExpiryTime is typically days after it arrived) and are never the event time.
SQLITE_TIME_COLUMN_PRIORITY = (
    ("arrival", "created", "creation", "start", "lastmodified", "lastupdated"),
    ("time", "date"),
    ("updated", "modified"),
)
SQLITE_DEADLINE_TIME_TOKENS = ("expiry", "expiration", "expires", "deadline")


def sqlite_time_column_rank(column: str) -> int:
    lowered = column.lower()
    if any(token in lowered for token in SQLITE_DEADLINE_TIME_TOKENS):
        return len(SQLITE_TIME_COLUMN_PRIORITY) + 1
    for rank, tokens in enumerate(SQLITE_TIME_COLUMN_PRIORITY):
        if any(token in lowered for token in tokens):
            return rank
    return len(SQLITE_TIME_COLUMN_PRIORITY)


def sqlite_table_semantic_profile(table_name: str, columns: list[str]) -> dict[str, object]:
    lowered_name = table_name.lower()
    lowered_columns = {column.lower(): column for column in columns}
    app_columns = [original for lowered, original in lowered_columns.items() if any(token in lowered for token in ("app", "package", "aumid"))]
    text_columns = [
        original
        for lowered, original in lowered_columns.items()
        if any(token in lowered for token in ("title", "text", "payload", "message", "body", "display", "description"))
    ]
    time_columns = sorted(
        (
            original
            for lowered, original in lowered_columns.items()
            if any(token in lowered for token in ("time", "date", "created", "updated", "modified", "expiry", "expiration"))
        ),
        key=sqlite_time_column_rank,
    )
    id_columns = [original for lowered, original in lowered_columns.items() if lowered in {"id", "activityid", "notificationid"} or lowered.endswith("id")]
    if "activity" in lowered_name:
        family = "activity"
    elif "notification" in lowered_name or "toast" in lowered_name or "wpn" in lowered_name:
        family = "notification"
    else:
        family = "generic-system-sqlite"
    return {
        "family": family,
        "app_columns": app_columns[:12],
        "text_columns": text_columns[:12],
        "time_columns": time_columns[:12],
        "id_columns": id_columns[:12],
        "semantic_confidence": "medium" if app_columns or text_columns or time_columns else "low",
    }


def sqlite_semantic_summary(tables: list[dict[str, object]]) -> dict[str, object]:
    families: dict[str, int] = {}
    app_column_count = 0
    text_column_count = 0
    time_column_count = 0
    timeline_candidate_count = 0
    for table in tables:
        profile = table.get("semantic_profile") if isinstance(table.get("semantic_profile"), Mapping) else {}
        family = str(profile.get("family") or "unknown")
        families[family] = families.get(family, 0) + 1
        app_column_count += len(profile.get("app_columns", [])) if isinstance(profile.get("app_columns"), list) else 0
        text_column_count += len(profile.get("text_columns", [])) if isinstance(profile.get("text_columns"), list) else 0
        time_column_count += len(profile.get("time_columns", [])) if isinstance(profile.get("time_columns"), list) else 0
        samples = table.get("normalized_timeline_samples")
        timeline_candidate_count += len(samples) if isinstance(samples, list) else 0
    return {
        "families": families,
        "app_column_count": app_column_count,
        "text_column_count": text_column_count,
        "time_column_count": time_column_count,
        "timeline_candidate_count": timeline_candidate_count,
        "semantic_decode_status": "schema-guided-redacted-samples",
    }


def sqlite_redacted_row_samples(
    connection: sqlite3.Connection,
    table_name: str,
    columns: list[str],
    *,
    limit: int = 3,
) -> list[dict[str, object]]:
    if not safe_sqlite_identifier(table_name) or not columns:
        return []
    try:
        rows = connection.execute(f'SELECT * FROM "{table_name}" LIMIT {int(limit)}').fetchall()
    except sqlite3.Error:
        return []
    samples: list[dict[str, object]] = []
    for row in rows:
        sample: dict[str, object] = {}
        for column in columns[:20]:
            value = row[column] if column in row.keys() else None
            sample[column] = redacted_sqlite_value(value)
        samples.append(sample)
    return samples


def sqlite_normalized_timeline_samples(
    connection: sqlite3.Connection,
    table_name: str,
    columns: list[str],
    *,
    limit: int = 10,
) -> list[dict[str, object]]:
    if not safe_sqlite_identifier(table_name) or not columns:
        return []
    profile = sqlite_table_semantic_profile(table_name, columns)
    app_column = first_semantic_column(profile, "app_columns")
    text_column = first_semantic_column(profile, "text_columns")
    time_column = first_semantic_column(profile, "time_columns")
    if time_column and sqlite_time_column_rank(time_column) > len(SQLITE_TIME_COLUMN_PRIORITY):
        time_column = None  # only a deadline column (ExpiryTime): no event time
    deadline_columns = [
        str(column)
        for column in profile.get("time_columns") or []
        if sqlite_time_column_rank(str(column)) > len(SQLITE_TIME_COLUMN_PRIORITY)
    ]
    id_column = first_semantic_column(profile, "id_columns")
    if not any((app_column, text_column, time_column, id_column)):
        return []
    try:
        rows = connection.execute(f'SELECT rowid AS "__rapid_rowid__", * FROM "{table_name}" LIMIT {int(limit)}').fetchall()
    except sqlite3.Error:
        try:
            rows = connection.execute(f'SELECT * FROM "{table_name}" LIMIT {int(limit)}').fetchall()
        except sqlite3.Error:
            return []
    samples: list[dict[str, object]] = []
    for row in rows:
        row_keys = set(row.keys())
        row_id = row["__rapid_rowid__"] if "__rapid_rowid__" in row_keys else None
        app_value = row[app_column] if app_column and app_column in row_keys else None
        text_value = row[text_column] if text_column and text_column in row_keys else None
        time_value = row[time_column] if time_column and time_column in row_keys else None
        id_value = row[id_column] if id_column and id_column in row_keys else None
        normalized_time = normalize_sqlite_time_value(time_value)
        decoded_text_hint = decode_activity_notification_text_hint(text_value)
        source_values = {
            column: row[column]
            for column in columns[:20]
            if column in row_keys
        }
        row_digest = hashlib.sha256(
            repr(sorted((key, str(value)) for key, value in source_values.items())).encode("utf-8", errors="replace")
        ).hexdigest()
        samples.append(
            {
                "timeline_type": str(profile.get("family") or "generic-system-sqlite"),
                "table": table_name,
                "rowid": row_id,
                "id_column": id_column,
                "id_preview": redact_scalar_preview(id_value),
                "app_column": app_column,
                "app_preview": redact_scalar_preview(app_value),
                "text_column": text_column,
                "text_preview": redact_scalar_preview(text_value),
                "decoded_text_hint": decoded_text_hint,
                "time_column": time_column,
                "time_preview": redact_scalar_preview(time_value),
                "normalized_time": normalized_time.get("iso8601"),
                "time_parse_status": normalized_time.get("parse_status"),
                "secondary_times": {
                    column: {
                        "label": "expiry",
                        "normalized_time": normalize_sqlite_time_value(row[column]).get("iso8601"),
                        "note_ko": "만료 예정 시각(이벤트 발생 시각 아님)",
                    }
                    for column in deadline_columns
                    if column in row_keys and row[column] not in (None, "", 0)
                },
                "row_hash": row_digest,
                "source_locator": {
                    "viewer": "sqlite",
                    "table": table_name,
                    "rowid": row_id,
                    "id_column": id_column,
                    "time_column": time_column,
                },
                "reportability": "triage-timeline-candidate",
                "validation_required": True,
            }
        )
    return samples


def decode_activity_notification_text_hint(value: object) -> dict[str, object]:
    if value in (None, b""):
        return {"status": "empty", "format": "none", "preview": "", "text_sha256": ""}
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
        value_format = "bytes-text"
    else:
        text = str(value)
        value_format = "plain-text"
    stripped = text.strip()
    if not stripped:
        return {"status": "empty", "format": value_format, "preview": "", "text_sha256": ""}
    if "<" in stripped and ">" in stripped:
        value_format = "xml-or-html-text"
        stripped = re.sub(r"<[^>]+>", " ", stripped)
    stripped = re.sub(r"\s+", " ", stripped).strip()
    return {
        "status": "decoded" if stripped else "empty-after-tag-strip",
        "format": value_format,
        "preview": stripped[:300],
        "text_sha256": hashlib.sha256(stripped.encode("utf-8", errors="replace")).hexdigest() if stripped else "",
        "validation_status": "triage-text-hint-unvalidated",
    }


def first_semantic_column(profile: Mapping[str, object], key: str) -> str | None:
    values = profile.get(key)
    if isinstance(values, list) and values:
        return str(values[0])
    return None


def redact_scalar_preview(value: object) -> dict[str, object]:
    redacted = redacted_sqlite_value(value)
    return {
        "type": redacted["type"],
        "preview": redacted["preview"],
        "sha256": redacted["sha256"],
    }


def normalize_sqlite_time_value(value: object) -> dict[str, object]:
    if value in (None, ""):
        return {"iso8601": None, "parse_status": "empty"}
    if isinstance(value, bytes):
        return {"iso8601": None, "parse_status": "bytes-not-decoded"}
    text = str(value).strip()
    if not text:
        return {"iso8601": None, "parse_status": "empty"}
    parsed = parse_numeric_timestamp(text)
    if parsed:
        return parsed
    try:
        moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return {"iso8601": None, "parse_status": "unrecognized"}
    if moment.tzinfo is None:
        # No offset in the source: the source timezone is unknown, so the value
        # is kept as written (never shifted by the analysis host's timezone).
        return {"iso8601": moment.isoformat(), "parse_status": "iso8601-naive", "timezone": "unknown"}
    return {"iso8601": moment.astimezone(dt.timezone.utc).isoformat(), "parse_status": "iso8601", "timezone": "utc"}


def parse_numeric_timestamp(text: str) -> dict[str, object] | None:
    if not re.fullmatch(r"-?\d+(?:\.\d+)?", text):
        return None
    try:
        value = float(text)
    except ValueError:
        return None
    candidates: list[tuple[str, float]] = []
    if value > 11_644_473_600_000_000:
        candidates.append(("windows-filetime-100ns", (value - 116_444_736_000_000_000) / 10_000_000))
    if value > 11_644_473_600_000:
        candidates.append(("webkit-microseconds", (value / 1_000_000) - 11_644_473_600))
    if value > 1_000_000_000_000:
        candidates.append(("unix-milliseconds", value / 1_000))
    if 0 < value < 4_102_444_800:
        candidates.append(("unix-seconds", value))
    for parse_status, seconds in candidates:
        try:
            moment = dt.datetime.fromtimestamp(seconds, dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            continue
        if 1970 <= moment.year <= 2100:
            return {"iso8601": moment.isoformat(), "parse_status": parse_status}
    return {"iso8601": None, "parse_status": "numeric-out-of-range"}


def redacted_sqlite_value(value: object) -> dict[str, object]:
    if value is None:
        return {"type": "null", "preview": "", "sha256": ""}
    if isinstance(value, bytes):
        preview = value[:16].hex()
        digest_source = value
        value_type = "bytes"
    else:
        text = str(value)
        preview = text[:80]
        digest_source = text.encode("utf-8", errors="replace")
        value_type = type(value).__name__
    return {
        "type": value_type,
        "preview": preview,
        "sha256": hashlib.sha256(digest_source).hexdigest(),
    }


def parse_web_server_log_lines(lines: list[str], *, max_rows: int = 200) -> dict[str, object]:
    fields: list[str] = []
    rows: list[dict[str, str]] = []
    apache_rows: list[dict[str, str]] = []
    json_rows: list[dict[str, str]] = []
    key_value_rows: list[dict[str, str]] = []
    for line in lines:
        if line.startswith("#Fields:"):
            fields = line.split(":", 1)[1].strip().split()
            continue
        if line.startswith("#") or not line.strip():
            continue
        if fields:
            values = line.split()
            rows.append({field: values[index] if index < len(values) else "" for index, field in enumerate(fields)})
        else:
            json_row = parse_json_web_log_line(line)
            if json_row:
                json_rows.append(json_row)
            else:
                apache = parse_apache_combined_line(line)
                if apache:
                    apache_rows.append(apache)
                else:
                    key_value_row = parse_key_value_web_log_line(line)
                    if key_value_row:
                        key_value_rows.append(key_value_row)
        if len(rows) + len(apache_rows) + len(json_rows) + len(key_value_rows) >= max_rows:
            break
    normalized = rows or apache_rows or json_rows or key_value_rows
    status_counts: dict[str, int] = {}
    methods: dict[str, int] = {}
    uri_samples: list[str] = []
    suspicious_requests: list[dict[str, object]] = []
    timeline_samples: list[dict[str, object]] = []
    for row in normalized:
        status = row.get("sc-status") or row.get("status") or ""
        method = row.get("cs-method") or row.get("method") or ""
        uri = normalized_request_uri(row)
        time_profile = normalize_web_log_time(row)
        if status:
            status_counts[status] = status_counts.get(status, 0) + 1
        if method:
            methods[method] = methods.get(method, 0) + 1
        if uri and len(uri_samples) < 25:
            uri_samples.append(uri)
        if (time_profile["iso8601"] or time_profile.get("local_time")) and len(timeline_samples) < 50:
            timeline_samples.append(web_log_timeline_sample(row, uri, time_profile))
        suspicious_profile = web_request_suspicion_profile(row, uri, time_profile=time_profile)
        if suspicious_profile["risk_flags"] and len(suspicious_requests) < 25:
            suspicious_requests.append(suspicious_profile)
    return {
        "profile_version": "web-server-log-parse-profile-v1",
        "format": "iis-w3c" if rows else ("apache-nginx-combined" if apache_rows else ("json-lines" if json_rows else ("key-value" if key_value_rows else "unknown"))),
        "fields": fields,
        "parsed_row_count": len(normalized),
        "status_counts": status_counts,
        "method_counts": methods,
        "uri_samples": uri_samples,
        "timeline_sample_count": len(timeline_samples),
        "timeline_samples": timeline_samples,
        "suspicious_request_count": len(suspicious_requests),
        "suspicious_requests": suspicious_requests,
        "row_samples": normalized[:25],
        "field_parse_status": "parsed" if normalized else "sample-only",
    }


APACHE_COMBINED_RE = re.compile(
    r'(?P<remote>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+) (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)


def parse_apache_combined_line(line: str) -> dict[str, str] | None:
    match = APACHE_COMBINED_RE.search(line)
    if not match:
        return None
    return match.groupdict()


def parse_json_web_log_line(line: str) -> dict[str, str] | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    uri = first_json_log_value(payload, "uri", "request_uri", "path", "url", "request")
    method = first_json_log_value(payload, "method", "request_method", "http_method")
    status = first_json_log_value(payload, "status", "status_code", "response_status")
    timestamp = first_json_log_value(payload, "time", "timestamp", "@timestamp", "time_iso8601", "datetime")
    remote = first_json_log_value(payload, "remote", "remote_addr", "client_ip", "source_ip", "ip")
    user_agent = first_json_log_value(payload, "user_agent", "http_user_agent", "agent")
    referer = first_json_log_value(payload, "referer", "http_referer", "referrer")
    if not any((uri, method, status, timestamp, remote)):
        return None
    return {
        "uri": uri,
        "method": method,
        "status": status,
        "time": timestamp,
        "remote": remote,
        "user_agent": user_agent,
        "referer": referer,
        "json_log": "true",
    }


def first_json_log_value(payload: Mapping[str, object], *keys: str) -> str:
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


def parse_key_value_web_log_line(line: str) -> dict[str, str] | None:
    if "=" not in line:
        return None
    try:
        parts = shlex.split(line, posix=True)
    except ValueError:
        parts = line.split()
    pairs: dict[str, str] = {}
    for part in parts:
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower().replace("-", "_")
        value = value.strip().strip('"')
        if key:
            pairs[key] = value
    if len(pairs) < 2:
        return None
    uri = first_key_value_log_value(pairs, "uri", "request_uri", "path", "url", "request", "cs_uri_stem")
    method = first_key_value_log_value(pairs, "method", "request_method", "http_method", "cs_method")
    status = first_key_value_log_value(pairs, "status", "status_code", "response_status", "sc_status")
    timestamp = first_key_value_log_value(pairs, "time", "ts", "timestamp", "datetime", "time_iso8601", "@timestamp")
    remote = first_key_value_log_value(pairs, "remote", "remote_addr", "client_ip", "source_ip", "src", "ip", "c_ip")
    user_agent = first_key_value_log_value(pairs, "user_agent", "ua", "agent", "http_user_agent")
    referer = first_key_value_log_value(pairs, "referer", "referrer", "http_referer")
    query = first_key_value_log_value(pairs, "query", "cs_uri_query")
    if not any((uri, method, status, timestamp, remote)):
        return None
    return {
        "uri": uri,
        "method": method,
        "status": status,
        "time": timestamp,
        "remote": remote,
        "user_agent": user_agent,
        "referer": referer,
        "cs-uri-query": query,
        "key_value_log": "true",
        "raw_key_count": str(len(pairs)),
    }


def first_key_value_log_value(payload: Mapping[str, str], *keys: str) -> str:
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


WEB_REQUEST_SUSPICIOUS_TOKENS = (
    "cmd=",
    "powershell",
    "whoami",
    "base64",
    "../",
    "..%2f",
    "eval",
    "upload",
    "shell",
    "passwd",
    "proc/self",
)


def normalized_request_uri(row: Mapping[str, str]) -> str:
    stem = row.get("cs-uri-stem") or row.get("uri") or row.get("request_uri") or row.get("path") or row.get("url") or ""
    query = row.get("cs-uri-query") or ""
    if query and query != "-" and "?" not in stem:
        return f"{stem}?{query}"
    return stem


def normalize_web_log_time(row: Mapping[str, str]) -> dict[str, object]:
    date_value = row.get("date") or ""
    time_value = row.get("time") or ""
    if date_value and time_value and re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_value):
        raw = f"{date_value} {time_value}"
        try:
            moment = dt.datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
            return {"raw": raw, "iso8601": moment.isoformat(), "parse_status": "iis-w3c-utc"}
        except ValueError:
            return {"raw": raw, "iso8601": None, "parse_status": "iis-w3c-unrecognized"}
    if time_value:
        normalized = time_value.replace("Z", "+00:00")
        try:
            moment = dt.datetime.fromisoformat(normalized)
            if moment.tzinfo is None:
                # No offset in the record and no confirmed log setting: the
                # wall clock is kept as written and never assumed to be UTC.
                return {
                    "raw": time_value,
                    "iso8601": None,
                    "local_time": moment.isoformat(),
                    "timezone": "local-unknown",
                    "parse_status": "json-iso8601-zone-undetermined",
                }
            return {"raw": time_value, "iso8601": moment.astimezone(dt.timezone.utc).isoformat(), "parse_status": "json-iso8601"}
        except ValueError:
            pass
        try:
            moment = dt.datetime.strptime(time_value, "%d/%b/%Y:%H:%M:%S %z")
            return {"raw": time_value, "iso8601": moment.astimezone(dt.timezone.utc).isoformat(), "parse_status": "apache-nginx-offset"}
        except ValueError:
            return {"raw": time_value, "iso8601": None, "parse_status": "apache-nginx-unrecognized"}
    return {"raw": "", "iso8601": None, "parse_status": "missing"}


def web_log_timeline_sample(row: Mapping[str, str], uri: str, time_profile: Mapping[str, object]) -> dict[str, object]:
    method = row.get("cs-method") or row.get("method") or ""
    status = row.get("sc-status") or row.get("status") or ""
    source_ip = row.get("c-ip") or row.get("remote") or row.get("remote_addr") or row.get("client_ip") or row.get("source_ip") or ""
    row_material = {
        "time": time_profile.get("raw"),
        "method": method,
        "uri": uri,
        "status": status,
        "source_ip": source_ip,
    }
    return {
        "timeline_type": "web-request",
        "normalized_time": time_profile.get("iso8601"),
        "time_parse_status": time_profile.get("parse_status"),
        **(
            {"local_time": time_profile["local_time"], "timezone": time_profile.get("timezone")}
            if time_profile.get("local_time")
            else {}
        ),
        "method": method,
        "status": status,
        "source_ip": source_ip,
        "uri": uri[:500],
        "uri_sha256": hashlib.sha256(uri.encode("utf-8", errors="replace")).hexdigest(),
        "row_hash": hashlib.sha256(repr(sorted(row_material.items())).encode("utf-8", errors="replace")).hexdigest(),
        "reportability": "triage-timeline-candidate",
        "validation_required": True,
    }


def web_request_suspicion_profile(row: Mapping[str, str], uri: str, *, time_profile: Mapping[str, object] | None = None) -> dict[str, object]:
    decoded_uri = decode_url_for_triage(uri)
    decoded_query = decode_url_for_triage(row.get("cs-uri-query", ""))
    haystack = " ".join(
        str(value)
        for value in [
            uri,
            decoded_uri,
            row.get("cs-uri-query", ""),
            decoded_query,
            row.get("user_agent", ""),
            row.get("referer", ""),
        ]
    ).lower()
    flags = [token for token in WEB_REQUEST_SUSPICIOUS_TOKENS if token in haystack]
    query_keys = extract_query_keys(uri)
    method = row.get("cs-method") or row.get("method") or ""
    status = row.get("sc-status") or row.get("status") or ""
    current_time_profile = time_profile or normalize_web_log_time(row)
    return {
        "method": method,
        "status": status,
        "uri": uri[:500],
        "decoded_uri_preview": decoded_uri[:500],
        "decoded_uri_sha256": hashlib.sha256(decoded_uri.encode("utf-8", errors="replace")).hexdigest(),
        "url_decode_applied": decoded_uri != uri,
        "uri_sha256": hashlib.sha256(uri.encode("utf-8", errors="replace")).hexdigest(),
        "query_keys": query_keys,
        "risk_flags": flags,
        "risk_score": min(100, len(flags) * 20 + (10 if method.upper() == "POST" else 0)),
        "source_ip": row.get("c-ip") or row.get("remote") or row.get("remote_addr") or row.get("client_ip") or row.get("source_ip") or "",
        "time": current_time_profile.get("raw"),
        "normalized_time": current_time_profile.get("iso8601"),
        "time_parse_status": current_time_profile.get("parse_status"),
        **(
            {"local_time": current_time_profile["local_time"], "timezone": current_time_profile.get("timezone")}
            if current_time_profile.get("local_time")
            else {}
        ),
    }


def decode_url_for_triage(value: str, *, rounds: int = 2, limit: int = 2000) -> str:
    decoded = str(value or "")[:limit]
    for _ in range(max(1, rounds)):
        next_decoded = unquote_plus(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded[:limit]
    return decoded


def extract_query_keys(uri: str, *, limit: int = 25) -> list[str]:
    decoded_uri = decode_url_for_triage(uri)
    query_source = uri if "?" in uri else decoded_uri
    if "?" not in query_source:
        return []
    query = query_source.split("?", 1)[1]
    keys: list[str] = []
    for pair in re.split(r"[&;]", query):
        if not pair:
            continue
        decoded_pair = decode_url_for_triage(pair)
        key = decoded_pair.split("=", 1)[0]
        if key and key not in keys:
            keys.append(key[:80])
        if len(keys) >= limit:
            break
    return keys


def correlate_web_requests_to_files(root: Path, parsed_log: Mapping[str, object]) -> dict[str, object]:
    uri_samples = parsed_log.get("uri_samples") if isinstance(parsed_log.get("uri_samples"), list) else []
    basename_sources = web_request_basename_sources(uri_samples)
    basenames = set(basename_sources)
    matches: list[dict[str, object]] = []
    if basenames:
        for candidate in sorted_evidence_files(root):
            if len(matches) >= 50:
                break
            if candidate.name.lower() not in basenames:
                continue
            basename_source = basename_sources.get(candidate.name.lower(), {})
            matches.append(
                {
                    "request_basename": candidate.name,
                    "request_basename_source": basename_source.get("source", "raw"),
                    "request_uri_sample": basename_source.get("uri", ""),
                    "request_decoded_uri_sample": basename_source.get("decoded_uri", ""),
                    "source_path": str(candidate.resolve()),
                    "source_sha256": compute_sha256(candidate),
                    "extension": candidate.suffix.lower(),
                    "webshell_extension": candidate.suffix.lower() in {".asp", ".aspx", ".ashx", ".asmx", ".php", ".jsp", ".jspx", ".cshtml"},
                }
            )
    return {
        "profile_version": "web-request-file-correlation-v1",
        "matched_source_count": len(matches),
        "matches": matches,
        "correlation_status": "matched" if matches else "no-source-match",
    }


def web_request_basename_sources(uri_samples: Sequence[object]) -> dict[str, dict[str, str]]:
    sources: dict[str, dict[str, str]] = {}
    for value in uri_samples:
        uri = str(value)
        decoded_uri = decode_url_for_triage(uri)
        for source, candidate_uri in (("raw", uri), ("decoded", decoded_uri)):
            basename = Path(candidate_uri.split("?", 1)[0]).name.lower()
            if basename and basename not in sources:
                sources[basename] = {
                    "source": source,
                    "uri": uri[:500],
                    "decoded_uri": decoded_uri[:500],
                }
    return sources


def collect_webshell_and_server_log_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        lowered = str(path).lower()
        suffix = path.suffix.lower()
        if suffix in {".asp", ".aspx", ".ashx", ".asmx", ".php", ".jsp", ".jspx", ".cshtml"}:
            data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
            if source_hashes:
                yield build_webshell_candidate(path, data, source_hashes["sha256"], root=root)
        elif suffix in {".log", ".txt"} and any(token in lowered for token in ("inetpub", "logfiles", "apache", "nginx")):
            data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
            if source_hashes:
                yield build_web_server_log_record(path, data, source_hashes, root)


def build_webshell_candidate(path: Path, data: bytes, source_hash: str, *, root: Path | None = None) -> ArtifactRecord:
    text = preview_text(data, limit=20_000)
    lowered = text.lower()
    semantic_profile = webshell_semantic_profile(path, text)
    suspicious_terms = [
        term
        for term in (
            "eval(",
            "base64_decode",
            "cmd.exe",
            "powershell",
            "wscript.shell",
            "request[",
            "request.form",
            "request.querystring",
            "system(",
            "passthru(",
            "shell_exec",
            "processstartinfo",
        )
        if term in lowered
    ]
    suspicious_terms = sorted(set(suspicious_terms + list(semantic_profile.get("execution_primitives", []))))
    evidence_spans = webshell_evidence_spans(text, suspicious_terms)
    rule_sidecars = find_webshell_rule_sidecars(path, source_hash)
    iis_site_correlation = correlate_webshell_to_iis_config(root, path) if root else {"status": "not-evaluated", "matches": []}
    web_log_correlation = correlate_webshell_to_web_logs(root, path) if root else {"status": "not-evaluated", "matches": []}
    stat_result = path.stat()
    timeline_correlation = webshell_timeline_correlation(stat_result, web_log_correlation)
    risk_score = webshell_risk_score(suspicious_terms, semantic_profile, rule_sidecars=rule_sidecars)
    citation_package = webshell_report_citation_package(
        path=path,
        source_hash=source_hash,
        stat_result=stat_result,
        semantic_profile=semantic_profile,
        evidence_spans=evidence_spans,
        rule_sidecars=rule_sidecars,
        iis_site_correlation=iis_site_correlation,
        web_log_correlation=web_log_correlation,
        timeline_correlation=timeline_correlation,
        risk_score=risk_score,
    )
    return ArtifactRecord(
        provider=WindowsSystemArtifactsProvider.name,
        artifact_type="webshell-source-candidate",
        path=str(path.resolve()),
        supported=True,
        details={
            **source_details(path, "web-source"),
            "source_hashes": {"sha256": source_hash},
            "extension": path.suffix.lower(),
            "suspicious_terms": suspicious_terms,
            "webshell_semantic_profile": semantic_profile,
            "webshell_evidence_spans": evidence_spans,
            "webshell_evidence_span_count": len(evidence_spans),
            "webshell_rule_sidecars": rule_sidecars,
            "webshell_rule_sidecar_count": len(rule_sidecars),
            "webshell_rule_validation_status": "sidecar-linked" if rule_sidecars else "not-attached",
            "iis_site_correlation": iis_site_correlation,
            "webshell_log_correlation": web_log_correlation,
            "webshell_timeline_correlation": timeline_correlation,
            "webshell_report_citation_package": citation_package,
            "webshell_report_citation_package_hash": citation_package["manifest_sha256"],
            "risk_score": risk_score,
            "preview": text[:1000],
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
            "coverage_status": "source-rule-triage",
            "reportability": "triage",
            "parser_confidence": "medium" if suspicious_terms else "low",
            "validation_required": True,
            "validation_guidance": (
                "Web source file is rule-scored only. Confirm with web logs, filesystem timeline, malware analysis, "
                "and trusted webshell rule packs before report-grade attribution."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "webshell-rule-pack-validation-required",
                "web-server-log-correlation-required",
            ],
        },
    )


def webshell_report_citation_package(
    *,
    path: Path,
    source_hash: str,
    stat_result,
    semantic_profile: Mapping[str, object],
    evidence_spans: Sequence[Mapping[str, object]],
    rule_sidecars: Sequence[Mapping[str, object]],
    iis_site_correlation: Mapping[str, object],
    web_log_correlation: Mapping[str, object],
    timeline_correlation: Mapping[str, object],
    risk_score: int,
) -> dict[str, object]:
    evidence_refs: list[dict[str, object]] = []
    for index, span in enumerate(evidence_spans[:10], start=1):
        evidence_refs.append(
            {
                "kind": "source-code-span",
                "ref_id": f"webshell-span-{index}",
                "source_sha256": source_hash,
                "term": str(span.get("term") or "")[:120],
                "line_number": span.get("line_number"),
                "column": span.get("column"),
                "text_offset": span.get("text_offset"),
                "line_sha256": span.get("line_sha256", ""),
                "source_viewer_locator": {
                    "viewer": "text-line-offset",
                    "line_number": span.get("line_number"),
                    "column": span.get("column"),
                    "text_offset": span.get("text_offset"),
                },
                "citation_text": (
                    f"{path.name}:L{span.get('line_number')}:"
                    f"C{span.get('column')} term={str(span.get('term') or '')[:80]}"
                ),
            }
        )
    for sidecar_index, sidecar in enumerate(rule_sidecars[:5], start=1):
        matches = sidecar.get("matches") if isinstance(sidecar.get("matches"), list) else []
        sidecar_hashes = sidecar.get("sidecar_hashes") if isinstance(sidecar.get("sidecar_hashes"), Mapping) else {}
        for match_index, match in enumerate(matches[:10], start=1):
            if not isinstance(match, Mapping):
                continue
            evidence_refs.append(
                {
                    "kind": "external-rule-sidecar",
                    "ref_id": f"webshell-rule-{sidecar_index}-{match_index}",
                    "rule": str(match.get("rule") or "")[:160],
                    "rule_sha256": str(match.get("rule_sha256") or ""),
                    "severity": str(match.get("severity") or "")[:80],
                    "tags": match.get("tags", []),
                    "sidecar_path": sidecar.get("path", ""),
                    "sidecar_sha256": sidecar_hashes.get("sha256", ""),
                    "validation_status": sidecar.get("validation_status", ""),
                    "source_viewer_locator": {
                        "viewer": "rule-sidecar-json",
                        "match_index": match_index - 1,
                    },
                }
            )
    iis_matches = iis_site_correlation.get("matches") if isinstance(iis_site_correlation.get("matches"), list) else []
    if iis_matches:
        match = iis_matches[0]
        if isinstance(match, Mapping):
            evidence_refs.append(
                {
                    "kind": "iis-site-correlation",
                    "ref_id": "webshell-iis-site-1",
                    "site_name": match.get("site_name", ""),
                    "application_pool": match.get("application_pool", ""),
                    "relative_webshell_path": match.get("relative_webshell_path", ""),
                    "config_path": match.get("config_path", ""),
                    "config_sha256": match.get("config_sha256", ""),
                    "match_basis": match.get("match_basis", ""),
                    "source_viewer_locator": {
                        "viewer": "iis-applicationhost-config",
                        "site_name": match.get("site_name", ""),
                        "application_path": match.get("application_path", ""),
                    },
                }
            )
    if web_log_correlation.get("status") == "matched":
        evidence_refs.append(
            {
                "kind": "web-log-correlation",
                "ref_id": "webshell-web-log-summary",
                "matched_request_count": web_log_correlation.get("matched_request_count", 0),
                "suspicious_request_count": web_log_correlation.get("suspicious_request_count", 0),
                "first_seen": web_log_correlation.get("first_seen"),
                "last_seen": web_log_correlation.get("last_seen"),
                "source_ips": web_log_correlation.get("source_ips", []),
                "source_viewer_locator": {
                    "viewer": "web-log-correlation",
                    "match_count": web_log_correlation.get("matched_request_count", 0),
                },
            }
        )
    if timeline_correlation.get("relation") and timeline_correlation.get("relation") != "log-correlation-not-available":
        evidence_refs.append(
            {
                "kind": "filesystem-log-timeline",
                "ref_id": "webshell-timeline-1",
                "relation": timeline_correlation.get("relation"),
                "source_modified_at": timeline_correlation.get("source_modified_at"),
                "first_log_seen": timeline_correlation.get("first_log_seen"),
                "seconds_from_modified_to_first_log": timeline_correlation.get("seconds_from_modified_to_first_log"),
                "source_viewer_locator": {
                    "viewer": "timeline",
                    "basis": "source-mtime-to-web-log-first-seen",
                },
            }
        )
    package: dict[str, object] = {
        "manifest_version": "webshell-report-citation-package-v1",
        "artifact_type": "webshell-source-candidate",
        "parser": PARSER_VERSION,
        "source": {
            "path": str(path.resolve()),
            "name": path.name,
            "sha256": source_hash,
            "size": stat_result.st_size,
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
        },
        "primary_findings": {
            "language_family": semantic_profile.get("language_family", "unknown"),
            "risk_score": risk_score,
            "review_priority": semantic_profile.get("review_priority", ""),
            "execution_primitives": semantic_profile.get("execution_primitives", []),
            "request_parameter_count": len(semantic_profile.get("request_parameters", []))
            if isinstance(semantic_profile.get("request_parameters"), list)
            else 0,
            "rule_sidecar_count": len(rule_sidecars),
            "matched_request_count": web_log_correlation.get("matched_request_count", 0),
        },
        "evidence_refs": evidence_refs,
        "evidence_ref_count": len(evidence_refs),
        "reportability": {
            "allowed_use": "webshell-triage-correlation-package",
            "ready_for_court_report": False,
            "validation_required": True,
            "blockers": [
                "trusted-webshell-rule-pack-diff-required",
                "full-web-server-log-corpus-required",
                "mft-usn-timeline-required",
                "manual-malware-review-required",
            ],
        },
    }
    package["manifest_sha256"] = stable_windows_system_json_sha256(
        {key: value for key, value in package.items() if key != "manifest_sha256"}
    )
    return package


def stable_windows_system_json_sha256(value: Mapping[str, object] | Sequence[object] | str) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def find_webshell_rule_sidecars(path: Path, source_sha256: str) -> list[dict[str, object]]:
    candidates = [
        path.with_suffix(path.suffix + ".yara.json"),
        path.with_suffix(path.suffix + ".rulematch.json"),
        path.with_suffix(path.suffix + ".rules.json"),
        path.with_suffix(".yara.json"),
        path.with_suffix(".rulematch.json"),
    ]
    sidecars: list[dict[str, object]] = []
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        payload, status, error, sidecar_hashes = load_webshell_rule_sidecar(candidate)
        sidecar: dict[str, object] = {
            "path": str(candidate.resolve()),
            "sidecar_hashes": sidecar_hashes,
            "source_sha256": source_sha256,
            "parse_status": status,
            "validation_status": "external-rule-sidecar-untrusted",
            "tool_hint": webshell_rule_tool_hint(candidate),
        }
        if error:
            sidecar["error"] = error
        if isinstance(payload, Mapping):
            sidecar["matches"] = normalize_webshell_rule_matches(payload)
            sidecar["match_count"] = len(sidecar["matches"]) if isinstance(sidecar["matches"], list) else 0
        sidecars.append(sidecar)
    return sidecars


def load_webshell_rule_sidecar(
    path: Path, *, max_bytes: int = 2 * 1024 * 1024
) -> tuple[object | None, str, str, dict[str, str]]:
    """The sidecar's JSON, its parse status and error, and the digest of the bytes it was decoded from."""
    try:
        if path.stat().st_size > max_bytes:
            return None, "too-large", f"sidecar exceeds {max_bytes} bytes", {"sha256": compute_sha256(path)}
        data, sidecar_hashes = source_bytes(path)
    except OSError as exc:
        return None, "parse-failed", str(exc)[:120], {}
    try:
        payload = json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        return None, "parse-failed", str(exc)[:120], sidecar_hashes
    return payload, "parsed" if isinstance(payload, Mapping) else "unsupported-json-root", "", sidecar_hashes


def webshell_rule_tool_hint(path: Path) -> str:
    name = path.name.lower()
    if "yara" in name:
        return "yara-json"
    if "rule" in name:
        return "rulematch-json"
    return "generic-rule-json"


def normalize_webshell_rule_matches(payload: Mapping[str, object], *, limit: int = 50) -> list[dict[str, object]]:
    raw_matches = payload.get("matches")
    if raw_matches is None and payload.get("rule"):
        raw_matches = [payload]
    if not isinstance(raw_matches, Sequence) or isinstance(raw_matches, (str, bytes, bytearray)):
        return []
    matches: list[dict[str, object]] = []
    for raw_match in raw_matches[:limit]:
        if not isinstance(raw_match, Mapping):
            continue
        rule_name = str(raw_match.get("rule") or raw_match.get("rule_name") or raw_match.get("name") or "")[:160]
        tags = raw_match.get("tags") if isinstance(raw_match.get("tags"), Sequence) and not isinstance(raw_match.get("tags"), (str, bytes, bytearray)) else []
        meta = raw_match.get("meta") if isinstance(raw_match.get("meta"), Mapping) else {}
        matches.append(
            {
                "rule": rule_name,
                "rule_sha256": hashlib.sha256(rule_name.encode("utf-8", errors="replace")).hexdigest() if rule_name else "",
                "tags": [str(tag)[:80] for tag in tags[:20]],
                "meta_keys": sorted(str(key)[:80] for key in meta.keys())[:20],
                "severity": str(raw_match.get("severity") or meta.get("severity") or "")[:80],
                "namespace": str(raw_match.get("namespace") or "")[:120],
                "validation_required": True,
            }
        )
    return matches


def correlate_webshell_to_iis_config(root: Path, path: Path) -> dict[str, object]:
    config_profiles = iis_application_host_profiles(root)
    matches: list[dict[str, object]] = []
    resolved_path = path.resolve()
    for profile in config_profiles:
        for site in profile.get("sites", []):
            if not isinstance(site, Mapping):
                continue
            for application in site.get("applications", []):
                if not isinstance(application, Mapping):
                    continue
                physical_root = application.get("resolved_physical_path")
                if not isinstance(physical_root, str) or not physical_root:
                    continue
                try:
                    relative_path = resolved_path.relative_to(Path(physical_root).resolve())
                except (OSError, ValueError):
                    continue
                app_pool = str(application.get("application_pool") or site.get("application_pool") or "")
                matches.append(
                    {
                        "config_path": profile.get("config_path", ""),
                        "config_sha256": profile.get("config_sha256", ""),
                        "site_name": site.get("name", ""),
                        "site_id": site.get("id", ""),
                        "bindings": site.get("bindings", []),
                        "application_path": application.get("path", ""),
                        "virtual_path": application.get("virtual_path", ""),
                        "physical_path": application.get("physical_path", ""),
                        "resolved_physical_path": physical_root,
                        "relative_webshell_path": str(relative_path),
                        "application_pool": app_pool,
                        "application_pool_identity": profile.get("application_pools", {}).get(app_pool, {}),
                        "match_basis": "webshell-under-iis-virtual-directory-root",
                        "validation_required": True,
                    }
                )
    return {
        "profile_version": "iis-webshell-site-correlation-v1",
        "status": "matched" if matches else ("no-match" if config_profiles else "applicationhost-config-not-found"),
        "config_count": len(config_profiles),
        "matched_site_count": len(matches),
        "matches": matches[:10],
        "validation_required": True,
        "commercial_grade_blockers": [
            "iis-config-parser-is-bounded-correlation-not-full-configuration-audit",
            "app-pool-runtime-identity-and-event-log-correlation-required",
        ],
    }


def correlate_webshell_to_web_logs(root: Path, path: Path, *, max_logs: int = 80) -> dict[str, object]:
    target_basename = path.name.lower()
    matches: list[dict[str, object]] = []
    source_ips: set[str] = set()
    normalized_times: list[str] = []
    suspicious_count = 0
    scanned_logs = 0
    for log_path in sorted_evidence_files(root):
        if scanned_logs >= max_logs:
            continue
        lowered = str(log_path).lower()
        if log_path.suffix.lower() not in {".log", ".txt"} or not any(token in lowered for token in ("inetpub", "logfiles", "apache", "nginx")):
            continue
        scanned_logs += 1
        try:
            log_data, log_hashes = source_bytes(log_path)
        except OSError:
            continue
        text = preview_text(log_data, limit=20_000)
        parsed_log = parse_web_server_log_lines([line for line in text.splitlines() if line.strip()])
        rows = parsed_log.get("row_samples") if isinstance(parsed_log.get("row_samples"), list) else []
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            uri = normalized_request_uri(row)
            decoded_uri = decode_url_for_triage(uri)
            raw_basename = Path(uri.split("?", 1)[0]).name.lower()
            decoded_basename = Path(decoded_uri.split("?", 1)[0]).name.lower()
            if target_basename not in {raw_basename, decoded_basename}:
                continue
            time_profile = normalize_web_log_time(row)
            suspicion = web_request_suspicion_profile(row, uri, time_profile=time_profile)
            source_ip = web_log_source_ip(row)
            if source_ip:
                source_ips.add(source_ip)
            normalized_time = time_profile.get("iso8601")
            if isinstance(normalized_time, str) and normalized_time:
                normalized_times.append(normalized_time)
            risk_flags = suspicion.get("risk_flags") if isinstance(suspicion.get("risk_flags"), list) else []
            if risk_flags:
                suspicious_count += 1
            matches.append(
                {
                    "log_path": str(log_path.resolve()),
                    "log_sha256": log_hashes["sha256"],
                    "log_format": parsed_log.get("format", "unknown"),
                    "method": row.get("cs-method") or row.get("method") or "",
                    "status": row.get("sc-status") or row.get("status") or "",
                    "source_ip": source_ip,
                    "uri": uri[:500],
                    "decoded_uri": decoded_uri[:500],
                    "url_decode_applied": decoded_uri != uri,
                    "normalized_time": normalized_time,
                    "time_parse_status": time_profile.get("parse_status"),
                    "risk_flags": risk_flags,
                    "query_keys": suspicion.get("query_keys", []),
                    "match_basis": "web-log-request-basename",
                    "validation_required": True,
                }
            )
    sorted_times = sorted(normalized_times)
    return {
        "profile_version": "webshell-log-correlation-v1",
        "status": "matched" if matches else "no-log-match",
        "scanned_log_count": scanned_logs,
        "matched_request_count": len(matches),
        "suspicious_request_count": suspicious_count,
        "source_ips": sorted(source_ips)[:50],
        "first_seen": sorted_times[0] if sorted_times else None,
        "last_seen": sorted_times[-1] if sorted_times else None,
        "matches": matches[:25],
        "validation_required": True,
        "commercial_grade_blockers": [
            "bounded-log-scan-not-full-server-log-corpus",
            "timezone-and-log-retention-validation-required",
        ],
    }


def webshell_timeline_correlation(stat_result, web_log_correlation: Mapping[str, object]) -> dict[str, object]:
    modified_at = isoformat_from_timestamp(stat_result.st_mtime)
    accessed_at = isoformat_from_timestamp(stat_result.st_atime)
    created_at = isoformat_from_timestamp(stat_result.st_ctime)
    first_seen = web_log_correlation.get("first_seen")
    last_seen = web_log_correlation.get("last_seen")
    delta_seconds: float | None = None
    relation = "log-correlation-not-available"
    if isinstance(first_seen, str) and first_seen:
        try:
            modified_dt = dt.datetime.fromtimestamp(stat_result.st_mtime, tz=dt.timezone.utc)
            first_seen_dt = dt.datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
            if first_seen_dt.tzinfo is None:
                first_seen_dt = first_seen_dt.replace(tzinfo=dt.timezone.utc)
            delta_seconds = round((first_seen_dt.astimezone(dt.timezone.utc) - modified_dt).total_seconds(), 3)
            if delta_seconds > 0:
                relation = "file-modified-before-first-log-hit"
            elif delta_seconds < 0:
                relation = "file-modified-after-first-log-hit"
            else:
                relation = "file-modified-at-first-log-hit"
        except ValueError:
            relation = "first-log-time-unparseable"
    return {
        "profile_version": "webshell-filesystem-log-timeline-v1",
        "source_modified_at": modified_at,
        "source_accessed_at": accessed_at,
        "source_metadata_changed_at": created_at,
        "first_log_seen": first_seen,
        "last_log_seen": last_seen,
        "seconds_from_modified_to_first_log": delta_seconds,
        "relation": relation,
        "matched_request_count": web_log_correlation.get("matched_request_count", 0),
        "suspicious_request_count": web_log_correlation.get("suspicious_request_count", 0),
        "validation_required": True,
        "commercial_grade_blockers": [
            "filesystem-timestamps-need-timezone-and-acquisition-validation",
            "mft-usn-timeline-correlation-required",
        ],
    }


def web_log_source_ip(row: Mapping[str, str]) -> str:
    return row.get("c-ip") or row.get("remote") or row.get("remote_addr") or row.get("client_ip") or row.get("source_ip") or ""


def iis_application_host_profiles(root: Path, *, max_configs: int = 20) -> list[dict[str, object]]:
    profiles: list[dict[str, object]] = []
    for candidate in sorted(iter_evidence_paths(root, "applicationHost.config"), key=lambda item: str(item).lower()):
        if len(profiles) >= max_configs:
            break
        if not candidate.is_file():
            continue
        profiles.append(parse_iis_application_host_config(root, candidate))
    return profiles


def parse_iis_application_host_config(root: Path, config_path: Path) -> dict[str, object]:
    profile: dict[str, object] = {
        "config_path": str(config_path.resolve()),
        "config_sha256": "",
        "parse_status": "not-parsed",
        "sites": [],
        "application_pools": {},
    }
    try:
        data, config_hashes = source_bytes(config_path)
        profile["config_sha256"] = config_hashes["sha256"]
        root_element = safe_xml_fromstring(data)
    except (OSError, ET.ParseError, UnsafeXmlError) as exc:
        profile["parse_status"] = "parse-failed"
        profile["error"] = str(exc)[:160]
        return profile
    application_pools: dict[str, dict[str, object]] = {}
    for pool in root_element.findall(".//applicationPools/add"):
        name = str(pool.attrib.get("name", ""))
        process_model = pool.find("processModel")
        identity = str(process_model.attrib.get("identityType", "")) if process_model is not None else ""
        username = str(process_model.attrib.get("userName", "")) if process_model is not None else ""
        if name:
            application_pools[name] = {
                "identity_type": identity,
                "user_name_present": bool(username),
                "user_name_sha256": hashlib.sha256(username.encode("utf-8", errors="replace")).hexdigest() if username else "",
            }
    sites: list[dict[str, object]] = []
    for site in root_element.findall(".//sites/site"):
        site_profile: dict[str, object] = {
            "name": site.attrib.get("name", ""),
            "id": site.attrib.get("id", ""),
            "application_pool": "",
            "bindings": [
                {
                    "protocol": binding.attrib.get("protocol", ""),
                    "binding_information": binding.attrib.get("bindingInformation", ""),
                }
                for binding in site.findall("./bindings/binding")
            ],
            "applications": [],
        }
        applications: list[dict[str, object]] = []
        for application in site.findall("./application"):
            app_pool = application.attrib.get("applicationPool", "")
            if app_pool and not site_profile["application_pool"]:
                site_profile["application_pool"] = app_pool
            for virtual_directory in application.findall("./virtualDirectory"):
                physical_path = virtual_directory.attrib.get("physicalPath", "")
                applications.append(
                    {
                        "path": application.attrib.get("path", ""),
                        "application_pool": app_pool,
                        "virtual_path": virtual_directory.attrib.get("path", ""),
                        "physical_path": physical_path,
                        "resolved_physical_path": str(resolve_iis_physical_path(root, physical_path)),
                    }
                )
        site_profile["applications"] = applications
        sites.append(site_profile)
    profile.update(
        {
            "parse_status": "parsed",
            "sites": sites,
            "site_count": len(sites),
            "application_pools": application_pools,
            "application_pool_count": len(application_pools),
        }
    )
    return profile


def resolve_iis_physical_path(root: Path, physical_path: str) -> Path:
    value = physical_path.replace("/", "\\")
    lowered = value.lower()
    if lowered.startswith("%systemdrive%\\"):
        return root / value.split("\\", 1)[1].replace("\\", "/")
    drive_match = re.match(r"^[A-Za-z]:\\(?P<rest>.*)", value)
    if drive_match:
        return root / drive_match.group("rest").replace("\\", "/")
    candidate = Path(physical_path)
    if candidate.is_absolute():
        return candidate
    return root / physical_path.replace("\\", "/")


def webshell_evidence_spans(text: str, terms: Sequence[str], *, limit: int = 50) -> list[dict[str, object]]:
    spans: list[dict[str, object]] = []
    lowered_terms = sorted({term.lower() for term in terms if term}, key=len, reverse=True)
    offset = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        lowered_line = line.lower()
        for term in lowered_terms:
            column = lowered_line.find(term)
            if column < 0:
                continue
            preview = line.strip()[:500]
            spans.append(
                {
                    "term": term,
                    "line_number": line_number,
                    "column": column + 1,
                    "text_offset": offset + column,
                    "line_preview": preview,
                    "line_sha256": hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest(),
                    "source_quote_status": "bounded-line-preview",
                    "validation_required": True,
                }
            )
            if len(spans) >= limit:
                return spans
        offset += len(line) + 1
    return spans


def webshell_semantic_profile(path: Path, text: str) -> dict[str, object]:
    lowered = text.lower()
    execution_primitives = sorted(
        token
        for token in (
            "eval",
            "assert",
            "system",
            "passthru",
            "shell_exec",
            "exec",
            "cmd.exe",
            "powershell",
            "wscript.shell",
            "processstartinfo",
            "runtime.getruntime",
        )
        if token in lowered
    )
    request_parameters = extract_webshell_request_parameters(text)
    obfuscation_indicators = sorted(
        token
        for token in (
            "base64_decode",
            "frombase64string",
            "chr(",
            "charcode",
            "xor",
            "gzip",
            "deflate",
            "rot13",
        )
        if token in lowered
    )
    file_operation_indicators = sorted(
        token
        for token in (
            "upload",
            "saveas",
            "writeallbytes",
            "file_put_contents",
            "move_uploaded_file",
            "deletefile",
            "unlink(",
        )
        if token in lowered
    )
    return {
        "profile_version": "webshell-semantic-profile-v1",
        "language_family": webshell_language_family(path),
        "execution_primitives": execution_primitives,
        "request_parameters": request_parameters,
        "request_parameter_count": len(request_parameters),
        "obfuscation_indicators": obfuscation_indicators,
        "file_operation_indicators": file_operation_indicators,
        "review_priority": "high" if execution_primitives and request_parameters else ("medium" if execution_primitives or request_parameters else "low"),
        "source_code_semantics_status": "rule-profile-triage",
        "validation_required": True,
        "commercial_grade_blockers": [
            "yara-signature-pack-validation-required",
            "manual-malware-review-required",
            "server-log-and-filesystem-timeline-correlation-required",
        ],
    }


def webshell_language_family(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in {".asp", ".aspx", ".ashx", ".asmx", ".cshtml"}:
        return "asp-dotnet"
    if suffix == ".php":
        return "php"
    if suffix in {".jsp", ".jspx"}:
        return "java-jsp"
    return "unknown-web-source"


def extract_webshell_request_parameters(text: str, *, limit: int = 25) -> list[dict[str, object]]:
    patterns = [
        ("asp-request-indexer", r"(?i)\bRequest\s*\[\s*['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]\s*\]"),
        ("asp-request-querystring", r"(?i)\bRequest\.(?:QueryString|Form)\s*\(\s*['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]\s*\)"),
        ("php-request-array", r"(?i)\$_(?:REQUEST|GET|POST)\s*\[\s*['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]\s*\]"),
        ("jsp-get-parameter", r"(?i)\brequest\.getParameter\s*\(\s*['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]\s*\)"),
    ]
    seen: set[tuple[str, str]] = set()
    parameters: list[dict[str, object]] = []
    for basis, pattern in patterns:
        for match in re.finditer(pattern, text):
            name = match.group("name")
            key = (basis, name.lower())
            if key in seen:
                continue
            seen.add(key)
            parameters.append(
                {
                    "name": name,
                    "name_sha256": hashlib.sha256(name.encode("utf-8", errors="replace")).hexdigest(),
                    "match_basis": basis,
                    "text_offset": match.start("name"),
                    "validation_required": True,
                }
            )
            if len(parameters) >= limit:
                return parameters
    return parameters


def webshell_risk_score(
    suspicious_terms: Sequence[str],
    semantic_profile: Mapping[str, object],
    *,
    rule_sidecars: Sequence[Mapping[str, object]] | None = None,
) -> int:
    score = len(suspicious_terms) * 12
    if semantic_profile.get("execution_primitives"):
        score += 25
    if semantic_profile.get("request_parameters"):
        score += 25
    if semantic_profile.get("obfuscation_indicators"):
        score += 15
    if semantic_profile.get("file_operation_indicators"):
        score += 10
    if rule_sidecars:
        match_count = sum(int(sidecar.get("match_count", 0)) for sidecar in rule_sidecars if isinstance(sidecar.get("match_count", 0), int))
        score += min(25, match_count * 10)
    return min(100, score)


def build_web_server_log_record(path: Path, data: bytes, source_hashes: Mapping[str, str], root: Path) -> ArtifactRecord:
    text = preview_text(data, limit=20_000)
    lines = [line for line in text.splitlines() if line.strip()]
    parsed_log = parse_web_server_log_lines(lines)
    request_file_correlation = correlate_web_requests_to_files(root, parsed_log)
    suspicious_lines = [
        line
        for line in lines[:1000]
        if any(token in line.lower() for token in ("cmd=", "powershell", "../", "eval", "base64", "upload"))
    ][:25]
    stat_result = path.stat()
    return ArtifactRecord(
        provider=WindowsSystemArtifactsProvider.name,
        artifact_type="web-server-log",
        path=str(path.resolve()),
        supported=True,
        details={
            **source_details(path, "web-server-log"),
            "source_hashes": dict(source_hashes),
            "line_count_sampled": len(lines),
            "parsed_log": parsed_log,
            "parsed_row_count": parsed_log.get("parsed_row_count", 0),
            "request_file_correlation": request_file_correlation,
            "correlated_source_count": request_file_correlation.get("matched_source_count", 0),
            "suspicious_line_count": len(suspicious_lines),
            "suspicious_line_samples": suspicious_lines,
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
            "coverage_status": "server-log-triage",
            "reportability": "triage",
            "parser_confidence": "medium",
            "validation_required": True,
            "validation_guidance": (
                "Server log is sampled for webshell and intrusion pivots. Full IIS/Apache/Nginx field parsing, "
                "timezone handling, and request-to-file correlation are required before report-grade conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "iis-apache-nginx-field-parser-required",
                "webshell-source-log-correlation-required",
            ],
        },
    )


def collect_task_scheduler(root: Path) -> Iterable[ArtifactRecord]:
    tasks_root = root.joinpath(*TASKS_ROOT)
    if not tasks_root.is_dir():
        return
    for path in sorted_evidence_files(tasks_root):
        try:
            data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
        except OSError:
            continue
        if not source_hashes:
            continue
        try:
            xml_root = safe_xml_fromstring(data)
        except (ET.ParseError, UnsafeXmlError):
            continue
        stat_result = path.stat()
        action_details = task_action_details(xml_root)
        # The summary fields come from one Exec node (command, arguments and
        # working directory together), never from the first such element in
        # the whole document, which would splice two actions into a command
        # line the task does not contain.
        primary_action = next((action for action in action_details if action["command"]), {})
        command = str(primary_action.get("command") or "")
        arguments = str(primary_action.get("arguments") or "")
        working_directory = str(primary_action.get("working_directory") or "")
        uri = first_text(xml_root, "URI") or "\\" + str(path.relative_to(tasks_root)).replace("/", "\\")
        triggers = [local_name(child.tag) for child in find_children(xml_root, "Triggers")]
        trigger_details = task_trigger_details(xml_root)
        principal_details = task_principal_details(xml_root)
        temporal_profile = task_temporal_profile(xml_root, stat_result.st_mtime, trigger_details)
        risk_flags = task_scheduler_risk_flags(command, arguments, working_directory, uri)
        validation_checks = task_scheduler_validation_checks(
            command=command,
            arguments=arguments,
            working_directory=working_directory,
            uri=uri,
            risk_flags=risk_flags,
            trigger_details=trigger_details,
            action_details=action_details,
            principal_details=principal_details,
            temporal_profile=temporal_profile,
        )
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="task-scheduler-task",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("task-scheduler", {
                **source_details(path, "task-xml"),
                "task_uri": uri,
                "command": command,
                "arguments": arguments,
                "working_directory": working_directory,
                "action_preview": " ".join(item for item in (command, arguments) if item).strip(),
                "command_line": " ".join(item for item in (command, arguments) if item).strip(),
                "executable_name": windows_executable_name(command),
                "normalized_action": normalized_task_action(command, arguments, working_directory),
                "actions": action_details,
                "action_count": len(action_details),
                "author": first_text(xml_root, "Author"),
                "user_id": first_text(xml_root, "UserId"),
                "run_level": first_text(xml_root, "RunLevel"),
                "logon_type": first_text(xml_root, "LogonType"),
                "principals": principal_details,
                "principal_count": len(principal_details),
                "hidden": parse_bool_text(first_text(xml_root, "Hidden")),
                "trigger_types": triggers,
                "trigger_details": trigger_details,
                "trigger_count": len(trigger_details),
                "start_boundaries": all_text(xml_root, "StartBoundary"),
                "task_temporal_profile": temporal_profile,
                "coverage_status": "task-xml-normalized",
                "evidence_strength": "persistence-configuration",
                "reportability": "triage",
                "parser_confidence": "high" if command and uri else "medium",
                "validation_required": True,
                "validation_checks": validation_checks,
                "core_accuracy_gates": system_core_accuracy_gates(
                    "task-scheduler",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "validation_checks": validation_checks,
                        "risk_flags": risk_flags,
                        "actions": action_details,
                        "trigger_details": trigger_details,
                        "task_temporal_profile": temporal_profile,
                        "normalized_action": normalized_task_action(command, arguments, working_directory),
                    },
                ),
                "system_validation_matrix": system_validation_matrix("task-scheduler", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("task-scheduler", validation_checks),
                "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
                "commercial_uplift_evidence": system_commercial_uplift_evidence(
                    "task-scheduler",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "artifact_type": "task-scheduler-task",
                        "system_validation_matrix": system_validation_matrix("task-scheduler", validation_checks),
                        "system_report_grade_assessment": system_report_grade_assessment("task-scheduler", validation_checks),
                    },
                ),
                "forensic_review": system_forensic_review(
                    "task-scheduler",
                    [
                        f"task_uri={uri}",
                        f"command={command}",
                        f"trigger_count={len(trigger_details)}",
                        f"principal_count={len(principal_details)}",
                    ],
                    validation_checks,
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "task-cache-registry-correlation-not-implemented",
                    "task-security-descriptor-validation-not-implemented",
                    "task-history-event-correlation-not-implemented",
                ],
                "validation_guidance": (
                    "Task XML is normalized for triage. Correlate with TaskCache registry keys, task security descriptors, "
                    "and task operational events before report-grade conclusions about creation, tampering, or execution."
                ),
                "risk_flags": risk_flags,
                "risk_score": min(100, len(risk_flags) * 12),
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "task_file_modified_at",
                "source_hashes": dict(source_hashes),
                "raw_preview": preview_text(data),
            }, data),
        )


def collect_defender_policy_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in DEFENDER_POLICY_SUFFIXES:
            continue
        lower_path = str(path).lower().replace("/", "\\")
        if not any(term in lower_path for term in DEFENDER_POLICY_PATH_TERMS):
            continue
        try:
            data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
        except OSError:
            continue
        if not source_hashes:
            continue
        text = bounded_text(data, limit=DEFENDER_POLICY_SCAN_LIMIT)
        profile = defender_policy_profile(text)
        if not profile["policy_entries"]:
            continue
        stat_result = path.stat()
        validation_checks = {
            "policy_source_readable": True,
            "policy_entries_present": True,
            "exclusion_or_disabled_control_present": bool(
                profile["exclusion_entries"] or profile["disabled_protection_entries"]
            ),
            "defender_eventlog_correlated": False,
            "mpcmdrun_history_correlated": False,
            "registry_hive_transaction_replayed": False,
        }
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="defender-policy-artifact",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("defender", {
                **source_details(path, "defender-policy-export"),
                "coverage_status": "defender-policy-tamper-pivot",
                "reportability": "triage",
                "parser_confidence": profile["parser_confidence"],
                "validation_required": True,
                "validation_guidance": (
                    "Defender policy/exclusion values are normalized from registry or MpPreference-style exports. "
                    "Correlate with Defender EVTX 5007, MPLog, registry transaction logs, process creation, and "
                    "authorized admin change records before report-grade tampering conclusions."
                ),
                "defender_policy_profile": profile,
                "policy_entries": profile["policy_entries"],
                "exclusion_entries": profile["exclusion_entries"],
                "disabled_protection_entries": profile["disabled_protection_entries"],
                "tamper_entries": profile["tamper_entries"],
                "risk_flags": defender_policy_risk_flags(profile),
                "risk_score": min(100, 25 + len(defender_policy_risk_flags(profile)) * 15),
                "validation_checks": validation_checks,
                "core_accuracy_gates": system_core_accuracy_gates(
                    "defender",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "validation_checks": validation_checks,
                        "interesting_entries": [
                            entry["name"] for entry in profile["policy_entries"][:25]
                        ],
                    },
                ),
                "system_validation_matrix": system_validation_matrix("defender", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("defender", validation_checks),
                "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
                "forensic_review": system_forensic_review(
                    "defender",
                    [
                        f"policy_entry_count={profile['policy_entry_count']}",
                        f"exclusion_count={len(profile['exclusion_entries'])}",
                        f"disabled_control_count={len(profile['disabled_protection_entries'])}",
                    ],
                    validation_checks,
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "defender-event-policy-and-quarantine-correlation-required",
                    "registry-transaction-replay-required",
                    "administrator-change-attribution-required",
                ],
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "defender_policy_source_modified_at",
                "source_hashes": dict(source_hashes),
                "raw_preview": text[:600],
            }, data),
        )


def defender_policy_profile(text: str) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    current_key = ""
    for line in text.splitlines()[:2000]:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_key = stripped.strip("[]")
            continue
        entry = defender_policy_entry_from_reg_line(stripped, current_key)
        if entry is None:
            entry = defender_policy_entry_from_preference_line(stripped)
        if entry is not None:
            entries.append(entry)
        if len(entries) >= 200:
            break
    exclusions = [entry for entry in entries if entry["category"] == "exclusion"]
    disabled_controls = [entry for entry in entries if entry["category"] == "protection-disabled"]
    tamper_entries = [entry for entry in entries if entry["category"] == "tamper-protection"]
    return {
        "profile_version": "defender-policy-profile-v1",
        "policy_entry_count": len(entries),
        "policy_entries": entries,
        "exclusion_entries": exclusions[:80],
        "disabled_protection_entries": disabled_controls[:80],
        "tamper_entries": tamper_entries[:40],
        "values_are_candidates": True,
        "parser_confidence": "high" if disabled_controls or exclusions else ("medium" if entries else "none"),
        "validation_required": True,
        "validation_guidance": (
            "Registry/MpPreference policy values are candidates for Defender tampering or administrative change. "
            "Report only after correlating Event ID 5007, registry transaction timing, process/user attribution, "
            "and sanctioned policy baselines."
        ),
    }


def defender_policy_entry_from_reg_line(line: str, current_key: str) -> dict[str, object] | None:
    match = DEFENDER_REG_VALUE_RE.match(line)
    if not match:
        return None
    key_lower = current_key.lower()
    name = match.group("name").strip()
    name_lower = name.lower()
    if "windows defender" not in key_lower and name_lower not in DEFENDER_PROTECTION_DISABLE_NAMES:
        return None
    value = parse_defender_policy_value(match.group("value").strip())
    category = defender_policy_category(name, current_key, value)
    return {
        "name": name,
        "value": value,
        "raw_value": match.group("value").strip(),
        "key_path": current_key,
        "category": category,
        "source_format": "reg-export",
        "high_risk": category in {"exclusion", "protection-disabled", "tamper-protection"},
    }


def defender_policy_entry_from_preference_line(line: str) -> dict[str, object] | None:
    match = DEFENDER_PREFERENCE_VALUE_RE.match(line)
    if not match:
        return None
    name = match.group("name").strip()
    value = parse_defender_policy_value(match.group("value").strip())
    category = defender_policy_category(name, "", value)
    return {
        "name": name,
        "value": value,
        "raw_value": match.group("value").strip(),
        "key_path": "",
        "category": category,
        "source_format": "mppreference-export",
        "high_risk": category in {"exclusion", "protection-disabled", "tamper-protection"},
    }


def parse_defender_policy_value(raw_value: str) -> object:
    value = raw_value.strip().rstrip(",")
    lower = value.lower()
    if lower.startswith("dword:"):
        try:
            return int(lower.split(":", 1)[1], 16)
        except ValueError:
            return value
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1].replace(r"\\", "\\").replace(r"\"", '"')
    return value


def defender_policy_category(name: str, key_path: str, value: object) -> str:
    lower_name = name.lower()
    lower_key = key_path.lower()
    truthy = value in {1, "1", "True", "true", "Enabled", "enabled"}
    if lower_name in DEFENDER_EXCLUSION_NAMES or "exclusions" in lower_key:
        return "exclusion"
    if lower_name in DEFENDER_PROTECTION_DISABLE_NAMES and truthy:
        return "protection-disabled"
    if "tamper" in lower_name:
        return "tamper-protection"
    if lower_name.startswith("disable"):
        return "protection-setting"
    return "policy-setting"


def defender_policy_risk_flags(profile: Mapping[str, object]) -> list[str]:
    flags = ["defender-policy-pivot"]
    if profile.get("exclusion_entries"):
        flags.append("defender-exclusion-candidate")
    if profile.get("disabled_protection_entries"):
        flags.append("defender-protection-disabled-candidate")
    if profile.get("tamper_entries"):
        flags.append("defender-tamper-setting-candidate")
    return unique_preserve_order(flags)


DEFENDER_INTERESTING_EXCERPT_LIMIT = 25


def collect_defender_support(root: Path) -> Iterable[ArtifactRecord]:
    support_root = root.joinpath(*DEFENDER_SUPPORT_ROOT)
    if not support_root.is_dir():
        return
    for path in sorted(support_root.glob("MPLog*.log"), key=lambda item: item.name.lower()):
        if not path.is_file():
            continue
        # Every line is counted: the summary counts cover the whole log. Only the
        # quoted excerpt list is bounded, and that bound is stated in the row.
        data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
        if not source_hashes:
            continue
        lines = decode_lines(data, limit=None)
        all_interesting = [
            line
            for line in lines
            if any(token in line.lower() for token in ("threat", "malware", "quarantine", "exclusion", "remediation"))
        ]
        interesting = all_interesting[:DEFENDER_INTERESTING_EXCERPT_LIMIT]
        stat_result = path.stat()
        validation_checks = {
            "log_readable": True,
            "interesting_entries_present": bool(interesting),
            "threat_or_quarantine_terms_present": any(
                any(token in line.lower() for token in ("threat", "malware", "quarantine"))
                for line in all_interesting
            ),
            "defender_eventlog_correlated": False,
            "mpcmdrun_history_correlated": False,
            "signature_version_validated": False,
        }
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="defender-support-log",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("defender", {
                **source_details(path, "text-log"),
                "entry_count": len(lines),
                "interesting_entry_count": len(all_interesting),
                "interesting_entries": interesting,
                "interesting_entries_limit": DEFENDER_INTERESTING_EXCERPT_LIMIT,
                "interesting_entries_truncated": len(all_interesting) > len(interesting),
                "coverage_status": "defender-mplog-triage",
                "reportability": "triage",
                "parser_confidence": "medium",
                "validation_required": True,
                "validation_checks": validation_checks,
                "core_accuracy_gates": system_core_accuracy_gates(
                    "defender",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "validation_checks": validation_checks,
                        "interesting_entries": interesting,
                    },
                ),
                "system_validation_matrix": system_validation_matrix("defender", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("defender", validation_checks),
                "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
                "commercial_uplift_evidence": system_commercial_uplift_evidence(
                    "defender",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "artifact_type": "defender-support-log",
                        "system_validation_matrix": system_validation_matrix("defender", validation_checks),
                        "system_report_grade_assessment": system_report_grade_assessment("defender", validation_checks),
                    },
                ),
                "forensic_review": system_forensic_review(
                    "defender",
                    [f"entry_count={len(lines)}", f"interesting_entry_count={len(all_interesting)}"],
                    validation_checks,
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": SYSTEM_REPORT_GRADE_BLOCKERS,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "defender_support_log_modified_at",
                "source_hashes": dict(source_hashes),
                "raw_preview": "\n".join(lines[:5]),
            }, data),
        )


def collect_firewall_logs(root: Path) -> Iterable[ArtifactRecord]:
    for parts in FIREWALL_LOG_PATHS:
        path = root.joinpath(*parts)
        if not path.is_file():
            continue
        data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
        if not source_hashes:
            continue
        rows = parse_firewall_log(data)
        stat_result = path.stat()
        validation_checks = {
            "w3c_fields_present": bool(rows),
            "blocked_entries_present": any(row.get("action", "").upper() == "DROP" for row in rows),
            "allowed_entries_present": any(row.get("action", "").upper() == "ALLOW" for row in rows),
            "firewall_rule_store_correlated": False,
            "firewall_policy_export_validated": False,
        }
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="firewall-log",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("firewall", {
                **source_details(path, "w3c-log"),
                "entry_count": len(rows),
                "blocked_count": sum(1 for row in rows if row.get("action", "").upper() == "DROP"),
                "sample_entries": rows[:20],
                "coverage_status": "firewall-w3c-log-normalized",
                "reportability": "triage",
                "parser_confidence": "medium" if rows else "low",
                "validation_required": True,
                "validation_checks": validation_checks,
                "core_accuracy_gates": system_core_accuracy_gates(
                    "firewall",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "validation_checks": validation_checks,
                        "sample_entries": rows[:20],
                    },
                ),
                "system_validation_matrix": system_validation_matrix("firewall", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("firewall", validation_checks),
                "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
                "commercial_uplift_evidence": system_commercial_uplift_evidence(
                    "firewall",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "artifact_type": "firewall-log",
                        "system_validation_matrix": system_validation_matrix("firewall", validation_checks),
                        "system_report_grade_assessment": system_report_grade_assessment("firewall", validation_checks),
                    },
                ),
                "forensic_review": system_forensic_review(
                    "firewall",
                    [
                        f"entry_count={len(rows)}",
                        f"blocked_count={sum(1 for row in rows if row.get('action', '').upper() == 'DROP')}",
                    ],
                    validation_checks,
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": SYSTEM_REPORT_GRADE_BLOCKERS,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "firewall_log_modified_at",
                "source_hashes": dict(source_hashes),
                "raw_preview": preview_text(data),
            }, data),
        )


def collect_wer_reports(root: Path) -> Iterable[ArtifactRecord]:
    candidates: list[Path] = []
    programdata = root.joinpath(*WER_ROOTS[0])
    if programdata.is_dir():
        candidates.extend(path for path in iter_evidence_paths(programdata, "Report.wer") if path.is_file())
    users = root / "Users"
    if users.is_dir():
        candidates.extend(path for path in iter_evidence_paths(users, "Report.wer") if path.is_file() and "WER" in str(path))
    for path in sorted(set(candidates), key=lambda item: str(item).lower()):
        data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
        if not source_hashes:
            continue
        fields = parse_key_values(data, limit=None)
        stat_result = path.stat()
        normalized = normalized_wer_report(path, fields, source_hashes)
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="wer-report",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("wer", {
                **source_details(path, "wer"),
                "event_type": fields.get("EventType", ""),
                "application": fields.get("AppName", fields.get("FriendlyEventName", "")),
                "module": fields.get("FaultModuleName", ""),
                "bucket": fields.get("Bucket", fields.get("Response.BucketId", "")),
                **normalized,
                "fields": fields,
                # Host mtime of the acquired copy: provenance only, never an event.
                "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
                "source_hashes": dict(source_hashes),
                "raw_preview": preview_text(data),
            }, data),
        )


def collect_wmi_repository(root: Path) -> Iterable[ArtifactRecord]:
    repository = root.joinpath(*WMI_REPOSITORY_ROOT)
    if not repository.is_dir():
        return
    for path in sorted_evidence_files(repository):
        if path.name.upper() not in WMI_REPOSITORY_NAMES and path.suffix.upper() not in WMI_REPOSITORY_SUFFIXES:
            continue
        stat_result = path.stat()
        blob, source_hashes = yield from read_hashed_prefix(path, WMI_SCAN_LIMIT)
        if not source_hashes:
            continue
        modified_at = isoformat_from_timestamp(stat_result.st_mtime)
        occurrences = wmi_repository_string_occurrences(blob)
        scan_truncated = len(blob) < stat_result.st_size
        # 클래스 이름이 평문으로 남는 것은 레코드 본문(OBJECTS.DATA)뿐이다.
        # INDEX.BTR 은 해시된 키, MAPPING*.MAP 은 페이지 번호만 담는다.
        candidates = (
            wmi_persistence_candidates(occurrences) if path.suffix.upper() == ".DATA" else []
        )
        pivots = wmi_repository_pivots(path, blob, occurrences, candidates, source_hashes=source_hashes)
        shown = candidates[:WMI_PERSISTENCE_CANDIDATE_LIMIT]
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="wmi-repository-file",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("wmi", {
                **source_details(path, "wmi-repository"),
                "entry_name": path.name,
                "relative_repository_path": str(path.relative_to(repository)),
                "size": stat_result.st_size,
                "modified_at": modified_at,
                "timestamp": modified_at,
                "timestamp_source": "wmi_repository_modified_at",
                "source_hashes": source_hashes,
                **pivots,
                "scan_truncated": scan_truncated,
                "unscanned_bytes": max(0, stat_result.st_size - len(blob)),
                "persistence_candidate_total": len(candidates),
                "persistence_candidate_shown": len(shown),
                "persistence_candidate_limit": WMI_PERSISTENCE_CANDIDATE_LIMIT,
                "persistence_candidate_truncated": len(candidates) > WMI_PERSISTENCE_CANDIDATE_LIMIT,
                "persistence_marker_kinds": unique_preserve_order([str(row["marker_kind"]) for row in candidates]),
                "note": "WMI repository file inventoried with bounded string pivots for persistence review; validate findings with a dedicated WMI repository parser.",
            }, blob),
        )
        for index, candidate in enumerate(shown):
            yield ArtifactRecord(
                provider=WindowsSystemArtifactsProvider.name,
                artifact_type="wmi-persistence-candidate",
                path=str(path.resolve()),
                supported=True,
                details=wmi_persistence_candidate_details(
                    path,
                    repository,
                    candidate,
                    index=index,
                    source_hashes=source_hashes,
                    modified_at=modified_at,
                    scan_bytes=len(blob),
                    scan_truncated=scan_truncated,
                    total=len(candidates),
                ),
            )


def wmi_persistence_candidate_details(
    path: Path,
    repository: Path,
    candidate: Mapping[str, object],
    *,
    index: int,
    source_hashes: Mapping[str, str],
    modified_at: str,
    scan_bytes: int,
    scan_truncated: bool,
    total: int,
) -> dict[str, object]:
    """``wmi-persistence-candidate`` 행 본문.

    ``timestamp`` 는 저장소 파일의 수정 시각이다. 구독이 만들어진 시각이
    아니다(CIM 레코드 안의 시각은 디코드하지 않았다).
    """
    validation_checks = {
        "class_marker_present": True,
        "wql_query_candidate_present": bool(candidate.get("wql_candidates")),
        "command_or_script_candidate_present": bool(
            candidate.get("command_candidates") or candidate.get("script_candidates")
        ),
        "subscription_property_names_present": bool(candidate.get("property_marker_hits")),
        "native_wmi_repository_decoded": False,
        "consumer_filter_binding_reconstructed": False,
    }
    return {
        **source_details(path, "wmi-repository"),
        "source_hashes": dict(source_hashes),
        "entry_name": path.name,
        "relative_repository_path": str(path.relative_to(repository)),
        "source_index": index,
        "evidence_class": "wmi-persistence-string-candidate",
        "label": "WMI 구독 영속화 후보 — 문자열 표식",
        "severity": "none",
        "recovery_method": "carved",
        "coverage_status": "bounded-string-pivot",
        "reportability": "triage",
        "timestamp": modified_at,
        "timestamp_source": "wmi_repository_modified_at",
        "modified_at": modified_at,
        **{key: value for key, value in candidate.items()},
        "scan_bytes": scan_bytes,
        "scan_window_bytes": WMI_PERSISTENCE_WINDOW_BYTES,
        "scan_truncated": scan_truncated,
        "string_candidate_total": total,
        "string_candidate_limit": WMI_PERSISTENCE_CANDIDATE_LIMIT,
        "string_candidate_truncated": total > WMI_PERSISTENCE_CANDIDATE_LIMIT,
        "binding_reconstructed": False,
        "validation_required": True,
        "validation_checks": validation_checks,
        "validation_guidance": (
            "문자열 스캔 결과입니다. source_offset 으로 원본 OBJECTS.DATA 를 직접 확인하고, "
            "필터·소비자·바인딩의 실제 연결은 WMI 리포지터리 파서(python-cim, PyWMIPersistenceFinder)나 "
            "Autoruns·WMI-Activity EVTX 로 교차 검증하십시오. 같은 창 안에 있다는 사실이 "
            "같은 레코드라는 뜻은 아닙니다."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "native-wmi-repository-decoding-not-implemented",
            "wmi-filter-consumer-binding-reconstruction-not-implemented",
        ],
        "note": (
            "OBJECTS.DATA 본문에서 WMI 구독 클래스 이름을 찾고 그 앞뒤 "
            f"{WMI_PERSISTENCE_WINDOW_BYTES} 바이트 안의 문자열을 모은 후보입니다. "
            "레코드 구조는 디코드하지 않았습니다."
        ),
    }


def collect_zone_identifier_ads(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted(iter_evidence_paths(root, "*Zone.Identifier"), key=lambda item: str(item).lower()):
        if not path.is_file():
            continue
        match = ZONE_IDENTIFIER_PATTERN.match(path.name)
        target_name = match.group("target") if match else path.name
        try:
            data, source_hashes = yield from read_or_refuse(WindowsSystemArtifactsProvider.name, path)
        except OSError:
            data = b""
        else:
            if not source_hashes:
                continue
        fields = parse_key_values(data)
        stat_result = path.stat()
        zone_id = fields.get("ZoneId", "")
        yield ArtifactRecord(
            provider=WindowsSystemArtifactsProvider.name,
            artifact_type="zone-identifier",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "ini-ads-export"),
                "target_name": target_name,
                # 대상 파일의 전체 경로: ":Zone.Identifier" 를 떼면 원본 파일이다. 계열이
                # host_file_path 를 기본 열로 두는데 백엔드가 내지 않아 공백이었다.
                "host_file_path": zone_host_file_path(path),
                "stream_name": path.name.split(":", 1)[1] if ":" in path.name else "Zone.Identifier",
                "zone_id": zone_id,
                # 숫자만으로는 읽히지 않는다. 3 이 인터넷이라는 걸 외우게 하지 않는다.
                "zone_name": ZONE_ID_NAMES_KO.get(zone_id, ""),
                "referrer_url": fields.get("ReferrerUrl", ""),
                "host_url": fields.get("HostUrl", ""),
                "last_writer_package_family_name": fields.get("LastWriterPackageFamilyName", ""),
                "fields": fields,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "raw_preview": preview_text(data),
            },
        )


def source_details(path: Path, source_format: str) -> dict[str, object]:
    return {
        "parser": "windows-system-artifacts",
        "parser_version": PARSER_VERSION,
        "source_path": str(path.resolve()),
        "source_format": source_format,
        "source_size": path.stat().st_size,
    }


def first_text(root: ET.Element, target_name: str) -> str:
    for element in root.iter():
        if local_name(element.tag) == target_name and element.text:
            return element.text.strip()
    return ""


def all_text(root: ET.Element, target_name: str) -> list[str]:
    values: list[str] = []
    for element in root.iter():
        if local_name(element.tag) == target_name and element.text:
            values.append(element.text.strip())
    return values


def find_children(root: ET.Element, target_name: str) -> list[ET.Element]:
    for element in root.iter():
        if local_name(element.tag) == target_name:
            return list(element)
    return []


def first_element(root: ET.Element, target_name: str) -> ET.Element | None:
    for element in root.iter():
        if local_name(element.tag) == target_name:
            return element
    return None


def local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_bool_text(value: str) -> bool | None:
    normalized = value.strip().lower()
    if normalized in {"true", "1", "yes"}:
        return True
    if normalized in {"false", "0", "no"}:
        return False
    return None


def task_scheduler_risk_flags(command: str, arguments: str, working_directory: str, uri: str) -> list[str]:
    haystack = " ".join((command, arguments, working_directory, uri)).lower()
    flags: list[str] = []
    for term in TASK_SUSPICIOUS_TERMS:
        if term in haystack:
            flags.append(f"task-string:{term.strip('-').replace('://', '')}")
    normalized_command = command.strip().lower().replace("/", "\\").rsplit("\\", 1)[-1]
    if normalized_command in TASK_LOLBINS:
        flags.append(f"task-lolbin:{normalized_command}")
    if any(term in haystack for term in TASK_USER_WRITABLE_PATH_TERMS):
        flags.append("task-user-writable-path")
    if uri.lower().startswith(r"\microsoft\windows") and "task-user-writable-path" in flags:
        flags.append("task-microsoft-path-user-payload")
    return unique_preserve_order(flags)


def task_action_details(root: ET.Element) -> list[dict[str, object]]:
    actions_element = first_element(root, "Actions")
    if actions_element is None:
        return []
    context = actions_element.attrib.get("Context", "")
    actions: list[dict[str, object]] = []
    for action in list(actions_element):
        action_type = local_name(action.tag)
        command = first_text(action, "Command")
        arguments = first_text(action, "Arguments")
        working_directory = first_text(action, "WorkingDirectory")
        actions.append(
            {
                "action_type": action_type,
                "context": context,
                "command": command,
                "arguments": arguments,
                "working_directory": working_directory,
                "command_line": " ".join(item for item in (command, arguments) if item).strip(),
                "executable_name": windows_executable_name(command),
                "path_category": windows_path_category(command, " ".join((arguments, working_directory))),
            }
        )
    return actions


def task_trigger_details(root: ET.Element) -> list[dict[str, object]]:
    triggers_element = first_element(root, "Triggers")
    if triggers_element is None:
        return []
    details: list[dict[str, object]] = []
    for trigger in list(triggers_element):
        details.append(
            {
                "trigger_type": local_name(trigger.tag),
                "enabled": parse_bool_text(first_text(trigger, "Enabled")),
                "start_boundary": first_text(trigger, "StartBoundary"),
                "end_boundary": first_text(trigger, "EndBoundary"),
                "subscription": first_text(trigger, "Subscription"),
                "delay": first_text(trigger, "Delay"),
            }
        )
    return details


def task_principal_details(root: ET.Element) -> list[dict[str, str]]:
    principals_element = first_element(root, "Principals")
    if principals_element is None:
        return []
    principals: list[dict[str, str]] = []
    for principal in list(principals_element):
        principals.append(
            {
                "id": principal.attrib.get("id", ""),
                "user_id": first_text(principal, "UserId"),
                "group_id": first_text(principal, "GroupId"),
                "run_level": first_text(principal, "RunLevel"),
                "logon_type": first_text(principal, "LogonType"),
            }
        )
    return principals


def task_temporal_profile(
    root: ET.Element,
    file_modified_timestamp: float,
    trigger_details: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    registration_date = first_text(root, "Date")
    start_boundaries = [str(item.get("start_boundary") or "") for item in trigger_details if item.get("start_boundary")]
    end_boundaries = [str(item.get("end_boundary") or "") for item in trigger_details if item.get("end_boundary")]
    enabled_values = [item.get("enabled") for item in trigger_details if item.get("enabled") is not None]
    return {
        "profile_version": "task-temporal-profile-v1",
        "registration_date": registration_date,
        "file_modified_at": isoformat_from_timestamp(file_modified_timestamp),
        "start_boundaries": start_boundaries,
        "end_boundaries": end_boundaries,
        "enabled_trigger_count": sum(1 for value in enabled_values if bool(value)),
        "disabled_trigger_count": sum(1 for value in enabled_values if not bool(value)),
        "timestamp_sources": [
            item
            for item in [
            "RegistrationInfo/Date" if registration_date else "",
            "Triggers/*/StartBoundary" if start_boundaries else "",
            "Triggers/*/EndBoundary" if end_boundaries else "",
            "task_file_modified_at",
            ]
            if item
        ],
        "validation_status": "xml-time-candidates-not-execution-proof",
        "reportability_warning": "Task XML times describe configuration metadata and trigger schedule candidates; correlate with TaskScheduler Operational EVTX before claiming execution.",
    }


def normalized_task_action(command: str, arguments: str, working_directory: str) -> dict[str, str]:
    return {
        "command": command,
        "arguments": arguments,
        "working_directory": working_directory,
        "command_line": " ".join(item for item in (command, arguments) if item).strip(),
        "executable_name": windows_executable_name(command),
        "path_category": windows_path_category(command, " ".join((arguments, working_directory))),
    }


def task_scheduler_validation_checks(
    *,
    command: str,
    arguments: str,
    working_directory: str,
    uri: str,
    risk_flags: list[str],
    trigger_details: list[dict[str, object]],
    action_details: list[dict[str, object]],
    principal_details: list[dict[str, str]],
    temporal_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    haystack = " ".join((command, arguments, working_directory)).lower()
    temporal_profile = temporal_profile or {}
    return {
        "xml_parsed": True,
        "has_task_uri": bool(uri),
        "has_exec_action": any(action.get("action_type") == "Exec" for action in action_details),
        "has_command": bool(command),
        "has_arguments": bool(arguments),
        "has_trigger": bool(trigger_details),
        "has_principal": bool(principal_details),
        "has_task_temporal_metadata": bool(
            temporal_profile.get("registration_date")
            or temporal_profile.get("start_boundaries")
            or temporal_profile.get("file_modified_at")
        ),
        "microsoft_namespace": uri.lower().startswith(r"\microsoft\windows"),
        "command_uses_lolbin": any(flag.startswith("task-lolbin:") for flag in risk_flags),
        "references_user_writable_path": any(term in haystack for term in TASK_USER_WRITABLE_PATH_TERMS),
        "taskcache_registry_validated": False,
        "security_descriptor_validated": False,
        "task_history_events_correlated": False,
    }


def system_validation_matrix(artifact_family: str, checks: dict[str, object]) -> list[dict[str, object]]:
    base = [
        {
            "id": f"{artifact_family}-source-parsed",
            "label": "Source artifact parsed into normalized triage fields",
            "passed": True,
            "severity": "medium",
        },
    ]
    if artifact_family == "task-scheduler":
        base.extend(
            [
                {
                    "id": "task-exec-action",
                    "label": "Task XML has an executable action and command pivot",
                    "passed": bool(checks.get("has_exec_action") and checks.get("has_command")),
                    "severity": "high",
                },
                {
                    "id": "task-temporal-metadata",
                    "label": "Task XML registration, trigger, and source file time metadata preserved",
                    "passed": bool(checks.get("has_task_temporal_metadata")),
                    "severity": "medium",
                },
                {
                    "id": "task-report-grade-correlation",
                    "label": "TaskCache registry, security descriptor, and TaskScheduler event history correlated",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    elif artifact_family == "defender":
        base.extend(
            [
                {
                    "id": "defender-interesting-entries",
                    "label": "Defender support log contains triage-worthy threat/quarantine/exclusion lines",
                    "passed": bool(checks.get("interesting_entries_present")),
                    "severity": "medium",
                },
                {
                    "id": "defender-report-grade-correlation",
                    "label": "Defender EVTX, MpCmdRun, quarantine metadata, and signature versions correlated",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    elif artifact_family == "firewall":
        base.extend(
            [
                {
                    "id": "firewall-w3c-rows",
                    "label": "Firewall W3C rows parsed",
                    "passed": bool(checks.get("w3c_fields_present")),
                    "severity": "medium",
                },
                {
                    "id": "firewall-report-grade-correlation",
                    "label": "Firewall policy/rule store and event-log context correlated",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    elif artifact_family == "wer":
        base.extend(
            [
                {
                    "id": "wer-core-fields",
                    "label": "WER report has application, exception, identifier, and event-time pivots",
                    "passed": bool(
                        checks.get("has_application")
                        and checks.get("has_exception_code")
                        and checks.get("has_report_identifier")
                    ),
                    "severity": "high",
                },
                {
                    "id": "wer-report-grade-correlation",
                    "label": "Dump files, CAB metadata, queue/archive state, and event logs correlated",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    elif artifact_family == "wmi":
        base.extend(
            [
                {
                    "id": "wmi-persistence-pivots",
                    "label": "WMI repository string pivots include persistence terms or path/URL pivots",
                    "passed": bool(
                        checks.get("persistence_terms_present") or checks.get("path_or_url_pivots_present")
                    ),
                    "severity": "high",
                },
                {
                    "id": "wmi-subscription-class-markers",
                    "label": "WMI event-subscription class names located with file offsets",
                    "passed": bool(checks.get("persistence_class_markers_present")),
                    "severity": "high",
                },
                {
                    "id": "wmi-native-report-grade",
                    "label": "Native WMI repository namespaces/classes/consumer-filter bindings decoded",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    return base


def system_report_grade_assessment(artifact_family: str, checks: dict[str, object]) -> dict[str, object]:
    matrix = system_validation_matrix(artifact_family, checks)
    failed = [item for item in matrix if not item["passed"]]
    family_blockers = {
        "task-scheduler": [
            "task-cache-registry-correlation-not-implemented",
            "task-security-descriptor-validation-not-implemented",
            "task-history-event-correlation-not-implemented",
        ],
        "defender": ["defender-event-and-mpcmdrun-correlation-not-implemented"],
        "firewall": ["firewall-rule-store-correlation-not-implemented"],
        "wer": list(WER_REPORT_GRADE_BLOCKERS),
        "wmi": ["native-wmi-repository-decoding-not-implemented"],
    }
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#18"],
        "artifact_family": artifact_family,
        "failed_check_ids": [str(item["id"]) for item in failed],
        "blockers": family_blockers.get(artifact_family, SYSTEM_REPORT_GRADE_BLOCKERS),
        "ready_for_court_report": False,
        "recommended_validation": [
            "Correlate this artifact family with EVTX, registry hives, filesystem timeline, and known-answer fixtures.",
            "Do not present this row as standalone report-grade attribution until failed critical checks are resolved.",
        ],
    }


def system_core_accuracy_gates(artifact_family: str, details: dict[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), dict) else {}
    trusted_diff = (
        details.get("system_trusted_diff")
        if isinstance(details.get("system_trusted_diff"), Mapping)
        else {}
    )
    evidence_refs = [f"source_path:{details.get('source_path', '')}", f"family:{artifact_family}"]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    satisfied: list[str] = []
    if details.get("risk_flags") or checks.get("interesting_entries_present") or checks.get("blocked_entries_present") or checks.get("persistence_terms_present"):
        satisfied.append("event semantics and risk rules")
    if artifact_family == "task-scheduler" and checks.get("has_task_temporal_metadata"):
        satisfied.append("task temporal metadata provenance")
    if artifact_family == "task-scheduler" and checks.get("taskcache_registry_validated"):
        satisfied.append("Task XML/TaskCache correlation")
    if artifact_family in {"defender", "firewall"} and (details.get("interesting_entries") or details.get("sample_entries")):
        satisfied.append("Defender/Firewall field normalization")
    if artifact_family == "wer" and checks.get("dump_file_correlated") and checks.get("cab_metadata_validated"):
        satisfied.append("WER dump/cab linkage")
    if artifact_family == "wmi" and checks.get("consumer_filter_binding_reconstructed"):
        satisfied.append("WMI consumer/filter binding validation")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted system artifact diff pass")
    return [build_accuracy_gate(18, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def system_commercial_uplift_evidence(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("system_validation_matrix") if isinstance(details.get("system_validation_matrix"), list) else []
    report_grade = (
        details.get("system_report_grade_assessment")
        if isinstance(details.get("system_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    trusted_diff = (
        details.get("system_trusted_diff")
        if isinstance(details.get("system_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    citation_profile = (
        details.get("system_source_citation_profile")
        if isinstance(details.get("system_source_citation_profile"), Mapping)
        else {}
    )
    reportability_decision = system_reportability_decision(artifact_family, report_grade, details)
    return {
        "batch_id": "commercial-uplift-016-020",
        "item_numbers": [18],
        "implementation_track": "native-parser-depth",
        "objective": "Expose Windows system artifact semantics, risk-rule evidence, and correlation blockers.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"artifact_type:{details.get('artifact_type', '')}",
            f"artifact_family:{artifact_family}",
            f"source_citation_profile_sha256:{citation_profile.get('profile_sha256', '')}",
        ],
        "implemented_controls": {
            "source_citation_profile_present": bool(citation_profile),
            "source_citation_profile_hash": str(citation_profile.get("profile_sha256") or ""),
            "field_citation_count": len(citation_profile.get("field_citations") or []),
            "line_reference_count": len(citation_profile.get("line_references") or []),
            "binary_offset_reference_count": len(citation_profile.get("binary_offset_references") or []),
        },
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "system_trusted_diff": trusted_diff,
        "large_data_controls": {
            "bounded_wmi_scan_bytes": WMI_SCAN_LIMIT if artifact_family == "wmi" else 0,
            "actual_scan_bytes": int(details.get("scan_bytes") or 0),
            "cross_artifact_correlation_required_for_commercial_claims": True,
            "native_repository_or_rule_store_decode_required": artifact_family in {"wmi", "firewall", "task-scheduler"},
            "source_citation_profile_present": bool(citation_profile),
            "source_citation_profile_hash": str(citation_profile.get("profile_sha256") or ""),
        },
        "next_internal_step": "Finish TaskCache, Defender/EventLog, Firewall rule-store, WER dump/CAB, and WMI repository correlation validation.",
        "external_evidence_required": True,
    }


def with_system_deep_parser_manifest(artifact_family: str, details: dict[str, object], source: bytes) -> dict[str, object]:
    enriched = dict(details)
    citation_profile = system_source_citation_profile(artifact_family, enriched, source)
    enriched["system_source_citation_profile"] = citation_profile
    enriched["system_source_citation_profile_hash"] = citation_profile["profile_sha256"]
    enriched["commercial_uplift_evidence"] = system_commercial_uplift_evidence(artifact_family, enriched)
    enriched["system_analyst_review_profile"] = system_analyst_review_profile(artifact_family, enriched)
    manifest = system_deep_parser_manifest(artifact_family, enriched)
    enriched["system_deep_parser_manifest"] = manifest
    enriched["system_deep_parser_manifest_hash"] = manifest["manifest_sha256"]
    return enriched


def system_analyst_review_profile(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    report_grade = (
        details.get("system_report_grade_assessment")
        if isinstance(details.get("system_report_grade_assessment"), Mapping)
        else {}
    )
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    semantics = system_manifest_semantics(artifact_family, details)
    citation_profile = (
        details.get("system_source_citation_profile")
        if isinstance(details.get("system_source_citation_profile"), Mapping)
        else {}
    )
    family_guidance = {
        "task-scheduler": {
            "severity": "high" if details.get("risk_flags") else "medium",
            "not_proof_of": ["TaskCache registry state", "task execution without event-log correlation", "user intent"],
            "correlation_targets": ["TaskCache Registry", "Security EVTX", "TaskScheduler EVTX", "Prefetch", "Amcache", "MFT/USN"],
            "questions": [
                "Does TaskCache registry confirm the same task URI and action?",
                "Do TaskScheduler operational events show creation, update, or execution?",
                "Do execution artifacts corroborate the command line?",
            ],
        },
        "defender": {
            "severity": "high",
            "not_proof_of": ["final malware verdict", "quarantine state without Defender event/policy correlation"],
            "correlation_targets": ["Defender EVTX", "MpCmdRun logs", "Quarantine", "Firewall", "MFT/USN"],
            "questions": [
                "Do Defender operational events confirm the same detection/action?",
                "Is quarantine, exclusion, or signature state available?",
                "Does filesystem timeline support the detection time?",
            ],
        },
        "firewall": {
            "severity": "medium",
            "not_proof_of": ["policy rule intent", "complete network session attribution"],
            "correlation_targets": ["Firewall policy store", "Security EVTX", "SRUM", "Browser", "MFT/USN"],
            "questions": [
                "Does the policy/rule store explain this log row?",
                "Are source/destination IPs correlated with process, SRUM, or browser evidence?",
                "Is log rotation or dropped-field behavior documented?",
            ],
        },
        "wer": {
            "severity": "medium",
            "not_proof_of": ["malware attribution", "dump/CAB contents without linkage validation"],
            "correlation_targets": ["WER dump/CAB", "Application EVTX", "Prefetch", "Amcache", "MFT/USN"],
            "questions": [
                "Does a dump or CAB exist for this report ID?",
                "Do Application/System events confirm the same crash?",
                "Is the faulting module path present in filesystem evidence?",
            ],
        },
        "wmi": {
            "severity": "high" if details.get("interesting_strings") else "medium",
            "not_proof_of": ["complete WMI repository binding", "persistent consumer/filter relationship"],
            "correlation_targets": ["WMI repository decoder", "Autoruns", "EVTX", "Registry", "MFT/USN"],
            "questions": [
                "Can a WMI parser decode the namespace, class, consumer, filter, and binding?",
                "Do strings indicate persistence or only repository residue?",
                "Do event logs or Autoruns corroborate the same WMI object?",
            ],
        },
    }
    guidance = family_guidance.get(
        artifact_family,
        {
            "severity": "medium",
            "not_proof_of": ["fully correlated Windows system event"],
            "correlation_targets": ["EVTX", "Registry", "MFT/USN"],
            "questions": ["Which trusted parser validates this row?"],
        },
    )
    source_values = {key: value for key, value in semantics.items() if value not in ("", None, [], {})}
    failed_checks = sorted(str(key) for key, value in checks.items() if value is False)
    blockers = sorted(set(str(item) for item in report_grade.get("blockers", []) if str(item)) | set(SYSTEM_REPORT_GRADE_BLOCKERS))
    return {
        "profile_version": "windows-system-analyst-review-profile-v1",
        "artifact_family": artifact_family,
        "artifact_type": str(details.get("artifact_type") or ""),
        "severity": guidance["severity"],
        "summary": f"Windows {artifact_family} artifact pivot with normalized semantics and correlation blockers.",
        "evidence_interpretation": "system artifact triage row requiring registry/event/filesystem correlation before final testimony",
        "not_proof_of": guidance["not_proof_of"],
        "analyst_questions": guidance["questions"],
        "primary_pivots": list(source_values.keys())[:12],
        "source_field_values": source_values,
        "source_citation_profile_hash": str(citation_profile.get("profile_sha256") or ""),
        "source_citation_field_count": len(citation_profile.get("field_citations") or []),
        "correlation_targets": guidance["correlation_targets"],
        "risk_tags": sorted(set(str(item) for item in details.get("risk_flags") or []) | {"windows-system-review"}),
        "validation_required": True,
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "report_guidance": (
            "Use this system row as a triage/correlation pivot. Do not report full semantics until artifact-specific "
            "trusted diff and cross-source correlation are attached."
        ),
    }


def system_deep_parser_manifest(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    report_grade = (
        details.get("system_report_grade_assessment")
        if isinstance(details.get("system_report_grade_assessment"), Mapping)
        else {}
    )
    reportability = system_reportability_decision(artifact_family, report_grade, details)
    validation_checks = (
        details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    )
    matrix = details.get("system_validation_matrix") if isinstance(details.get("system_validation_matrix"), list) else []
    capabilities = (
        details.get("system_native_capabilities")
        if isinstance(details.get("system_native_capabilities"), Mapping)
        else SYSTEM_NATIVE_CAPABILITIES
    )
    citation_profile = (
        details.get("system_source_citation_profile")
        if isinstance(details.get("system_source_citation_profile"), Mapping)
        else {}
    )
    manifest_payload = {
        "manifest_version": "windows-system-deep-parser-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 18,
        "gap_id": "#18",
        "artifact_family": artifact_family,
        "artifact_type": str(details.get("artifact_type") or ""),
        "source": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "source_format": str(details.get("source_format") or ""),
            "entry_name": str(details.get("entry_name") or details.get("task_uri") or details.get("report_id") or ""),
        },
        "normalized_semantics": system_manifest_semantics(artifact_family, details),
        "risk_and_review": {
            "risk_flags": list(details.get("risk_flags") or [])[:50],
            "risk_score": int(details.get("risk_score") or 0),
            "coverage_status": str(details.get("coverage_status") or ""),
            "parser_confidence": str(details.get("parser_confidence") or ""),
            "validation_required": bool(details.get("validation_required", True)),
        },
        "source_citation_profile": {
            "profile_version": str(citation_profile.get("profile_version") or ""),
            "profile_sha256": str(citation_profile.get("profile_sha256") or ""),
            "field_citation_count": len(citation_profile.get("field_citations") or []),
            "line_reference_count": len(citation_profile.get("line_references") or []),
            "binary_offset_reference_count": len(citation_profile.get("binary_offset_references") or []),
            "viewer": (
                citation_profile.get("source_viewer_locator", {}).get("viewer")
                if isinstance(citation_profile.get("source_viewer_locator"), Mapping)
                else ""
            ),
        },
        "validation": {
            "validation_checks": dict(validation_checks),
            "passed_validation_matrix_ids": [
                str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
            ],
            "failed_validation_matrix_ids": [
                str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
            ],
            "trusted_diff_attached": isinstance(details.get("system_trusted_diff"), Mapping),
            "known_answer_corpus_attached": False,
        },
        "native_depth": {
            "task_xml_normalization": bool(capabilities.get("task_xml_normalization")),
            "task_action_trigger_principal_pivots": bool(capabilities.get("task_action_trigger_principal_pivots")),
            "defender_mplog_triage": bool(capabilities.get("defender_mplog_triage")),
            "firewall_w3c_log_parsing": bool(capabilities.get("firewall_w3c_log_parsing")),
            "wer_key_value_normalization": bool(capabilities.get("wer_key_value_normalization")),
            "wmi_repository_string_pivots": bool(capabilities.get("wmi_repository_string_pivots")),
            "taskcache_registry_correlation": bool(capabilities.get("taskcache_registry_correlation")),
            "task_security_descriptor_validation": bool(capabilities.get("task_security_descriptor_validation")),
            "defender_event_mpcmdrun_correlation": bool(capabilities.get("defender_event_mpcmdrun_correlation")),
            "firewall_rule_store_correlation": bool(capabilities.get("firewall_rule_store_correlation")),
            "wer_dump_cab_reportqueue_correlation": bool(capabilities.get("wer_dump_cab_reportqueue_correlation")),
            "native_wmi_repository_decode": bool(capabilities.get("native_wmi_repository_decode")),
        },
        "citation_refs": system_manifest_citation_refs(artifact_family, details, hashes),
        "reportability": {
            "allowed_use": reportability["allowed_use"],
            "decision": reportability["decision"],
            "ready_for_court_report": bool(report_grade.get("ready_for_court_report")),
            "commercial_grade_ready": False,
            "blockers": reportability["blockers"],
        },
        "required_before_commercial_grade": [
            "correlate Task Scheduler XML with TaskCache registry and operational EVTX",
            "correlate Defender support rows with Defender EVTX, MpCmdRun history, exclusions, quarantine, and signature state",
            "correlate Firewall W3C rows with policy/rule store and Security/Firewall EVTX context",
            "correlate WER reports with dump/CAB files, queue/archive state, and application/event timelines",
            "decode WMI repository namespaces/classes/consumer-filter bindings or attach trusted parser diff",
            "attach known-answer corpus and trusted-tool diff for every critical row used in a report",
        ],
    }
    manifest_payload["manifest_sha256"] = stable_windows_system_json_sha256(manifest_payload)
    return manifest_payload


def system_manifest_semantics(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    if artifact_family == "task-scheduler":
        return {
            "task_uri": str(details.get("task_uri") or ""),
            "command_line": str(details.get("command_line") or ""),
            "executable_name": str(details.get("executable_name") or ""),
            "action_count": int(details.get("action_count") or 0),
            "trigger_count": int(details.get("trigger_count") or 0),
            "principal_count": int(details.get("principal_count") or 0),
            "hidden": bool(details.get("hidden")),
        }
    if artifact_family == "defender":
        return {
            "entry_count": int(details.get("entry_count") or 0),
            "interesting_entry_count": int(details.get("interesting_entry_count") or 0),
            "interesting_entries": list(details.get("interesting_entries") or [])[:10],
        }
    if artifact_family == "firewall":
        return {
            "entry_count": int(details.get("entry_count") or 0),
            "blocked_count": int(details.get("blocked_count") or 0),
            "sample_entries": list(details.get("sample_entries") or [])[:10],
        }
    if artifact_family == "wer":
        return {
            "report_id": str(details.get("report_id") or ""),
            "report_store": str(details.get("report_store") or ""),
            "application_name": str(details.get("application_name") or details.get("application") or ""),
            "fault_module_name": str(details.get("fault_module_name") or ""),
            "exception_code": str(details.get("exception_code") or ""),
            "event_time": str(details.get("event_time") or ""),
            "bucket_id": str(details.get("bucket_id") or ""),
        }
    if artifact_family == "wmi":
        return {
            "entry_name": str(details.get("entry_name") or ""),
            "scan_bytes": int(details.get("scan_bytes") or 0),
            "extracted_string_count": int(details.get("extracted_string_count") or 0),
            "interesting_string_count": len(details.get("interesting_strings") or []),
            "path_candidate_count": len(details.get("path_candidates") or []),
            "url_candidate_count": len(details.get("url_candidates") or []),
        }
    return {"artifact_family": artifact_family}


def system_manifest_citation_refs(
    artifact_family: str,
    details: Mapping[str, object],
    hashes: Mapping[str, object],
) -> list[dict[str, object]]:
    refs = [
        {
            "kind": "windows-system-source",
            "artifact_family": artifact_family,
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
        }
    ]
    citation_profile = (
        details.get("system_source_citation_profile")
        if isinstance(details.get("system_source_citation_profile"), Mapping)
        else {}
    )
    if citation_profile:
        refs.append(
            {
                "kind": "windows-system-source-citation-profile",
                "artifact_family": artifact_family,
                "profile_sha256": str(citation_profile.get("profile_sha256") or ""),
                "field_citation_count": len(citation_profile.get("field_citations") or []),
            }
        )
    if artifact_family == "task-scheduler":
        refs.append(
            {
                "kind": "task-action-trigger-principal",
                "task_uri": str(details.get("task_uri") or ""),
                "action_count": int(details.get("action_count") or 0),
                "trigger_count": int(details.get("trigger_count") or 0),
                "principal_count": int(details.get("principal_count") or 0),
            }
        )
    elif artifact_family == "defender":
        refs.append(
            {
                "kind": "defender-support-interesting-lines",
                "interesting_entry_count": int(details.get("interesting_entry_count") or 0),
            }
        )
    elif artifact_family == "firewall":
        refs.append(
            {
                "kind": "firewall-w3c-rows",
                "entry_count": int(details.get("entry_count") or 0),
                "blocked_count": int(details.get("blocked_count") or 0),
            }
        )
    elif artifact_family == "wer":
        refs.append(
            {
                "kind": "wer-report-core-fields",
                "report_id": str(details.get("report_id") or ""),
                "application_name": str(details.get("application_name") or details.get("application") or ""),
                "exception_code": str(details.get("exception_code") or ""),
            }
        )
    elif artifact_family == "wmi":
        refs.append(
            {
                "kind": "wmi-repository-string-pivots",
                "scan_bytes": int(details.get("scan_bytes") or 0),
                "interesting_string_count": len(details.get("interesting_strings") or []),
                "path_candidate_count": len(details.get("path_candidates") or []),
                "url_candidate_count": len(details.get("url_candidates") or []),
            }
        )
    return refs


def system_reportability_decision(
    artifact_family: str,
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    blockers.add("windows-system-cross-artifact-correlation-required")
    blockers.add("windows-system-trusted-artifact-diff-required")
    if artifact_family == "task-scheduler":
        blockers.add("taskcache-registry-and-eventlog-correlation-required")
    elif artifact_family == "wmi":
        blockers.add("wmi-native-consumer-filter-binding-decode-required")
    elif artifact_family == "firewall":
        blockers.add("firewall-policy-store-correlation-required")
    elif artifact_family == "defender":
        blockers.add("defender-event-policy-and-quarantine-correlation-required")
    elif artifact_family == "wer":
        blockers.add("wer-dump-cab-linkage-validation-required")
    return {
        "profile_version": "windows-system-reportability-decision-v1",
        "commercial_gap_id": "#18",
        "artifact_family": artifact_family,
        "decision": "do-not-report-system-artifact-as-fully-correlated",
        "allowed_use": "windows-system-artifact-triage-pivot",
        "blockers": sorted(blockers),
        "required_before_report": [
            "source hashes and parser version captured",
            "artifact-specific event semantics validated",
            "registry/event/policy/dump/WMI correlation completed where applicable",
            "trusted-tool or known-answer diff attached for critical findings",
        ],
    }


def system_source_citation_profile(artifact_family: str, details: Mapping[str, object], source: bytes) -> dict[str, object]:
    """Field citations located in ``source``: the bytes the row was decoded from and its digest covers."""
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    semantics = system_manifest_semantics(artifact_family, details)
    field_citations = system_field_citations(artifact_family, semantics, details)
    line_references = source_line_references(source, field_citations)
    binary_refs = source_binary_offset_references(source, field_citations, artifact_family)
    report_grade = (
        details.get("system_report_grade_assessment")
        if isinstance(details.get("system_report_grade_assessment"), Mapping)
        else {}
    )
    profile_payload = {
        "profile_version": "windows-system-source-citation-profile-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 18,
        "gap_id": "#18",
        "artifact_family": artifact_family,
        "artifact_type": str(details.get("artifact_type") or ""),
        "source": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "source_format": str(details.get("source_format") or ""),
            "source_size": int(details.get("source_size") or 0),
        },
        "source_viewer_locator": {
            "viewer": system_source_viewer(artifact_family, details),
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "line_mode": artifact_family in {"task-scheduler", "defender", "firewall", "wer"},
            "binary_offset_mode": artifact_family == "wmi",
            "bounded_scan_bytes": WMI_SCAN_LIMIT if artifact_family == "wmi" else int(details.get("source_size") or 0),
        },
        "field_citations": field_citations,
        "line_references": line_references,
        "binary_offset_references": binary_refs,
        "semantic_identity_hash": stable_windows_system_json_sha256(semantics),
        "correlation_targets": system_correlation_targets(artifact_family),
        "reportability_decision": system_reportability_decision(artifact_family, report_grade, details),
        "validation_summary": {
            "validation_required": True,
            "commercial_grade_ready": False,
            "commercial_blockers": list(report_grade.get("blockers") or SYSTEM_REPORT_GRADE_BLOCKERS),
        },
    }
    hash_payload = dict(profile_payload)
    hash_payload["source"] = {**profile_payload["source"], "source_path": ""}
    hash_payload["source_viewer_locator"] = {
        **profile_payload["source_viewer_locator"],
        "source_path": "",
    }
    profile_payload["profile_sha256"] = stable_windows_system_json_sha256(hash_payload)
    return profile_payload


def system_source_viewer(artifact_family: str, details: Mapping[str, object]) -> str:
    source_format = str(details.get("source_format") or "")
    if artifact_family == "task-scheduler":
        return "task-scheduler-xml"
    if artifact_family == "firewall":
        return "firewall-w3c-log"
    if artifact_family == "wer":
        return "wer-key-value-report"
    if artifact_family == "wmi":
        return "wmi-repository-string-offset-view"
    if artifact_family == "defender" and source_format == "defender-policy-export":
        return "defender-policy-export"
    if artifact_family == "defender":
        return "defender-support-log"
    return f"windows-system-{artifact_family}"


def system_field_citations(
    artifact_family: str,
    semantics: Mapping[str, object],
    details: Mapping[str, object],
) -> list[dict[str, object]]:
    citations: list[dict[str, object]] = []
    for field, value in semantics.items():
        if value in ("", None, [], {}):
            continue
        if isinstance(value, list):
            for index, item in enumerate(value[:10]):
                citation_value = system_citation_value(item)
                if citation_value:
                    citations.append(
                        {
                            "field": field,
                            "value": citation_value,
                            "value_index": index,
                            "structure": system_field_structure(artifact_family, field),
                            "reportability": "source-context-candidate",
                        }
                    )
            continue
        citations.append(
            {
                "field": field,
                "value": system_citation_value(value),
                "structure": system_field_structure(artifact_family, field),
                "reportability": "source-context-candidate",
            }
        )
    if artifact_family == "wmi":
        for field in ("interesting_strings", "path_candidates", "url_candidates"):
            for index, value in enumerate(list(details.get(field) or [])[:12]):
                citations.append(
                    {
                        "field": field,
                        "value": system_citation_value(value),
                        "value_index": index,
                        "structure": "bounded repository string pivot",
                        "reportability": "review-only-string-offset-candidate",
                    }
                )
    return [item for item in citations if item.get("value") not in ("", None)]


def system_citation_value(value: object) -> str:
    if isinstance(value, Mapping):
        for key in (
            "command",
            "command_line",
            "message",
            "entry",
            "action",
            "src-ip",
            "dst-ip",
            "app_name",
            "value",
            "name",
        ):
            candidate = value.get(key)
            if candidate not in (None, ""):
                return str(candidate)
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:300]
    return str(value)


def system_field_structure(artifact_family: str, field: str) -> str:
    if artifact_family == "task-scheduler":
        mapping = {
            "task_uri": "RegistrationInfo/URI",
            "command_line": "Actions/Exec",
            "executable_name": "Actions/Exec/Command",
            "action_count": "Actions",
            "trigger_count": "Triggers",
            "principal_count": "Principals",
            "hidden": "Settings/Hidden",
        }
        return mapping.get(field, "Task XML")
    if artifact_family == "firewall":
        return "W3C firewall log row"
    if artifact_family == "wer":
        return "Report.wer key/value field"
    if artifact_family == "wmi":
        return "bounded repository string pivot"
    if artifact_family == "defender":
        return "Defender support/policy text line"
    return "Windows system artifact source"


def source_line_references(
    source: bytes,
    field_citations: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    lines = bounded_text(source, limit=512 * 1024).splitlines()
    refs: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    for citation in field_citations:
        value = str(citation.get("value") or "").strip()
        if len(value) < 4:
            continue
        line_number, line_text = first_line_containing(lines, value)
        if not line_number:
            continue
        key = (str(citation.get("field") or ""), line_number)
        if key in seen:
            continue
        seen.add(key)
        refs.append(
            {
                "field": str(citation.get("field") or ""),
                "line_number": line_number,
                "line_preview": line_text[:240],
                "value_sha256": stable_windows_system_json_sha256(value),
            }
        )
        if len(refs) >= 25:
            break
    return refs


def first_line_containing(lines: Sequence[str], value: str) -> tuple[int, str]:
    needle = value.strip().lower()
    if not needle:
        return 0, ""
    for index, line in enumerate(lines, start=1):
        if needle in line.lower():
            return index, line.strip()
    for index, line in enumerate(lines, start=1):
        tokens = [token for token in re.split(r"[\s=,;|]+", needle) if len(token) >= 4]
        if tokens and all(token in line.lower() for token in tokens[:4]):
            return index, line.strip()
    return 0, ""


def source_binary_offset_references(
    source: bytes,
    field_citations: Sequence[Mapping[str, object]],
    artifact_family: str,
) -> list[dict[str, object]]:
    if artifact_family != "wmi":
        return []
    blob = source[:WMI_SCAN_LIMIT]
    refs: list[dict[str, object]] = []
    seen: set[tuple[str, int, str]] = set()
    for citation in field_citations:
        value = str(citation.get("value") or "")
        if len(value) < 4:
            continue
        for encoding in ("utf-8", "utf-16le"):
            needle = value.encode(encoding, errors="ignore")
            if not needle:
                continue
            offset = blob.lower().find(needle.lower())
            if offset < 0:
                continue
            key = (str(citation.get("field") or ""), offset, encoding)
            if key in seen:
                continue
            seen.add(key)
            refs.append(
                {
                    "field": str(citation.get("field") or ""),
                    "offset": offset,
                    "encoding": encoding,
                    "length": len(needle),
                    "value_sha256": stable_windows_system_json_sha256(value),
                }
            )
            break
        if len(refs) >= 25:
            break
    return refs


def system_correlation_targets(artifact_family: str) -> list[str]:
    targets = {
        "task-scheduler": ["TaskCache Registry", "TaskScheduler EVTX", "Security EVTX", "Prefetch", "Amcache", "MFT/USN"],
        "defender": ["Defender EVTX", "MpCmdRun logs", "Quarantine metadata", "Defender policy store", "MFT/USN"],
        "firewall": ["Firewall rule store", "Firewall/Security EVTX", "SRUM", "Process execution", "Browser/network artifacts"],
        "wer": ["WER dump/CAB", "ReportQueue/ReportArchive state", "Application EVTX", "Prefetch", "Amcache", "MFT/USN"],
        "wmi": ["Native WMI repository parser", "Autoruns", "WMI/PowerShell EVTX", "Registry", "MFT/USN"],
    }
    return targets.get(artifact_family, ["EVTX", "Registry", "MFT/USN"])


def system_forensic_review(
    artifact_family: str,
    primary_evidence: list[str],
    validation_checks: dict[str, object],
) -> dict[str, object]:
    return build_forensic_review(
        gap_id="#18",
        artifact_goal=f"Windows {artifact_family} artifact semantics, risk rules, and correlation evidence",
        primary_evidence=primary_evidence,
        validation_required=True,
        report_grade_assessment=system_report_grade_assessment(artifact_family, validation_checks),
        blockers=SYSTEM_REPORT_GRADE_BLOCKERS,
        caveats=[
            "This row is triage-grade until correlated with EVTX, registry, filesystem timeline, and known-answer fixtures.",
            "Report conclusions should cite the source hash and unresolved critical validation checks.",
        ],
    )


def build_system_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_system_diff_payload(
        index_system_rows(rapid_rows),
        index_system_rows(trusted_rows),
        trusted_tool=trusted_tool,
    )


def index_system_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        payload = system_diff_row_payload(row)
        family = system_diff_family(payload)
        key = system_diff_key(payload, family)
        if not key:
            continue
        row_payload: dict[str, str] = {
            "family": family,
            "timestamp": normalized_diff_value(first_alias(payload, "timestamp", "event_time", "created_at", "start_boundary")),
            "source_path": normalized_diff_value(first_alias(payload, "source_path", "source", "file_path")),
            "risk": normalized_diff_list(first_alias(payload, "risk_flag", "risk_flags", "severity")),
        }
        row_payload.update(system_family_diff_fields(payload, family))
        indexed[key] = row_payload
    return indexed


def system_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def system_diff_family(row: Mapping[str, object]) -> str:
    explicit = normalized_diff_value(first_alias(row, "artifact_family", "family", "type"))
    artifact_type = normalized_diff_value(first_alias(row, "artifact_type", "artifacttype"))
    if explicit:
        explicit = explicit.replace(" ", "-")
    if explicit in {"task", "taskscheduler", "task-scheduler-task"}:
        return "task-scheduler"
    if explicit in {"windows-defender", "defender-support-log"}:
        return "defender"
    if explicit in {"windows-firewall", "firewall-log-row"}:
        return "firewall"
    if explicit in {"windows-error-reporting", "wer-report"}:
        return "wer"
    if explicit in {"wmi-repository", "wmi-repository-inventory"}:
        return "wmi"
    if explicit:
        return explicit
    if "task-scheduler" in artifact_type or artifact_type.startswith("task-"):
        return "task-scheduler"
    if "defender" in artifact_type:
        return "defender"
    if "firewall" in artifact_type:
        return "firewall"
    if "wer" in artifact_type or "error-report" in artifact_type:
        return "wer"
    if "wmi" in artifact_type:
        return "wmi"
    if "zone-identifier" in artifact_type:
        return "zone-identifier"
    return artifact_type


def system_diff_key(row: Mapping[str, object], family: str) -> str:
    if family == "task-scheduler":
        identity = first_present(
            first_alias(row, "task_uri", "taskuri", "uri", "task_name", "name"),
            first_alias(row, "command_line", "command", "executable_name"),
        )
    elif family == "defender":
        identity = first_present(
            first_alias(row, "threat_name", "threat", "source_path", "log_path", "name"),
            first_list_value(first_alias(row, "interesting_entries", "interesting_entry", "entries")),
        )
    elif family == "firewall":
        identity = "|".join(
            item
            for item in (
                normalized_diff_value(first_alias(row, "timestamp", "date_time", "date", "time")),
                normalized_diff_value(first_alias(row, "src_ip", "source_ip", "source", "src")),
                normalized_diff_value(first_alias(row, "dst_ip", "destination_ip", "destination", "dst")),
                normalized_int_text(first_alias(row, "dst_port", "destination_port", "dpt")),
                normalized_diff_value(first_alias(row, "action")),
            )
            if item
        )
    elif family == "wer":
        identity = "|".join(
            item
            for item in (
                normalized_diff_value(first_alias(row, "application_name", "application", "app_name", "app")),
                normalized_diff_value(first_alias(row, "event_name", "eventname", "problem_event_name")),
                normalized_diff_value(first_alias(row, "event_time", "timestamp", "created_at")),
                normalized_diff_value(first_alias(row, "bucket_id", "report_id", "cab_id", "bucket")),
            )
            if item
        )
    elif family == "wmi":
        identity = first_present(
            first_alias(row, "source_path", "repository_file", "path"),
            normalized_diff_list(first_alias(row, "wmi_persistence_terms", "persistence_terms", "consumer", "filter")),
        )
    else:
        identity = first_present(
            first_alias(row, "name", "path", "source_path", "target_path"),
            first_alias(row, "command", "command_line"),
        )
    normalized_identity = normalized_diff_value(identity)
    return "|".join(item for item in (family, normalized_identity) if item)


def system_family_diff_fields(row: Mapping[str, object], family: str) -> dict[str, str]:
    if family == "task-scheduler":
        return {
            "task_uri": normalized_diff_value(first_alias(row, "task_uri", "taskuri", "uri", "task_name")),
            "command": normalized_diff_value(first_alias(row, "command_line", "command", "action_command", "executable_name")),
            "arguments": normalized_diff_value(first_alias(row, "arguments", "args", "action_arguments")),
            "working_directory": normalized_diff_value(first_alias(row, "working_directory", "working_dir")),
            "user_id": normalized_diff_value(first_alias(row, "user_id", "userid", "sid", "run_as")),
            "run_level": normalized_diff_value(first_alias(row, "run_level", "runlevel")),
            "logon_type": normalized_diff_value(first_alias(row, "logon_type", "logontype")),
            "hidden": normalized_bool_text(first_alias(row, "hidden", "is_hidden")),
            "trigger_types": normalized_diff_list(first_alias(row, "trigger_types", "triggers", "trigger")),
        }
    if family == "defender":
        return {
            "interesting_entry_count": normalized_int_text(
                first_alias(row, "interesting_entry_count", "entry_count", "detections", "count")
            ),
            "interesting_entries": normalized_diff_list(first_alias(row, "interesting_entries", "entries", "message")),
            "threat": normalized_diff_value(first_alias(row, "threat_name", "threat", "malware_name")),
            "action": normalized_diff_value(first_alias(row, "action", "remediation_action", "status")),
        }
    if family == "firewall":
        return {
            "action": normalized_diff_value(first_alias(row, "action")),
            "protocol": normalized_diff_value(first_alias(row, "protocol", "proto")),
            "src_ip": normalized_diff_value(first_alias(row, "src_ip", "source_ip", "source", "src")),
            "dst_ip": normalized_diff_value(first_alias(row, "dst_ip", "destination_ip", "destination", "dst")),
            "src_port": normalized_int_text(first_alias(row, "src_port", "source_port", "sport")),
            "dst_port": normalized_int_text(first_alias(row, "dst_port", "destination_port", "dport")),
            "direction": normalized_diff_value(first_alias(row, "direction", "dir")),
            "application": normalized_diff_value(first_alias(row, "application", "app", "path")),
        }
    if family == "wer":
        return {
            "application_name": normalized_diff_value(first_alias(row, "application_name", "application", "app_name", "app")),
            "event_name": normalized_diff_value(first_alias(row, "event_name", "eventname", "problem_event_name")),
            "exception_code": normalized_diff_value(first_alias(row, "exception_code", "exception", "fault_code")),
            "event_time": normalized_diff_value(first_alias(row, "event_time", "timestamp", "created_at")),
            "bucket_id": normalized_diff_value(first_alias(row, "bucket_id", "bucket", "report_id", "cab_id")),
            "module_path": normalized_diff_value(first_alias(row, "fault_module_path", "module_path", "application_path")),
        }
    if family == "wmi":
        return {
            "persistence_terms": normalized_diff_list(
                first_alias(row, "wmi_persistence_terms", "persistence_terms", "consumer", "filter", "binding")
            ),
            "path_pivots": normalized_diff_list(first_alias(row, "path_pivots", "paths", "command_paths", "command")),
            "url_pivots": normalized_diff_list(first_alias(row, "url_pivots", "urls", "url")),
        }
    return {
        "name": normalized_diff_value(first_alias(row, "name", "path", "source_path")),
        "command": normalized_diff_value(first_alias(row, "command_line", "command", "target_path")),
    }


def build_system_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in SYSTEM_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({"system_key": key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "windows-system-trusted-artifact-diff-v1",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-system-artifact-output-as-final",
            "blockers": [] if status == "pass" else ["windows-system-trusted-artifact-diff-required"],
        },
    }


def first_alias(row: Mapping[str, object], *aliases: str) -> object:
    normalized = {normalize_key(key): value for key, value in row.items()}
    for alias in aliases:
        value = normalized.get(normalize_key(alias))
        if value not in (None, ""):
            return value
    return ""


def normalize_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def normalized_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())


def first_present(*values: object) -> object:
    for value in values:
        if value not in (None, ""):
            return value
    return ""


def first_list_value(value: object) -> object:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[\r\n;|]", value) if part.strip()]
        return parts[0] if parts else value
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        for item in value:
            if item not in (None, ""):
                return normalize_system_list_item(item)
        return ""
    return value


def normalized_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return normalized_diff_value(text)


def normalized_bool_text(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalized_diff_value(value)
    if text in {"1", "yes", "y", "true", "enabled"}:
        return "true"
    if text in {"0", "no", "n", "false", "disabled"}:
        return "false"
    return text


def normalized_diff_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[\r\n,;|]", value) if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [normalize_system_list_item(item) for item in value]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))


def normalize_system_list_item(value: object) -> str:
    if isinstance(value, Mapping):
        return str(
            first_alias(
                value,
                "type",
                "name",
                "value",
                "path",
                "command",
                "message",
                "entry",
                "term",
                "url",
                "trigger_type",
            )
        )
    return str(value)


def windows_executable_name(command: str) -> str:
    cleaned = command.strip().strip('"').strip("'")
    if not cleaned:
        return ""
    return cleaned.replace("/", "\\").rsplit("\\", 1)[-1]


def windows_path_category(command: str, working_directory: str = "") -> str:
    haystack = " ".join((command, working_directory)).lower().replace("/", "\\")
    if any(term in haystack for term in TASK_USER_WRITABLE_PATH_TERMS):
        return "user-writable"
    if "\\windows\\system32\\" in haystack or haystack.startswith(r"c:\windows\system32\\"):
        return "windows-system32"
    if "\\" not in command and "/" not in command:
        return "path-search"
    return "other"


WER_SIGNATURE_NAMES = {
    "application_name": ("응용 프로그램 이름", "application name", "appname"),
    "application_version": ("응용 프로그램 버전", "application version", "appversion"),
    "application_timestamp": ("응용 프로그램 타임스탬프", "application timestamp", "apptimestamp"),
    "fault_module_name": ("오류 모듈 이름", "fault module name", "modname"),
    "fault_module_version": ("오류 모듈 버전", "fault module version", "modversion"),
    "fault_module_timestamp": ("오류 모듈 타임스탬프", "fault module timestamp", "modtimestamp"),
    "exception_code": ("예외 코드", "exception code"),
    "exception_offset": ("예외 오프셋", "exception offset", "offset"),
    "package_full_name": ("패키지 전체 이름", "package full name"),
}


def wer_signature_fields(fields: Mapping[str, str]) -> dict[str, str]:
    """Problem-signature values keyed by their (localized) Sig[n].Name, not by position."""
    by_name: dict[str, str] = {}
    for index in range(32):
        name = fields.get(f"Sig[{index}].Name", "").strip().lower()
        if name:
            by_name.setdefault(name, fields.get(f"Sig[{index}].Value", ""))
    result: dict[str, str] = {}
    for key, names in WER_SIGNATURE_NAMES.items():
        for name in names:
            if by_name.get(name):
                result[key] = by_name[name]
                break
    return result


def normalized_wer_report(path: Path, fields: dict[str, str], source_hashes: Mapping[str, str]) -> dict[str, object]:
    signature = wer_signature_fields(fields)
    app_name = first_field(fields, "AppName", "ApplicationName") or signature.get("application_name", "") or first_field(fields, "FriendlyEventName")
    module_name = first_field(fields, "FaultModuleName", "FaultingModule") or signature.get("fault_module_name", "")
    exception_code = first_field(fields, "ExceptionCode", "Exception Code") or signature.get("exception_code", "")
    event_time_raw = first_field(fields, "EventTime", "ReportTime")
    event_time = wer_time_to_iso(event_time_raw)
    report_id = first_field(fields, "ReportIdentifier", "ReportId", "CabId") or path.parent.name
    bucket = first_field(fields, "Bucket", "Response.BucketId", "BucketId")
    validation_checks = {
        "has_event_type": bool(first_field(fields, "EventType")),
        "has_application": bool(app_name),
        "has_fault_module": bool(module_name),
        "has_exception_code": bool(exception_code),
        "has_bucket": bool(bucket),
        "has_report_identifier": bool(report_id),
        "has_event_time": bool(event_time),
        "dump_file_correlated": False,
        "cab_metadata_validated": False,
        "reportqueue_state_validated": False,
    }
    return {
        "coverage_status": "wer-key-value-normalized",
        "reportability": "triage",
        "evidence_strength": "application-fault-report",
        "parser_confidence": "high" if app_name and first_field(fields, "EventType") else "medium",
        "report_id": report_id,
        "report_store": wer_report_store(path),
        "application_name": app_name,
        "application_path": first_field(fields, "ApplicationPath", "AppPath", "TargetAppId"),
        "fault_module_name": module_name,
        "fault_module_path": first_field(fields, "FaultModulePath", "ModulePath"),
        "exception_code": exception_code,
        "event_time": event_time,
        "event_time_raw": event_time_raw,
        "event_time_encoding": "filetime-utc" if event_time_raw.strip().isdigit() and int(event_time_raw.strip()) > 10_000_000_000 else "text",
        "timestamp": event_time or "",
        "timestamp_source": "wer_event_time" if event_time else "missing_wer_event_time",
        "timestamp_kind": "event" if event_time else "",
        "upload_time": wer_time_to_iso(first_field(fields, "UploadTime")),
        "event_type_name": first_field(fields, "EventType"),
        "friendly_event_name": first_field(fields, "FriendlyEventName"),
        "signature_application_name": signature.get("application_name", ""),
        "application_version": signature.get("application_version", ""),
        "fault_module_version": signature.get("fault_module_version", ""),
        "exception_offset": signature.get("exception_offset", ""),
        "package_full_name": signature.get("package_full_name", ""),
        "loaded_module_count": sum(1 for key in fields if key.startswith("LoadedModule[")),
        "bucket_id": bucket,
        "cab_id": first_field(fields, "CabId"),
        "problem_signature": wer_problem_signature(fields),
        "validation_required": True,
        "validation_checks": validation_checks,
        "core_accuracy_gates": system_core_accuracy_gates(
            "wer",
            {
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "validation_checks": validation_checks,
                "report_id": report_id,
                "problem_signature": wer_problem_signature(fields),
            },
        ),
        "system_validation_matrix": system_validation_matrix("wer", validation_checks),
        "system_report_grade_assessment": system_report_grade_assessment("wer", validation_checks),
        "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
        "commercial_uplift_evidence": system_commercial_uplift_evidence(
            "wer",
            {
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "artifact_type": "wer-report",
                "system_validation_matrix": system_validation_matrix("wer", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("wer", validation_checks),
            },
        ),
        "forensic_review": system_forensic_review(
            "wer",
            [
                f"application={app_name}",
                f"fault_module={module_name}",
                f"exception_code={exception_code}",
                f"report_id={report_id}",
            ],
            validation_checks,
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": WER_REPORT_GRADE_BLOCKERS,
        "validation_guidance": (
            "Report.wer key/value fields are normalized for triage. Correlate dumps, ReportQueue/ReportArchive state, "
            "cab metadata, and application/event-log timelines before report-grade crash attribution."
        ),
    }


def first_field(fields: dict[str, str], *names: str) -> str:
    for name in names:
        value = fields.get(name, "")
        if value:
            return value
    return ""


def wer_problem_signature(fields: dict[str, str]) -> list[dict[str, str]]:
    signatures: list[dict[str, str]] = []
    for index in range(10):
        name = fields.get(f"Sig[{index}].Name", "")
        value = fields.get(f"Sig[{index}].Value", "")
        if name or value:
            signatures.append({"name": name, "value": value})
    return signatures


def wer_report_store(path: Path) -> str:
    lowered = [part.lower() for part in path.parts]
    for store in ("reportarchive", "reportqueue", "reporttemp"):
        if store in lowered:
            return store
    if "users" in lowered:
        return "user-wer"
    return "unknown"


def wer_time_to_iso(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    if cleaned.isdigit():
        try:
            number = int(cleaned)
        except ValueError:
            return ""
        if number > 10_000_000_000:
            try:
                base = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
                return (base + dt.timedelta(microseconds=number // 10)).isoformat()
            except (OverflowError, ValueError):
                return ""
        return isoformat_from_timestamp(number) or ""
    try:
        parsed = dt.datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        # Text times without an offset are not documented as UTC: keep them
        # naive (timezone unknown) instead of assuming UTC or the host zone.
        return parsed.isoformat()
    return parsed.astimezone(dt.timezone.utc).isoformat()


def unique_preserve_order(values: list[str]) -> list[str]:
    """순서를 지키며 중복을 지운다. 빈 값은 버린다.

    호출하는 쪽이 ``"flag" if condition else ""`` 로 목록을 만드는 자리가 있어서, 조건이
    거짓이면 빈 문자열이 그대로 위험 표시에 남았다(실제 사건 수집의 아이콘 캐시 행 2건).
    화면에는 빈 칩으로 보인다.
    """
    unique: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        unique.append(value)
    return unique


def decode_text_auto(data: bytes) -> str:
    """Decode a small text file whose encoding is unknown.

    Windows writes many triage sources (``Report.wer``, ``*.ini`` under
    ``WER``, PowerShell transcripts) as UTF-16 LE with a BOM; some tooling drops
    the BOM. A BOM wins; otherwise NUL bytes interleaved on odd (or even)
    positions mean UTF-16 LE (BE); everything else is UTF-8 with replacement.
    """
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    sample = data[:4096]
    if len(sample) >= 4 and sample.count(b"\x00") * 3 >= len(sample):
        odd_nuls = sample[1::2].count(b"\x00")
        even_nuls = sample[0::2].count(b"\x00")
        return data.decode("utf-16-le" if odd_nuls >= even_nuls else "utf-16-be", errors="replace")
    return data.decode("utf-8", errors="replace")


def decode_lines(data: bytes, *, limit: int | None) -> list[str]:
    return decode_text_auto(data).splitlines()[:limit]


def bounded_text(data: bytes, *, limit: int) -> str:
    data = data[:limit]
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    return data.decode(encoding, errors="replace")


def preview_text(data: bytes, *, limit: int = 600) -> str:
    # Decode a bounded prefix (UTF-16 needs twice the bytes per character).
    return decode_text_auto(data[: max(limit * 4, 4096)])[:limit]


def safe_child_names(path: Path, *, limit: int = 25) -> list[str]:
    try:
        return sorted(child.name for child in path.iterdir())[:limit]
    except OSError:
        return []


def parse_firewall_log(data: bytes) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    fields: list[str] = []
    for line in decode_lines(data, limit=500):
        if line.startswith("#Fields:"):
            fields = line.removeprefix("#Fields:").strip().split()
            continue
        if not line or line.startswith("#") or not fields:
            continue
        values = line.split()
        rows.append(dict(zip(fields, values)))
    return rows


def parse_key_values(data: bytes, *, limit: int | None = 300) -> dict[str, str]:
    """``key=value`` 줄을 읽는다. 널 바이트는 떼어낸다.

    ``str.strip()`` 은 공백만 떼고 ``\\x00`` 은 남긴다. Zone.Identifier 같은 ADS 는 널로
    끝나는 경우가 흔해서 실제 사건 수집의 63건이 전부 ``ZoneId`` 값이 ``"2\\x00"`` 으로
    나왔다 — 화면에도 그대로 찍히고 ``"2"`` 와 비교해도 걸리지 않는다.
    """
    fields: dict[str, str] = {}
    for line in decode_lines(data, limit=limit):
        stripped = line.strip().strip("\x00").strip()
        if not stripped or stripped.startswith("[") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        fields[key.strip().strip("\x00").strip()] = value.strip().strip("\x00").strip()
    return fields


def wmi_repository_string_occurrences(blob: bytes) -> list[dict[str, object]]:
    """``blob`` 안의 ASCII·UTF-16LE 문자열을 바이트 오프셋과 함께 돌려준다.

    UTF-16 은 짝수/홀수 정렬을 모두 훑는다(``extract_utf16_strings`` 도 같은
    두 정렬을 본다). CIM 레코드 본문이 항상 짝수 오프셋에서 시작한다는 보장이
    없기 때문이다. 목록 순서는 ASCII → UTF-16 으로, 기존 피벗이 쓰던
    ``[*extract_ascii_strings(blob), *extract_utf16_strings(blob)]`` 와 같다.
    """
    occurrences: list[dict[str, object]] = [dict(item) for item in iter_ascii_string_occurrences(blob)]
    for shift in (0, 1):
        for item in iter_utf16le_string_occurrences(blob[shift:] if shift else blob):
            occurrences.append({**item, "offset": int(item.get("offset") or 0) + shift})
    return occurrences


def wmi_persistence_candidates(occurrences: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    """``OBJECTS.DATA`` 안의 WMI 구독 영속화 클래스 표식과 그 주변 문자열.

    CIM 레코드 구조를 디코드한 것이 아니라 문자열 스캔이다. 한 행이 말하는
    것은 두 가지뿐이다: (1) 이 오프셋에 이 클래스 이름이 있다, (2) 앞뒤
    ``WMI_PERSISTENCE_WINDOW_BYTES`` 바이트 안에 이런 문자열이 같이 있다.
    필터와 소비자의 바인딩(``__FilterToConsumerBinding`` 의 Filter/Consumer
    참조)은 복원하지 않으며, 같은 창 안에 있다는 것 이상을 주장하지 않는다.

    ``source_offset`` 은 클래스 이름이 시작하는 바이트 위치다. UTF-16 문자열의
    앞뒤 공백이 추출 단계에서 잘린 경우에 한해 그만큼 어긋날 수 있으므로,
    확인은 ``string_offset`` 부터 읽는 것이 안전하다.
    """
    nearby = occurrence_window_lookup(occurrences, WMI_PERSISTENCE_WINDOW_BYTES)
    candidates: list[dict[str, object]] = []
    for occurrence in occurrences:
        text = str(occurrence.get("text") or "")
        lowered = text.lower()
        matched = [(name, kind) for name, kind in WMI_PERSISTENCE_CLASS_MARKERS if name.lower() in lowered]
        if not matched:
            continue
        string_offset = int(occurrence.get("offset") or 0)
        encoding = str(occurrence.get("encoding") or "")
        # 분석관이 헥스 뷰어에서 바로 찾아갈 지점: 포함 문자열의 시작이 아니라
        # 클래스 이름 자체의 시작 오프셋. UTF-16LE 는 문자당 2바이트다.
        char_bytes = 2 if encoding == "utf-16le" else 1
        marker_offset = string_offset + lowered.index(matched[0][0].lower()) * char_bytes
        window = unique_strings([str(item.get("text") or "") for item in nearby(string_offset)])
        marker_names = {name for name, _ in WMI_PERSISTENCE_CLASS_MARKERS}
        wql = [value for value in window if WMI_WQL_RE.search(value)][:10]
        script = []
        commands = []
        if matched[0][0] == "ActiveScriptEventConsumer":
            has_script_filename = any(value.casefold() == "scriptfilename" for value in window)
            script = [
                value for value in window
                if WMI_SCRIPT_TOKEN_RE.search(value)
                or (has_script_filename and WMI_SCRIPT_FILE_RE.fullmatch(value.strip('"')))
            ][:10]
        elif matched[0][0] == "CommandLineEventConsumer":
            commands = [value for value in window if WMI_COMMAND.match(value)][:10]
        urls = regex_candidates(window, URL_RE)[:10]
        properties = [name for name in WMI_PERSISTENCE_PROPERTY_MARKERS if any(name in value for value in window)]
        # 구조를 모르는 상태에서 "이름"으로 볼 수 있는 최대치: 창 안의 짧은
        # 식별자 문자열. 클래스/속성 이름, 경로, URL, 질의문은 뺀다.
        names = [
            value
            for value in window
            if 3 <= len(value) <= 64
            and " " not in value
            and not any(name.lower() in value.lower() for name in marker_names)
            and not any(name in value for name in WMI_PERSISTENCE_PROPERTY_MARKERS)
            and not WINDOWS_PATH_RE.search(value)
            and not URL_RE.search(value)
            and not WMI_WQL_RE.search(value)
        ][:10]
        risk_flags = [f"wmi-persistence:{kind}" for _, kind in matched]
        if wql:
            risk_flags.append("wmi-wql-filter-candidate")
        if commands:
            risk_flags.append("wmi-command-candidate")
        if script:
            risk_flags.append("wmi-script-candidate")
        if urls:
            risk_flags.append("wmi-url-candidate")
        candidates.append(
            {
                "source_offset": marker_offset,
                "string_offset": string_offset,
                "source_encoding": encoding,
                "marker_class": matched[0][0],
                "marker_kind": matched[0][1],
                "marker_classes": [name for name, _ in matched],
                "marker_text": text[:WMI_PERSISTENCE_PREVIEW_CHARS],
                "wql_candidates": wql,
                "command_candidates": commands,
                "script_candidates": script,
                "name_candidates": names,
                "url_candidates": urls,
                "property_marker_hits": properties,
                "nearby_strings": [value[:WMI_PERSISTENCE_PREVIEW_CHARS] for value in window[:WMI_PERSISTENCE_NEARBY_LIMIT]],
                "nearby_string_count": len(window),
                "risk_flags": unique_preserve_order(risk_flags),
                "parser_confidence": "high" if (wql or commands or script) else ("medium" if properties else "low"),
            }
        )
    return sorted(candidates, key=lambda row: (int(row["source_offset"]), str(row["marker_class"])))


def wmi_repository_pivots(
    path: Path,
    blob: bytes,
    occurrences: Sequence[Mapping[str, object]],
    candidates: Sequence[Mapping[str, object]] = (),
    *,
    source_hashes: Mapping[str, str],
) -> dict[str, object]:
    strings = unique_strings([str(item.get("text") or "") for item in occurrences])
    interesting = [
        value
        for value in strings
        if any(term in value.lower() for term in WMI_PERSISTENCE_TERMS)
    ][:50]
    path_candidates = regex_candidates(strings, WINDOWS_PATH_RE)[:50]
    url_candidates = regex_candidates(strings, URL_RE)[:50]
    risk_flags = [f"wmi-string:{term}" for term in WMI_PERSISTENCE_TERMS if any(term in value.lower() for value in strings)]
    marker_kinds = unique_preserve_order([str(row.get("marker_kind") or "") for row in candidates])
    risk_flags.extend(f"wmi-persistence:{kind}" for kind in marker_kinds if kind)
    validation_checks = {
        "repository_file_readable": bool(blob),
        "bounded_strings_extracted": bool(strings),
        "persistence_terms_present": bool(interesting),
        "path_or_url_pivots_present": bool(path_candidates or url_candidates),
        "persistence_class_markers_present": bool(candidates),
        "native_wmi_repository_decoded": False,
        "consumer_filter_binding_reconstructed": False,
    }
    return {
        "coverage_status": "bounded-string-pivot",
        "scan_bytes": len(blob),
        "extracted_string_count": len(strings),
        "interesting_strings": interesting,
        "path_candidates": path_candidates,
        "url_candidates": url_candidates,
        "risk_flags": risk_flags,
        "risk_score": min(100, len(risk_flags) * 15),
        "reportability": "triage",
        "parser_confidence": "medium" if (interesting or candidates) else "low",
        "validation_required": True,
        "validation_checks": validation_checks,
        "core_accuracy_gates": system_core_accuracy_gates(
            "wmi",
            {
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "validation_checks": validation_checks,
                "interesting_strings": interesting,
                "path_candidates": path_candidates,
                "url_candidates": url_candidates,
            },
        ),
        "system_validation_matrix": system_validation_matrix("wmi", validation_checks),
        "system_report_grade_assessment": system_report_grade_assessment("wmi", validation_checks),
        "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
        "commercial_uplift_evidence": system_commercial_uplift_evidence(
            "wmi",
            {
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "artifact_type": "wmi-repository-file",
                "scan_bytes": len(blob),
                "system_validation_matrix": system_validation_matrix("wmi", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("wmi", validation_checks),
            },
        ),
        "forensic_review": system_forensic_review(
            "wmi",
            [
                f"interesting_strings={len(interesting)}",
                f"path_candidates={len(path_candidates)}",
                f"url_candidates={len(url_candidates)}",
            ],
            validation_checks,
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": SYSTEM_REPORT_GRADE_BLOCKERS,
        "recommended_parsers": ["PyWMIPersistenceFinder", "python-cim", "Velociraptor WMI artifacts"],
    }


def read_hashed_prefix(path: Path, limit: int) -> Generator[ArtifactRecord, None, tuple[bytes, dict[str, str]]]:
    """The first ``limit`` bytes of one open of ``path`` and the digest of the whole file that open read.

    An input replaced during an indexed collection yields its ``collection-error`` row and returns
    ``(b"", {})``; other ``OSError`` propagate."""
    try:
        return source_prefix(path, limit)
    except ChangedDuringCollectionError:
        yield changed_source_record(WindowsSystemArtifactsProvider.name, path)
        return b"", {}


def extract_ascii_strings(blob: bytes, *, min_chars: int = 5) -> list[str]:
    """Printable ASCII runs of at least ``min_chars`` bytes.

    The Rust engine (``rapid-memscan``) runs this when it is built; the Python walk below is the
    fallback and stays the contract both must meet (``tests/test_rust_string_extraction.py``).
    """
    if min_chars < 1:
        raise ValueError("min_chars must be positive")
    native = _string_extraction_native()
    if native is not None:
        return native.extract_ascii_strings(blob, min_chars)
    return _extract_ascii_strings_python(blob, min_chars=min_chars)


def _extract_ascii_strings_python(blob: bytes, *, min_chars: int = 5) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for byte in blob:
        if 32 <= byte <= 126:
            current.append(byte)
            continue
        if len(current) >= min_chars:
            strings.append(current.decode("ascii", errors="ignore"))
        current.clear()
    if len(current) >= min_chars:
        strings.append(current.decode("ascii", errors="ignore"))
    return strings


def extract_utf16_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    """Printable UTF-16LE runs at both byte alignments.

    The interpreter version costs ~4.7 s per 4 MiB — WMI repositories (8 MiB), spooler files and
    hiberfil/pagefile residue all go through it — so the Rust engine runs it when it is built.
    """
    if min_chars < 1:
        raise ValueError("min_chars must be positive")
    native = _string_extraction_native()
    if native is not None:
        return native.extract_utf16_strings(blob, min_chars)
    return _extract_utf16_strings_python(blob, min_chars=min_chars)


def _extract_utf16_strings_python(blob: bytes, *, min_chars: int = 4) -> list[str]:
    strings: list[str] = []
    for start in (0, 1):
        current = bytearray()
        for index in range(start, len(blob) - 1, 2):
            value = int.from_bytes(blob[index : index + 2], "little", signed=False)
            if 32 <= value <= 126:
                current.extend(blob[index : index + 2])
                continue
            if len(current) >= min_chars * 2:
                strings.append(current.decode("utf-16le", errors="ignore").strip())
            current.clear()
        if len(current) >= min_chars * 2:
            strings.append(current.decode("utf-16le", errors="ignore").strip())
    return strings


def _string_extraction_native() -> object | None:
    """The Rust engine, or None when it is not built, is stale, or was turned off.

    The same ``RAPIDTRIAGE_MEMSCAN_ENGINE`` switch and staleness checks as the residue scan: a
    build of another contract never loads, and ``=python`` forces the fallback.
    """
    import os

    from ...core import memscan
    from ...core.native_engines import requested_engine

    if requested_engine(os.environ.get(memscan.MEMSCAN_ENGINE_ENV)) == "python":
        return None
    module, _problem = memscan.load_memscan_extension()
    if module is None or not hasattr(module, "extract_utf16_strings"):
        return None
    return module


def unique_strings(values: list[str]) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for value in values:
        cleaned = " ".join(value.split()).strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)
        if len(unique) >= 500:
            break
    return unique


def regex_candidates(strings: list[str], pattern: re.Pattern[str]) -> list[str]:
    candidates: list[str] = []
    for value in strings:
        for match in pattern.finditer(value):
            candidate = match.group(0).rstrip(".,);]")
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


MINIDUMP_SIGNATURE = b"MDMP"
MINIDUMP_STREAM_TYPES = {
    3: "ThreadListStream",
    4: "ModuleListStream",
    5: "MemoryListStream",
    6: "ExceptionStream",
    7: "SystemInfoStream",
    9: "Memory64ListStream",
    12: "HandleDataStream",
    14: "UnloadedModuleListStream",
    15: "MiscInfoStream",
    16: "MemoryInfoListStream",
    17: "ThreadInfoListStream",
    21: "SystemMemoryInfoStream",
    22: "ProcessVmCountersStream",
}
MINIDUMP_ARCHITECTURES = {0: "x86", 5: "arm", 6: "ia64", 9: "x64", 12: "arm64", 0xFFFF: "unknown"}
MINIDUMP_MAX_MODULES = 4096


def parse_minidump_header(data: bytes) -> dict[str, object]:
    """Decode MINIDUMP_HEADER and the core streams of a user-mode minidump.

    Shared helper (stdlib only) so every provider that emits minidump rows
    (``artifacts/memory.py``) reports the same header data. Reads only fixed
    structures; never string-scans. ``data`` may be the whole file or a
    prefix; streams outside the buffer are reported as ``out-of-buffer``.
    """
    if len(data) < 32 or data[:4] != MINIDUMP_SIGNATURE:
        return {"minidump_parse_status": "not-minidump"}
    version = read_u32_le(data, 4)
    stream_count = read_u32_le(data, 8)
    directory_rva = read_u32_le(data, 12)
    time_date_stamp = read_u32_le(data, 20)
    flags = int.from_bytes(data[24:32], "little")
    result: dict[str, object] = {
        "minidump_parse_status": "parsed",
        "minidump_version": version & 0xFFFF,
        "minidump_implementation_version": version >> 16,
        "minidump_stream_count": stream_count,
        "minidump_flags_hex": f"0x{flags:016x}",
        "minidump_time_date_stamp": time_date_stamp,
        "minidump_created_at": (UNIX_EPOCH + dt.timedelta(seconds=time_date_stamp)).isoformat() if time_date_stamp else "",
        "minidump_streams": [],
    }
    streams: list[dict[str, object]] = []
    for index in range(min(stream_count, 4096)):
        base = directory_rva + index * 12
        if base + 12 > len(data):
            result["minidump_directory_status"] = "out-of-buffer"
            break
        stream_type = read_u32_le(data, base)
        size = read_u32_le(data, base + 4)
        rva = read_u32_le(data, base + 8)
        streams.append(
            {
                "type": stream_type,
                "name": MINIDUMP_STREAM_TYPES.get(stream_type, f"stream-{stream_type}"),
                "size": size,
                "rva": rva,
                "in_buffer": rva + size <= len(data),
            }
        )
    result["minidump_streams"] = streams
    for stream in streams:
        if not stream["in_buffer"] or not stream["size"]:
            continue
        rva, size, stream_type = int(stream["rva"]), int(stream["size"]), int(stream["type"])
        if stream_type == 7 and size >= 32:
            architecture = read_u16_le(data, rva)
            major, minor, build = read_u32_le(data, rva + 8), read_u32_le(data, rva + 12), read_u32_le(data, rva + 16)
            result.update(
                {
                    "minidump_processor_architecture": MINIDUMP_ARCHITECTURES.get(architecture, f"0x{architecture:04x}"),
                    "minidump_processor_count": data[rva + 6],
                    "minidump_product_type": data[rva + 7],
                    "minidump_os_version": f"{major}.{minor}.{build}",
                    "minidump_os_platform_id": read_u32_le(data, rva + 20),
                    "minidump_csd_version": read_minidump_string(data, read_u32_le(data, rva + 24)),
                }
            )
        elif stream_type == 15 and size >= 24:
            misc_flags = read_u32_le(data, rva + 4)
            if misc_flags & 0x1:
                result["minidump_process_id"] = read_u32_le(data, rva + 8)
            if misc_flags & 0x2:
                create_time = read_u32_le(data, rva + 12)
                result["minidump_process_create_time"] = (
                    (UNIX_EPOCH + dt.timedelta(seconds=create_time)).isoformat() if create_time else ""
                )
                result["minidump_process_user_time_s"] = read_u32_le(data, rva + 16)
                result["minidump_process_kernel_time_s"] = read_u32_le(data, rva + 20)
        elif stream_type == 6 and size >= 168:
            result.update(
                {
                    "minidump_exception_thread_id": read_u32_le(data, rva),
                    "minidump_exception_code": f"0x{read_u32_le(data, rva + 8):08X}",
                    "minidump_exception_flags": read_u32_le(data, rva + 12),
                    "minidump_exception_address": f"0x{int.from_bytes(data[rva + 24 : rva + 32], 'little'):016X}",
                }
            )
        elif stream_type == 3 and size >= 4:
            result["minidump_thread_count"] = read_u32_le(data, rva)
        elif stream_type == 4 and size >= 4:
            count = read_u32_le(data, rva)
            modules: list[dict[str, object]] = []
            for module_index in range(min(count, MINIDUMP_MAX_MODULES)):
                base = rva + 4 + module_index * 108
                if base + 108 > len(data):
                    break
                version_ms = read_u32_le(data, base + 24 + 8)
                version_ls = read_u32_le(data, base + 24 + 12)
                stamp = read_u32_le(data, base + 16)
                modules.append(
                    {
                        "name": read_minidump_string(data, read_u32_le(data, base + 20)),
                        "base_of_image": f"0x{int.from_bytes(data[base : base + 8], 'little'):016X}",
                        "size_of_image": read_u32_le(data, base + 8),
                        "checksum": read_u32_le(data, base + 12),
                        # PE TimeDateStamp; reproducible Windows builds store a hash here, not a time.
                        "time_date_stamp": stamp,
                        "file_version": (
                            f"{version_ms >> 16}.{version_ms & 0xFFFF}.{version_ls >> 16}.{version_ls & 0xFFFF}"
                            if read_u32_le(data, base + 24) == 0xFEEF04BD
                            else ""
                        ),
                    }
                )
            result["minidump_module_count"] = count
            result["minidump_modules"] = modules
            result["minidump_modules_truncated"] = count > len(modules)
    return result


def read_minidump_string(data: bytes, rva: int) -> str:
    """MINIDUMP_STRING: u32 byte length + UTF-16LE buffer."""
    if not rva or rva + 4 > len(data):
        return ""
    length = read_u32_le(data, rva)
    if length > 0x10000 or rva + 4 + length > len(data):
        return ""
    return data[rva + 4 : rva + 4 + length].decode("utf-16le", errors="replace")


def read_u32_le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little") if 0 <= offset and offset + 4 <= len(data) else 0


def read_u16_le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little") if 0 <= offset and offset + 2 <= len(data) else 0


UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
