from __future__ import annotations

import csv
import dataclasses
import datetime as dt
import errno
import functools
import hashlib
import html
import io
import itertools
import json
import mmap
import os
import re
import struct
import tempfile
import xml.etree.ElementTree as ET
import zlib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import NamedTuple, TextIO

from ...core import collection_index
from ...core.artifact_profiles import cap_list_field
from ...core.eventlog_channels import SCM_PROVIDERS
from ...core.filetime import event_timestamp_utc_ticks, unix_to_iso
from ...core.forensic_accuracy import build_accuracy_gate
from ...core.json_safe import escape_lone_surrogates, json_default
from ...core.models import ArtifactRecord
from ...core.native_engines import warn_fallback_notice
from ...core.safe_xml import (
    XML_FILE_MAX_BYTES,
    UnsafeXmlError,
    reject_unsafe_xml_constructs,
    safe_xml_fromstring,
)
from .._shared import (
    SNAPSHOT_MEMORY_LIMIT,
    HashedSnapshot,
    SnapshotScratchError,
    counter_items,
    decode_utf16le_string,
    file_hashes,
    hashed_snapshot,
    hashed_source_or_refusal,
    read_prefix,
    read_u16,
    read_u32,
    read_u64,
    sha256_text,
)
from .._walk import iter_evidence_paths, sorted_evidence_files
from .antiforensics import redact_recovery_passwords, redact_recovery_passwords_in
from .evtx_engine import (
    EVTX_ENGINE_AUTO,
    NativeEvtxChunkDecoder,
    count_python_fallback,
    requested_evtx_engine,
    resolve_evtx_engine,
    validate_evtx_engine,
)
from .legacy_evt import EvtFormatError, iter_evt_records

EVENT_LOG_ROOT = ("Windows", "System32", "winevt", "Logs")
PARSER_VERSION = "eventlog-normalized-v22"
BUILTIN_RULEPACK_VERSION = "eventlog-builtin-rules-v2"
EVENT_EXPORT_SUFFIXES = {".xml", ".json", ".jsonl", ".ndjson", ".csv"}
ETL_SUFFIXES = {".etl"}
EVENTLOG_SUFFIXES = EVENT_EXPORT_SUFFIXES | ETL_SUFFIXES | {".evtx", ".evt"}
# WHY: MPLog-*.log is evidence of Defender scan/detection/exclusion activity, UTF-16LE on a real host.
MPLOG_FILENAME_RE = re.compile(r"^mplog-.*\.log$", re.IGNORECASE)
MPLOG_LINE_RE = re.compile(r"^(?P<time>\d{4}-\d{2}-\d{2}T[0-9:.]+Z?)\s+(?P<body>.+)$")
# WHY: an MPLog path is unquoted text that may hold spaces; it runs to the last file extension before a
# delimiter, else to the first space, so the evidence path is not cut at "C:\Program".
MPLOG_PATH_RE = re.compile(
    r"[A-Za-z]:\\(?:[^\t\r\n\"<>|*?,;:]{0,512}?\.[A-Za-z0-9]{1,8}(?=[\s,;:()\[\]\"'<>|]|$)(?![^,;\"<>|:]{0,512}\\)|[^\s,;\"<>|]+)"
)
MPLOG_PARSER_VERSION = "defender-mplog-v1"
MESSAGE_CATALOG_AUTO_SUFFIXES = {".man"}
MESSAGE_CATALOG_AUTO_NAME_HINTS = (
    "message-catalog",
    "message_catalog",
    "provider-manifest",
    "provider_manifest",
    "event-manifest",
    "event_manifest",
    "eventmessage",
)
MAX_AUTO_MESSAGE_CATALOGS = 20
MAX_AUTO_MESSAGE_CATALOG_BYTES = 5 * 1024 * 1024
MAX_EVENT_MANIFEST_MAP_ENTRIES = 512
ETL_SCAN_LIMIT = 4 * 1024 * 1024
ETL_PROVIDER_HINTS = (
    "Microsoft-Windows-Kernel-PnP",
    "Microsoft-Windows-WMI-Activity",
    "Microsoft-Windows-WLAN-AutoConfig",
    "Microsoft-Windows-TCPIP",
    "Microsoft-Windows-DNS-Client",
    "Microsoft-Windows-PowerShell",
    "Microsoft-Windows-TaskScheduler",
    "USBSTOR",
    "WMI",
    "WLAN",
    "TCPIP",
    "DNS",
)
ETL_URL_RE = re.compile(r"(?i)https?://[^\s\x00\"'<>]{4,300}")
ETL_WINDOWS_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\\\\|\\device\\)[^\x00\r\n\t\"'<>|]{4,260}")
ETL_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Name/path hints that mark a file as an exported event log outside
# ``winevt``. The "strong" ones only occur on event log material; the bare
# word "event" also occurs in unrelated application resources (a live C:
# walk hit ``CalendarEventColorPickerDropdownView.xml`` and friends), so an
# ``.xml`` match on it alone is not enough to read the file as a log.
EVENT_EXPORT_STRONG_HINTS = ("evtx", "hayabusa", "chainsaw", "winevt", "winlog")
EVENT_EXPORT_HINTS = ("event", *EVENT_EXPORT_STRONG_HINTS)
#: 이벤트 내보내기인지 확인하려고 앞에서 읽어 보는 줄 수. 신원이 하나도 없으면 파일을 버린다.
EVENT_EXPORT_IDENTITY_PROBE_ROWS = 20
#: 이벤트 한 건이라면 적어도 하나는 있어야 하는 키(소문자·구분자 제거 기준).
EVENT_IDENTITY_KEYS = frozenset(
    {
        "eventid",
        "eid",
        "recordid",
        "eventrecordid",
        "channel",
        "logname",
        "evtxchannel",
        "providername",
        "provider_guid",
        "providerguid",
        "timecreated",
        "systemtime",
        "eventdata",
        "userdata",
    }
)


def mapping_has_event_identity(row: object) -> bool:
    """이 줄이 이벤트 한 건처럼 보이는가.

    ``package.json`` 의 ``name``/``version``/``license`` 같은 키만 있는 줄은 이벤트가
    아니다. ``id`` 와 ``source`` 는 너무 흔해서(npm 패키지에도 있다) 신원으로 치지 않는다 —
    ``details_from_mapping`` 이 값을 읽을 때는 쓰지만, 파일을 이벤트 로그로 인정할 근거로는
    쓰지 않는다.
    """
    if not isinstance(row, Mapping):
        return False
    if nested_event_export(row) is not None:
        return True
    return any(normalize_key(str(key)) in EVENT_IDENTITY_KEYS for key in row)


# Root elements of an exported Windows event log: ``Events`` (wevtutil
# ``/f:xml`` and Event Viewer "Save As XML") or a single ``Event``.
EVENT_EXPORT_XML_ROOT_TAGS = {"Events", "Event"}
EVENT_EXPORT_XML_SNIFF_BYTES = 64 * 1024
LOGON_SESSION_EVENT_IDS = {"4624", "4634", "4647", "4672", "4778", "4779"}
# Per-event output shape. ``full`` keeps every per-event validation/report
# block (provider default, used by direct callers and fixtures); ``triage``
# is the compact projection the artifacts pipeline uses by default
# (run-pipeline-mitigations I11/I12): identity, pivots, bounded message and
# EventData values, record locator, and short validation status codes.
EVENTLOG_RECORD_DETAIL_FULL = "full"
EVENTLOG_RECORD_DETAIL_TRIAGE = "triage"
EVENTLOG_RECORD_DETAILS = (EVENTLOG_RECORD_DETAIL_FULL, EVENTLOG_RECORD_DETAIL_TRIAGE)
EVENTLOG_TRIAGE_PROJECTION_VERSION = "eventlog-triage-projection-v1"
# Triage caps: rendered message / EventData value text is cut to this many
# characters; EventData keeps at most this many fields/values; native rows
# with no decoded EventData keep this many recovered strings instead.
EVENTLOG_TRIAGE_TEXT_MAX_CHARS = 512
# Forensic payload fields (PowerShell 4104 ScriptBlockText / 4103 Payload, 4688 / Sysmon
# CommandLine, 7045 ImagePath) keep their full text in triage up to this hard safety cap;
# a cut is always disclosed with ``<field>_truncated`` / ``event_data_truncated_fields``.
EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS = 64 * 1024
EVENTLOG_PAYLOAD_EVENT_DATA_KEYS = frozenset(
    {
        "scriptblocktext",
        "payload",
        "contextinfo",
        "commandline",
        "processcommandline",
        "parentcommandline",
        "imagepath",
        "servicefilename",
    }
)
EVENTLOG_PAYLOAD_PIVOT_KEYS = frozenset({"command_line", "parent_command_line", "script_block_text", "service_file_name"})
EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS = 64
EVENTLOG_TRIAGE_STRING_MAX_ITEMS = 16
EVENTLOG_TRIAGE_STRING_MAX_CHARS = 128
EVENTLOG_TRIAGE_IDENTITY_KEYS = (
    "parser",
    "parser_version",
    "coverage_status",
    "reportability",
    "evidence_strength",
    "parser_confidence",
    "source_path",
    "source_format",
    "source_index",
    "source_line_number",
    "timestamp",
    "event_id",
    "record_id",
    "provider_name",
    "channel",
    "channel_family",
    "level",
    "computer",
    "user_sid",
    "event_category",
    "event_family",
    "event_description",
    "event_tags",
    "risk_score",
    "validation_required",
    "commercial_grade_ready",
    "evt_record_offset",
    "evt_record_size",
    "evt_channel_source",
    "evt_event_type",
    "evt_event_category",
    "evt_time_written",
    "evtx_record_offset",
    "evtx_record_size",
    "evtx_record_sha256",
    "evtx_binxml_status",
    "evtx_field_fidelity",
    "evtx_recovery_status",
    "evtx_allocation_status",
    "evtx_record_state",
    "evtx_record_id_position",
    "evtx_decoder_version",
    "event_label_ko",
    "event_id_qualifiers",
    "provider_guid",
    "timestamp_status",
    # WHY: The displayed timestamp can come from EVTX System/TimeCreated or the record header.
    "timestamp_source",
    "record_header_filetime",
    "evtx_legacy_display_timestamp",
    "timestamp_filetime",
    "timestamp_100ns",
    "timestamp_utc_ticks",
    "timestamp_utc_basis",
    "event_data_source",
    "event_data_duplicate_names",
    "evtx_lone_surrogate_references",
    "export_lone_surrogate_escapes",
)
# Pivot fields kept only when non-empty (consumers read them with .get()).
EVENTLOG_TRIAGE_PIVOT_KEYS = (
    "user_name",
    "user_name_source",
    "subject_user_name",
    "target_user_name",
    "target_domain_name",
    "logon_type",
    "logon_id",
    "service_account_name",
    "timestamp_raw_iso",
    "timestamp_original",
    "evtx_decode_error",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_hostname",
    "destination_port",
    "service_name",
    "service_file_name",
    "process_id",
    "thread_id",
    "process_name",
    "new_process_name",
    "parent_process_name",
    "parent_command_line",
    "script_block_text",
    "query_name",
    "target_object",
    "image_loaded",
    "task_name",
    "workstation_name",
    "logon_process_name",
    "authentication_package_name",
    "status_code",
    "failure_reason",
    "share_name",
    "relative_target_name",
    "device_instance_id",
    "device_id",
    "ssid",
    "interface_guid",
    "document_name",
    "printer_name",
    "job_id",
    "url",
    "remote_name",
    "local_file",
    "task",
    "opcode",
    "keywords",
    "risk_flags",
    "caution_labels",
    "matched_rules",
    "ioc_hits",
    "event_data_invalid_keys",
    "event_data_key_status",
)
EVENTLOG_TRIAGE_OMITTED_BLOCKS = (
    "data (native EVTX: duplicate of top-level fields)",
    "evtx_binxml / binxml_* token and value-field dumps",
    "evtx_* validation matrix/checks, recovery, provenance, citation, readiness and parse profiles",
    "core_accuracy_gates / commercial_uplift_evidence",
    "message_rendering / event_semantics_profile / source_viewer_locator",
    "extracted_strings / parameter_candidates / native_indicators (bounded strings kept when no EventData decoded)",
    "evtx_file_header / evtx_chunk_context (per-file and per-chunk context; see eventlog-file row)",
    "source_hashes (per-file; see eventlog-file row)",
)
# ``parser`` of rows decoded from EVTX BinXML by ``collect_native_evtx_events``.
EVTX_NATIVE_PARSER = "windows-eventlog-evtx-native"
EVTX_FILE_SIGNATURE = b"ElfFile\x00"
EVTX_CHUNK_SIGNATURE = b"ElfChnk\x00"
EVTX_FILE_HEADER_SIZE = 4096
EVTX_FILE_FLAG_DIRTY = 0x1
EVTX_CHUNK_SIZE = 65536
EVTX_CHUNK_HEADER_SIZE = 512
EVTX_RECORD_MAGIC = b"**\x00\x00"
EVTX_RECORD_HEADER_SIZE = 24
# No record/chunk count caps: every chunk and record is walked (parser-quality r1 C1).
MAX_NATIVE_EVTX_RECORD_SIZE = 16 * 1024 * 1024
MAX_NATIVE_EVTX_STRINGS = 200
MAX_NATIVE_EVTX_BINXML_TOKENS = 500
MAX_NATIVE_EVTX_NESTED_BINXML_BYTES = 1024 * 1024
# BinXML character references to a lone UTF-16 surrogate (U+D800..U+DFFF) are not
# characters, and UTF-8 output cannot hold them. They are kept as their reference
# text (``&#xd800;``, the form invalid character references already take) and the
# row discloses them (``evtx_lone_surrogate_references`` and this caution label).
LONE_SURROGATE_CAUTION_LABEL = "lone-surrogate-character-reference"
# JSON exports: a ``"\ud800"`` escape is kept as its escape text (``\ud800``), the row
# carries ``export_lone_surrogate_escapes`` and this caution label.
LONE_SURROGATE_ESCAPE_CAUTION_LABEL = "lone-surrogate-json-escape"


def is_lone_surrogate(code_point: int) -> bool:
    return 0xD800 <= code_point <= 0xDFFF


def lone_surrogate_reference_text(code_point: int) -> str:
    return f"&#x{code_point:x};"


NATIVE_EVTX_READER_STRATEGY = "mmap-bounded-record-scan"
NATIVE_EVTX_PARSE_SCOPE = "record-header-binxml-template-scalar-recovery-triage"
NATIVE_EVTX_BINXML_STATUS = "not-decoded"
NATIVE_EVTX_REPORT_GRADE_BLOCKERS = [
    "trusted-tool-record-diff-required",
    "trusted-rendered-message-diff-required",
    "deleted-corrupt-recovery-corpus-diff-required",
    "provider-message-resource-rendering-not-implemented",
    "full-binxml-object-model-not-implemented",
    "broad-deleted-corrupt-record-corpus-validation-required",
    "chunk-crc-algorithm-variant-validation-required",
]
TRUSTED_EVTX_TOOL_HINTS = ("evtxecmd", "hayabusa", "windowseventviewer", "chainsaw", "velociraptor")
EVTX_TRUSTED_DIFF_COMPARE_FIELDS = (
    "event_id",
    "provider_name",
    "channel",
    "computer",
    "timestamp",
    "message_sha256",
    "template_sha256",
)
# Record identity beyond EventRecordID (ids restart per log/channel and per host).
EVTX_TRUSTED_DIFF_IDENTITY_FIELDS = ("source_file", "channel", "computer")
NATIVE_EVTX_CAPABILITIES = {
    "record_header": True,
    "file_header": True,
    "chunk_header": True,
    "chunk_boundary_context": True,
    "record_size_trailer_validation": True,
    "deleted_slack_candidate_labeling": True,
    "binxml_fragment_token_scan": True,
    "template_instance_header": True,
    "template_substitution_values": True,
    "curated_provider_message_catalog": True,
    "case_local_message_catalog_auto_discovery": True,
    "provider_resource_message_rendering": False,
    "full_binxml_dom": False,
    "report_grade_deleted_record_validation": False,
    "validated_value_types": [
        "StringType",
        "AnsiStringType",
        "Int8Type",
        "UInt8Type",
        "Int16Type",
        "UInt16Type",
        "Int32Type",
        "UInt32Type",
        "Int64Type",
        "UInt64Type",
        "Real32Type",
        "Real64Type",
        "BoolType",
        "BinaryType",
        "GuidType",
        "FileTimeType",
        "SysTimeType",
        "SidType",
        "HexInt32Type",
        "HexInt64Type",
    ],
}
NATIVE_EVTX_GRAMMAR_PROFILE_VERSION = "evtx-binxml-grammar-coverage-v1"
EVTX_FIELD_DECODED_STATUSES = frozenset({"basic-rendered", "template-substituted-partial", "decoded"})
NATIVE_EVTX_VALIDATED_VALUE_TYPES = set(NATIVE_EVTX_CAPABILITIES["validated_value_types"])
NATIVE_EVTX_TRIAGE_VALUE_TYPES = {
    "NullType",
    "BinXmlType",
    "TemplateInstance",
    "CDataSection",
    "CharacterReference",
    "EntityReference",
    "ProcessingInstructionTarget",
    "ProcessingInstructionData",
}

# Event categories are keyed by (provider, EventID); exports without a
# provider fall back to (channel, EventID). An EventID alone never selects a
# category: 104 from Kernel-Cache, 1/3/22 from non-Sysmon providers, or 21/24
# from non-TerminalServices providers stay generic "event" (parser-quality r1 C3).
PROVIDER_SECURITY_AUDITING = "Microsoft-Windows-Security-Auditing"
PROVIDER_EVENTLOG = "Microsoft-Windows-Eventlog"
PROVIDER_SERVICE_CONTROL_MANAGER = "Service Control Manager"
PROVIDER_TERMINAL_LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager"
PROVIDER_TERMINAL_RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager"
PROVIDER_SYSMON = "Microsoft-Windows-Sysmon"
PROVIDER_FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security"
PROVIDER_DEFENDER = "Microsoft-Windows-Windows Defender"
PROVIDER_WMI_ACTIVITY = "Microsoft-Windows-WMI-Activity"
PROVIDER_POWERSHELL = "Microsoft-Windows-PowerShell"
PROVIDER_TASK_SCHEDULER = "Microsoft-Windows-TaskScheduler"

# WHY: published manifest GUIDs identify the provider of an EVTX record that has no Name.
EVENT_PROVIDER_BY_GUID = {
    "54849625-5478-4994-a5ba-3e3b0328c30d": PROVIDER_SECURITY_AUDITING,
    "fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148": PROVIDER_EVENTLOG,
    "555908d1-a6d7-4695-8e1e-26931d2012f4": PROVIDER_SERVICE_CONTROL_MANAGER,
    "de7b24ea-73c8-4a09-985d-5bdadcfa9017": PROVIDER_TASK_SCHEDULER,
    "5d896912-022d-40aa-a3a8-4fa5515c76d7": PROVIDER_TERMINAL_LSM,
    "c76baa63-ae81-421c-b425-340b4b24157f": PROVIDER_TERMINAL_RCM,
    "11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78": PROVIDER_DEFENDER,
    "d1bc9aff-2abf-4d71-9146-ecb2a986eb85": PROVIDER_FIREWALL,
    "1418ef04-b0b4-4623-bf7e-d74ab47bbdaa": PROVIDER_WMI_ACTIVITY,
    "a0c1853b-5c40-4b15-8766-3cf1c58f985a": PROVIDER_POWERSHELL,
    "5770385f-c22a-43e0-bf4c-06f5698ffbd9": PROVIDER_SYSMON,
    "9c205a39-1250-487d-abd7-e831c6290539": "Microsoft-Windows-Kernel-PnP",
    "2e35aaeb-857f-4beb-a418-2e6c0e54d988": "Microsoft-Windows-DriverFrameworks-UserMode",
    "412bdff2-a8c4-470d-8f33-63fe0d8c20e2": "Microsoft-Windows-Partition",
    "9580d7dd-0379-4658-9870-d5be7d52d6de": "Microsoft-Windows-WLAN-AutoConfig",
    "747ef6fd-e535-4d16-b510-42c90f6873a1": "Microsoft-Windows-PrintService",
    "ef1cc15b-46c1-414e-bb95-e76b077bd51e": "Microsoft-Windows-Bits-Client",
}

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
        (PROVIDER_POWERSHELL,),
        ("Microsoft-Windows-PowerShell/Operational",),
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

BUILTIN_EVENT_RULES = (
    {
        "id": "RT-EVTX-LOG-CLEARED",
        "providers": {PROVIDER_EVENTLOG},
        "title": "Windows event log was cleared",
        "level": "high",
        "event_ids": {"1102", "104"},
        "categories": {"audit-log-cleared", "system-log-cleared"},
        "mitre_tags": ["attack.defense-evasion", "attack.t1070.001"],
        "risk_flags": ["log-clear"],
        "description": "Security or system event logs were cleared; validate operator activity and nearby process/account events.",
    },
    {
        "id": "RT-EVTX-PS-ENCODED",
        "providers": {PROVIDER_POWERSHELL, PROVIDER_SECURITY_AUDITING, PROVIDER_SYSMON},
        "title": "Suspicious encoded PowerShell activity",
        "level": "high",
        "event_ids": {"4103", "4104", "4688", "1"},
        "categories": {"powershell-module", "powershell-script-block", "process-created", "sysmon-process-created"},
        "terms": {"powershell -enc", "encodedcommand", "frombase64string", "invoke-expression", "iex "},
        "mitre_tags": ["attack.execution", "attack.t1059.001"],
        "risk_flags": ["powershell-encoded-command"],
        "description": "PowerShell script block, module, or process creation text contains encoded or dynamic execution indicators.",
    },
    {
        "id": "RT-EVTX-RDP-LOGON",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Remote interactive logon",
        "level": "medium",
        "event_ids": {"4624"},
        "categories": {"logon-success"},
        "logon_types": {"10"},
        "mitre_tags": ["attack.lateral-movement", "attack.t1021.001"],
        "risk_flags": ["rdp-logon"],
        "description": "Successful logon with LogonType 10, commonly associated with RDP remote interactive sessions.",
    },
    {
        "id": "RT-EVTX-FAILED-LOGON",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Failed account logon",
        "level": "low",
        "event_ids": {"4625"},
        "categories": {"logon-failure"},
        "mitre_tags": ["attack.credential-access", "attack.t1110"],
        "risk_flags": ["failed-logon"],
        "description": "Failed logon activity detected; correlate repeated failures by account, host, and source IP.",
    },
    {
        "id": "RT-EVTX-PRIVILEGED-LOGON",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Privileged logon rights assigned",
        "level": "medium",
        "event_ids": {"4672"},
        "categories": {"privileged-logon"},
        "mitre_tags": ["attack.privilege-escalation"],
        "risk_flags": ["privileged-logon"],
        "description": "Special privileges were assigned to a new logon; review account legitimacy and adjacent logon events.",
    },
    {
        "id": "RT-EVTX-SERVICE-INSTALLED",
        "providers": {PROVIDER_SECURITY_AUDITING, PROVIDER_SERVICE_CONTROL_MANAGER},
        "title": "Service installation event",
        "level": "medium",
        "event_ids": {"4697", "7045"},
        "categories": {"service-installed"},
        "mitre_tags": ["attack.persistence", "attack.privilege-escalation", "attack.t1543.003"],
        "risk_flags": ["service-install"],
        "description": "A service was installed; inspect service name, binary path, signer, and parent activity.",
    },
    {
        "id": "RT-EVTX-SCHEDULED-TASK",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Scheduled task created or updated",
        "level": "medium",
        "event_ids": {"4698", "4702"},
        "categories": {"scheduled-task-created", "scheduled-task-updated"},
        "mitre_tags": ["attack.persistence", "attack.t1053.005"],
        "risk_flags": ["scheduled-task-change"],
        "description": "A scheduled task was created or updated; verify command path, author, trigger, and timestamp.",
    },
    {
        "id": "RT-EVTX-ACCOUNT-CREATED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Windows account created",
        "level": "medium",
        "event_ids": {"4720"},
        "categories": {"user-created"},
        "mitre_tags": ["attack.persistence", "attack.t1136.001"],
        "risk_flags": ["account-created"],
        "description": "A local or domain account was created; confirm expected administration or onboarding activity.",
    },
    {
        "id": "RT-EVTX-GROUP-MEMBER-ADDED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Security group membership changed",
        "level": "medium",
        "event_ids": {"4728", "4732"},
        "categories": {"group-member-added", "local-group-member-added"},
        "mitre_tags": ["attack.persistence", "attack.privilege-escalation", "attack.t1098"],
        "risk_flags": ["group-member-added"],
        "description": "A member was added to a security group; inspect target group, subject account, and business justification.",
    },
    {
        "id": "RT-EVTX-SYSMON-NETWORK",
        "providers": {PROVIDER_SYSMON},
        "title": "Sysmon network connection event",
        "level": "info",
        "event_ids": {"3"},
        "categories": {"sysmon-network-connection"},
        "mitre_tags": ["attack.command-and-control"],
        "risk_flags": ["sysmon-network"],
        "description": "Sysmon network connection observed; use as a pivot for process, DNS, and destination review.",
    },
    {
        "id": "RT-EVTX-EXPLICIT-CREDS",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Explicit credential logon",
        "level": "medium",
        "event_ids": {"4648"},
        "categories": {"explicit-credential-logon"},
        "mitre_tags": ["attack.credential-access", "attack.lateral-movement"],
        "risk_flags": ["explicit-credentials"],
        "description": "A process used explicit credentials; review target server, account, and nearby process activity.",
    },
    {
        "id": "RT-EVTX-SUSPICIOUS-PROCESS",
        "providers": {PROVIDER_SECURITY_AUDITING, PROVIDER_SYSMON},
        "title": "Suspicious process creation command",
        "level": "high",
        "event_ids": {"4688", "1"},
        "categories": {"process-created", "sysmon-process-created"},
        "terms": {"rundll32", "regsvr32", "wmic", "bitsadmin", "certutil", "procdump"},
        "mitre_tags": ["attack.execution", "attack.defense-evasion"],
        "risk_flags": ["suspicious-process-command"],
        "description": "Process creation text includes common living-off-the-land or credential-access tooling.",
    },
    {
        "id": "RT-EVTX-ACCOUNT-DELETED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Windows account deleted",
        "level": "medium",
        "event_ids": {"4726"},
        "categories": {"user-deleted"},
        "mitre_tags": ["attack.impact"],
        "risk_flags": ["account-deleted"],
        "description": "A user account was deleted; validate expected administration and adjacent logon activity.",
    },
    {
        "id": "RT-EVTX-ACCOUNT-DISABLED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Windows account disabled",
        "level": "low",
        "event_ids": {"4725"},
        "categories": {"user-disabled"},
        "mitre_tags": ["attack.impact"],
        "risk_flags": ["account-disabled"],
        "description": "A user account was disabled; useful for account lifecycle reconstruction.",
    },
    {
        "id": "RT-EVTX-PASSWORD-RESET",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Password reset attempted",
        "level": "medium",
        "event_ids": {"4724"},
        "categories": {"password-reset"},
        "mitre_tags": ["attack.persistence", "attack.credential-access"],
        "risk_flags": ["password-reset"],
        "description": "A password reset was attempted; inspect subject account and target account.",
    },
    {
        "id": "RT-EVTX-ACCOUNT-LOCKED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Account lockout",
        "level": "low",
        "event_ids": {"4740"},
        "categories": {"account-locked"},
        "mitre_tags": ["attack.credential-access", "attack.t1110"],
        "risk_flags": ["account-lockout"],
        "description": "An account lockout occurred; correlate with failed logons by source host/account.",
    },
    {
        "id": "RT-EVTX-KERBEROS-PREAUTH-FAIL",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Kerberos pre-authentication failure",
        "level": "low",
        "event_ids": {"4771"},
        "categories": {"kerberos-preauth-failure"},
        "mitre_tags": ["attack.credential-access", "attack.t1110"],
        "risk_flags": ["kerberos-preauth-failure"],
        "description": "Kerberos pre-authentication failed; correlate repeated failures by client and account.",
    },
    {
        "id": "RT-EVTX-SYSTEM-TIME-CHANGED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "System time changed",
        "level": "medium",
        "event_ids": {"4616"},
        "categories": {"system-time-changed"},
        "mitre_tags": ["attack.defense-evasion"],
        "risk_flags": ["system-time-change"],
        "description": "System time changed; validate expected time synchronization versus timestomping or log confusion.",
    },
    {
        "id": "RT-EVTX-AUDIT-POLICY-CHANGED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Audit policy changed",
        "level": "high",
        "event_ids": {"4719"},
        "categories": {"audit-policy-changed"},
        "mitre_tags": ["attack.defense-evasion"],
        "risk_flags": ["audit-policy-change"],
        "description": "Audit policy changed; review whether logging was weakened or redirected.",
    },
    {
        "id": "RT-EVTX-RDP-SESSION",
        "providers": {PROVIDER_TERMINAL_LSM, PROVIDER_TERMINAL_RCM},
        "title": "Terminal Services RDP session activity",
        "level": "medium",
        "event_ids": {"1149", "21", "22", "24", "25"},
        "categories": {
            "rdp-authentication-succeeded",
            "rdp-session-logon",
            "rdp-shell-start",
            "rdp-session-reconnected",
            "rdp-session-disconnected",
        },
        "mitre_tags": ["attack.lateral-movement", "attack.t1021.001"],
        "risk_flags": ["rdp-session-activity"],
        "description": "RDP session activity was observed; pivot by user, host, and source address.",
    },
    {
        "id": "RT-EVTX-WMI-ACTIVITY",
        "providers": {PROVIDER_WMI_ACTIVITY},
        "title": "WMI activity of interest",
        "level": "medium",
        "event_ids": {"5857", "5858", "5861"},
        "categories": {"wmi-activity", "wmi-activity-error", "wmi-permanent-event"},
        "mitre_tags": ["attack.execution", "attack.persistence", "attack.t1047"],
        "risk_flags": ["wmi-activity"],
        "description": "WMI provider or permanent consumer activity observed; inspect query/consumer details.",
    },
    {
        "id": "RT-EVTX-DEFENDER-DETECTION",
        "providers": {PROVIDER_DEFENDER},
        "title": "Microsoft Defender malware detection",
        "level": "high",
        "event_ids": {"1116", "1117"},
        "categories": {"defender-malware-detected", "defender-remediation-action"},
        "mitre_tags": ["attack.execution"],
        "risk_flags": ["defender-detection"],
        "description": "Defender reported malware detection/remediation; preserve threat name, path, and action.",
    },
    {
        "id": "RT-EVTX-DEFENDER-CONFIG",
        "providers": {PROVIDER_DEFENDER},
        "title": "Microsoft Defender configuration changed",
        "level": "medium",
        "event_ids": {"5007"},
        "categories": {"defender-config-changed"},
        "mitre_tags": ["attack.defense-evasion"],
        "risk_flags": ["defender-config-change"],
        "description": "Defender configuration changed; inspect exclusions, disabled features, and responsible process/user.",
    },
    {
        "id": "RT-EVTX-FIREWALL-RULE-CHANGE",
        "providers": {PROVIDER_FIREWALL},
        "title": "Windows Firewall rule changed",
        "level": "medium",
        "event_ids": {"2004", "2005", "2006", "2097", "2099", "2052"},
        "categories": {"firewall-rule-added", "firewall-rule-modified", "firewall-rule-deleted"},
        "mitre_tags": ["attack.defense-evasion", "attack.command-and-control"],
        "risk_flags": ["firewall-rule-change"],
        "description": "A firewall rule was added, modified, or deleted; inspect application, direction, and port.",
    },
    {
        "id": "RT-EVTX-USB-DEVICE",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "External device recognized",
        "level": "info",
        "event_ids": {"6416"},
        "categories": {"external-device-recognized", "usb-device-event"},
        "mitre_tags": ["attack.exfiltration"],
        "risk_flags": ["external-device"],
        "description": "An external device was recognized; correlate with USB registry and file access artifacts.",
    },
    {
        "id": "RT-EVTX-USB-PROVIDER",
        "title": "USB or Plug-and-Play device event",
        "level": "info",
        "categories": {"usb-device-event"},
        "mitre_tags": ["attack.exfiltration"],
        "risk_flags": ["usb-provider-event"],
        "description": "USB/PnP provider activity was observed; correlate with USBSTOR, MountedDevices, SetupAPI, MFT, and USN.",
    },
    {
        "id": "RT-EVTX-WLAN-AUTOCONFIG",
        "title": "WLAN AutoConfig event",
        "level": "info",
        "categories": {"wlan-autoconfig-event"},
        "mitre_tags": ["attack.discovery"],
        "risk_flags": ["wlan-autoconfig-event"],
        "description": "Wireless profile/connection event was observed; correlate SSID/interface with WLAN profile XML and NetworkList registry.",
    },
    {
        "id": "RT-EVTX-PRINTSERVICE",
        "title": "PrintService document or queue event",
        "level": "info",
        "categories": {"print-service-event"},
        "mitre_tags": ["attack.collection", "attack.exfiltration"],
        "risk_flags": ["printservice-event"],
        "description": "PrintService activity was observed; correlate with SPL/SHD spool files, source documents, and user activity.",
    },
    {
        "id": "RT-EVTX-BITS-CLIENT",
        "title": "BITS Client transfer event",
        "level": "medium",
        "categories": {"bits-client-event"},
        "mitre_tags": ["attack.command-and-control", "attack.exfiltration"],
        "risk_flags": ["bits-client-event"],
        "description": "BITS transfer activity was observed; correlate with qmgr stores, URLs, process creation, and network artifacts.",
    },
    {
        "id": "RT-EVTX-SHARE-ACCESS",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Network share access",
        "level": "info",
        "event_ids": {"5140", "5145"},
        "categories": {"network-share-accessed", "network-share-detailed-access"},
        "mitre_tags": ["attack.collection", "attack.lateral-movement"],
        "risk_flags": ["network-share-access"],
        "description": "Network share access was observed; pivot by share, relative path, user, and source address.",
    },
    {
        "id": "RT-EVTX-SYSMON-DNS",
        "providers": {PROVIDER_SYSMON},
        "title": "Sysmon DNS query",
        "level": "info",
        "event_ids": {"22"},
        "categories": {"sysmon-dns-query"},
        "mitre_tags": ["attack.command-and-control"],
        "risk_flags": ["sysmon-dns"],
        "description": "Sysmon DNS query observed; correlate query name with process and network connections.",
    },
    {
        "id": "RT-EVTX-SYSMON-REGISTRY",
        "providers": {PROVIDER_SYSMON},
        "title": "Sysmon registry value set",
        "level": "medium",
        "event_ids": {"13"},
        "categories": {"sysmon-registry-value-set"},
        "mitre_tags": ["attack.persistence", "attack.defense-evasion"],
        "risk_flags": ["sysmon-registry"],
        "description": "Sysmon registry value set event observed; inspect target object and process.",
    },
    {
        "id": "RT-EVTX-SYSMON-IMAGELOAD",
        "providers": {PROVIDER_SYSMON},
        "title": "Sysmon image load",
        "level": "info",
        "event_ids": {"7"},
        "categories": {"sysmon-image-loaded"},
        "terms": {"\\temp\\", "appdata", "rundll32", "regsvr32"},
        "mitre_tags": ["attack.defense-evasion"],
        "risk_flags": ["sysmon-image-load-interest"],
        "description": "Sysmon image load contains location/process hints that may deserve review.",
    },
    {
        "id": "RT-EVTX-VSC-DELETION",
        "providers": {PROVIDER_POWERSHELL, PROVIDER_SECURITY_AUDITING, PROVIDER_SYSMON},
        "title": "Volume shadow copy deletion command",
        "level": "critical",
        "event_ids": {"4103", "4104", "4688", "1"},
        "categories": {"powershell-module", "powershell-script-block", "process-created", "sysmon-process-created"},
        "terms": {"vssadmin delete shadows"},
        "mitre_tags": ["attack.impact", "attack.t1490"],
        "risk_flags": ["vsc-deletion-command"],
        "description": "Command text indicates volume shadow copy deletion; correlate with VSC deltas and ransomware indicators.",
    },
)

RULE_LEVEL_SCORES = {"info": 15, "low": 25, "medium": 45, "high": 70, "critical": 90}

# Built-in message templates keyed by EventID, each bound to the category that
# EVENT_CATEGORY_TABLE assigns from (provider, EventID). An EventID alone never
# selects a template: a third-party provider's 104 is not "event log cleared".
EVENT_MESSAGE_TEMPLATES: dict[str, tuple[str, str]] = {
    "4624": ("logon-success", "An account successfully logged on. User={TargetUserName|SubjectUserName}; logon_type={LogonType}; source={IpAddress|SourceAddress|SourceIp|SourceNetworkAddress}."),
    "4625": ("logon-failure", "An account failed to log on. User={TargetUserName|SubjectUserName}; status={Status|SubStatus|ErrorCode}; source={IpAddress|SourceAddress|SourceIp|SourceNetworkAddress}."),
    "4648": ("explicit-credential-logon", "A logon used explicit credentials. Account={SubjectUserName|TargetUserName}; target={TargetServerName|TargetInfo}; process={ProcessName}."),
    "4688": ("process-created", "A process was created. Process={NewProcessName|ProcessName|Image}; command={CommandLine|ProcessCommandLine}; parent={ParentProcessName|CreatorProcessName}."),
    "4697": ("service-installed", "A service was installed. Service={ServiceName}; image={ServiceFileName|ImagePath}."),
    "4698": ("scheduled-task-created", "A scheduled task was created. Task={TaskName}; content={TaskContent|CommandLine}."),
    "4720": ("user-created", "A user account was created. User={TargetUserName|AccountName}; actor={SubjectUserName}."),
    "4726": ("user-deleted", "A user account was deleted. User={TargetUserName|AccountName}; actor={SubjectUserName}."),
    "4732": ("local-group-member-added", "A member was added to a local group. Member={MemberName|MemberSid}; group={TargetUserName|GroupName}; actor={SubjectUserName}."),
    "4738": ("user-changed", "A user account was changed. User={TargetUserName|AccountName}; actor={SubjectUserName}."),
    "4103": ("powershell-module", "PowerShell module logging recorded command activity. Command={CommandLine|Payload|ScriptBlockText}."),
    "4104": ("powershell-script-block", "PowerShell script block was recorded. Script={ScriptBlockText|CommandLine|Payload}."),
    "7045": ("service-installed", "A service was installed. Service={ServiceName}; image={ServiceFileName|ImagePath}; account={AccountName|User}."),
    "1149": ("rdp-authentication-succeeded", "An RDP authentication succeeded. User={User|TargetUserName|Param1}; source={SourceNetworkAddress|IpAddress|SourceIp|Param3}."),
    "1102": ("audit-log-cleared", "The Security audit log was cleared. Subject={SubjectUserName|User}."),
    "104": ("system-log-cleared", "An event log was cleared. Channel={UserData.Channel|Channel}; user={SubjectUserName|User}."),
}

PROVIDER_MESSAGE_FAMILIES = {
    PROVIDER_SYSMON.casefold(): "sysmon",
    PROVIDER_DEFENDER.casefold(): "defender",
    PROVIDER_WMI_ACTIVITY.casefold(): "wmi",
    PROVIDER_FIREWALL.casefold(): "firewall",
    "microsoft-windows-kernel-pnp": "kernelpnp",
    "microsoft-windows-driverframeworks-usermode": "driverframeworksusermode",
    "microsoft-windows-partition": "partition",
    "microsoft-windows-wlan-autoconfig": "wlanautoconfig",
    "microsoft-windows-printservice": "printservice",
    "microsoft-windows-bits-client": "bitsclient",
}

PROVIDER_EVENT_MESSAGE_TEMPLATES = {
    "sysmon": {
        "1": "Sysmon process creation. Image={Image|ProcessName}; command={CommandLine}; parent={ParentImage|ParentProcessName}.",
        "3": "Sysmon network connection. Image={Image|ProcessName}; destination={DestinationIp|DestinationHostname}:{DestinationPort}.",
        "7": "Sysmon image loaded. Image={Image|ProcessName}; loaded={ImageLoaded}.",
        "11": "Sysmon file created. Image={Image|ProcessName}; target={TargetFilename|FileName}.",
        "13": "Sysmon registry value set. Image={Image|ProcessName}; target={TargetObject|ObjectName}.",
        "22": "Sysmon DNS query. Image={Image|ProcessName}; query={QueryName|Query}.",
    },
    "defender": {
        "1116": "Microsoft Defender detected malware. Threat={ThreatName}; path={Path|FileName}; action={ActionName}.",
        "5007": "Microsoft Defender configuration changed. Setting={NewValue|OldValue|SettingName}; actor={User|SubjectUserName}.",
    },
    "wmi": {
        "5857": "WMI provider activity was recorded. Provider={ProviderName}; operation={Operation|Query}.",
        "5861": "WMI permanent event consumer activity was recorded. Consumer={Consumer|ConsumerName}; command={CommandLine|ExecutablePath}.",
    },
    "firewall": {
        "2004": "Windows Firewall rule was added. Rule={RuleName|Name}; application={ApplicationPath|AppPath}; action={Action}.",
        "2005": "Windows Firewall rule was modified. Rule={RuleName|Name}; application={ApplicationPath|AppPath}; action={Action}.",
        "2006": "Windows Firewall rule was deleted. Rule={RuleName|Name}; application={ApplicationPath|AppPath}; action={Action}.",
    },
    "kernelpnp": {
        "410": "Kernel-PnP recorded device activity. Device={DeviceInstanceId|DeviceInstanceID|DeviceId|DeviceID}; status={Status|ProblemCode}.",
        "400": "Kernel-PnP recorded device configuration. Device={DeviceInstanceId|DeviceInstanceID|DeviceId|DeviceID}; driver={DriverName|ServiceName}.",
    },
    # The events that say a device was plugged in and pulled out. DriverFrameworks-UserMode
    # 2003/2100/2102 carry the device instance id (USBSTOR\…\<serial>), which is what ties the
    # row to the registry's USB device and to SetupAPI's install.
    "driverframeworksusermode": {
        "2003": "UMDF host started for a device (연결). Device={InstanceId|instance|DeviceInstanceId}; lifetime={lifetime}.",
        "2004": "UMDF host stopped for a device. Device={InstanceId|instance|DeviceInstanceId}; lifetime={lifetime}.",
        "2100": "UMDF device started (연결). Device={InstanceId|instance|DeviceInstanceId}; lifetime={lifetime}.",
        "2101": "UMDF device stopped. Device={InstanceId|instance|DeviceInstanceId}; lifetime={lifetime}.",
        "2102": "UMDF device was removed (분리). Device={InstanceId|instance|DeviceInstanceId}; lifetime={lifetime}.",
        "2105": "UMDF device removal completed (분리). Device={InstanceId|instance|DeviceInstanceId}; lifetime={lifetime}.",
    },
    "partition": {
        "1006": "A storage device was attached or detached. Device={DeviceGuid|Guid}; serial={SerialNumber|Serial}; capacity={Capacity|DiskSize}; vendor={VendorId|Vendor}; product={ProductId|Product}.",
    },
    "wlanautoconfig": {
        "8001": "WLAN AutoConfig recorded wireless activity. SSID={SSID|Ssid|ProfileName}; interface={InterfaceGuid|InterfaceGUID}; reason={Reason|FailureReason|ReasonCode}.",
        "8002": "WLAN AutoConfig recorded wireless activity. SSID={SSID|Ssid|ProfileName}; interface={InterfaceGuid|InterfaceGUID}; reason={Reason|FailureReason|ReasonCode}.",
        "8003": "WLAN AutoConfig recorded wireless activity. SSID={SSID|Ssid|ProfileName}; interface={InterfaceGuid|InterfaceGUID}; reason={Reason|FailureReason|ReasonCode}.",
    },
    "printservice": {
        "307": "PrintService recorded document activity. Document={DocumentName|Param2}; printer={PrinterName|Param5}; user={UserName|Param3}; pages={Pages|Param8}.",
        "805": "PrintService recorded queue or render activity. Document={DocumentName}; printer={PrinterName}; user={UserName}; status={Status|ErrorCode}.",
    },
    "bitsclient": {
        "59": "BITS Client recorded transfer activity. Job={JobId|JobID|DisplayName}; URL={RemoteName|Url|URL}; owner={Owner|UserName}; state={State|JobState}.",
        "60": "BITS Client recorded transfer activity. Job={JobId|JobID|DisplayName}; URL={RemoteName|Url|URL}; owner={Owner|UserName}; state={State|JobState}.",
    },
}

EVENT_SEMANTICS_CATALOG = {
    "logon-success": {
        "severity": "info",
        "summary": "Successful authentication; verify source, logon type, account, and session context.",
        "analyst_questions": [
            "Is this logon type expected for the account and host?",
            "Does the source IP/workstation match normal user activity?",
            "Are nearby 4625, 4648, 4672, RDP, or process events present?",
        ],
        "primary_pivots": ["target_user_name", "subject_user_name", "source_ip", "workstation_name", "logon_type"],
        "correlation_targets": ["failed-logons", "privileged-logons", "rdp-session-events", "process-creation", "browser-downloads"],
        "risk_tags": ["authentication"],
    },
    "logon-failure": {
        "severity": "low",
        "summary": "Failed authentication; cluster by account, source, status, and time window.",
        "analyst_questions": [
            "Is the failure repeated from one source or sprayed across accounts?",
            "Does a successful 4624 follow the failed attempts?",
            "Do status/substatus values indicate bad password, disabled account, or lockout?",
        ],
        "primary_pivots": ["target_user_name", "source_ip", "workstation_name", "status_code", "failure_reason"],
        "correlation_targets": ["successful-logons", "account-lockouts", "kerberos-failures", "rdp-authentication"],
        "risk_tags": ["credential-access", "bruteforce-review"],
    },
    "explicit-credential-logon": {
        "severity": "medium",
        "summary": "Explicit credentials were used; inspect process, target server, and lateral movement context.",
        "analyst_questions": [
            "Which process supplied the credentials?",
            "Was the target server expected for this user?",
            "Did a new network connection, service, or scheduled task follow?",
        ],
        "primary_pivots": ["subject_user_name", "target_user_name", "process_name", "command_line", "source_ip"],
        "correlation_targets": ["process-creation", "network-connections", "remote-logons", "service-installation"],
        "risk_tags": ["credential-use", "lateral-movement"],
    },
    "privileged-logon": {
        "severity": "medium",
        "summary": "Special privileges were assigned at logon; review admin legitimacy and subsequent actions.",
        "analyst_questions": [
            "Is the account expected to receive administrative privileges?",
            "What process, service, or task activity follows this logon?",
            "Is this paired with a suspicious source host or explicit credential use?",
        ],
        "primary_pivots": ["target_user_name", "subject_user_name", "source_ip", "logon_type"],
        "correlation_targets": ["account-management", "process-creation", "service-installation", "scheduled-tasks"],
        "risk_tags": ["privilege-escalation", "admin-session"],
    },
    "process-created": {
        "severity": "medium",
        "summary": "Process creation; preserve image, command line, parent, user, and execution lineage.",
        "analyst_questions": [
            "Is the command line consistent with normal software behavior?",
            "Does the parent process explain the child process?",
            "Can Prefetch, Amcache, BAM, SRUM, MFT, or USN corroborate execution?",
        ],
        "primary_pivots": ["new_process_name", "process_name", "command_line", "parent_process_name", "user_name"],
        "correlation_targets": ["prefetch", "amcache", "shimcache", "bam-dam", "srum", "mft-usn", "network-connections"],
        "risk_tags": ["execution"],
    },
    "powershell-script-block": {
        "severity": "high",
        "summary": "PowerShell script block content; decode, deobfuscate, and correlate with process and file activity.",
        "analyst_questions": [
            "Is encoded, compressed, downloaded, or in-memory execution present?",
            "What user and process context executed the script block?",
            "Do Defender, Sysmon, file, or network artifacts corroborate the action?",
        ],
        "primary_pivots": ["script_block_text", "command_line", "user_name", "process_id"],
        "correlation_targets": ["process-creation", "defender-events", "sysmon-network", "dns", "mft-usn", "download-history"],
        "risk_tags": ["execution", "script-content", "defense-evasion-review"],
    },
    "service-installed": {
        "severity": "medium",
        "summary": "Service installation; verify binary path, account, signer, and persistence legitimacy.",
        "analyst_questions": [
            "Is the service name and binary path expected?",
            "Was the binary recently created, downloaded, or moved?",
            "Which account installed or runs the service?",
        ],
        "primary_pivots": ["service_name", "service_file_name", "subject_user_name", "user_name"],
        "correlation_targets": ["mft-usn", "prefetch", "amcache", "registry-services", "defender-events"],
        "risk_tags": ["persistence", "service-install"],
    },
    "scheduled-task-created": {
        "severity": "medium",
        "summary": "Scheduled task created; inspect command, author, trigger, and TaskCache registry consistency.",
        "analyst_questions": [
            "What action will the task execute?",
            "Who created it and when?",
            "Does Task Scheduler XML match TaskCache registry and operational events?",
        ],
        "primary_pivots": ["task_name", "command_line", "subject_user_name", "user_name"],
        "correlation_targets": ["task-scheduler-xml", "taskcache-registry", "process-creation", "mft-usn"],
        "risk_tags": ["persistence", "scheduled-task"],
    },
    "audit-log-cleared": {
        "severity": "critical",
        "summary": "Security log cleared; treat as high-priority defense evasion until proven administrative.",
        "analyst_questions": [
            "Which account cleared the log?",
            "What activity occurred immediately before and after the clear event?",
            "Are copied EVTX, VSC, EDR, or remote log sources available?",
        ],
        "primary_pivots": ["subject_user_name", "user_name", "computer", "event_created_at"],
        "correlation_targets": ["vsc-snapshots", "remote-logs", "security-events-before-gap", "account-logons"],
        "risk_tags": ["defense-evasion", "log-clearing"],
    },
    "defender-malware-detected": {
        "severity": "high",
        "summary": "Defender detection/remediation; preserve threat name, path, action, signature state, and quarantine context.",
        "analyst_questions": [
            "What threat name, path, and action were recorded?",
            "Was the file quarantined, allowed, or remediated?",
            "Do filesystem, browser download, or process artifacts identify origin and execution?",
        ],
        "primary_pivots": ["process_name", "command_line", "relative_target_name", "user_name"],
        "correlation_targets": ["defender-mplog", "quarantine", "browser-downloads", "mft-usn", "prefetch"],
        "risk_tags": ["malware", "defender"],
    },
    "defender-config-changed": {
        "severity": "medium",
        "summary": "Defender configuration changed; review exclusions, disabled controls, responsible process, and user.",
        "analyst_questions": [
            "Was an exclusion or protection setting changed?",
            "Which user/process initiated the change?",
            "Was malware, script execution, or service/task activity nearby?",
        ],
        "primary_pivots": ["user_name", "process_name", "command_line", "target_object"],
        "correlation_targets": ["registry-defender-policy", "powershell", "process-creation", "defender-detections"],
        "risk_tags": ["defense-evasion", "defender"],
    },
    "wmi-permanent-event": {
        "severity": "medium",
        "summary": "WMI permanent event activity; inspect consumer/filter/binding persistence details.",
        "analyst_questions": [
            "Which consumer, filter, or command is present?",
            "Was it created by expected management software?",
            "Do repository files, registry, and process events corroborate persistence?",
        ],
        "primary_pivots": ["command_line", "process_name", "user_name", "target_object"],
        "correlation_targets": ["wmi-repository", "process-creation", "registry", "mft-usn"],
        "risk_tags": ["persistence", "wmi"],
    },
    "firewall-rule-added": {
        "severity": "medium",
        "summary": "Firewall rule added; review application, direction, port, actor, and network exposure.",
        "analyst_questions": [
            "Which application or port did the rule affect?",
            "Was the rule expected for installed software?",
            "Did network connections follow the change?",
        ],
        "primary_pivots": ["process_name", "command_line", "destination_port", "user_name"],
        "correlation_targets": ["firewall-policy", "network-connections", "sysmon-network", "installed-programs"],
        "risk_tags": ["network", "defense-evasion"],
    },
    "sysmon-network-connection": {
        "severity": "info",
        "summary": "Sysmon network connection; pivot by image, destination, port, user, and DNS context.",
        "analyst_questions": [
            "Is the destination expected for the process?",
            "Is there a matching DNS query or browser record?",
            "Does the process execution chain look legitimate?",
        ],
        "primary_pivots": ["process_name", "destination_ip", "destination_hostname", "destination_port", "user_name"],
        "correlation_targets": ["dns", "process-creation", "browser-history", "ioc-ti"],
        "risk_tags": ["network"],
    },
    "usb-device-event": {
        "severity": "info",
        "summary": "USB or Plug-and-Play device event; treat as a connection/configuration lead and corroborate with registry and filesystem timelines.",
        "analyst_questions": [
            "Which device instance, vendor/product, serial, or class is present?",
            "Does USBSTOR, Enum USB, MountedDevices, and SetupAPI agree on the device identity?",
            "Did file copy, shortcut, JumpList, MFT, or USN activity occur near this timestamp?",
        ],
        "primary_pivots": ["device_instance_id", "device_id", "user_name", "computer", "event_created_at"],
        "correlation_targets": ["usbstor-registry", "mounteddevices", "setupapi.dev.log", "mft-usn", "lnk-jumplist"],
        "risk_tags": ["device", "usb-review"],
    },
    "wlan-autoconfig-event": {
        "severity": "info",
        "summary": "WLAN AutoConfig event; use SSID/interface pivots to connect network profile evidence with actual connection events.",
        "analyst_questions": [
            "Which SSID/profile/interface was involved?",
            "Is this a connection, disconnection, failure, or profile/configuration event in the provider-rendered message?",
            "Does NetworkList registry, WLAN profile XML, browser, VPN, or cloud-sync activity corroborate presence on that network?",
        ],
        "primary_pivots": ["ssid", "interface_guid", "user_name", "computer", "event_created_at"],
        "correlation_targets": ["wlan-profile-xml", "networklist-registry", "dns", "browser-history", "cloud-sync"],
        "risk_tags": ["network", "wireless-review"],
    },
    "print-service-event": {
        "severity": "info",
        "summary": "PrintService event; use document/printer/user pivots to validate printed-output or print-queue activity.",
        "analyst_questions": [
            "Which document, printer, and user are recorded?",
            "Is there a matching SPL/SHD spool file pair and source document metadata?",
            "Does filesystem, email, cloud-sync, or USB activity explain where the printed file came from?",
        ],
        "primary_pivots": ["document_name", "printer_name", "user_name", "computer", "event_created_at"],
        "correlation_targets": ["print-spooler", "source-document", "mft-usn", "email-attachments", "cloud-sync"],
        "risk_tags": ["print", "data-exfil-review"],
    },
    "bits-client-event": {
        "severity": "medium",
        "summary": "BITS Client transfer event; inspect job, URL/path, owner, state, and neighboring process/network activity.",
        "analyst_questions": [
            "Which URL, remote name, local file, owner, and job state are present?",
            "Is the transfer expected software update behavior or suspicious background transfer?",
            "Do qmgr stores, process creation, DNS, proxy, firewall, or browser artifacts corroborate the transfer?",
        ],
        "primary_pivots": ["url", "remote_name", "local_file", "job_id", "user_name"],
        "correlation_targets": ["bits-qmgr", "process-creation", "dns", "proxy-logs", "firewall", "browser-downloads"],
        "risk_tags": ["network-transfer", "bits-review"],
    },
}

EVENT_SEMANTICS_ALIASES = {
    "scheduled-task-updated": "scheduled-task-created",
    "scheduled-task-deleted": "scheduled-task-created",
    "scheduled-task-registered": "scheduled-task-created",
    "system-log-cleared": "audit-log-cleared",
    "powershell-module": "powershell-script-block",
    "sysmon-process-created": "process-created",
    "defender-remediation-action": "defender-malware-detected",
    "firewall-rule-modified": "firewall-rule-added",
    "firewall-rule-deleted": "firewall-rule-added",
    "wmi-activity": "wmi-permanent-event",
    "wmi-activity-error": "wmi-permanent-event",
    "external-device-recognized": "usb-device-event",
}


def load_event_message_catalog(path: Path, *, expected_sha256: str | None = None) -> dict[str, dict[str, dict[str, object]]]:
    """Load a curated provider/event message catalog.

    Supported JSON shapes:
    - {"templates": [{"provider": "...", "event_id": "4624", "message": "..."}]}
    - {"providers": {"Provider Name": {"4624": "..."}}}
    - {"Provider Name": {"4624": "..."}}

    Supported Windows manifest shape:
    - provider/event entries with message="$(string.Id)" and localization string tables.
    """

    catalog: dict[str, dict[str, dict[str, object]]] = {}

    def add_entry(provider: object, event_id: object, entry: object) -> None:
        provider_key = normalize_provider_catalog_key(str(provider or ""))
        event_key = normalize_event_id(str(event_id or ""))
        # WHY: a key without letters or digits named no provider before exact matching either, so "*"
        # in a catalog file is not a wildcard for every provider's EVTX message.
        if not re.search(r"[0-9a-z]", provider_key) or not event_key:
            return
        if isinstance(entry, Mapping):
            message = str(entry.get("message") or entry.get("template") or "")
            metadata = dict(entry)
        else:
            message = str(entry or "")
            metadata = {"message": message}
        if not message:
            return
        metadata["message"] = message
        metadata["catalog_provider"] = provider_key
        metadata.setdefault("source_type", "curated-message-catalog")
        metadata.setdefault("template_sha256", hashlib.sha256(message.encode("utf-8")).hexdigest())
        metadata.setdefault("catalog_path", str(path.resolve()))
        catalog.setdefault(provider_key, {})[event_key] = metadata

    try:
        data = path.read_bytes()
        if expected_sha256 and hashlib.sha256(data).hexdigest() != expected_sha256:
            raise ValueError(f"message catalog SHA-256 changed: {path}")
        text = data.decode("utf-8-sig")
    except OSError:
        if expected_sha256:
            raise
        return {}
    except UnicodeError:
        return {}

    if path.suffix.lower() in {".man", ".xml"} or text.lstrip().startswith("<"):
        for provider, event_id, entry in event_message_manifest_entries(path, text):
            add_entry(provider, event_id, entry)
        if catalog:
            return catalog

    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return catalog

    if isinstance(payload, Mapping):
        templates = payload.get("templates")
        if isinstance(templates, list):
            for item in templates:
                if not isinstance(item, Mapping):
                    continue
                add_entry(
                    item.get("provider") or item.get("provider_name") or item.get("source"),
                    item.get("event_id") or item.get("eventid") or item.get("id"),
                    item,
                )
        providers = payload.get("providers") if isinstance(payload.get("providers"), Mapping) else payload
        if isinstance(providers, Mapping):
            for provider, events in providers.items():
                if str(provider) == "templates" or not isinstance(events, Mapping):
                    continue
                for event_id, entry in events.items():
                    add_entry(provider, event_id, entry)
    return catalog


def discover_event_message_catalogs(root: Path) -> dict[str, dict[str, dict[str, object]]]:
    """Find bounded provider message catalogs that travel with a case folder."""

    catalogs: list[dict[str, dict[str, dict[str, object]]]] = []
    for path in sorted_evidence_files(root):
        if len(catalogs) >= MAX_AUTO_MESSAGE_CATALOGS:
            break
        if not looks_like_event_message_catalog(path):
            continue
        try:
            if path.stat().st_size > MAX_AUTO_MESSAGE_CATALOG_BYTES:
                continue
        except OSError:
            continue
        catalog = load_event_message_catalog(path)
        if catalog:
            catalogs.append(catalog)
    return merge_event_message_catalogs(*catalogs)


def looks_like_event_message_catalog(path: Path) -> bool:
    suffix = path.suffix.lower()
    lowered_name = path.name.lower()
    if suffix in MESSAGE_CATALOG_AUTO_SUFFIXES:
        return True
    if suffix not in {".json", ".xml"}:
        return False
    return any(hint in lowered_name for hint in MESSAGE_CATALOG_AUTO_NAME_HINTS)


def merge_event_message_catalogs(
    *catalogs: Mapping[str, Mapping[str, Mapping[str, object]]],
) -> dict[str, dict[str, dict[str, object]]]:
    merged: dict[str, dict[str, dict[str, object]]] = {}
    for catalog in catalogs:
        for provider, events in catalog.items():
            if not isinstance(events, Mapping):
                continue
            provider_catalog = merged.setdefault(str(provider), {})
            for event_id, entry in events.items():
                if isinstance(entry, Mapping):
                    provider_catalog[str(event_id)] = dict(entry)
    return merged


def event_message_manifest_entries(path: Path, text: str) -> list[tuple[str, str, dict[str, object]]]:
    """Extract provider/event message templates from a Windows Event Manifest XML file."""

    try:
        root = safe_xml_fromstring(text)
    except (ET.ParseError, UnsafeXmlError):
        return []

    string_table: dict[str, str] = {}
    string_culture: dict[str, str] = {}
    for resource in root.iter():
        if strip_namespace(resource.tag).lower() != "resources":
            continue
        culture = str(resource.attrib.get("culture") or resource.attrib.get("Culture") or "")
        for child in resource.iter():
            if strip_namespace(child.tag).lower() != "string":
                continue
            string_id = str(child.attrib.get("id") or child.attrib.get("Id") or "")
            value = str(child.attrib.get("value") or child.attrib.get("Value") or "")
            if string_id and value:
                string_table[string_id] = value
                if culture:
                    string_culture[string_id] = culture

    entries: list[tuple[str, str, dict[str, object]]] = []
    for provider in root.iter():
        if strip_namespace(provider.tag).lower() != "provider":
            continue
        provider_name = str(
            provider.attrib.get("name")
            or provider.attrib.get("Name")
            or provider.attrib.get("symbol")
            or provider.attrib.get("guid")
            or ""
        )
        if not provider_name:
            continue
        manifest_template_specs = event_manifest_template_field_specs(provider)
        manifest_templates = {
            template_id: [str(spec.get("name") or "") for spec in specs if str(spec.get("name") or "")]
            for template_id, specs in manifest_template_specs.items()
        }
        manifest_value_maps = event_manifest_value_maps(provider, string_table)
        for event in provider.iter():
            if strip_namespace(event.tag).lower() != "event":
                continue
            event_id = str(
                event.attrib.get("value")
                or event.attrib.get("Value")
                or event.attrib.get("eventID")
                or event.attrib.get("eventId")
                or event.attrib.get("id")
                or ""
            )
            message_ref = str(event.attrib.get("message") or event.attrib.get("Message") or "")
            if not event_id or not message_ref:
                continue
            string_id = manifest_message_string_id(message_ref)
            message = string_table.get(string_id) if string_id else ""
            if not message:
                message = message_ref
            template_id = str(event.attrib.get("template") or event.attrib.get("Template") or "")
            template_fields = manifest_templates.get(template_id, []) if template_id else []
            template_field_specs = manifest_template_specs.get(template_id, []) if template_id else []
            template_field_value_maps = event_manifest_field_value_maps(template_field_specs, manifest_value_maps)
            if template_fields:
                message = apply_manifest_insertions(message, template_fields)
            entries.append(
                (
                    provider_name,
                    event_id,
                    {
                        "message": message,
                        "source": "windows-event-manifest",
                        "source_type": "windows-event-manifest",
                        "locale": string_culture.get(string_id, "") if string_id else "",
                        "message_id": message_ref,
                        "resource_id": string_id,
                        "manifest_template_id": template_id,
                        "manifest_template_fields": template_fields,
                        "manifest_template_field_specs": template_field_specs,
                        "manifest_field_value_maps": template_field_value_maps,
                        "extraction_tool": "rapidtriage-manifest-loader",
                        "catalog_path": str(path.resolve()),
                        "template_sha256": hashlib.sha256(message.encode("utf-8")).hexdigest(),
                    },
                )
            )
    return entries


def manifest_message_string_id(message_ref: str) -> str:
    match = re.fullmatch(r"\$\(string\.([^)]+)\)", message_ref.strip())
    if match:
        return match.group(1)
    return ""


def event_manifest_template_field_specs(provider: ET.Element) -> dict[str, list[dict[str, str]]]:
    templates: dict[str, list[dict[str, str]]] = {}
    for template in provider.iter():
        if strip_namespace(template.tag).lower() != "template":
            continue
        template_id = str(template.attrib.get("tid") or template.attrib.get("Tid") or template.attrib.get("id") or "")
        if not template_id:
            continue
        fields: list[dict[str, str]] = []
        for child in template:
            if strip_namespace(child.tag).lower() not in {"data", "userdata"}:
                continue
            name = str(child.attrib.get("name") or child.attrib.get("Name") or "")
            if name:
                field_spec = {"name": name}
                for source_key, output_key in (
                    ("inType", "in_type"),
                    ("outType", "out_type"),
                    ("map", "map"),
                    ("Map", "map"),
                ):
                    value = str(child.attrib.get(source_key) or "")
                    if value:
                        field_spec[output_key] = value
                fields.append(field_spec)
        if fields:
            templates[template_id] = fields
    return templates


def event_manifest_value_maps(
    provider: ET.Element,
    string_table: Mapping[str, str],
) -> dict[str, dict[str, object]]:
    value_maps: dict[str, dict[str, object]] = {}
    for value_map in provider.iter():
        map_kind = strip_namespace(value_map.tag).lower()
        if map_kind not in {"valuemap", "bitmap"}:
            continue
        map_name = str(value_map.attrib.get("name") or value_map.attrib.get("Name") or "")
        if not map_name:
            continue
        entries: dict[str, dict[str, str]] = {}
        for item in value_map:
            if strip_namespace(item.tag).lower() != "map":
                continue
            raw_value = str(item.attrib.get("value") or item.attrib.get("Value") or "")
            if not raw_value:
                continue
            message_ref = str(item.attrib.get("message") or item.attrib.get("Message") or "")
            label = resolve_manifest_message_ref(message_ref, string_table)
            if not label:
                label = str(item.attrib.get("symbol") or item.attrib.get("Symbol") or raw_value)
            entries[normalize_manifest_map_value(raw_value)] = {
                "value": raw_value,
                "label": label,
                "message_id": message_ref,
            }
            if len(entries) >= MAX_EVENT_MANIFEST_MAP_ENTRIES:
                break
        if entries:
            value_maps[map_name] = {
                "kind": map_kind,
                "entries": entries,
                "entry_count": len(entries),
                "truncated": len(entries) >= MAX_EVENT_MANIFEST_MAP_ENTRIES,
            }
    return value_maps


def event_manifest_field_value_maps(
    field_specs: Sequence[Mapping[str, str]],
    value_maps: Mapping[str, Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    field_maps: dict[str, dict[str, object]] = {}
    for spec in field_specs:
        field_name = str(spec.get("name") or "")
        map_name = str(spec.get("map") or "")
        map_info = value_maps.get(map_name)
        if not field_name or not isinstance(map_info, Mapping):
            continue
        field_map = {
            "field": field_name,
            "map": map_name,
            "kind": str(map_info.get("kind") or ""),
            "entries": dict(map_info.get("entries") or {}),
            "entry_count": int(map_info.get("entry_count") or 0),
            "truncated": bool(map_info.get("truncated")),
        }
        field_maps[field_name] = field_map
        field_maps[normalize_key(field_name)] = field_map
    return field_maps


def resolve_manifest_message_ref(message_ref: str, string_table: Mapping[str, str]) -> str:
    string_id = manifest_message_string_id(message_ref)
    if string_id:
        return str(string_table.get(string_id) or "")
    return str(message_ref or "")


def normalize_manifest_map_value(value: object) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    try:
        if text.startswith("0x"):
            return str(int(text, 16))
        return str(int(text, 10))
    except ValueError:
        return text


def apply_manifest_insertions(message: str, fields: Sequence[str]) -> str:
    def replace(match: re.Match[str]) -> str:
        index = int(match.group(1)) - 1
        if 0 <= index < len(fields):
            return "{" + fields[index] + "}"
        return match.group(0)

    return re.sub(r"%(\d+)", replace, message)


def normalize_provider_catalog_key(value: str) -> str:
    return resolved_event_provider(value)


class NativeEvtxRecordCandidate(NamedTuple):
    offset: int
    declared_size: int
    record_blob: bytes
    parseable: bool
    reason: str
    available_size: int


def open_detection_spool(root: Path) -> TextIO:
    """Spool of the derived detection rows, never created inside the evidence ``root``."""
    scratch = collection_index.snapshot_scratch_directory(root, root)
    if scratch is None:
        # WHY: live triage of a volume that holds TEMP leaves no directory outside the evidence; keep the rows in memory.
        return io.StringIO()
    return tempfile.TemporaryFile("w+", encoding="utf-8", dir=scratch)


class WindowsEventLogProvider:
    name = "windows-eventlog"
    collector_kind = "eventlog"
    description = "Windows Event Log EVTX inventory and XML/JSON/JSONL/CSV event imports"
    target_platform = "windows"

    def __init__(
        self,
        message_catalog_path: Path | None = None,
        *,
        message_catalog_sha256: str | None = None,
        structure_rows: bool = True,
        record_detail: str = EVENTLOG_RECORD_DETAIL_FULL,
        evtx_engine: str | None = None,
    ):
        if record_detail not in EVENTLOG_RECORD_DETAILS:
            supported = ", ".join(EVENTLOG_RECORD_DETAILS)
            raise ValueError(f"unsupported eventlog record_detail: {record_detail} (supported: {supported})")
        self.message_catalog_sha256 = message_catalog_sha256
        self.message_catalog_path = message_catalog_path
        self.structure_rows = bool(structure_rows)
        self.record_detail = record_detail
        # None: RAPIDTRIAGE_EVTX_ENGINE decides at collect time (default auto).
        self.evtx_engine = validate_evtx_engine(evtx_engine) if evtx_engine is not None else None
        self._message_catalog: dict[str, dict[str, dict[str, object]]] | None = None

    @property
    def options_key(self) -> str:
        """Collect-cache discriminator for non-default output shapes."""
        parts = []
        if self.message_catalog_path:
            parts.append(f"catalog={self.message_catalog_path};sha256={self.message_catalog_sha256 or ''}")
        if not self.structure_rows or self.record_detail != EVENTLOG_RECORD_DETAIL_FULL:
            parts.append(f"structure_rows={int(self.structure_rows)};record_detail={self.record_detail}")
        engine = requested_evtx_engine(self.evtx_engine)
        if engine == EVTX_ENGINE_AUTO and resolve_evtx_engine(self.evtx_engine).native_module is None:
            engine = "python"  # auto without the Rust module writes the rows of python
        if engine != "python":
            # Same rows, but the eventlog-file row records the decoder engine.
            parts.append(f"evtx_engine={engine}")
        return ";".join(parts)

    def with_options(self, **options: object) -> WindowsEventLogProvider:
        catalog = options.get("message_catalog_path")
        revision = options.get("message_catalog_sha256", self.message_catalog_sha256)
        structure_rows = options.get("structure_rows")
        record_detail = options.get("record_detail")
        evtx_engine = options.get("evtx_engine")
        return WindowsEventLogProvider(
            Path(str(catalog)).expanduser().resolve() if catalog else self.message_catalog_path,
            message_catalog_sha256=str(revision) if revision else None,
            structure_rows=self.structure_rows if structure_rows is None else bool(structure_rows),
            record_detail=self.record_detail if record_detail is None else str(record_detail),
            evtx_engine=self.evtx_engine if evtx_engine is None else str(evtx_engine),
        )

    def supported(self) -> bool:
        return True

    def message_catalog(self) -> dict[str, dict[str, dict[str, object]]]:
        if self._message_catalog is None:
            self._message_catalog = (
                load_event_message_catalog(self.message_catalog_path, expected_sha256=self.message_catalog_sha256)
                if self.message_catalog_path else {}
            )
        return self._message_catalog

    def message_catalog_for_root(self, root: Path) -> dict[str, dict[str, dict[str, object]]]:
        auto_catalog = discover_event_message_catalogs(root)
        explicit_catalog = self.message_catalog()
        return merge_event_message_catalogs(auto_catalog, explicit_catalog)

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        """Yield event rows as they are parsed, then logon sessions, detections, and the summary.

        Rows are streamed (no per-provider row list). Derived rows are built
        from bounded state: each event's built-in detections are computed
        from the full event when it is parsed and spooled to a temporary
        file (they are emitted after all events, as before); logon sessions
        keep only the few fields of logon/logoff events they correlate
        (``logon_session_input_record``); the summary is accumulated
        incrementally (``EventlogSummaryAccumulator``). Output order and
        content are identical to the former list-based collection.
        """
        triage = self.record_detail == EVENTLOG_RECORD_DETAIL_TRIAGE
        truncation_by_file: dict[str, Counter[str]] = defaultdict(Counter)
        logon_inputs: list[ArtifactRecord] = []
        summary = EventlogSummaryAccumulator()
        seen: set[Path] = set()
        message_catalog = self.message_catalog_for_root(root)
        engine = resolve_evtx_engine(self.evtx_engine)
        if engine.notice_ko:
            # Why a requested engine fell back: the console's, never a row's (the audit keeps why).
            warn_fallback_notice(engine.notice_ko)
        triage_projector = native_triage_projector(engine.native_module) if triage else None
        with open_detection_spool(root) as detection_spool:

            def emit(record: ArtifactRecord) -> ArtifactRecord:
                if record.artifact_type in {"eventlog-event", "eventlog-detection"}:
                    # 4688/4104/Sysmon command lines and script blocks: a BitLocker recovery
                    # password typed on a command line is masked before any row is written.
                    record = redact_record_secrets(record, native=engine.native_module)
                if record.artifact_type == "eventlog-event" and isinstance(record.details, Mapping):
                    for detection in build_builtin_detection_records([record]):
                        detection = redact_record_secrets(detection, native=engine.native_module)
                        if triage:
                            detection = triage_eventlog_record(detection)
                        detection_spool.write(json.dumps(dataclasses.asdict(detection), ensure_ascii=False, default=json_default))
                        detection_spool.write("\n")
                    if is_logon_session_event(record.details):
                        logon_inputs.append(logon_session_input_record(record))
                    if triage:
                        record = triage_eventlog_record(record, projector=triage_projector)
                        count_triage_truncation(truncation_by_file[str(record.path)], record.details)
                elif triage and record.artifact_type == "eventlog-detection":
                    record = triage_eventlog_record(record)
                elif record.artifact_type == "eventlog-file" and isinstance(record.details, dict):
                    record.details.update(triage_truncation_fields(truncation_by_file.get(str(record.path))))
                summary.add(record)
                return record

            for path in candidate_eventlog_paths(root):
                resolved = path.resolve()
                if resolved in seen or not path.is_file():
                    continue
                seen.add(resolved)
                suffix = path.suffix.lower()
                if suffix in EVENT_EXPORT_SUFFIXES:
                    # Exported XML/JSON/JSONL/CSV: events, then one eventlog-file row with the
                    # file hash (events link to it by source_path) and how completely it was read.
                    export_stats: dict[str, object] = {}
                    collector = (
                        collect_xml_events
                        if suffix == ".xml"
                        else collect_csv_events
                        if suffix == ".csv"
                        else collect_json_like_events
                    )
                    for record in collector(path, message_catalog=message_catalog, stats=export_stats):
                        yield emit(record)
                    shape = export_stats.get("xml_shape")
                    if shape not in (None, "event-log") and not strong_eventlog_location(path, root):
                        # An application resource that merely has "event" in its
                        # name (CalendarPreviewEvent.xml, or a binary payload
                        # behind an .xml name): not an event log, and not a
                        # parser error either. It is dropped without a row.
                        continue
                    yield emit(build_eventlog_export_file_record(path, stats=export_stats))
                elif suffix == ".evtx":
                    native_stats: dict[str, int] = {}
                    native_hashes: dict[str, str] = {}
                    for record in collect_native_evtx_events(
                        path,
                        message_catalog=message_catalog,
                        structure_rows=self.structure_rows,
                        record_detail=self.record_detail,
                        stats=native_stats,
                        native_decoder=engine.native_module,
                        read_hashes=native_hashes,
                    ):
                        yield emit(record)
                    yield emit(
                        build_eventlog_file_record(
                            path,
                            native_record_count=native_stats.get("event_count", 0),
                            native_record_candidate_count=native_stats.get("candidate_count", 0),
                            native_chunk_count=native_stats.get("chunk_count", 0),
                            structure_rows=self.structure_rows,
                            native_stats=native_stats,
                            engine_fields=engine.file_row_fields(native_stats),
                            source_hashes=native_hashes or None,
                        )
                    )
                elif suffix == ".evt" and (
                    read_prefix(path, 8) == b"\x30\x00\x00\x00LfLe"
                    or path.stem.lower() in LEGACY_EVT_CHANNELS
                    or strong_eventlog_location(path, root)
                ):
                    for record in collect_legacy_evt(path):
                        yield emit(record)
                elif suffix in ETL_SUFFIXES:
                    yield emit(build_etl_trace_inventory_record(path))
            for mplog_path in candidate_mplog_paths(root):
                resolved = mplog_path.resolve()
                if resolved in seen or not mplog_path.is_file():
                    continue
                seen.add(resolved)
                for record in collect_mplog_events(mplog_path):
                    yield emit(record)
            for record in build_logon_session_records(root, logon_inputs):
                summary.add(record)
                yield record
            detection_spool.seek(0)
            for line in detection_spool:
                record = ArtifactRecord(**json.loads(line))
                summary.add(record)
                yield record
        built = summary.build(root)
        if built is not None:
            yield built


def candidate_eventlog_paths(root: Path) -> Iterable[Path]:
    logs_root = root.joinpath(*EVENT_LOG_ROOT)
    if logs_root.is_dir():
        yield from sorted(
            (
                path
                for path in iter_evidence_paths(logs_root, "*")
                if path.is_file() and path.suffix.lower() in EVENTLOG_SUFFIXES
            ),
            key=lambda item: str(item).lower(),
        )

    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in EVENTLOG_SUFFIXES:
            continue
        lowered = str(path.relative_to(root)).lower()
        if path.suffix.lower() in ETL_SUFFIXES | {".evt"} or any(hint in lowered for hint in EVENT_EXPORT_HINTS):
            yield path


def candidate_mplog_paths(root: Path) -> Iterable[Path]:
    # WHY: Support/MPLog-*.log carries scan/detection/exclusion evidence even without winevt presence.
    for path in sorted_evidence_files(root):
        if path.suffix.lower() == ".log" and MPLOG_FILENAME_RE.match(path.name):
            yield path


def mplog_event_kind(body: str) -> str:
    lowered = body.lower()
    if "exclusion" in lowered:
        return "exclusion"
    if "process image" in lowered or "image path" in lowered:
        return "process-image"
    if "scan" in lowered:
        return "scan"
    if "threat name" in lowered or "remediation" in lowered or "detect" in lowered:
        return "detection"
    return "other"


def mplog_path_from_body(body: str) -> str:
    match = MPLOG_PATH_RE.search(body)
    return match.group(0) if match else ""


def decode_mplog_text(data: bytes) -> str:
    # WHY: real MPLog files are UTF-16LE evidence; fall back for BOM-less synthetic fixtures.
    looks_utf16le = data.startswith(b"\xff\xfe") or (
        len(data) >= 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00"
    )
    if looks_utf16le:
        # WHY: a log copied while Defender writes it can end in half a code unit; the encoding of the rest stands.
        return data.decode("utf-16-le", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def collect_mplog_events(path: Path) -> Iterable[ArtifactRecord]:
    common = {
        "parser": "windows-defender-mplog",
        "parser_version": MPLOG_PARSER_VERSION,
        "source_format": "defender-mplog",
        "source_path": resolved_path_text(path),
    }
    try:
        data = path.read_bytes()
    except OSError as exc:
        yield ArtifactRecord(
            provider=WindowsEventLogProvider.name,
            artifact_type="defender-mplog-file",
            path=resolved_path_text(path),
            supported=False,
            details={**common, "error": str(exc), "coverage_status": "unreadable"},
        )
        return
    # WHY: the evidence hash comes from the same bytes the rows are parsed from (one open of the source file).
    common["source_hashes"] = {"sha256": hashlib.sha256(data).hexdigest()}
    text = decode_mplog_text(data)
    index = 0
    for raw_line in text.splitlines():
        line = raw_line.strip("\ufeff \t\r")
        if not line:
            continue
        match = MPLOG_LINE_RE.match(line)
        if not match:
            continue
        index += 1
        body = match.group("body")
        yield event_record(
            path,
            "defender-mplog-event",
            {
                **common,
                "time": match.group("time"),
                **({"timestamp": match.group("time"), "timestamp_kind": "event"} if match.group("time").endswith("Z") else {}),
                "event_kind": mplog_event_kind(body),
                "path": mplog_path_from_body(body),
                "raw_preview": line[:240],
                "source_index": index,
            },
        )


LEGACY_EVT_CHANNELS = {"appevent": "Application", "secevent": "Security", "sysevent": "System"}


def collect_legacy_evt(path: Path) -> Iterable[ArtifactRecord]:
    common = {
        "parser": "windows-eventlog-evt-native",
        "parser_version": "evt-v2",
        "source_format": "evt",
        "source_path": resolved_path_text(path),
        "source_hashes": {},
    }
    channel = LEGACY_EVT_CHANNELS.get(path.stem.lower(), "")
    count = 0
    status = "complete-active-record-walk"
    try:
        with open_evtx_binary_view(path) as blob:
            common["source_hashes"] = {"sha256": sha256_of_view(blob)}
            for fields in iter_evt_records(blob):
                yield event_record(path, "eventlog-event", {
                    **common,
                    **fields,
                    "channel": channel,
                    "evt_channel_source": "filename" if channel else "unknown",
                    "source_index": count,
                    "coverage_status": "native-binary-partial",
                    "reportability": "triage",
                })
                count += 1
    except EvtFormatError as exc:
        status = str(exc)
    except OSError as exc:
        status = "unreadable"
        common["error"] = os.strerror(exc.errno or errno.EIO)
    if status != "complete-active-record-walk":
        # WHY: the walk stopped before the end of the log; the records after that offset are missing from the rows.
        common.update(
            {
                "parser_error": True,
                "reason": status,
                "error": common.get("error") or f"{path.name}: {status}; {count} event row(s) read",
                "collection_status": "unreadable-partial",
            }
        )
    try:
        size: int | None = path.stat().st_size
    except OSError:
        size = None
    yield ArtifactRecord(
        provider=WindowsEventLogProvider.name,
        artifact_type="eventlog-file",
        path=resolved_path_text(path),
        supported=False,
        details={
            **common,
            "size": size,
            "coverage_status": "detected",
            "reportability": "inventory-only",
            "native_parse_status": status,
            "native_record_count": count,
        },
    )


def strong_eventlog_location(path: Path, root: Path) -> bool:
    """True when the path itself marks the file as event log material.

    ``Windows/System32/winevt/Logs`` and names carrying an export-tool hint
    (``*evtx*``, ``hayabusa``, ``chainsaw``, ``winlog``) are event log
    locations; an unreadable file there is worth a parser-error row. A file
    picked up only because the word "event" appears in its name is not.
    """
    try:
        lowered = str(path.relative_to(root)).lower()
    except ValueError:
        lowered = str(path).lower()
    return any(hint in lowered for hint in EVENT_EXPORT_STRONG_HINTS)


def reads_export(collector: Callable[..., Iterable[ArtifactRecord]]) -> Callable[..., Iterable[ArtifactRecord]]:
    """Open an exported event file once for ``collector(path, source, ...)``: its rows and the digest in
    ``stats["source_hashes"]`` belong to the same bytes. A file that cannot be read is recorded in ``stats``."""

    @functools.wraps(collector)
    def collect(
        path: Path,
        *,
        message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
        stats: dict[str, object] | None = None,
    ) -> Iterable[ArtifactRecord]:
        stats = stats if stats is not None else {}
        with ExitStack() as snapshots:
            try:
                try:
                    source = snapshots.enter_context(
                        hashed_snapshot(path, algorithms=("sha256",), memory_limit=SNAPSHOT_MEMORY_LIMIT)
                    )
                except SnapshotScratchError:
                    # WHY: no scratch directory lies outside the evidence, so the export is held in memory.
                    source = snapshots.enter_context(hashed_snapshot(path, algorithms=("sha256",), memory_limit=None))
            except OSError as exc:
                record_export_read_error(stats, exc)
                return
            stats["source_hashes"] = source.hashes
            yield from collector(path, source, message_catalog=message_catalog, stats=stats)

    return collect


def exported_event_xml_shape(path: Path, source: HashedSnapshot | None = None) -> tuple[str, str]:
    """Classify an ``.xml`` candidate from its first element alone.

    Returns ``(shape, detail)``: ``"event-log"`` when the first element is
    ``Events``/``Event`` (what ``wevtutil qe /f:xml`` and Event Viewer write,
    also the start tag a truncated export still has), ``"not-event-log"`` when
    it is any other element (application resources such as
    ``CalendarPreviewEvent.xml``), and ``"unreadable"`` when no element can be
    read at all from the first :data:`EVENT_EXPORT_XML_SNIFF_BYTES` bytes
    (binary payload behind an ``.xml`` name, empty or unreadable file).
    ``detail`` names the element or the reason.
    """
    parser = ET.XMLPullParser(("start",))
    read = 0
    try:
        with source.open() if source is not None else path.open("rb") as handle:
            while read < EVENT_EXPORT_XML_SNIFF_BYTES:
                block = handle.read(min(65536, EVENT_EXPORT_XML_SNIFF_BYTES - read))
                if not block:
                    break
                read += len(block)
                # The prefix is fed to an expanding parser: the same DTD/entity
                # rejection safe_xml_parse applies must hold here.
                reject_unsafe_xml_constructs(block)
                parser.feed(block)
                for _, element in parser.read_events():
                    tag = strip_namespace(element.tag)
                    shape = "event-log" if tag in EVENT_EXPORT_XML_ROOT_TAGS else "not-event-log"
                    return shape, f"root element <{tag}>"
    except ET.ParseError as exc:
        return "unreadable", f"ParseError: {exc}"
    except (OSError, ValueError) as exc:  # UnsafeXmlError is a ValueError
        return "unreadable", f"{type(exc).__name__}: {exc}"
    return "unreadable", f"no XML element in the first {read} byte(s)"


@reads_export
def collect_xml_events(
    path: Path,
    source: HashedSnapshot,
    *,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None,
    stats: dict[str, object],
) -> Iterable[ArtifactRecord]:
    """Event rows of an exported XML file; ``stats`` receives the read outcome.

    An ``.xml`` file is only read as an event log when its first element says
    it is one (``stats["xml_shape"]``); anything else is left alone, so a UI
    resource with "event" in its name is never parsed as evidence and its
    reason stays distinguishable from a damaged export (``ParseError``).
    """
    shape, detail = exported_event_xml_shape(path, source)
    stats["xml_shape"] = shape
    if shape != "event-log":
        stats["error_type"] = "not-event-log-xml" if shape == "not-event-log" else "unreadable-xml"
        stats["error"] = detail
        return
    try:
        if source.size > XML_FILE_MAX_BYTES:
            raise UnsafeXmlError(f"XML file exceeds the {XML_FILE_MAX_BYTES:,}-byte limit")
        root = safe_xml_fromstring(source.read())
    except (ET.ParseError, UnsafeXmlError, OSError) as exc:
        record_export_read_error(stats, exc)
        return
    events = [root] if strip_namespace(root.tag) == "Event" else root.findall(".//{*}Event")
    source_hashes = source.hashes
    for index, event in enumerate(events):
        system = child_by_name(event, "System")
        event_data = child_by_name(event, "EventData")
        user_data = child_by_name(event, "UserData")
        rendering = child_by_name(event, "RenderingInfo")
        data = event_data_values(event_data)
        data_items = event_data_items(event_data)
        # Same-named (or colliding) Data elements cannot all live in the name->value map.
        data_lossy = len(data) != len(data_items)
        if user_data is not None:
            data.update(prefixed_xml_values(user_data, "UserData"))
            # The positional keys keep every element in document order; the
            # semantic names (Address, User, SessionID...) are what the native
            # EVTX decoder emits for the same UserData/EventXML, so both forms
            # of one event classify alike. The first occurrence of a name wins.
            for name, text in user_data_leaf_values(user_data):
                data.setdefault(f"UserData.{name}", text)
                data.setdefault(name, text)
        # The rendered sentence stays apart from the payload: an EventData item
        # that happens to be named "Message" is a data column, not the message.
        rendered_message = text_from_child(rendering, "Message")
        details = normalize_event_details(
            parser="windows-eventlog-xml",
            source_format="xml",
            source_path=path,
            source_index=index,
            source_hashes=source_hashes,
            provider_name=attr_from_child(system, "Provider", "Name"),
            provider_guid=attr_from_child(system, "Provider", "Guid"),
            event_id=text_from_child(system, "EventID"),
            record_id=text_from_child(system, "EventRecordID"),
            channel=text_from_child(system, "Channel"),
            level=text_from_child(system, "Level"),
            computer=text_from_child(system, "Computer"),
            event_created_at=attr_from_child(system, "TimeCreated", "SystemTime"),
            data=data,
            raw_preview=ET.tostring(event, encoding="unicode")[:2000],
            user_sid=attr_from_child(system, "Security", "UserID"),
            process_id=attr_from_child(system, "Execution", "ProcessID"),
            thread_id=attr_from_child(system, "Execution", "ThreadID"),
            task=text_from_child(system, "Task"),
            opcode=text_from_child(system, "Opcode"),
            keywords=text_from_child(system, "Keywords"),
            message_catalog=message_catalog,
            rendered_message=rendered_message,
        )
        if data_lossy:
            # ``data`` keeps the last value per name for single-value pivots; the
            # ordered items keep every element and the duplicated names flag it.
            details["event_data_items"] = data_items
            details["event_data_duplicate_names"] = duplicate_event_data_names(data_items)
        stats["rows_emitted"] = int(stats.get("rows_emitted") or 0) + 1
        yield event_record(path, "eventlog-event", details)


@reads_export
def collect_json_like_events(
    path: Path,
    source: HashedSnapshot,
    *,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None,
    stats: dict[str, object],
) -> Iterable[ArtifactRecord]:
    """Rows of an exported JSON/JSONL/NDJSON file.

    ``source_index`` is the parsed-row ordinal; JSONL/NDJSON rows also carry
    ``source_line_number`` (1-based physical line). Unparsable lines are
    counted with their line numbers in ``stats``.
    """
    source_hashes = source.hashes
    rows = iter_json_rows(path.suffix.lower(), stats, source)
    # 경로 힌트만으로는 node_modules/@aws-sdk/eventstream-handler-node/package.json 같은
    # 파일이 이벤트 내보내기로 잡힌다(EVENT_EXPORT_HINTS 의 "event" 가 경로 전체에서
    # 걸린다). 실제 사건 수집에서 eventlog-event 195건이 전부 npm package.json 이었다.
    # 앞쪽 몇 줄에 이벤트 신원이 하나도 없으면 이 파일은 이벤트 로그가 아니다.
    head: list[tuple[int | None, object]] = []
    for item in rows:
        head.append(item)
        if len(head) >= EVENT_EXPORT_IDENTITY_PROBE_ROWS:
            break
    if head and not any(mapping_has_event_identity(parsed) for _, parsed in head):
        stats["skipped_without_event_identity"] = True
        stats["skipped_reason"] = "no-event-identity-in-first-rows"
        stats["identity_probe_rows"] = len(head)
        return
    for index, (line_number, parsed) in enumerate(itertools.chain(head, rows)):
        # "\ud800"-style escapes decode to surrogates UTF-8 output cannot hold: keep the escape text.
        row, escaped = escape_lone_surrogates(parsed)
        details = details_from_mapping(
            row,  # type: ignore[arg-type]
            parser=guess_parser_name(row, path),  # type: ignore[arg-type]
            source_format=path.suffix.lower().lstrip("."),
            source_path=path,
            source_index=index,
            source_hashes=source_hashes,
            message_catalog=message_catalog,
        )
        if line_number is not None:
            details["source_line_number"] = line_number
        if escaped:
            details["export_lone_surrogate_escapes"] = escaped
            details["caution_labels"] = [*(details.get("caution_labels") or []), LONE_SURROGATE_ESCAPE_CAUTION_LABEL]
        artifact_type = "eventlog-detection" if is_detection_row(details) else "eventlog-event"
        stats["rows_emitted"] = int(stats.get("rows_emitted") or 0) + 1
        yield event_record(path, artifact_type, details)


@reads_export
def collect_csv_events(
    path: Path,
    source: HashedSnapshot,
    *,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None,
    stats: dict[str, object],
) -> Iterable[ArtifactRecord]:
    """Rows of an exported CSV file; a read/decode error is recorded in ``stats``."""
    source_hashes = source.hashes
    try:
        with open_export_text(source, newline="") as handle:
            reader = csv.DictReader(handle, restkey="Message")
            if reader.fieldnames:
                reader.fieldnames = [EVENT_VIEWER_KO_HEADERS.get(name.strip(), name) for name in reader.fieldnames]
            # JSON 쪽과 같은 이유: 머리글에 이벤트 신원이 하나도 없으면 이벤트 내보내기가 아니다.
            if reader.fieldnames and not mapping_has_event_identity(dict.fromkeys(reader.fieldnames)):
                stats["skipped_without_event_identity"] = True
                stats["skipped_reason"] = "no-event-identity-in-header"
                return
            for index, row in enumerate(reader):
                if isinstance(row.get("Message"), list):
                    row["Message"] = ",".join(row["Message"])
                details = details_from_mapping(
                    row,
                    parser=guess_parser_name(row, path),
                    source_format="csv",
                    source_path=path,
                    source_index=index,
                    source_hashes=source_hashes,
                    message_catalog=message_catalog,
                )
                artifact_type = "eventlog-detection" if is_detection_row(details) else "eventlog-event"
                stats["rows_emitted"] = int(stats.get("rows_emitted") or 0) + 1
                yield event_record(path, artifact_type, details)
    except (OSError, UnicodeError, csv.Error) as exc:
        record_export_read_error(stats, exc)


EVENTLOG_EXPORT_FAILED_LOCATIONS_MAX = 200


EVENT_VIEWER_KO_HEADERS = {
    "수준": "Level",
    "날짜 및 시간": "Date and Time",
    "원본": "Source",
    "이벤트 ID": "Event ID",
    "작업 범주": "Task Category",
}


def open_export_text(source: HashedSnapshot, *, newline: str) -> TextIO:
    """Text stream of an export: UTF-16 with a BOM (PowerShell ``>``/``Out-File``), else UTF-8."""
    stream = source.open()
    head = stream.read(2)
    stream.seek(0)
    return io.TextIOWrapper(stream, encoding="utf-16" if head in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", newline=newline)


def record_export_read_error(stats: dict[str, object], exc: BaseException) -> None:
    stats["error_type"] = type(exc).__name__
    stats["error"] = str(exc)


def record_export_row_failure(stats: dict[str, object], location: Mapping[str, object]) -> None:
    stats["rows_failed"] = int(stats.get("rows_failed") or 0) + 1
    locations = stats.setdefault("failed_locations", [])
    if isinstance(locations, list) and len(locations) < EVENTLOG_EXPORT_FAILED_LOCATIONS_MAX:
        locations.append(dict(location))


def build_eventlog_export_file_record(path: Path, *, stats: Mapping[str, object]) -> ArtifactRecord:
    """``eventlog-file`` row of an exported XML/JSON/JSONL/CSV file.

    Carries the file's SHA-256 (triage event rows omit per-file hashes and
    link here by ``source_path``) and the read outcome: an unreadable file or
    unparsable rows make it a parser-error row naming the file, the cause and
    the missing row count (unknown when the file could not be read at all).
    """
    resolved = resolved_path_text(path)
    try:
        size: int | None = path.stat().st_size
    except OSError:
        size = None
    emitted = int(stats.get("rows_emitted") or 0)
    failed = int(stats.get("rows_failed") or 0)
    error_type = str(stats.get("error_type") or "")
    error = str(stats.get("error") or "")
    locations = list(stats.get("failed_locations") or [])
    if error_type:
        status = "partial" if emitted else "unreadable"
    else:
        status = "partial" if failed else "complete"
    details: dict[str, object] = {
        "parser": "windows-eventlog-export-inventory",
        "parser_version": PARSER_VERSION,
        "coverage_status": "detected",
        "reportability": "inventory-only",
        "source_path": resolved,
        "source_format": path.suffix.lower().lstrip("."),
        "source_hashes": stats.get("source_hashes") or {},
        "size": size,
        "channel_hint": channel_hint_from_path(path),
        "export_read_status": status,
        "export_row_count": emitted,
        "export_failed_row_count": failed,
        "export_failed_locations": locations,
        "export_failed_locations_truncated": failed > len(locations),
        # A file that failed to read (or stopped mid-way) hides an unknown number of rows.
        "export_missing_row_count": None if error_type else failed,
        "export_missing_row_count_status": "unknown-read-error" if error_type else "exact",
    }
    if stats.get("skipped_without_event_identity"):
        details["export_read_status"] = "not-an-event-log"
        details["export_skipped_reason"] = stats.get("skipped_reason")
    xml_shape = str(stats.get("xml_shape") or "")
    # An .xml that is not an event log at all stays apart from an event log
    # export that is damaged (ParseError): both are reported, for different
    # reasons, and nothing is hidden by the first one.
    not_event_log = bool(xml_shape) and xml_shape != "event-log"
    if xml_shape:
        details["export_xml_shape"] = xml_shape
    if not_event_log:
        details["export_missing_row_count"] = 0
        details["export_missing_row_count_status"] = "not-an-event-log"
    if status != "complete":
        cause = f"{error_type}: {error}" if error_type else f"{failed} unparsable row(s)"
        missing = "an unknown number of" if error_type else str(failed)
        tail = "not read as an event log" if not_event_log else f"{missing} event row(s) not read ({emitted} read)"
        details.update(
            {
                "parser_error": True,
                "error_type": error_type or "unparsable-export-rows",
                "error": f"{path.name}: {cause}; {tail}",
            }
        )
    return ArtifactRecord(
        provider=WindowsEventLogProvider.name,
        artifact_type="eventlog-file",
        path=resolved,
        supported=False,
        details=details,
    )


def collect_native_evtx_events(
    path: Path,
    *,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    structure_rows: bool = True,
    record_detail: str = EVENTLOG_RECORD_DETAIL_FULL,
    stats: dict[str, int] | None = None,
    native_decoder: object = None,
    read_hashes: dict[str, str] | None = None,
) -> Iterable[ArtifactRecord]:
    """Yield native EVTX rows, walking the file chunk by chunk (no record cap).

    Every record of every chunk is visited in file order with one 64 KiB
    chunk held in memory at a time. Live records (active chunks, header walk
    up to the free-space offset) are decoded with the chunk BinXML decoder;
    slack hits and records of inactive chunks are decoded too and labelled
    (``evtx_record_state``). A slack/inactive copy of a live record id is a
    duplicate, not an event: it is counted (``slack_duplicate_count``) and
    only emitted as an ``eventlog-record-candidate`` structure row.
    Regions without a chunk header fall back to the legacy record scan.

    ``structure_rows=False`` suppresses the ``eventlog-chunk`` and
    ``eventlog-record-candidate`` structural rows (still counted in
    ``stats``). ``record_detail="triage"`` skips the per-event report/
    citation/readiness blocks that the triage projection drops anyway.

    ``native_decoder`` (the ``rapidcore_native`` module, see
    :mod:`.evtx_engine`) decodes chunks with the Rust port of
    ``EvtxChunkDecoder``; the rows are identical to the Python decoder's.
    """
    counters = stats if stats is not None else {}
    full_detail = record_detail != EVENTLOG_RECORD_DETAIL_TRIAGE

    def bump(key: str, amount: int = 1) -> None:
        counters[key] = counters.get(key, 0) + amount

    try:
        with open_evtx_binary_view(path) as blob:
            if not blob_startswith(blob, EVTX_FILE_SIGNATURE):
                counters["invalid_file_signature"] = 1
                return
            # WHY: digest of the mapping the records are decoded from, not of a second open of the evidence path.
            source_hashes = {"sha256": sha256_of_view(blob)}
            if read_hashes is not None:
                read_hashes.update(source_hashes)
            file_header = native_evtx_file_header(blob)
            declared_chunks = read_u16(blob, 42)
            active_chunks = native_evtx_active_chunk_count(blob, declared_chunks)
            # Header-declared active range vs bytes actually present: a file cut
            # short (copy/acquisition loss) must not report a complete walk.
            declared_end = EVTX_FILE_HEADER_SIZE + declared_chunks * EVTX_CHUNK_SIZE
            counters["declared_chunk_count"] = declared_chunks
            counters["undeclared_active_chunk_count"] = active_chunks - declared_chunks
            counters["declared_end_offset"] = declared_end
            counters["data_end_offset"] = len(blob)
            counters["missing_declared_byte_count"] = max(0, declared_end - len(blob))
            walked_active_chunks: set[int] = set()
            live_ids = native_evtx_live_record_ids(blob, active_chunks)
            first_live_id = min(live_ids) if live_ids else 0
            last_live_id = max(live_ids) if live_ids else 0
            recovered_ids: set[int] = set()
            context = NativeEvtxFileContext(
                path=path,
                blob=blob,
                source_hashes=source_hashes,
                file_header=file_header,
                message_catalog=message_catalog,
                full_detail=full_detail,
                filetime_upper_bound=filetime_now_plus_one_day(),
            )
            source_index = 0
            for kind, first, second in iter_native_evtx_regions(blob):
                if kind == "gap":
                    for candidate in iter_evtx_record_candidates(blob, start=first, end=second):
                        if not candidate.parseable:
                            bump("candidate_count")
                            if structure_rows:
                                yield native_evtx_record_candidate_record(path, source_index, source_hashes, blob, candidate)
                            source_index += 1
                            continue
                        record = build_native_evtx_event_record(
                            context,
                            source_index=source_index,
                            candidate=candidate,
                            record_state=EVTX_RECORD_STATE_UNCHUNKED,
                            decoded=None,
                            decode_error="",
                            chunk_header=None,
                            counters=counters,
                        )
                        source_index += 1
                        yield record
                    continue
                chunk_index, chunk_offset = first, second
                chunk = bytes(blob[chunk_offset : chunk_offset + EVTX_CHUNK_SIZE])
                active = chunk_index < active_chunks
                bump("chunk_count")
                bump("active_chunk_count" if active else "inactive_chunk_count")
                if active:
                    walked_active_chunks.add(chunk_index)
                    if len(chunk) < EVTX_CHUNK_SIZE:
                        bump("short_active_chunk_count")
                chunk_header = native_evtx_chunk_header(chunk, chunk_offset)
                if structure_rows:
                    chunk_row = native_evtx_chunk_record(
                        path,
                        chunk_index,
                        source_hashes,
                        blob,
                        {
                            "chunk_offset": chunk_offset,
                            "chunk_blob": chunk,
                            "declared_chunk_count": declared_chunks,
                            "chunk_index": chunk_index,
                        },
                    )
                    chunk_row.details["evtx_chunk_active"] = active
                    yield chunk_row
                decoder = (
                    NativeEvtxChunkDecoder(native_decoder, chunk, render_xml=full_detail)
                    if native_decoder is not None
                    else EvtxChunkDecoder(chunk)
                )
                context.chunk_cache = None
                for slot in iter_evtx_chunk_record_slots(chunk, active=active):
                    absolute = chunk_offset + slot.relative_offset
                    if not slot.parseable:
                        bump("candidate_count")
                        if structure_rows:
                            preview = chunk[slot.relative_offset : slot.relative_offset + 4096]
                            candidate = NativeEvtxRecordCandidate(
                                absolute, slot.declared_size, preview, False, slot.reason, len(blob) - absolute
                            )
                            yield native_evtx_record_candidate_record(path, source_index, source_hashes, blob, candidate)
                        source_index += 1
                        continue
                    record_blob = chunk[slot.relative_offset : slot.relative_offset + slot.declared_size]
                    record_id = read_u64(record_blob, 8)
                    if slot.state != EVTX_RECORD_STATE_LIVE:
                        if record_id in live_ids or record_id in recovered_ids:
                            bump("slack_duplicate_count")
                            if structure_rows:
                                yield native_evtx_slack_duplicate_record(
                                    context,
                                    source_index=source_index,
                                    offset=absolute,
                                    record_blob=record_blob,
                                    record_state=slot.state,
                                    duplicate_of_live=record_id in live_ids,
                                )
                            source_index += 1
                            continue
                        recovered_ids.add(record_id)
                    candidate = NativeEvtxRecordCandidate(
                        absolute, slot.declared_size, record_blob, True, slot.reason, len(blob) - absolute
                    )
                    decode_error = ""
                    try:
                        decoded: dict[str, object] | None = decoder.decode_record(slot.relative_offset, slot.declared_size)
                    except (EvtxDecodeError, IndexError, struct.error, ValueError, RecursionError, UnicodeError) as exc:
                        decoded = None
                        decode_error = f"{type(exc).__name__}: {exc}"[:200]
                    record = build_native_evtx_event_record(
                        context,
                        source_index=source_index,
                        candidate=candidate,
                        record_state=slot.state,
                        decoded=decoded,
                        decode_error=decode_error,
                        chunk_header=chunk_header,
                        counters=counters,
                        chunk=chunk,
                    )
                    if slot.state != EVTX_RECORD_STATE_LIVE and isinstance(record.details, dict):
                        position = evtx_record_id_position(record_id, first_live_id, last_live_id)
                        record.details["evtx_record_id_position"] = position
                        if position == EVTX_RECORD_ID_STALE_BELOW_FIRST:
                            bump("stale_below_first_record_count")
                    source_index += 1
                    yield record
                counters["template_parse_count"] = counters.get("template_parse_count", 0) + decoder.template_parse_count
                if isinstance(decoder, NativeEvtxChunkDecoder) and decoder.used_python:
                    count_python_fallback(counters, decoder, chunk_index=chunk_index, chunk_offset=chunk_offset)
            missing_chunks = [index for index in range(declared_chunks) if index not in walked_active_chunks]
            counters["missing_declared_chunk_count"] = len(missing_chunks)
            counters["first_missing_declared_chunk_index"] = missing_chunks[0] if missing_chunks else -1
    except OSError as exc:
        counters["read_error_errno"] = exc.errno or errno.EIO


EVTX_RECORD_ID_STALE_BELOW_FIRST = "stale-below-first"
EVTX_RECORD_ID_WITHIN_LIVE = "within-live-range"
EVTX_RECORD_ID_ABOVE_LAST = "above-last-live"


def evtx_record_id_position(record_id: int, first_live_id: int, last_live_id: int) -> str:
    """Where a recovered (slack/inactive) record id sits relative to the live record id range.

    ``stale-below-first``: older than the oldest live record (ring-buffer residue already
    overwritten in the live log), distinguishable from in-range deleted/slack copies.
    """
    if not first_live_id:
        return "no-live-records"
    if not record_id:
        return "unknown"
    if record_id < first_live_id:
        return EVTX_RECORD_ID_STALE_BELOW_FIRST
    if record_id > last_live_id:
        return EVTX_RECORD_ID_ABOVE_LAST
    return EVTX_RECORD_ID_WITHIN_LIVE


@dataclasses.dataclass
class NativeEvtxFileContext:
    path: Path
    blob: bytes | mmap.mmap
    source_hashes: Mapping[str, str]
    file_header: Mapping[str, object]
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None
    full_detail: bool
    filetime_upper_bound: int
    previous_record_id: int | None = None
    chunk_cache: object = None
    legacy_chunk_offset: int = -1
    legacy_chunk_data: bytes = b""
    legacy_template_cache: dict = dataclasses.field(default_factory=dict)


def native_evtx_slack_duplicate_record(
    context: NativeEvtxFileContext,
    *,
    source_index: int,
    offset: int,
    record_blob: bytes,
    record_state: str,
    duplicate_of_live: bool,
) -> ArtifactRecord:
    record_id = read_u64(record_blob, 8)
    filetime = read_u64(record_blob, 16)
    timestamp_status = evtx_filetime_status(filetime, context.filetime_upper_bound)
    details = {
        "parser": "windows-eventlog-evtx-native-candidate",
        "parser_version": PARSER_VERSION,
        "coverage_status": "slack-duplicate-of-live-record" if duplicate_of_live else "slack-duplicate-of-recovered-record",
        "reportability": "inventory-only",
        "evidence_strength": "evtx-slack-copy",
        "source_path": resolved_path_text(context.path),
        "source_format": "evtx",
        "source_index": source_index,
        "record_id": str(record_id or ""),
        "timestamp": "",
        "timestamp_filetime": filetime,
        "timestamp_100ns": filetime_to_iso_100ns(filetime),
        "timestamp_status": timestamp_status,
        "evtx_record_offset": offset,
        "evtx_record_size": len(record_blob),
        "evtx_record_sha256": hashlib.sha256(record_blob).hexdigest(),
        "evtx_record_state": record_state,
        "evtx_recovery_status": "slack-duplicate-of-live-record" if duplicate_of_live else "slack-duplicate-of-recovered-record",
        "evtx_allocation_status": "slack-or-deleted-candidate" if record_state == EVTX_RECORD_STATE_SLACK else "inactive-chunk",
        "duplicate_of_live_record": duplicate_of_live,
        "validation_required": True,
        "note_ko": "같은 레코드 ID의 정상(live) 레코드가 있어 이벤트로 세지 않은 슬랙 사본입니다.",
    }
    return event_record(context.path, "eventlog-record-candidate", details)


_EVENT_DATA_KEY_BAD_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\ufffd\uffff]")


def valid_event_data_key(name: str) -> bool:
    """EventData ``Name`` attribute check: provider names may hold spaces/punctuation
    ("Error Code", "CurrentTime(UTC)"), but never control/replacement characters or
    binary-length garbage decoded from slack."""
    return bool(name) and len(name) <= 128 and name.isprintable() and not _EVENT_DATA_KEY_BAD_CHARS_RE.search(name)


_EMPTY_NAME_DUPLICATE_RE = re.compile(r"^_\d+$")


def sanitize_event_data_keys(event_data: Mapping[str, object]) -> tuple[dict[str, object], list[str], dict[str, str]]:
    """Map invalid EventData key names to ``data_N`` (N = field position).

    Invalid: control/replacement characters, empty, over-long, or a
    de-duplicated empty name (``_2``). Such records come from templates whose
    name offsets do not resolve to NameString headers (e.g. recycled-chunk
    templates of Microsoft-Windows-Servicing event 2 in Setup.evtx); the row
    is labelled ``event_data_key_status: template-undecoded``.

    Returns ``(fields, invalid_keys, renamed)``: ``invalid_keys`` lists the ``data_N`` names that
    replaced invalid keys (``key_invalid``), ``renamed`` maps original -> replacement.
    """
    fields: dict[str, object] = {}
    invalid: list[str] = []
    renamed: dict[str, str] = {}
    for position, (key, value) in enumerate(event_data.items()):
        name = str(key)
        # ``_2``/``_3`` are de-duplicated empty names (``_evtx_unique_key``).
        if not valid_event_data_key(name) or _EMPTY_NAME_DUPLICATE_RE.match(name):
            replacement = f"data_{position}"
            while replacement in event_data or replacement in fields:
                replacement += "_"
            renamed[name] = replacement
            invalid.append(replacement)
            name = replacement
        fields[name] = value
    return fields, invalid, renamed


def native_evtx_decoded_parts(decoded: Mapping[str, object], *, render_xml: bool = True) -> dict[str, object]:
    """Legacy-compatible ``binxml`` / promoted-field blocks from a decoded record."""
    system_fields = dict(decoded.get("system_fields") or {})
    event_data, invalid_keys, renamed = sanitize_event_data_keys(dict(decoded.get("event_data") or {}))
    sequence = [
        {**item, "name": renamed.get(str(item.get("name") or ""), str(item.get("name") or ""))}
        if isinstance(item, Mapping)
        else item
        for item in list(decoded.get("event_data_sequence") or [])
    ]
    source = str(decoded.get("event_data_source") or "")
    value_fields: list[dict[str, object]] = []
    for key, value in system_fields.items():
        value_fields.append(
            {
                "element": key,
                "element_path": f"Event/System/{key}",
                "text": value,
                "confidence": "binxml-template-substitution",
            }
        )
    for item in sequence:
        value_fields.append(
            {
                "element": str(item.get("name") or ""),
                "element_path": str(item.get("path") or ""),
                "text": str(item.get("value") or ""),
                "value_type": str(item.get("value_type") or ""),
                "confidence": "binxml-template-substitution",
            }
        )
    values_by_name: dict[str, list[str]] = {}
    for item in sequence:
        values_by_name.setdefault(str(item.get("name") or ""), []).append(str(item.get("value") or ""))
    user_data_fields = {f"UserData.{key}": value for key, value in event_data.items()} if source == "UserData" else {}
    root = decoded.get("root")
    if render_xml and isinstance(root, EvtxElement):
        rendered = render_evtx_element_xml(root)
    elif render_xml and "rendered_xml" in decoded:
        # Native decoder: the same render_evtx_element_xml text, built in Rust.
        rendered = str(decoded["rendered_xml"])
    else:
        # Triage rows drop the XML preview; a compact Name=Value preview is enough.
        rendered = "; ".join(f"{key}={value}" for key, value in event_data.items() if value)[:2000]
    template_ids = [f"chunk-template@0x{int(item):x}" for item in decoded.get("template_offsets") or []]
    substitution_count = int(decoded.get("substitution_count") or 0)
    binxml = {
        "status": EVTX_DECODED_BINXML_STATUS,
        "decoder_version": EVTX_NATIVE_DECODER_VERSION,
        "version": {},
        "token_counts": [],
        "elements": [],
        "value_fields": value_fields[:200],
        "value_field_map": {str(item["element_path"]): [str(item["text"])] for item in value_fields if item.get("text")},
        "decoded_value_type_counts": counter_items(Counter(str(item.get("value_type") or "unknown") for item in sequence)),
        "template_values": [],
        "template_ids": template_ids,
        "template_value_count": substitution_count,
        "template_substitution_count": substitution_count,
        "rendered_preview": rendered,
        "token_count": 0,
        "unsupported_token_count": 0,
        "warnings": [],
    }
    flat_fields: dict[str, str] = {}
    for key, value in system_fields.items():
        flat_fields.setdefault(key, value)
    for key, value in event_data.items():
        flat_fields.setdefault(key, value)
    promoted = {
        "system_fields": system_fields,
        "event_data_fields": event_data,
        "event_data_invalid_keys": invalid_keys,
        "event_data_sequence": sequence[:200],
        "event_data_values_by_name": values_by_name,
        "user_data_fields": user_data_fields,
        "flat_fields": flat_fields,
    }
    return {"binxml": binxml, "promoted": promoted, "rendered": rendered, "event_data_source": source}


def build_native_evtx_event_record(
    context: NativeEvtxFileContext,
    *,
    source_index: int,
    candidate: NativeEvtxRecordCandidate,
    record_state: str,
    decoded: Mapping[str, object] | None,
    decode_error: str,
    chunk_header: Mapping[str, object] | None,
    counters: dict[str, int],
    chunk: bytes | None = None,
) -> ArtifactRecord:
    path = context.path
    blob = context.blob
    offset = candidate.offset
    record_blob = candidate.record_blob
    record_id = read_u64(record_blob, 8)
    header_filetime = read_u64(record_blob, 16)
    timestamp_source = "record-header"
    payload = record_blob[EVTX_RECORD_HEADER_SIZE:]
    if decoded is not None:
        parts = native_evtx_decoded_parts(decoded, render_xml=context.full_detail)
        binxml = parts["binxml"]
        binxml_promoted = parts["promoted"]
        system_fields = binxml_promoted["system_fields"]
        system_decode = {
            "profile_version": "evtx-system-decode-v2",
            "status": "decoded" if system_fields else "decoded-without-system-fields",
            "system_fields": system_fields,
            "event_data_fields": binxml_promoted["event_data_fields"],
            "substitution_count": int(decoded.get("substitution_count") or 0),
            "warnings": [],
        }
        searchable_strings = unique_texts(
            [*system_fields.values(), *binxml_promoted["event_data_fields"].values()]
        )
        event_data = binxml_promoted["event_data_fields"]
        native_indicators = {
            "provider_name": str(system_fields.get("ProviderName") or ""),
            "channel": str(system_fields.get("Channel") or "") or channel_hint_from_path(path),
            "channel_hint_source": "binxml-system" if system_fields.get("Channel") else "filename",
            "computer": str(system_fields.get("Computer") or ""),
            "command_line": first_promoted_value(event_data, "CommandLine", "ProcessCommandLine", "ScriptBlockText"),
            "process_name": first_promoted_value(event_data, "NewProcessName", "ProcessName", "Image"),
            "source_ip": first_promoted_value(event_data, "IpAddress", "SourceAddress", "SourceIp", "SourceNetworkAddress"),
            "string_count": len(searchable_strings),
            "promoted_system_field_count": len(system_fields),
            "promoted_event_data_field_count": len(event_data),
            "field_source": "decoded-binxml",
        }
        raw_preview = str(parts["rendered"])[:2000]
        system_raw = decoded.get("system_raw") if isinstance(decoded.get("system_raw"), Mapping) else {}
        created_raw = system_raw.get("TimeCreated")
        if isinstance(created_raw, int) and not isinstance(created_raw, bool):
            created_filetime = created_raw
            timestamp_source = "System/TimeCreated"
        else:
            created_filetime = header_filetime
        counters["decoded_record_count"] = counters.get("decoded_record_count", 0) + 1
        event_data_source = str(parts["event_data_source"])
    else:
        binxml = parse_native_evtx_binxml(payload)
        chunk_data = chunk if chunk is not None else b""
        relative = offset - int(chunk_header.get("chunk_offset") or 0) if chunk_header else -1
        if chunk is None and offset >= EVTX_FILE_HEADER_SIZE:
            chunk_offset = EVTX_FILE_HEADER_SIZE + ((offset - EVTX_FILE_HEADER_SIZE) // EVTX_CHUNK_SIZE) * EVTX_CHUNK_SIZE
            if chunk_offset != context.legacy_chunk_offset:
                context.legacy_chunk_data = bytes(blob[chunk_offset : min(len(blob), chunk_offset + EVTX_CHUNK_SIZE)])
                context.legacy_chunk_offset = chunk_offset
                context.legacy_template_cache = {}
            chunk_data = context.legacy_chunk_data
            relative = offset - chunk_offset
        system_decode = (
            decode_evtx_system_section(chunk_data, relative, template_cache=context.legacy_template_cache)
            if chunk_data and relative >= 0
            else {"profile_version": "evtx-system-decode-v1", "status": "not-attempted", "system_fields": {}, "value_fields": []}
        )
        decoded_fields = system_decode.get("value_fields")
        if isinstance(decoded_fields, list) and decoded_fields:
            existing_fields = binxml.get("value_fields")
            binxml = {
                **binxml,
                "value_fields": [*decoded_fields, *(existing_fields if isinstance(existing_fields, list) else [])],
            }
        binxml_promoted = native_evtx_promoted_fields(binxml)
        extracted_strings = extract_utf16le_strings(payload)
        binxml_strings = [str(item.get("text") or "") for item in binxml.get("value_fields", []) if item.get("text")]
        searchable_strings = unique_texts([*binxml_strings, *extracted_strings])
        native_indicators = merge_native_evtx_promoted_fields(
            native_evtx_indicators(searchable_strings, path),
            binxml_promoted,
        )
        native_indicators["field_source"] = "legacy-token-scan"
        raw_preview = str(binxml.get("rendered_preview") or "") or native_evtx_message_preview(native_indicators, searchable_strings)
        created_filetime = header_filetime
        counters["fallback_record_count"] = counters.get("fallback_record_count", 0) + 1
        if decode_error:
            counters["decode_error_count"] = counters.get("decode_error_count", 0) + 1
        event_data_source = ""
    system_fields = binxml_promoted.get("system_fields") if isinstance(binxml_promoted.get("system_fields"), Mapping) else {}
    if chunk_header is not None:
        chunk_context = native_evtx_chunk_context_from_header(chunk_header, offset, len(record_blob))
    else:
        chunk_context = native_evtx_chunk_context(blob, offset, len(record_blob))
    grammar_profile = (
        native_evtx_binxml_grammar_coverage_profile(binxml)
        if context.full_detail or decoded is None
        else {"profile_version": NATIVE_EVTX_GRAMMAR_PROFILE_VERSION, "status": "decoded-grammar-not-profiled-in-triage"}
    )
    integrity = native_evtx_record_integrity(record_blob, offset)
    binxml_status = str(binxml.get("status") or NATIVE_EVTX_BINXML_STATUS)
    recovery_context = native_evtx_recovery_context(candidate, integrity, chunk_context, binxml_status)
    if record_state == EVTX_RECORD_STATE_INACTIVE and recovery_context["status"] == "recoverable-record":
        recovery_context["status"] = "slack-or-deleted-record-candidate"
        recovery_context["validation_required"] = True
        labels = recovery_context.setdefault("caution_labels", [])
        if isinstance(labels, list):
            labels.extend(["inactive-chunk-record", "do-not-report-without-validation"])
    recovery_evidence = native_evtx_recovery_evidence(candidate, integrity, chunk_context, recovery_context, binxml_status)
    recovery_validation_profile = native_evtx_recovery_validation_profile(recovery_context, recovery_evidence)
    timestamp_status = evtx_filetime_status(created_filetime, context.filetime_upper_bound)
    if record_state in EVTX_SEQUENCED_RECORD_STATES:
        sequence = native_evtx_sequence(record_id, context.previous_record_id)
        context.previous_record_id = record_id or context.previous_record_id
        counter_key = "live_record_count" if record_state == EVTX_RECORD_STATE_LIVE else f"{record_state}_record_count"
        counters[counter_key] = counters.get(counter_key, 0) + 1
    else:
        sequence = {"status": f"not-sequenced-{record_state}", "previous_record_id": "", "gap": 0}
        counters[f"{record_state}_record_count"] = counters.get(f"{record_state}_record_count", 0) + 1
    if timestamp_status != "ok":
        counters["timestamp_out_of_range_count"] = counters.get("timestamp_out_of_range_count", 0) + 1
    parameter_candidates = native_evtx_parameter_candidates(native_indicators, binxml) if decoded is None else []
    field_fidelity = EVTX_DECODED_FIELD_FIDELITY if decoded is not None else native_evtx_field_fidelity(binxml_status)
    validation_required = native_evtx_validation_required(binxml_status, recovery_context)
    validation_reasons = native_evtx_validation_reasons(binxml_status, recovery_context)
    if timestamp_status != "ok":
        validation_required = True
        validation_reasons = [*validation_reasons, f"timestamp-{timestamp_status}"]
    # WHY: Display, precision, ordering, and validation must share one timestamp source.
    # Legacy text tokens in binxml_system_fields remain separate evidence.
    timestamp_iso = filetime_to_iso(created_filetime)
    event_created_at = timestamp_iso if timestamp_status == "ok" else ""
    data: dict[str, object] = {
        "evtx_parse_status": "native-binary-decoded" if decoded is not None else "native-binary-partial",
        "evtx_reader_strategy": NATIVE_EVTX_READER_STRATEGY,
        "evtx_native_parse_scope": NATIVE_EVTX_PARSE_SCOPE,
        "evtx_decoder_version": EVTX_NATIVE_DECODER_VERSION if decoded is not None else "legacy-token-scan",
        "evtx_decode_error": decode_error,
        "evtx_record_state": record_state,
        "evtx_binxml_status": binxml_status,
        "evtx_field_fidelity": field_fidelity,
        "evtx_binxml": binxml,
        "binxml_system_fields": dict(system_fields),
        "binxml_event_data_fields": dict(binxml_promoted.get("event_data_fields") or {}),
        "event_data_invalid_keys": list(binxml_promoted.get("event_data_invalid_keys") or []),
        "event_data_key_invalid": bool(binxml_promoted.get("event_data_invalid_keys")),
        **({"event_data_key_status": "template-undecoded"} if binxml_promoted.get("event_data_invalid_keys") else {}),
        "binxml_event_data_sequence": list(binxml_promoted.get("event_data_sequence") or []),
        "binxml_event_data_values_by_name": dict(binxml_promoted.get("event_data_values_by_name") or {}),
        "binxml_user_data_fields": dict(binxml_promoted.get("user_data_fields") or {}),
        "event_data_source": event_data_source,
        "evtx_record_offset": offset,
        "evtx_recovery_status": recovery_context["status"],
        "evtx_allocation_status": recovery_context["allocation_status"],
        "native_message_preview": raw_preview,
        "ProviderName": native_indicators.get("provider_name", ""),
        "Channel": native_indicators.get("channel", ""),
        "Computer": native_indicators.get("computer", ""),
    }
    data.update(dict(binxml_promoted.get("flat_fields") or {}))
    # WHY: UserData of an EVTX record may reuse a System name (event 104: Channel is the cleared log, not its own).
    data.update({key: value for key, value in dict(binxml_promoted.get("user_data_fields") or {}).items() if key[9:] in system_fields})
    provider_name = str(native_indicators.get("provider_name") or "")
    channel = str(native_indicators.get("channel") or "")
    computer = str(native_indicators.get("computer") or "")
    details = normalize_event_details(
        parser="windows-eventlog-evtx-native",
        source_format="evtx",
        source_path=path,
        source_index=source_index,
        source_hashes=context.source_hashes,
        provider_name=provider_name,
        provider_guid=str(system_fields.get("ProviderGuid") or ""),
        event_id=str(system_fields.get("EventID") or ""),
        record_id=str(system_fields.get("EventRecordID") or record_id or ""),
        channel=channel,
        level=str(system_fields.get("Level") or ""),
        computer=computer,
        event_created_at=event_created_at,
        data=data,
        raw_preview=raw_preview,
        user_sid=str(system_fields.get("UserID") or ""),
        process_id=str(system_fields.get("ProcessID") or ""),
        thread_id=str(system_fields.get("ThreadID") or ""),
        task=str(system_fields.get("Task") or ""),
        opcode=str(system_fields.get("Opcode") or ""),
        keywords=str(system_fields.get("Keywords") or ""),
        message_catalog=context.message_catalog,
    )
    details.update(data)
    details.update(
        {
            "event_id_qualifiers": str(system_fields.get("EventIDQualifiers") or ""),
            "provider_guid": str(system_fields.get("ProviderGuid") or ""),
            "event_version": str(system_fields.get("Version") or ""),
            "timestamp_filetime": created_filetime,
            "timestamp_100ns": filetime_to_iso_100ns(created_filetime),
            "timestamp_utc_ticks": created_filetime,
            "timestamp_utc_basis": "filetime",
            "timestamp_status": timestamp_status,
            "timestamp_source": timestamp_source,
            "record_header_filetime": header_filetime,
            "evtx_chunk_active": record_state in {EVTX_RECORD_STATE_LIVE, EVTX_RECORD_STATE_SLACK},
            "evtx_validation_required": validation_required,
            "evtx_validation_reasons": validation_reasons,
            "evtx_validation_guidance": (
                "Use an EVTX-capable parser export such as EvtxECmd, Hayabusa, Chainsaw, or "
                "Velociraptor when report-grade Event/System/EventData field fidelity is required."
            ),
            "evtx_validation_checks": native_evtx_validation_checks(integrity, chunk_context, recovery_context, binxml),
            "evtx_validation_matrix": native_evtx_validation_matrix(integrity, chunk_context, recovery_context, binxml),
            "evtx_binxml_grammar_coverage_profile": grammar_profile,
            "evtx_binxml_grammar_coverage_profile_hash": stable_eventlog_json_sha256(grammar_profile),
            "evtx_system_decode": {key: value for key, value in system_decode.items() if key != "value_fields"},
            "evtx_file_header": dict(context.file_header),
            "evtx_chunk_context": chunk_context,
            "evtx_record_size": len(record_blob),
            "evtx_record_sha256": hashlib.sha256(record_blob).hexdigest(),
            "evtx_record_integrity": integrity,
            "evtx_recovery_context": recovery_context,
            "evtx_recovery_evidence": recovery_evidence,
            "evtx_recovery_validation_profile": recovery_validation_profile,
            "evtx_native_capabilities": NATIVE_EVTX_CAPABILITIES,
            "evtx_record_sequence": sequence,
            "validation_required": validation_required,
            "caution_labels": list(recovery_context["caution_labels"]) if validation_required else [],
            "extracted_strings": searchable_strings[:MAX_NATIVE_EVTX_STRINGS],
            "extracted_string_count": len(searchable_strings),
            "native_indicators": native_indicators,
            "parameter_candidates": parameter_candidates,
        }
    )
    if decoded is None and event_created_at and system_fields.get("TimeCreated"):
        legacy_timestamp = normalize_timestamp(system_fields["TimeCreated"])
        if legacy_timestamp != details["timestamp"]:
            details["evtx_legacy_display_timestamp"] = legacy_timestamp
    if timestamp_status != "ok":
        details["timestamp_raw_iso"] = timestamp_iso
        details["caution_labels"] = [*details["caution_labels"], f"timestamp-{timestamp_status}"]
    lone_surrogates = int(decoded.get("lone_surrogate_references") or 0) if decoded is not None else 0
    if lone_surrogates:
        details["evtx_lone_surrogate_references"] = lone_surrogates
        details["caution_labels"] = [*details["caution_labels"], LONE_SURROGATE_CAUTION_LABEL]
    details["parser_confidence"] = native_evtx_confidence(details)
    details["evtx_report_grade_assessment"] = native_evtx_report_grade_assessment(details)
    counters["event_count"] = counters.get("event_count", 0) + 1
    if not context.full_detail:
        details["commercial_grade_ready"] = details["evtx_report_grade_assessment"]["report_grade_ready"]
        details["commercial_grade_blockers"] = list(details["evtx_report_grade_assessment"]["blockers"])
        return event_record(path, "eventlog-event", details)
    details["evtx_record_provenance"] = native_evtx_record_provenance(details)
    details["evtx_native_parse_profile"] = native_evtx_native_parse_profile(details)
    details["evtx_message_rendering_profile"] = native_evtx_message_rendering_profile(details)
    if native_evtx_should_emit_recovery_manifest(details):
        details["evtx_recovery_report_citation_manifest"] = native_evtx_recovery_report_citation_manifest(details)
        details["evtx_recovery_report_citation_manifest_hash"] = details["evtx_recovery_report_citation_manifest"][
            "manifest_sha256"
        ]
    details["evtx_commercial_readiness_profile"] = native_evtx_commercial_readiness_profile(details)
    details["core_accuracy_gates"] = native_evtx_core_accuracy_gates(details)
    details["commercial_uplift_evidence"] = native_evtx_commercial_uplift_evidence(details)
    details["evtx_report_citation_manifest"] = native_evtx_report_citation_manifest(details)
    details["evtx_report_citation_manifest_hash"] = details["evtx_report_citation_manifest"]["manifest_sha256"]
    details["commercial_grade_ready"] = details["evtx_report_grade_assessment"]["report_grade_ready"]
    details["commercial_grade_blockers"] = list(details["evtx_report_grade_assessment"]["blockers"])
    return event_record(path, "eventlog-event", details)


def iter_evtx_record_candidates(
    blob: bytes | mmap.mmap, *, start: int = 0, end: int | None = None
) -> Iterable[NativeEvtxRecordCandidate]:
    """Legacy magic scan of ``blob[start:end]`` (regions without a chunk header). No count cap."""
    offset = start
    emitted = 0
    scan_end = len(blob) if end is None else min(end, len(blob))
    while True:
        offset = blob.find(EVTX_RECORD_MAGIC, offset, scan_end)
        if offset < 0:
            return
        declared_size = read_u32(blob, offset + 4)
        available_size = len(blob) - offset
        if declared_size < EVTX_RECORD_HEADER_SIZE:
            record_blob = blob[offset : min(len(blob), offset + max(available_size, EVTX_RECORD_HEADER_SIZE))]
            yield NativeEvtxRecordCandidate(
                offset, declared_size, record_blob[:4096], False, "declared-size-too-small", available_size
            )
            emitted += 1
            offset += len(EVTX_RECORD_MAGIC)
            continue
        if declared_size > MAX_NATIVE_EVTX_RECORD_SIZE:
            record_blob = blob[offset : min(len(blob), offset + 4096)]
            yield NativeEvtxRecordCandidate(
                offset, declared_size, record_blob, False, "declared-size-too-large", available_size
            )
            emitted += 1
            offset += len(EVTX_RECORD_MAGIC)
            continue
        if offset + declared_size > len(blob):
            record_blob = blob[offset : min(len(blob), offset + min(declared_size, 4096))]
            yield NativeEvtxRecordCandidate(
                offset, declared_size, record_blob, False, "record-extends-past-eof", available_size
            )
            emitted += 1
            offset += len(EVTX_RECORD_MAGIC)
            continue
        yield NativeEvtxRecordCandidate(
            offset, declared_size, blob[offset : offset + declared_size], True, "record-size-plausible", available_size
        )
        emitted += 1
        offset += declared_size


def sha256_of_view(blob: bytes | mmap.mmap, block: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    for offset in range(0, len(blob), block):
        digest.update(blob[offset : offset + block])
    return digest.hexdigest()


@contextmanager
def open_evtx_binary_view(path: Path) -> Iterable[bytes | mmap.mmap]:
    with path.open("rb") as handle:
        if path.stat().st_size == 0:
            yield b""
            return
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            yield mapped


def blob_startswith(blob: bytes | mmap.mmap, prefix: bytes, offset: int = 0) -> bool:
    return blob[offset : offset + len(prefix)] == prefix


def native_evtx_record_integrity(record_blob: bytes, offset: int) -> dict[str, object]:
    declared_size = read_u32(record_blob, 4)
    trailing_size = read_u32(record_blob, len(record_blob) - 4) if len(record_blob) >= EVTX_RECORD_HEADER_SIZE + 4 else 0
    trailing_size_present = trailing_size == declared_size
    return {
        "magic_valid": record_blob.startswith(EVTX_RECORD_MAGIC),
        "declared_size": declared_size,
        "actual_size": len(record_blob),
        "declared_size_valid": declared_size == len(record_blob),
        "trailing_size": trailing_size,
        "trailing_size_valid": trailing_size_present,
        "offset": offset,
        "alignment": offset % 8,
    }


def native_evtx_candidate_integrity(candidate: NativeEvtxRecordCandidate) -> dict[str, object]:
    trailing_size = (
        read_u32(candidate.record_blob, len(candidate.record_blob) - 4)
        if len(candidate.record_blob) >= EVTX_RECORD_HEADER_SIZE + 4
        else 0
    )
    return {
        "magic_valid": candidate.record_blob.startswith(EVTX_RECORD_MAGIC),
        "declared_size": candidate.declared_size,
        "actual_size": len(candidate.record_blob),
        "available_size": candidate.available_size,
        "declared_size_valid": candidate.parseable and candidate.declared_size == len(candidate.record_blob),
        "trailing_size": trailing_size,
        "trailing_size_valid": candidate.parseable and trailing_size == candidate.declared_size,
        "offset": candidate.offset,
        "alignment": candidate.offset % 8,
        "candidate_reason": candidate.reason,
    }


def native_evtx_recovery_context(
    candidate: NativeEvtxRecordCandidate,
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    binxml_status: str,
) -> dict[str, object]:
    allocation_status = native_evtx_allocation_status(chunk_context)
    caution_labels: list[str] = []
    if allocation_status in {"slack-or-deleted-candidate", "after-last-record-candidate"}:
        caution_labels.append("slack-or-deleted-record-candidate")
    if not integrity.get("trailing_size_valid"):
        caution_labels.append("trailing-size-mismatch")
    if candidate.reason != "record-size-plausible":
        caution_labels.append(candidate.reason)
    if binxml_status == NATIVE_EVTX_BINXML_STATUS:
        caution_labels.append("binxml-not-decoded")

    if not candidate.parseable:
        status = "corrupt-record-candidate"
    elif allocation_status in {"slack-or-deleted-candidate", "after-last-record-candidate"}:
        status = "slack-or-deleted-record-candidate"
    elif not integrity.get("trailing_size_valid"):
        status = "corrupt-record-candidate"
    else:
        status = "recoverable-record"

    confidence = native_evtx_recovery_confidence_assessment(
        status=status,
        integrity=integrity,
        chunk_context=chunk_context,
        binxml_status=binxml_status,
    )
    validation_required = status != "recoverable-record" or binxml_status == NATIVE_EVTX_BINXML_STATUS
    if validation_required:
        caution_labels.append("do-not-report-without-validation")
    return {
        "status": status,
        "allocation_status": allocation_status,
        "candidate_reason": candidate.reason,
        "confidence": confidence["score"],
        "confidence_band": confidence["band"],
        "confidence_factors": confidence["factors"],
        "confidence_penalties": confidence["penalties"],
        "validation_required": validation_required,
        "caution_labels": sorted(set(caution_labels)),
    }


def native_evtx_recovery_evidence(
    candidate: NativeEvtxRecordCandidate,
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    recovery_context: Mapping[str, object],
    binxml_status: str,
) -> dict[str, object]:
    record_size = len(candidate.record_blob)
    reasons: list[str] = []
    allocation_status = str(recovery_context.get("allocation_status") or native_evtx_allocation_status(chunk_context))
    if allocation_status != "allocated-or-live-record":
        reasons.append(f"allocation:{allocation_status}")
    if candidate.reason != "record-size-plausible":
        reasons.append(f"candidate:{candidate.reason}")
    if not integrity.get("trailing_size_valid"):
        reasons.append("integrity:trailing-size-invalid")
    if binxml_status == NATIVE_EVTX_BINXML_STATUS:
        reasons.append("binxml:not-decoded")
    return {
        "record_offset": candidate.offset,
        "record_end_offset": candidate.offset + record_size,
        "record_size_observed": record_size,
        "declared_size": candidate.declared_size,
        "available_size": candidate.available_size,
        "parseable_record": candidate.parseable,
        "candidate_reason": candidate.reason,
        "binxml_status": binxml_status,
        "allocation_status": allocation_status,
        "recovery_status": str(recovery_context.get("status") or ""),
        "confidence": float(recovery_context.get("confidence") or 0),
        "confidence_band": str(recovery_context.get("confidence_band") or ""),
        "confidence_factors": list(recovery_context.get("confidence_factors") or [])
        if isinstance(recovery_context.get("confidence_factors"), list)
        else [],
        "confidence_penalties": list(recovery_context.get("confidence_penalties") or [])
        if isinstance(recovery_context.get("confidence_penalties"), list)
        else [],
        "record_relative_offset": int(chunk_context.get("record_relative_offset") or 0),
        "free_space_offset": int(chunk_context.get("free_space_offset") or 0),
        "last_record_offset": int(chunk_context.get("last_record_offset") or 0),
        "chunk_boundary_status": str(chunk_context.get("chunk_boundary_status") or ""),
        "chunk_signature_valid": bool(chunk_context.get("chunk_signature_valid")),
        "integrity": {
            "magic_valid": bool(integrity.get("magic_valid")),
            "declared_size_valid": bool(integrity.get("declared_size_valid")),
            "trailing_size_valid": bool(integrity.get("trailing_size_valid")),
        },
        "evidence_reasons": sorted(set(reasons)),
    }


def native_evtx_recovery_validation_profile(
    recovery_context: Mapping[str, object],
    recovery_evidence: Mapping[str, object],
) -> dict[str, object]:
    status = str(recovery_context.get("status") or "")
    allocation_status = str(recovery_context.get("allocation_status") or "")
    if status == "recoverable-record":
        fixture_class = "allocated-live-record"
        required_checks = [
            "record-header-size-trailer-match",
            "chunk-boundary-context-valid",
            "binxml-field-decode-review",
        ]
        reportable_without_secondary = False
    elif status == "slack-or-deleted-record-candidate":
        fixture_class = "slack-or-deleted-record"
        required_checks = [
            "second-parser-record-offset-confirmation",
            "chunk-free-space-boundary-confirmation",
            "adjacent-record-sequence-review",
            "known-answer-deleted-record-fixture-match",
        ]
        reportable_without_secondary = False
    elif status == "corrupt-record-candidate":
        fixture_class = "corrupt-or-truncated-record"
        required_checks = [
            "second-parser-corrupt-record-confirmation",
            "record-size-and-eof-boundary-review",
            "manual-hex-offset-review",
            "known-answer-corrupt-record-fixture-match",
        ]
        reportable_without_secondary = False
    else:
        fixture_class = "unknown-recovery-candidate"
        required_checks = [
            "manual-hex-offset-review",
            "second-parser-confirmation",
            "known-answer-fixture-match",
        ]
        reportable_without_secondary = False
    return {
        "profile_version": "evtx-recovery-validation-v1",
        "candidate_class": fixture_class,
        "recovery_status": status,
        "allocation_status": allocation_status,
        "confidence": float(recovery_context.get("confidence") or 0),
        "reportable_without_secondary_validation": reportable_without_secondary,
        "reportability_decision": native_evtx_recovery_reportability_decision(
            status=status,
            recovery_context=recovery_context,
            recovery_evidence=recovery_evidence,
        ),
        "required_independent_checks": required_checks,
        "evidence_reasons": list(recovery_evidence.get("evidence_reasons") or [])
        if isinstance(recovery_evidence.get("evidence_reasons"), list)
        else [],
        "known_answer_corpus_requirement": (
            "Validate this candidate class against live, slack/deleted, and corrupt/truncated EVTX fixtures "
            "before using it as standalone testimony."
        ),
    }


def native_evtx_allocation_status(chunk_context: Mapping[str, object]) -> str:
    if not chunk_context.get("chunk_signature_valid"):
        return "unknown-no-valid-chunk-header"
    boundary_status = str(chunk_context.get("chunk_boundary_status") or "")
    if boundary_status in {"record-outside-chunk-bounds", "record-crosses-free-space-boundary"}:
        return boundary_status
    relative_offset = int(chunk_context.get("record_relative_offset") or 0)
    free_space_offset = int(chunk_context.get("free_space_offset") or 0)
    last_record_offset = int(chunk_context.get("last_record_offset") or 0)
    if free_space_offset and relative_offset >= free_space_offset:
        return "slack-or-deleted-candidate"
    if last_record_offset and relative_offset > last_record_offset:
        return "after-last-record-candidate"
    return "allocated-or-live-record"


def native_evtx_recovery_confidence_assessment(
    status: str,
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    binxml_status: str,
) -> dict[str, object]:
    score = 0.35 if status == "corrupt-record-candidate" else 0.55
    factors: list[str] = []
    penalties: list[str] = []
    if integrity.get("magic_valid"):
        score += 0.05
        factors.append("record-magic-valid")
    else:
        penalties.append("record-magic-invalid")
    if integrity.get("declared_size_valid"):
        score += 0.1
        factors.append("declared-size-plausible")
    else:
        penalties.append("declared-size-invalid")
    if integrity.get("trailing_size_valid"):
        score += 0.1
        factors.append("trailing-size-valid")
    else:
        penalties.append("trailing-size-invalid")
    if chunk_context.get("chunk_signature_valid"):
        score += 0.05
        factors.append("chunk-signature-valid")
    else:
        penalties.append("chunk-signature-invalid")
    if binxml_status in EVTX_FIELD_DECODED_STATUSES:
        score += 0.1
        factors.append(f"binxml:{binxml_status}")
    elif binxml_status == "partial-tokenized":
        score += 0.05
        factors.append("binxml:partial-tokenized")
    else:
        penalties.append(f"binxml:{binxml_status}")
    final_score = min(0.9, round(score, 2))
    if final_score >= 0.75:
        band = "high-validation-required"
    elif final_score >= 0.55:
        band = "medium-validation-required"
    else:
        band = "low-validation-required"
    return {
        "score": final_score,
        "band": band,
        "factors": factors,
        "penalties": penalties,
    }


def native_evtx_recovery_reportability_decision(
    *,
    status: str,
    recovery_context: Mapping[str, object],
    recovery_evidence: Mapping[str, object],
) -> dict[str, object]:
    blockers = ["secondary-parser-validation-required", "known-answer-corpus-validation-required"]
    if status != "recoverable-record":
        blockers.append("candidate-not-live-allocated-record")
    if recovery_evidence.get("evidence_reasons"):
        blockers.append("candidate-evidence-reasons-present")
    return {
        "decision": "do-not-report-as-fact",
        "allowed_use": "triage-pivot-only",
        "confidence_band": str(recovery_context.get("confidence_band") or ""),
        "blockers": sorted(set(blockers)),
        "required_before_report": [
            "record offset confirmed by a second parser or manual hex review",
            "source EVTX hash and chunk context attached",
            "known-answer or case-specific validation note attached",
        ],
    }


def native_evtx_validation_required(binxml_status: str, recovery_context: Mapping[str, object]) -> bool:
    return bool(recovery_context.get("validation_required")) or binxml_status not in {
        "basic-rendered",
        "template-substituted-partial",
    }


def native_evtx_validation_reasons(binxml_status: str, recovery_context: Mapping[str, object]) -> list[str]:
    reasons = [
        str(item)
        for item in recovery_context.get("caution_labels", [])
        if str(item)
    ] if isinstance(recovery_context.get("caution_labels"), list) else []
    if binxml_status not in EVTX_FIELD_DECODED_STATUSES:
        reasons.append(f"binxml-status:{binxml_status or 'unknown'}")
    return sorted(set(reasons))


def native_evtx_validation_checks(
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    recovery_context: Mapping[str, object],
    binxml: Mapping[str, object],
) -> dict[str, object]:
    decoded_types = Counter(
        str(item.get("value_type") or "unknown")
        for item in binxml.get("value_fields", [])
        if isinstance(item, Mapping) and item.get("value_type")
    ) if isinstance(binxml.get("value_fields"), list) else Counter()
    checks = {
        "record_magic_valid": bool(integrity.get("magic_valid")),
        "declared_size_valid": bool(integrity.get("declared_size_valid")),
        "trailing_size_valid": bool(integrity.get("trailing_size_valid")),
        "chunk_header_present": bool(chunk_context.get("chunk_signature_valid")),
        "chunk_allocation_status": recovery_context.get("allocation_status", ""),
        "recovery_status": recovery_context.get("status", ""),
        "binxml_status": binxml.get("status", NATIVE_EVTX_BINXML_STATUS),
        "decoded_value_type_counts": (
            binxml.get("decoded_value_type_counts")
            if isinstance(binxml.get("decoded_value_type_counts"), list)
            else counter_items(decoded_types)
        ),
        "value_field_map_present": bool(binxml.get("value_field_map")),
        "template_value_count": int(binxml.get("template_value_count") or 0),
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0),
        "template_ids": list(binxml.get("template_ids") or []) if isinstance(binxml.get("template_ids"), list) else [],
    }
    checks["passes_basic_record_integrity"] = (
        checks["record_magic_valid"]
        and checks["declared_size_valid"]
        and checks["trailing_size_valid"]
    )
    checks["requires_second_parser"] = bool(recovery_context.get("validation_required")) or checks["binxml_status"] == NATIVE_EVTX_BINXML_STATUS
    return checks


def native_evtx_validation_matrix(
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    recovery_context: Mapping[str, object],
    binxml: Mapping[str, object],
) -> list[dict[str, object]]:
    binxml_status = str(binxml.get("status") or NATIVE_EVTX_BINXML_STATUS) if isinstance(binxml, Mapping) else NATIVE_EVTX_BINXML_STATUS
    return [
        {
            "id": "record-magic",
            "label": "EVTX record magic",
            "passed": bool(integrity.get("magic_valid")),
            "severity": "critical",
            "detail": "Record starts with the EVTX record marker.",
        },
        {
            "id": "declared-size",
            "label": "Declared record size",
            "passed": bool(integrity.get("declared_size_valid")),
            "severity": "critical",
            "detail": f"declared={integrity.get('declared_size', 0)} observed={integrity.get('actual_size', 0)}",
        },
        {
            "id": "trailing-size",
            "label": "Trailing record size",
            "passed": bool(integrity.get("trailing_size_valid")),
            "severity": "high",
            "detail": f"trailing={integrity.get('trailing_size', 0)}",
        },
        {
            "id": "chunk-context",
            "label": "Chunk boundary context",
            "passed": bool(chunk_context.get("chunk_signature_valid")),
            "severity": "medium",
            "detail": str(chunk_context.get("chunk_boundary_status") or chunk_context.get("chunk_validation_status") or ""),
        },
        {
            "id": "allocation-region",
            "label": "Allocated/slack region",
            "passed": str(recovery_context.get("allocation_status") or "") == "allocated-or-live-record",
            "severity": "high",
            "detail": str(recovery_context.get("allocation_status") or ""),
        },
        {
            "id": "binxml-field-decode",
            "label": "BinXML field decode",
            "passed": binxml_status in EVTX_FIELD_DECODED_STATUSES,
            "severity": "high",
            "detail": binxml_status,
        },
        {
            "id": "deleted-corrupt-caution",
            "label": "Deleted/corrupt caution",
            "passed": str(recovery_context.get("status") or "") == "recoverable-record",
            "severity": "critical",
            "detail": str(recovery_context.get("status") or ""),
        },
    ]


def native_evtx_report_grade_assessment(details: Mapping[str, object]) -> dict[str, object]:
    blockers: list[str] = []
    checks = details.get("evtx_validation_checks") if isinstance(details.get("evtx_validation_checks"), Mapping) else {}
    message = details.get("message_rendering") if isinstance(details.get("message_rendering"), Mapping) else {}
    recovery = details.get("evtx_recovery_context") if isinstance(details.get("evtx_recovery_context"), Mapping) else {}
    chunk = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
    trusted_diff = (
        details.get("evtx_trusted_tool_record_diff")
        if isinstance(details.get("evtx_trusted_tool_record_diff"), Mapping)
        else {}
    )
    message_diff = (
        details.get("evtx_message_rendering_diff")
        if isinstance(details.get("evtx_message_rendering_diff"), Mapping)
        else {}
    )
    recovery_diff = (
        details.get("evtx_recovery_corpus_diff")
        if isinstance(details.get("evtx_recovery_corpus_diff"), Mapping)
        else {}
    )
    binxml_status = str(details.get("evtx_binxml_status") or details.get("binxml_status") or checks.get("binxml_status") or "")

    if not checks.get("passes_basic_record_integrity"):
        blockers.append("record-integrity-not-proven")
    if binxml_status not in EVTX_FIELD_DECODED_STATUSES:
        blockers.append("full-binxml-field-decoding-required")
    if not chunk.get("chunk_signature_valid"):
        blockers.append("chunk-boundary-not-validated")
    if recovery.get("status") != "recoverable-record":
        blockers.append("deleted-or-corrupt-record-independent-validation-required")
    if message and message.get("provider_resource_required") and not (
        isinstance(message.get("provenance"), Mapping)
        and message["provenance"].get("provider_message_resource_resolved")
    ):
        blockers.append("provider-message-resource-rendering-required")
    if trusted_diff.get("status") != "pass":
        blockers.append("trusted-tool-record-diff-required")
    if message_diff.get("status") != "pass":
        blockers.append("trusted-rendered-message-diff-required")
    if recovery_diff.get("status") != "pass":
        blockers.append("deleted-corrupt-recovery-corpus-diff-required")
    if details.get("validation_required"):
        blockers.append("native-record-validation-required")

    static_blockers = list(NATIVE_EVTX_REPORT_GRADE_BLOCKERS)
    if trusted_diff.get("status") == "pass" and "trusted-tool-record-diff-required" in static_blockers:
        static_blockers.remove("trusted-tool-record-diff-required")
    if message_diff.get("status") == "pass" and "trusted-rendered-message-diff-required" in static_blockers:
        static_blockers.remove("trusted-rendered-message-diff-required")
    if recovery_diff.get("status") == "pass" and "deleted-corrupt-recovery-corpus-diff-required" in static_blockers:
        static_blockers.remove("deleted-corrupt-recovery-corpus-diff-required")
    if (
        isinstance(message.get("provenance"), Mapping)
        and message["provenance"].get("provider_message_resource_resolved")
        and "provider-message-resource-rendering-not-implemented" in static_blockers
    ):
        static_blockers.remove("provider-message-resource-rendering-not-implemented")
    blockers.extend(static_blockers)
    blockers = sorted(set(blockers))
    report_grade_ready = not blockers
    if report_grade_ready:
        status = "report-grade-ready"
    elif checks.get("passes_basic_record_integrity") and binxml_status in EVTX_FIELD_DECODED_STATUSES:
        status = "triage-validated-report-grade-blocked"
    else:
        status = "validation-required"

    return {
        "report_grade_ready": report_grade_ready,
        "status": status,
        "blockers": blockers,
        "validated_strengths": [
            item["id"]
            for item in details.get("evtx_validation_matrix", [])
            if isinstance(item, Mapping) and item.get("passed")
        ],
        "commercial_gap_ids": ["#1", "#2", "#3"],
        "next_validation_step": (
            "Compare this row against an external EVTX parser export and provider message resource rendering before "
            "using native EVTX rows as report-grade testimony."
        ),
    }


def native_evtx_record_provenance(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    chunk = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
    integrity = details.get("evtx_record_integrity") if isinstance(details.get("evtx_record_integrity"), Mapping) else {}
    matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    return {
        "profile_version": "evtx-record-provenance-v1",
        "source_path": str(details.get("source_path") or ""),
        "source_sha256": str(hashes.get("sha256") or ""),
        "record_id": str(details.get("record_id") or ""),
        "event_id": str(details.get("event_id") or ""),
        "record_offset": int(details.get("evtx_record_offset") or 0),
        "record_size": int(details.get("evtx_record_size") or 0),
        "record_sha256": str(details.get("evtx_record_sha256") or ""),
        "record_integrity_status": str(integrity.get("status") or ""),
        "chunk_offset": int(chunk.get("chunk_offset") or 0),
        "chunk_boundary_status": str(chunk.get("chunk_boundary_status") or ""),
        "chunk_signature_valid": bool(chunk.get("chunk_signature_valid")),
        "validation_matrix_ids": [
            str(item.get("id"))
            for item in matrix
            if isinstance(item, Mapping) and item.get("id")
        ],
        "reportability_note": (
            "Record-level offsets, hashes, chunk context, and validation checks are attached so native EVTX rows "
            "can be diffed against EvtxECmd/Hayabusa/Windows exports before report use."
        ),
    }


def native_evtx_binxml_grammar_coverage_profile(binxml: Mapping[str, object]) -> dict[str, object]:
    token_rows = binxml.get("token_counts") if isinstance(binxml.get("token_counts"), list) else []
    value_rows = binxml.get("decoded_value_type_counts") if isinstance(binxml.get("decoded_value_type_counts"), list) else []
    value_fields = binxml.get("value_fields") if isinstance(binxml.get("value_fields"), list) else []
    warnings = [str(item) for item in binxml.get("warnings", []) if str(item)] if isinstance(binxml.get("warnings"), list) else []

    observed_tokens: Counter[str] = Counter()
    unsupported_tokens: Counter[str] = Counter()
    for row in token_rows:
        if not isinstance(row, Mapping):
            continue
        token_name = str(row.get("value") or row.get("token") or row.get("name") or "")
        if not token_name:
            continue
        count = int(row.get("count") or 0)
        observed_tokens[token_name] += count
        if token_name.startswith("UnknownToken"):
            unsupported_tokens[token_name] += count

    for warning in warnings:
        match = re.search(r"unsupported-(?:misc-)?token:(0x[0-9a-fA-F]+)@", warning)
        if match:
            token_name = f"UnknownToken{match.group(1).lower()}"
            unsupported_tokens[token_name] = max(unsupported_tokens[token_name], 1)

    decoded_value_types: Counter[str] = Counter()
    for row in value_rows:
        if not isinstance(row, Mapping):
            continue
        value_type = str(row.get("value") or row.get("value_type") or "")
        if value_type:
            decoded_value_types[value_type] += int(row.get("count") or 0)
    if not decoded_value_types:
        for field in value_fields:
            if isinstance(field, Mapping) and field.get("value_type"):
                decoded_value_types[str(field.get("value_type"))] += 1

    supported_value_types = NATIVE_EVTX_VALIDATED_VALUE_TYPES | NATIVE_EVTX_TRIAGE_VALUE_TYPES
    unknown_value_types = sorted(
        value_type
        for value_type in decoded_value_types
        if value_type.startswith("UnknownType")
        or value_type.startswith("unsupported-type")
        or value_type.startswith("truncated")
        or value_type.startswith("missing-")
    )
    unvalidated_value_types = sorted(
        value_type
        for value_type in decoded_value_types
        if value_type not in supported_value_types and value_type not in unknown_value_types
    )
    nested_binxml_count = sum(
        1
        for field in value_fields
        if isinstance(field, Mapping) and isinstance(field.get("nested_binxml"), Mapping)
    )
    unsupported_token_count = max(int(binxml.get("unsupported_token_count") or 0), sum(unsupported_tokens.values()))
    blockers = ["trusted-tool-record-diff-required"]
    if unsupported_token_count or unknown_value_types:
        blockers.append("full-binxml-object-model-not-implemented")
    if unvalidated_value_types:
        blockers.append("binxml-value-type-validation-required")
    if str(binxml.get("status") or "") not in EVTX_FIELD_DECODED_STATUSES:
        blockers.append("binxml-field-decode-incomplete")

    return {
        "profile_version": NATIVE_EVTX_GRAMMAR_PROFILE_VERSION,
        "parse_scope": NATIVE_EVTX_PARSE_SCOPE,
        "binxml_status": str(binxml.get("status") or ""),
        "observed_token_names": sorted(observed_tokens),
        "observed_token_count": sum(observed_tokens.values()),
        "unsupported_token_names": sorted(unsupported_tokens),
        "unsupported_token_count": unsupported_token_count,
        "decoded_value_type_counts": counter_items(decoded_value_types),
        "validated_value_types": sorted(NATIVE_EVTX_VALIDATED_VALUE_TYPES),
        "triage_value_types": sorted(NATIVE_EVTX_TRIAGE_VALUE_TYPES),
        "unknown_value_types": unknown_value_types,
        "unvalidated_value_types": unvalidated_value_types,
        "element_count": len(binxml.get("elements") or []) if isinstance(binxml.get("elements"), list) else 0,
        "value_field_count": len(value_fields),
        "template_value_count": int(binxml.get("template_value_count") or 0),
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0),
        "nested_binxml_value_count": nested_binxml_count,
        "warnings": warnings[:25],
        "commercial_blockers": sorted(set(blockers)),
        "reportability_decision": {
            "decision": "binxml-grammar-triage-profile",
            "allowed_use": "parser-coverage-review-and-row-filtering",
            "ready_for_final_report": False,
            "required_before_report": [
                "unsupported-token count is zero on the target corpus",
                "all observed value types are covered by known-answer fixtures",
                "record-level trusted-tool diff passes for the same EVTX rows",
            ],
        },
    }


def native_evtx_native_parse_profile(details: Mapping[str, object]) -> dict[str, object]:
    binxml = details.get("evtx_binxml") if isinstance(details.get("evtx_binxml"), Mapping) else {}
    grammar_profile = (
        details.get("evtx_binxml_grammar_coverage_profile")
        if isinstance(details.get("evtx_binxml_grammar_coverage_profile"), Mapping)
        else native_evtx_binxml_grammar_coverage_profile(binxml)
    )
    value_fields = binxml.get("value_fields") if isinstance(binxml.get("value_fields"), list) else []
    system_fields = details.get("binxml_system_fields") if isinstance(details.get("binxml_system_fields"), Mapping) else {}
    event_data_fields = (
        details.get("binxml_event_data_fields")
        if isinstance(details.get("binxml_event_data_fields"), Mapping)
        else {}
    )
    user_data_fields = details.get("binxml_user_data_fields") if isinstance(details.get("binxml_user_data_fields"), Mapping) else {}
    decoded_types = Counter(
        str(item.get("value_type") or "")
        for item in value_fields
        if isinstance(item, Mapping) and item.get("value_type")
    )
    status = str(details.get("evtx_binxml_status") or "")
    remaining_blockers = ["trusted-tool-record-diff-required"]
    if status not in EVTX_FIELD_DECODED_STATUSES:
        remaining_blockers.append("binxml-field-decode-incomplete")
    if not NATIVE_EVTX_CAPABILITIES.get("full_binxml_dom"):
        remaining_blockers.append("full-binxml-object-model-not-implemented")
    return {
        "profile_version": "evtx-native-binxml-parse-profile-v1",
        "parse_scope": NATIVE_EVTX_PARSE_SCOPE,
        "reader_strategy": NATIVE_EVTX_READER_STRATEGY,
        "binxml_status": status,
        "field_fidelity": str(details.get("evtx_field_fidelity") or ""),
        "scalar_value_count": len(value_fields),
        "decoded_value_type_counts": counter_items(decoded_types),
        "system_field_count": len(system_fields),
        "event_data_field_count": len(event_data_fields),
        "user_data_field_count": len(user_data_fields),
        "template_ids": list(binxml.get("template_ids") or []),
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0),
        "grammar_coverage": {
            "profile_hash": str(details.get("evtx_binxml_grammar_coverage_profile_hash") or ""),
            "observed_token_count": int(grammar_profile.get("observed_token_count") or 0),
            "unsupported_token_count": int(grammar_profile.get("unsupported_token_count") or 0),
            "unsupported_token_names": list(grammar_profile.get("unsupported_token_names") or []),
            "unknown_value_types": list(grammar_profile.get("unknown_value_types") or []),
            "unvalidated_value_types": list(grammar_profile.get("unvalidated_value_types") or []),
            "nested_binxml_value_count": int(grammar_profile.get("nested_binxml_value_count") or 0),
        },
        "promoted_field_sections": {
            "system": sorted(system_fields.keys()),
            "event_data": sorted(event_data_fields.keys()),
            "user_data": sorted(user_data_fields.keys()),
        },
        "commercial_blockers": sorted(set(remaining_blockers)),
        "reportability_decision": {
            "decision": "native-evtx-triage-row",
            "allowed_use": "record-level-search-and-timeline-pivot",
            "ready_for_final_report": False,
            "required_before_report": [
                "record-level trusted parser diff",
                "message rendering trusted diff",
                "known-answer malformed/deleted EVTX corpus pass",
            ],
        },
    }


def native_evtx_message_rendering_profile(details: Mapping[str, object]) -> dict[str, object]:
    rendering = details.get("message_rendering") if isinstance(details.get("message_rendering"), Mapping) else {}
    provenance = rendering.get("provenance") if isinstance(rendering.get("provenance"), Mapping) else {}
    provider_source = (
        provenance.get("provider_message_resource_source")
        if isinstance(provenance.get("provider_message_resource_source"), Mapping)
        else {}
    )
    provider_resolved = bool(provenance.get("provider_message_resource_resolved"))
    blockers = []
    if not provider_resolved:
        blockers.append("provider-message-resource-or-manifest-required")
    if rendering.get("validation_required"):
        blockers.append("rendered-message-trusted-diff-required")
    return {
        "profile_version": "evtx-message-rendering-profile-v1",
        "status": str(rendering.get("status") or ""),
        "renderer": str(provenance.get("renderer") or ""),
        "provider_message_resource_resolved": provider_resolved,
        "provider_message_resource_source": dict(provider_source),
        "validation_required": bool(rendering.get("validation_required")),
        "used_field_count": len(rendering.get("used_fields") or []),
        "template_ids": list(rendering.get("template_ids") or []),
        "blockers": sorted(set(blockers)),
        "analyst_wording": (
            "Treat built-in or unresolved EVTX messages as search/review aids. Use provider manifest/resource "
            "rendering plus trusted rendered-message diff before quoting the rendered text as final evidence."
        ),
    }


def native_evtx_commercial_readiness_profile(details: Mapping[str, object]) -> dict[str, object]:
    report_grade = (
        details.get("evtx_report_grade_assessment")
        if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
        else native_evtx_report_grade_assessment(details)
    )
    parse_profile = (
        details.get("evtx_native_parse_profile")
        if isinstance(details.get("evtx_native_parse_profile"), Mapping)
        else native_evtx_native_parse_profile(details)
    )
    message_profile = (
        details.get("evtx_message_rendering_profile")
        if isinstance(details.get("evtx_message_rendering_profile"), Mapping)
        else native_evtx_message_rendering_profile(details)
    )
    recovery_profile = (
        details.get("evtx_recovery_validation_profile")
        if isinstance(details.get("evtx_recovery_validation_profile"), Mapping)
        else {}
    )
    trusted_diff = (
        details.get("evtx_trusted_tool_record_diff")
        if isinstance(details.get("evtx_trusted_tool_record_diff"), Mapping)
        else {}
    )
    message_diff = (
        details.get("evtx_message_rendering_diff")
        if isinstance(details.get("evtx_message_rendering_diff"), Mapping)
        else {}
    )
    recovery_diff = (
        details.get("evtx_recovery_corpus_diff")
        if isinstance(details.get("evtx_recovery_corpus_diff"), Mapping)
        else {}
    )
    blockers = list(report_grade.get("blockers") or [])
    blocker_rows = evtx_commercial_blocker_analysis(blockers)
    engineering_blockers = [row["blocker"] for row in blocker_rows if row["owner"] == "engineering"]
    external_blockers = [row["blocker"] for row in blocker_rows if row["owner"] != "engineering"]
    return {
        "profile_version": "evtx-commercial-readiness-v1",
        "commercial_grade_ready": bool(report_grade.get("report_grade_ready")),
        "readiness_status": str(report_grade.get("status") or "validation-required"),
        "allowed_current_use": (
            "report-grade-testimony"
            if report_grade.get("report_grade_ready")
            else "triage-search-timeline-pivot"
        ),
        "commercial_gap_ids": ["#1", "#2", "#3"],
        "row_identity": {
            "source_path": str(details.get("source_path") or ""),
            "record_id": str(details.get("record_id") or ""),
            "event_id": str(details.get("event_id") or ""),
            "record_offset": int(details.get("evtx_record_offset") or 0),
            "record_sha256": str(details.get("evtx_record_sha256") or ""),
        },
        "native_binxml": {
            "status": str(parse_profile.get("binxml_status") or details.get("evtx_binxml_status") or ""),
            "field_fidelity": str(parse_profile.get("field_fidelity") or details.get("evtx_field_fidelity") or ""),
            "scalar_value_count": int(parse_profile.get("scalar_value_count") or 0),
            "template_substitution_count": int(parse_profile.get("template_substitution_count") or 0),
            "commercial_blockers": list(parse_profile.get("commercial_blockers") or []),
        },
        "message_rendering": {
            "status": str(message_profile.get("status") or ""),
            "renderer": str(message_profile.get("renderer") or ""),
            "provider_resource_resolved": bool(message_profile.get("provider_message_resource_resolved")),
            "validation_required": bool(message_profile.get("validation_required")),
            "blockers": list(message_profile.get("blockers") or []),
        },
        "recovery_validation": {
            "status": str(recovery_profile.get("recovery_status") or details.get("evtx_recovery_status") or ""),
            "allocation_status": str(details.get("evtx_allocation_status") or ""),
            "reportable_without_secondary_validation": bool(
                recovery_profile.get("reportable_without_secondary_validation")
            ),
            "confidence": float(recovery_profile.get("confidence") or 0),
            "evidence_reasons": list(recovery_profile.get("evidence_reasons") or []),
            "citation_manifest_hash": str(details.get("evtx_recovery_report_citation_manifest_hash") or ""),
        },
        "trusted_evidence": {
            "record_diff_status": str(trusted_diff.get("status") or "not-attached"),
            "message_diff_status": str(message_diff.get("status") or "not-attached"),
            "recovery_diff_status": str(recovery_diff.get("status") or "not-attached"),
        },
        "blocker_counts": {
            "total": len(set(blockers)),
            "engineering": len(set(engineering_blockers)),
            "external_or_lab": len(set(external_blockers)),
        },
        "blockers": sorted(set(blockers)),
        "blocker_analysis": blocker_rows,
        "next_engineering_actions": [
            "Extend full BinXML object-model coverage while preserving record offsets and hashes.",
            "Add provider manifest/resource DLL message rendering with locale/version provenance.",
            "Attach EvtxECmd/Hayabusa/Windows XML record-level diffs to this row family.",
            "Attach deleted/corrupt EVTX corpus expected offsets before reporting recovered candidates as fact.",
        ],
        "analyst_warning": (
            "This native EVTX row is usable for triage/search/timeline review. Do not quote it as final "
            "commercial-grade evidence until the trusted diff and corpus blockers are cleared."
        ),
    }


def native_evtx_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("evtx_validation_checks") if isinstance(details.get("evtx_validation_checks"), Mapping) else {}
    recovery = details.get("evtx_recovery_context") if isinstance(details.get("evtx_recovery_context"), Mapping) else {}
    message = details.get("message_rendering") if isinstance(details.get("message_rendering"), Mapping) else {}
    message_diff = (
        details.get("evtx_message_rendering_diff")
        if isinstance(details.get("evtx_message_rendering_diff"), Mapping)
        else {}
    )
    matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    recovery_diff = (
        details.get("evtx_recovery_corpus_diff")
        if isinstance(details.get("evtx_recovery_corpus_diff"), Mapping)
        else {}
    )
    matrix_ids = {
        str(item.get("id"))
        for item in matrix
        if isinstance(item, Mapping) and item.get("passed")
    }
    binxml_status = str(
        details.get("evtx_binxml_status") or details.get("binxml_status") or checks.get("binxml_status") or ""
    )
    event_data_sequence = (
        details.get("binxml_event_data_sequence")
        if isinstance(details.get("binxml_event_data_sequence"), list)
        else []
    )
    event_data_values_by_name = (
        details.get("binxml_event_data_values_by_name")
        if isinstance(details.get("binxml_event_data_values_by_name"), Mapping)
        else {}
    )
    trusted_diff = (
        details.get("evtx_trusted_tool_record_diff")
        if isinstance(details.get("evtx_trusted_tool_record_diff"), Mapping)
        else {}
    )
    grammar_profile = (
        details.get("evtx_binxml_grammar_coverage_profile")
        if isinstance(details.get("evtx_binxml_grammar_coverage_profile"), Mapping)
        else {}
    )
    source_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"record_id:{details.get('record_id', '')}",
        f"record_offset:{details.get('evtx_record_offset', '')}",
        f"record_sha256:{details.get('evtx_record_sha256', '')}",
    ]

    item1_checks: list[str] = []
    if details.get("record_id") and details.get("evtx_record_offset", "") != "":
        item1_checks.append("record-id and file-offset stability")
    if details.get("event_id") or details.get("provider_name") or details.get("channel") or details.get("computer"):
        item1_checks.append("timestamp/EventID/provider/channel/computer equality")
    if event_data_sequence or event_data_values_by_name:
        item1_checks.append("duplicate EventData order preservation")
    if checks.get("decoded_value_type_counts"):
        item1_checks.append("BinXML scalar type decoding diff")
    if grammar_profile:
        item1_checks.append("BinXML grammar coverage profile")
        if not grammar_profile.get("unsupported_token_count"):
            item1_checks.append("known BinXML token coverage")
        else:
            item1_checks.append("unsupported grammar warning coverage")
    if trusted_diff.get("status") == "pass":
        item1_checks.append("trusted-tool record-level diff pass")
    if (
        binxml_status
        and binxml_status not in EVTX_FIELD_DECODED_STATUSES
        and "unsupported grammar warning coverage" not in item1_checks
    ):
        item1_checks.append("unsupported grammar warning coverage")

    item2_checks: list[str] = []
    if details.get("event_message") or message.get("event_message") or message.get("normalized_template_preview"):
        item2_checks.append("message text normalization")
    if details.get("parameter_candidates") or message.get("parameter_candidates"):
        item2_checks.append("inserted parameter mapping")
    if message or details.get("message_catalog"):
        item2_checks.append("provider/template/source provenance")
    if message_diff.get("status") == "pass":
        item2_checks.append("trusted rendered-message diff pass")
    if binxml_status not in EVTX_FIELD_DECODED_STATUSES:
        item2_checks.append("unresolved template warning")
    if message.get("limitations") or details.get("evtx_validation_guidance"):
        item2_checks.append("fallback-message limitation disclosure")

    item3_checks: list[str] = []
    if "chunk-context" in matrix_ids:
        item3_checks.append("chunk-boundary containment")
    if checks.get("declared_size_valid"):
        item3_checks.append("record-size plausibility")
    if details.get("evtx_record_integrity"):
        item3_checks.append("checksum/integrity status")
    if recovery.get("caution_labels") or details.get("evtx_recovery_evidence"):
        item3_checks.append("candidate reason and confidence")
    if recovery_diff.get("status") == "pass":
        item3_checks.append("trusted recovery offset diff pass")
    if details.get("validation_required") or recovery.get("validation_required"):
        item3_checks.append("non-reportable default for unvalidated recovery")

    return [
        build_accuracy_gate(1, satisfied_checks=item1_checks, evidence_refs=source_refs),
        build_accuracy_gate(2, satisfied_checks=item2_checks, evidence_refs=source_refs),
        build_accuracy_gate(3, satisfied_checks=item3_checks, evidence_refs=source_refs),
    ]


def native_evtx_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    checks = details.get("evtx_validation_checks") if isinstance(details.get("evtx_validation_checks"), Mapping) else {}
    matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    report_grade = (
        details.get("evtx_report_grade_assessment")
        if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
        else {}
    )
    passed_matrix = [
        str(item.get("id"))
        for item in matrix
        if isinstance(item, Mapping) and item.get("passed")
    ]
    failed_matrix = [
        str(item.get("id"))
        for item in matrix
        if isinstance(item, Mapping) and not item.get("passed")
    ]
    trusted_diff = (
        details.get("evtx_trusted_tool_record_diff")
        if isinstance(details.get("evtx_trusted_tool_record_diff"), Mapping)
        else {}
    )
    message_diff = (
        details.get("evtx_message_rendering_diff")
        if isinstance(details.get("evtx_message_rendering_diff"), Mapping)
        else {}
    )
    recovery_diff = (
        details.get("evtx_recovery_corpus_diff")
        if isinstance(details.get("evtx_recovery_corpus_diff"), Mapping)
        else {}
    )
    return {
        "batch_id": "commercial-uplift-001-005",
        "item_numbers": [1, 2, 3],
        "implementation_track": "native-parser-depth",
        "objective": (
            "Expose EVTX record/message/recovery validation evidence directly on each native row so "
            "analysts can separate reviewable triage output from report-grade testimony."
        ),
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"record_id:{details.get('record_id', '')}",
            f"record_offset:{details.get('evtx_record_offset', '')}",
            f"record_sha256:{details.get('evtx_record_sha256', '')}",
        ],
        "passed_validation_matrix_ids": passed_matrix,
        "failed_validation_matrix_ids": failed_matrix,
        "binxml_status": str(details.get("evtx_binxml_status") or checks.get("binxml_status") or ""),
        "trusted_tool_record_diff": {
            "status": str(trusted_diff.get("status") or "not-attached"),
            "trusted_tool": str(trusted_diff.get("trusted_tool") or ""),
            "matched_count": int(trusted_diff.get("matched_count") or 0),
            "mismatch_count": int(trusted_diff.get("mismatch_count") or 0),
            "missing_in_trusted_count": int(trusted_diff.get("missing_in_trusted_count") or 0),
            "extra_in_trusted_count": int(trusted_diff.get("extra_in_trusted_count") or 0),
            "commercial_grade_evidence": bool(trusted_diff.get("commercial_grade_evidence")),
        },
        "message_rendering_diff": {
            "status": str(message_diff.get("status") or "not-attached"),
            "trusted_tool": str(message_diff.get("trusted_tool") or ""),
            "matched_count": int(message_diff.get("matched_count") or 0),
            "mismatch_count": int(message_diff.get("mismatch_count") or 0),
            "missing_in_trusted_count": int(message_diff.get("missing_in_trusted_count") or 0),
            "extra_in_trusted_count": int(message_diff.get("extra_in_trusted_count") or 0),
            "commercial_grade_evidence": bool(message_diff.get("commercial_grade_evidence")),
        },
        "recovery_corpus_diff": {
            "status": str(recovery_diff.get("status") or "not-attached"),
            "oracle": str(recovery_diff.get("oracle") or ""),
            "matched_count": int(recovery_diff.get("matched_count") or 0),
            "mismatch_count": int(recovery_diff.get("mismatch_count") or 0),
            "missing_in_oracle_count": int(recovery_diff.get("missing_in_oracle_count") or 0),
            "extra_in_oracle_count": int(recovery_diff.get("extra_in_oracle_count") or 0),
            "commercial_grade_evidence": bool(recovery_diff.get("commercial_grade_evidence")),
        },
        "report_grade_status": str(report_grade.get("status") or ""),
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "commercial_blocker_analysis": evtx_commercial_blocker_analysis(
            list(report_grade.get("blockers") or [])
        ),
        "large_data_controls": {
            "record_limit": None,
            "chunk_limit": None,
            "max_record_size_bytes": MAX_NATIVE_EVTX_RECORD_SIZE,
            "bounded_string_limit": MAX_NATIVE_EVTX_STRINGS,
            "bounded_binxml_token_limit": MAX_NATIVE_EVTX_BINXML_TOKENS,
            "current_reader": str(details.get("evtx_reader_strategy") or NATIVE_EVTX_READER_STRATEGY),
            "source_hash_strategy": "streaming-sha256",
            "streaming_reader_required_for_tb_claims": False,
            "remaining_large_data_proof_required": True,
        },
        "next_internal_step": (
            "Add streaming/mmap chunk iteration plus record-level diff fixtures against EvtxECmd or "
            "Windows Event Viewer XML before removing commercial blockers."
        ),
        "external_evidence_required": True,
    }


def native_evtx_report_citation_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    provenance = details.get("evtx_record_provenance") if isinstance(details.get("evtx_record_provenance"), Mapping) else {}
    rendering = details.get("message_rendering") if isinstance(details.get("message_rendering"), Mapping) else {}
    report_grade = (
        details.get("evtx_report_grade_assessment")
        if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
        else {}
    )
    validation_matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    event_data_sequence = (
        details.get("binxml_event_data_sequence")
        if isinstance(details.get("binxml_event_data_sequence"), list)
        else []
    )
    rendering_provenance = rendering.get("provenance") if isinstance(rendering.get("provenance"), Mapping) else {}
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "evtx-record",
            "ref_id": "evtx-record-source",
            "source_path": details.get("source_path", ""),
            "source_sha256": hashes.get("sha256", ""),
            "record_id": details.get("record_id", ""),
            "event_id": details.get("event_id", ""),
            "record_offset": details.get("evtx_record_offset", 0),
            "record_size": details.get("evtx_record_size", 0),
            "record_sha256": details.get("evtx_record_sha256", ""),
            "source_viewer_locator": {
                "viewer": "evtx-record-offset",
                "record_offset": details.get("evtx_record_offset", 0),
                "record_size": details.get("evtx_record_size", 0),
                "record_id": details.get("record_id", ""),
            },
        },
        {
            "kind": "evtx-rendered-message",
            "ref_id": "evtx-rendering",
            "status": rendering.get("status", ""),
            "renderer": rendering_provenance.get("renderer", ""),
            "event_message_sha256": sha256_text(str(details.get("event_message") or "")),
            "validation_required": bool(rendering.get("validation_required")),
            "source_viewer_locator": {
                "viewer": "evtx-message-rendering",
                "record_id": details.get("record_id", ""),
                "event_id": details.get("event_id", ""),
            },
        },
    ]
    for index, row in enumerate(event_data_sequence[:20], start=1):
        if not isinstance(row, Mapping):
            continue
        citation_refs.append(
            {
                "kind": "evtx-event-data-field",
                "ref_id": f"evtx-event-data-{index}",
                "name": row.get("name", ""),
                "path": row.get("path", ""),
                "value_type": row.get("value_type", ""),
                "value_sha256": sha256_text(str(row.get("value") or "")),
                "source_viewer_locator": {
                    "viewer": "evtx-binxml-field",
                    "record_id": details.get("record_id", ""),
                    "field_path": row.get("path", ""),
                    "field_index": row.get("index", index - 1),
                },
            }
        )
    failed_checks = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("id") and not item.get("passed")
    ]
    passed_checks = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("id") and item.get("passed")
    ]
    manifest: dict[str, object] = {
        "manifest_version": "evtx-record-report-citation-manifest-v1",
        "artifact_type": "eventlog-event",
        "parser": PARSER_VERSION,
        "source": {
            "path": details.get("source_path", ""),
            "sha256": hashes.get("sha256", ""),
            "format": details.get("source_format", ""),
        },
        "row_identity": {
            "record_id": details.get("record_id", ""),
            "event_id": details.get("event_id", ""),
            "provider_name": details.get("provider_name", ""),
            "channel": details.get("channel", ""),
            "timestamp": details.get("timestamp", ""),
            "record_offset": details.get("evtx_record_offset", 0),
            "record_sha256": details.get("evtx_record_sha256", ""),
            "record_provenance_hash": stable_eventlog_json_sha256(provenance) if provenance else "",
        },
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "validation_summary": {
            "passed_matrix_ids": passed_checks,
            "failed_matrix_ids": failed_checks,
            "binxml_status": details.get("evtx_binxml_status", ""),
            "field_fidelity": details.get("evtx_field_fidelity", ""),
            "message_rendering_status": rendering.get("status", ""),
            "report_grade_status": report_grade.get("status", ""),
        },
        "reportability": {
            "allowed_use": "native-evtx-triage-search-timeline-pivot",
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "blockers": list(report_grade.get("blockers") or []),
        },
    }
    manifest["manifest_sha256"] = stable_eventlog_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def native_evtx_recovery_report_citation_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    recovery_context = (
        details.get("evtx_recovery_context")
        if isinstance(details.get("evtx_recovery_context"), Mapping)
        else {}
    )
    recovery_evidence = (
        details.get("evtx_recovery_evidence")
        if isinstance(details.get("evtx_recovery_evidence"), Mapping)
        else {}
    )
    validation_profile = (
        details.get("evtx_recovery_validation_profile")
        if isinstance(details.get("evtx_recovery_validation_profile"), Mapping)
        else {}
    )
    integrity = (
        details.get("evtx_record_integrity")
        if isinstance(details.get("evtx_record_integrity"), Mapping)
        else {}
    )
    chunk_context = (
        details.get("evtx_chunk_context")
        if isinstance(details.get("evtx_chunk_context"), Mapping)
        else {}
    )
    validation_matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    passed_checks = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("id") and item.get("passed")
    ]
    failed_checks = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("id") and not item.get("passed")
    ]
    artifact_type = (
        "eventlog-record-candidate"
        if str(details.get("parser") or "") == "windows-eventlog-evtx-native-candidate"
        else "eventlog-event"
    )
    citation_refs = [
        {
            "kind": "evtx-recovery-candidate-record",
            "ref_id": "evtx-recovery-record-offset",
            "source_path": details.get("source_path", ""),
            "source_sha256": hashes.get("sha256", ""),
            "record_offset": details.get("evtx_record_offset", 0),
            "record_size_observed": recovery_evidence.get("record_size_observed", 0),
            "declared_size": details.get("evtx_declared_size", recovery_evidence.get("declared_size", 0)),
            "available_size": details.get("evtx_available_size", recovery_evidence.get("available_size", 0)),
            "record_sha256": details.get("evtx_record_sha256", ""),
            "source_viewer_locator": {
                "viewer": "hex",
                "mode": "evtx-recovery-record-candidate",
                "offset": details.get("evtx_record_offset", 0),
                "length": recovery_evidence.get("record_size_observed", 0),
            },
        },
        {
            "kind": "evtx-recovery-chunk-context",
            "ref_id": "evtx-recovery-chunk-boundary",
            "chunk_offset": chunk_context.get("chunk_offset", 0),
            "record_relative_offset": chunk_context.get("record_relative_offset", 0),
            "free_space_offset": chunk_context.get("free_space_offset", 0),
            "last_record_offset": chunk_context.get("last_record_offset", 0),
            "chunk_boundary_status": chunk_context.get("chunk_boundary_status", ""),
            "chunk_signature_valid": bool(chunk_context.get("chunk_signature_valid")),
        },
        {
            "kind": "evtx-recovery-validation",
            "ref_id": "evtx-recovery-validation-profile",
            "candidate_class": validation_profile.get("candidate_class", ""),
            "recovery_status": recovery_context.get("status", ""),
            "allocation_status": recovery_context.get("allocation_status", ""),
            "confidence": recovery_context.get("confidence", 0),
            "confidence_band": recovery_context.get("confidence_band", ""),
            "required_independent_checks": list(validation_profile.get("required_independent_checks") or [])
            if isinstance(validation_profile.get("required_independent_checks"), list)
            else [],
        },
    ]
    manifest: dict[str, object] = {
        "manifest_version": "evtx-recovery-report-citation-manifest-v1",
        "artifact_type": artifact_type,
        "parser": PARSER_VERSION,
        "source": {
            "path": details.get("source_path", ""),
            "sha256": hashes.get("sha256", ""),
            "format": details.get("source_format", ""),
        },
        "row_identity": {
            "record_id": details.get("record_id", ""),
            "record_offset": details.get("evtx_record_offset", 0),
            "record_sha256": details.get("evtx_record_sha256", ""),
            "candidate_reason": recovery_evidence.get("candidate_reason", ""),
            "recovery_status": recovery_context.get("status", ""),
            "allocation_status": recovery_context.get("allocation_status", ""),
            "candidate_class": validation_profile.get("candidate_class", ""),
            "confidence_band": recovery_context.get("confidence_band", ""),
        },
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "validation_summary": {
            "passed_matrix_ids": passed_checks,
            "failed_matrix_ids": failed_checks,
            "record_integrity": {
                "magic_valid": bool(integrity.get("magic_valid")),
                "declared_size_valid": bool(integrity.get("declared_size_valid")),
                "trailing_size_valid": bool(integrity.get("trailing_size_valid")),
            },
            "evidence_reasons": list(recovery_evidence.get("evidence_reasons") or [])
            if isinstance(recovery_evidence.get("evidence_reasons"), list)
            else [],
            "caution_labels": list(recovery_context.get("caution_labels") or [])
            if isinstance(recovery_context.get("caution_labels"), list)
            else [],
            "required_independent_checks": list(validation_profile.get("required_independent_checks") or [])
            if isinstance(validation_profile.get("required_independent_checks"), list)
            else [],
        },
        "reportability": {
            "allowed_use": "evtx-recovery-triage-pivot-only",
            "ready_for_court_report": False,
            "validation_required": True,
            "blockers": list(
                (
                    validation_profile.get("reportability_decision")
                    if isinstance(validation_profile.get("reportability_decision"), Mapping)
                    else {}
                ).get("blockers")
                or ["deleted-corrupt-recovery-corpus-diff-required"]
            ),
        },
    }
    manifest["manifest_sha256"] = stable_eventlog_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def native_evtx_should_emit_recovery_manifest(details: Mapping[str, object]) -> bool:
    recovery_status = str(details.get("evtx_recovery_status") or "")
    allocation_status = str(details.get("evtx_allocation_status") or "")
    return recovery_status in {"slack-or-deleted-record-candidate", "corrupt-record-candidate"} or allocation_status in {
        "slack-or-deleted-candidate",
        "after-last-record-candidate",
        "record-outside-chunk-bounds",
        "record-crosses-free-space-boundary",
    }


def stable_eventlog_json_sha256(value: Mapping[str, object] | Sequence[object] | str) -> str:
    return sha256_text(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")))


def evtx_commercial_blocker_analysis(blockers: Sequence[object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for raw in blockers:
        blocker = str(raw)
        if "independent" in blocker or "corpus" in blocker or "validation-required" in blocker:
            category = "external_validation"
            owner = "operator-or-independent-validator"
            next_step = "Attach real EVTX corpus, trusted-tool diff output, and reviewer signoff before commercial claims."
        elif "stream" in blocker or "large" in blocker or "chunk-crc" in blocker:
            category = "large_data_proof"
            owner = "engineering-plus-benchmark-lab"
            next_step = "Run large/corrupt EVTX benchmark corpus with chunk-level pass/fail evidence."
        elif "provider-message" in blocker or "binxml" in blocker:
            category = "internal_implementation"
            owner = "engineering"
            next_step = "Extend native BinXML/message rendering and add record-level expected-output tests."
        else:
            category = "internal_implementation"
            owner = "engineering"
            next_step = "Reduce parser-depth blocker with source-offset-preserving implementation and fixture coverage."
        rows.append(
            {
                "blocker": blocker,
                "category": category,
                "owner": owner,
                "next_step": next_step,
            }
        )
    return rows


def build_evtx_trusted_tool_record_diff(
    rapid_records: Sequence[Mapping[str, object]],
    trusted_records: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    """Compare normalized EVTX records against a trusted parser/export at record granularity.

    A record is identified by (source file name, channel, computer, EventRecordID); each
    identity field joins the key when both sides carry it, so one record id reused by two
    channels, hosts or logs stays two records. Both sides are multisets: duplicate rows are
    counted separately and every keyed row ends up matched, mismatched, missing or extra.
    Rows without a record id cannot be compared; they are counted and block a pass.
    """

    tool_name = str(trusted_tool or "").strip()
    rapid_rows = [
        normalized for record in rapid_records for key, normalized in [_normalize_evtx_diff_record(record)] if key
    ]
    trusted_rows = [
        normalized for record in trusted_records for key, normalized in [_normalize_evtx_diff_record(record)] if key
    ]
    rapid_unkeyed = len(rapid_records) - len(rapid_rows)
    trusted_unkeyed = len(trusted_records) - len(trusted_rows)
    key_fields = [
        field
        for field in EVTX_TRUSTED_DIFF_IDENTITY_FIELDS
        if any(row.get(field) for row in rapid_rows) and any(row.get(field) for row in trusted_rows)
    ]
    rapid_by_key = _group_evtx_diff_rows(rapid_rows, key_fields)
    trusted_by_key = _group_evtx_diff_rows(trusted_rows, key_fields)

    missing_in_trusted: list[dict[str, str]] = []
    extra_in_trusted: list[dict[str, str]] = []
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_key) | set(trusted_by_key)):
        unmatched_rapid, unmatched_trusted, matched = _pair_identical_evtx_diff_rows(
            rapid_by_key.get(key, []), trusted_by_key.get(key, [])
        )
        matched_count += matched
        for rapid, trusted in zip(unmatched_rapid, unmatched_trusted):
            field_diffs = [
                {"field": field, "rapid": rapid.get(field, ""), "trusted": trusted.get(field, "")}
                for field in EVTX_TRUSTED_DIFF_COMPARE_FIELDS
                if rapid.get(field, "") != trusted.get(field, "")
            ]
            mismatches.append(
                {
                    "record_key": rapid["record_id"],
                    "record_identity": _evtx_diff_identity(rapid, key_fields),
                    "field_diffs": field_diffs,
                }
            )
        paired = min(len(unmatched_rapid), len(unmatched_trusted))
        missing_in_trusted.extend(_evtx_diff_identity(row, key_fields) for row in unmatched_rapid[paired:])
        extra_in_trusted.extend(_evtx_diff_identity(row, key_fields) for row in unmatched_trusted[paired:])

    status = "pass"
    if not tool_name or not rapid_rows or not trusted_rows:
        status = "not-enough-evidence"
    elif missing_in_trusted or extra_in_trusted or mismatches or rapid_unkeyed or trusted_unkeyed:
        status = "diffs-present"

    normalized_tool = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    trusted_tool_recognized = any(hint in normalized_tool for hint in TRUSTED_EVTX_TOOL_HINTS)
    return {
        "profile_version": "evtx-trusted-tool-record-diff-v2",
        "trusted_tool": tool_name,
        "trusted_tool_recognized": trusted_tool_recognized,
        "compare_fields": list(EVTX_TRUSTED_DIFF_COMPARE_FIELDS),
        "record_key_fields": [*key_fields, "record_id"],
        "rapid_input_row_count": len(rapid_records),
        "trusted_input_row_count": len(trusted_records),
        "rapid_record_count": len(rapid_rows),
        "trusted_record_count": len(trusted_rows),
        "rapid_unkeyed_row_count": rapid_unkeyed,
        "trusted_unkeyed_row_count": trusted_unkeyed,
        "rapid_duplicate_key_row_count": sum(len(rows) - 1 for rows in rapid_by_key.values()),
        "trusted_duplicate_key_row_count": sum(len(rows) - 1 for rows in trusted_by_key.values()),
        "matched_count": matched_count,
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing_in_trusted),
        "extra_in_trusted_count": len(extra_in_trusted),
        "status": status,
        "commercial_grade_evidence": status == "pass" and trusted_tool_recognized,
        "missing_in_trusted": [item["record_id"] for item in missing_in_trusted[:100]],
        "extra_in_trusted": [item["record_id"] for item in extra_in_trusted[:100]],
        "missing_in_trusted_records": missing_in_trusted[:100],
        "extra_in_trusted_records": extra_in_trusted[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "record-diff-passed" if status == "pass" else "do-not-use-native-evtx-as-final",
            "allowed_use": (
                "support report-grade EVTX assertions with attached corpus/signoff"
                if status == "pass" and trusted_tool_recognized
                else "triage-only until trusted EVTX diff is clean"
            ),
            "blockers": [] if status == "pass" and trusted_tool_recognized else ["trusted-tool-record-diff-required"],
        },
    }


def _evtx_diff_key_value(field: str, value: str) -> str:
    text = str(value or "").strip()
    if field == "source_file":
        # Exports carry the acquiring machine's path; the log file name is the shared identity.
        text = re.split(r"[\\/]", text)[-1]
    return text.casefold()


def _group_evtx_diff_rows(
    rows: Sequence[dict[str, str]], key_fields: Sequence[str]
) -> dict[tuple[str, ...], list[dict[str, str]]]:
    grouped: dict[tuple[str, ...], list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        key = (*(_evtx_diff_key_value(field, row.get(field, "")) for field in key_fields), row["record_id"])
        grouped[key].append(row)
    return grouped


def _evtx_diff_identity(row: Mapping[str, str], key_fields: Sequence[str]) -> dict[str, str]:
    return {"record_id": row["record_id"], **{field: row.get(field, "") for field in key_fields}}


def _pair_identical_evtx_diff_rows(
    rapid: Sequence[dict[str, str]], trusted: Sequence[dict[str, str]]
) -> tuple[list[dict[str, str]], list[dict[str, str]], int]:
    """Pair rows of one record key with identical compared fields first; return the leftovers."""

    def signature(row: Mapping[str, str]) -> tuple[str, ...]:
        return tuple(row.get(field, "") for field in EVTX_TRUSTED_DIFF_COMPARE_FIELDS)

    common = Counter(signature(row) for row in rapid) & Counter(signature(row) for row in trusted)

    def leftovers(rows: Sequence[dict[str, str]]) -> list[dict[str, str]]:
        budget = Counter(common)
        remaining: list[dict[str, str]] = []
        for row in sorted(rows, key=signature):
            if budget[signature(row)]:
                budget[signature(row)] -= 1
            else:
                remaining.append(row)
        return remaining

    return leftovers(rapid), leftovers(trusted), sum(common.values())


def build_evtx_message_rendering_diff(
    rapid_records: Sequence[Mapping[str, object]],
    trusted_records: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    """Compare rendered EVTX messages against Event Viewer or trusted parser exports."""

    tool_name = str(trusted_tool or "").strip()
    rapid_by_key = {
        key: normalized
        for record in rapid_records
        for key, normalized in [_normalize_evtx_message_record(record)]
        if key
    }
    trusted_by_key = {
        key: normalized
        for record in trusted_records
        for key, normalized in [_normalize_evtx_message_record(record)]
        if key
    }

    missing_in_trusted = sorted(key for key in rapid_by_key if key not in trusted_by_key)
    extra_in_trusted = sorted(key for key in trusted_by_key if key not in rapid_by_key)
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_key) & set(trusted_by_key)):
        rapid = rapid_by_key[key]
        trusted = trusted_by_key[key]
        if rapid.get("message_normalized") == trusted.get("message_normalized"):
            matched_count += 1
            continue
        mismatches.append(
            {
                "record_key": key,
                "rapid_message_sha256": rapid.get("message_sha256", ""),
                "trusted_message_sha256": trusted.get("message_sha256", ""),
                "rapid_preview": rapid.get("message_preview", ""),
                "trusted_preview": trusted.get("message_preview", ""),
            }
        )

    status = "pass"
    if not tool_name or not rapid_by_key or not trusted_by_key:
        status = "not-enough-evidence"
    elif missing_in_trusted or extra_in_trusted or mismatches:
        status = "diffs-present"

    normalized_tool = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    trusted_tool_recognized = any(hint in normalized_tool for hint in TRUSTED_EVTX_TOOL_HINTS)
    return {
        "profile_version": "evtx-rendered-message-diff-v1",
        "trusted_tool": tool_name,
        "trusted_tool_recognized": trusted_tool_recognized,
        "rapid_record_count": len(rapid_by_key),
        "trusted_record_count": len(trusted_by_key),
        "matched_count": matched_count,
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing_in_trusted),
        "extra_in_trusted_count": len(extra_in_trusted),
        "status": status,
        "commercial_grade_evidence": status == "pass" and trusted_tool_recognized,
        "missing_in_trusted": missing_in_trusted[:100],
        "extra_in_trusted": extra_in_trusted[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "rendered-message-diff-passed" if status == "pass" else "do-not-use-rendered-message-as-final",
            "allowed_use": (
                "support report-grade rendered-message wording with attached corpus/signoff"
                if status == "pass" and trusted_tool_recognized
                else "triage-only wording until Event Viewer/trusted parser message diff is clean"
            ),
            "blockers": [] if status == "pass" and trusted_tool_recognized else ["trusted-rendered-message-diff-required"],
        },
    }


def build_evtx_recovery_corpus_diff(
    rapid_candidates: Sequence[Mapping[str, object]],
    oracle_candidates: Sequence[Mapping[str, object]],
    *,
    oracle: str,
) -> dict[str, object]:
    """Compare recovered/corrupt EVTX candidates with hand-labeled or second-parser offsets."""

    oracle_name = str(oracle or "").strip()
    rapid_by_key = {
        key: normalized
        for candidate in rapid_candidates
        for key, normalized in [_normalize_evtx_recovery_candidate(candidate)]
        if key
    }
    oracle_by_key = {
        key: normalized
        for candidate in oracle_candidates
        for key, normalized in [_normalize_evtx_recovery_candidate(candidate)]
        if key
    }

    missing_in_oracle = sorted(key for key in rapid_by_key if key not in oracle_by_key)
    extra_in_oracle = sorted(key for key in oracle_by_key if key not in rapid_by_key)
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_key) & set(oracle_by_key)):
        rapid = rapid_by_key[key]
        oracle_row = oracle_by_key[key]
        field_diffs = []
        for field in (
            "record_sha256",
            "declared_size",
            "allocation_status",
            "recovery_status",
            "candidate_reason",
            "chunk_boundary_status",
        ):
            left = rapid.get(field, "")
            right = oracle_row.get(field, "")
            if left or right:
                if left != right:
                    field_diffs.append({"field": field, "rapid": left, "oracle": right})
        if field_diffs:
            mismatches.append({"candidate_key": key, "field_diffs": field_diffs})
        else:
            matched_count += 1

    status = "pass"
    if not oracle_name or not rapid_by_key or not oracle_by_key:
        status = "not-enough-evidence"
    elif missing_in_oracle or extra_in_oracle or mismatches:
        status = "diffs-present"

    recognized_oracle = bool(re.search(r"(hand|labeled|oracle|evtxecmd|hayabusa|chainsaw|velociraptor)", oracle_name, re.IGNORECASE))
    return {
        "profile_version": "evtx-recovery-corpus-diff-v1",
        "oracle": oracle_name,
        "oracle_recognized": recognized_oracle,
        "compare_fields": [
            "record_offset",
            "record_sha256",
            "declared_size",
            "allocation_status",
            "recovery_status",
            "candidate_reason",
            "chunk_boundary_status",
        ],
        "rapid_candidate_count": len(rapid_by_key),
        "oracle_candidate_count": len(oracle_by_key),
        "matched_count": matched_count,
        "mismatch_count": len(mismatches),
        "missing_in_oracle_count": len(missing_in_oracle),
        "extra_in_oracle_count": len(extra_in_oracle),
        "status": status,
        "commercial_grade_evidence": status == "pass" and recognized_oracle,
        "missing_in_oracle": missing_in_oracle[:100],
        "extra_in_oracle": extra_in_oracle[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "recovery-corpus-diff-passed" if status == "pass" else "do-not-report-recovered-record-as-fact",
            "allowed_use": (
                "support report-grade recovered-record assertions with attached corpus/signoff"
                if status == "pass" and recognized_oracle
                else "triage-only recovered-record pivot until offset corpus diff is clean"
            ),
            "blockers": [] if status == "pass" and recognized_oracle else ["deleted-corrupt-recovery-corpus-diff-required"],
        },
    }


def _normalize_evtx_diff_record(record: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    record = _evtx_row_payload(record)
    key = _first_present_string(
        record,
        ("record_id", "event_record_id", "event_record_number", "record_number", "recordid"),
    )
    if not key:
        return "", {}
    normalized = {
        "record_id": key,
        "event_id": _first_present_string(record, ("event_id", "eventid", "id")),
        "provider_name": _first_present_string(record, ("provider_name", "provider", "providerName")),
        "channel": _first_present_string(record, ("channel", "log_name", "logname")),
        "computer": _first_present_string(record, ("computer", "computer_name", "hostname", "system_computer")),
        "source_file": _first_present_string(
            record,
            ("source_file", "SourceFile", "sourcefile", "source_path", "evtx_file", "EvtxFile", "evtxfile", "file_name"),
        ),
        "timestamp": _normalize_evtx_timestamp(
            _first_present_string(
                record,
                ("timestamp", "event_created_at", "time_created", "timeCreated", "time_created_system_time"),
            )
        ),
        "message_sha256": _first_present_string(
            record,
            ("message_sha256", "rendered_message_sha256", "event_message_sha256"),
        ),
        "template_sha256": _first_present_string(record, ("template_sha256", "binxml_template_sha256")),
    }
    message = _first_present_string(record, ("event_message", "message", "rendered_message"))
    if message and not normalized["message_sha256"]:
        normalized["message_sha256"] = hashlib.sha256(message.encode("utf-8", errors="replace")).hexdigest()
    template = _first_present_string(record, ("template", "template_preview", "normalized_template_preview"))
    if template and not normalized["template_sha256"]:
        normalized["template_sha256"] = hashlib.sha256(template.encode("utf-8", errors="replace")).hexdigest()
    return key, normalized


def _normalize_evtx_message_record(record: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    record = _evtx_row_payload(record)
    key = _first_present_string(
        record,
        ("record_id", "event_record_id", "event_record_number", "record_number", "recordid"),
    )
    if not key:
        return "", {}
    message_rendering = record.get("message_rendering") if isinstance(record.get("message_rendering"), Mapping) else {}
    message = _first_present_string(record, ("event_message", "message", "rendered_message"))
    if not message and message_rendering:
        message = str(message_rendering.get("message") or message_rendering.get("event_message") or "")
    message_normalized = normalize_evtx_rendered_message(message)
    return key, {
        "record_id": key,
        "message_normalized": message_normalized,
        "message_sha256": hashlib.sha256(message_normalized.encode("utf-8", errors="replace")).hexdigest()
        if message_normalized
        else "",
        "message_preview": message_normalized[:240],
    }


def _normalize_evtx_recovery_candidate(candidate: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    candidate = _evtx_row_payload(candidate)
    evidence = candidate.get("evtx_recovery_evidence") if isinstance(candidate.get("evtx_recovery_evidence"), Mapping) else {}
    context = candidate.get("evtx_recovery_context") if isinstance(candidate.get("evtx_recovery_context"), Mapping) else {}
    integrity = candidate.get("evtx_record_integrity") if isinstance(candidate.get("evtx_record_integrity"), Mapping) else {}
    chunk = candidate.get("evtx_chunk_context") if isinstance(candidate.get("evtx_chunk_context"), Mapping) else {}
    manifest = (
        candidate.get("evtx_recovery_report_citation_manifest")
        if isinstance(candidate.get("evtx_recovery_report_citation_manifest"), Mapping)
        else {}
    )
    manifest_identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
    manifest_refs = manifest.get("citation_refs") if isinstance(manifest.get("citation_refs"), list) else []
    manifest_record_ref = next(
        (
            item
            for item in manifest_refs
            if isinstance(item, Mapping) and item.get("ref_id") == "evtx-recovery-record-offset"
        ),
        {},
    )
    manifest_chunk_ref = next(
        (
            item
            for item in manifest_refs
            if isinstance(item, Mapping) and item.get("ref_id") == "evtx-recovery-chunk-boundary"
        ),
        {},
    )
    offset = _first_present_string(candidate, ("evtx_record_offset", "record_offset", "offset", "byte_offset"))
    if not offset:
        offset = _first_value_string(
            evidence.get("record_offset"),
            manifest_identity.get("record_offset"),
            manifest_record_ref.get("record_offset") if isinstance(manifest_record_ref, Mapping) else "",
        )
    if not offset:
        return "", {}
    key = _normalize_numeric_string(offset)
    return key, {
        "record_offset": key,
        "record_sha256": _first_value_string(
            _first_present_string(candidate, ("evtx_record_sha256", "record_sha256", "sha256")),
            manifest_identity.get("record_sha256"),
            manifest_record_ref.get("record_sha256") if isinstance(manifest_record_ref, Mapping) else "",
        ),
        "declared_size": _normalize_numeric_string(
            _first_value_string(
                _first_present_string(candidate, ("evtx_declared_size", "declared_size", "record_size")),
                evidence.get("declared_size"),
                integrity.get("declared_size"),
                manifest_record_ref.get("declared_size") if isinstance(manifest_record_ref, Mapping) else "",
            )
        ),
        "allocation_status": _first_value_string(
            _first_present_string(candidate, ("evtx_allocation_status", "allocation_status")),
            evidence.get("allocation_status"),
            context.get("allocation_status"),
            manifest_identity.get("allocation_status"),
        ),
        "recovery_status": _first_value_string(
            _first_present_string(candidate, ("evtx_recovery_status", "recovery_status", "status")),
            evidence.get("recovery_status"),
            context.get("status"),
            manifest_identity.get("recovery_status"),
        ),
        "candidate_reason": _first_value_string(
            _first_present_string(candidate, ("candidate_reason", "evtx_candidate_reason")),
            evidence.get("candidate_reason"),
            context.get("candidate_reason"),
            manifest_identity.get("candidate_reason"),
        ),
        "chunk_boundary_status": _first_value_string(
            _first_present_string(candidate, ("chunk_boundary_status", "evtx_chunk_boundary_status")),
            evidence.get("chunk_boundary_status"),
            chunk.get("chunk_boundary_status"),
            manifest_chunk_ref.get("chunk_boundary_status") if isinstance(manifest_chunk_ref, Mapping) else "",
        ),
    }


def _evtx_row_payload(record: Mapping[str, object]) -> Mapping[str, object]:
    """Accept flat exports and RapidTriage artifact rows with nested details."""

    details = record.get("details") if isinstance(record.get("details"), Mapping) else {}
    if not details:
        return record
    flattened = dict(details)
    for key, value in record.items():
        if key == "details":
            continue
        flattened.setdefault(key, value)
    return flattened


def _normalize_numeric_string(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return text


def normalize_evtx_rendered_message(message: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(str(message or ""))).strip()


def _first_present_string(record: Mapping[str, object], keys: Sequence[str]) -> str:
    for key in keys:
        value = record.get(key)
        if value is not None and str(value) != "":
            return str(value)
    return ""


def _first_value_string(*values: object) -> str:
    for value in values:
        if value is not None and str(value) != "":
            return str(value)
    return ""


def _normalize_evtx_timestamp(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.endswith("Z"):
        return text[:-1] + "+00:00"
    return text


def native_evtx_record_candidate_record(
    path: Path,
    source_index: int,
    source_hashes: Mapping[str, str],
    blob: bytes,
    candidate: NativeEvtxRecordCandidate,
) -> ArtifactRecord:
    record_id = read_u64(candidate.record_blob, 8) if len(candidate.record_blob) >= 16 else 0
    timestamp = filetime_to_iso(read_u64(candidate.record_blob, 16)) if len(candidate.record_blob) >= 24 else ""
    strings = extract_utf16le_strings(candidate.record_blob)
    indicators = native_evtx_indicators(strings, path)
    integrity = native_evtx_candidate_integrity(candidate)
    chunk_context = native_evtx_chunk_context(blob, candidate.offset, len(candidate.record_blob))
    recovery_context = native_evtx_recovery_context(candidate, integrity, chunk_context, NATIVE_EVTX_BINXML_STATUS)
    recovery_evidence = native_evtx_recovery_evidence(
        candidate,
        integrity,
        chunk_context,
        recovery_context,
        NATIVE_EVTX_BINXML_STATUS,
    )
    recovery_validation_profile = native_evtx_recovery_validation_profile(recovery_context, recovery_evidence)
    validation_checks = native_evtx_validation_checks(integrity, chunk_context, recovery_context, {})
    details = {
        "parser": "windows-eventlog-evtx-native-candidate",
        "parser_version": PARSER_VERSION,
        "coverage_status": "corrupt-or-deleted-candidate",
        "reportability": "triage",
        "evidence_strength": "evtx-record-candidate",
        "source_path": str(path.resolve()),
        "source_format": "evtx",
        "source_index": source_index,
        "source_hashes": dict(source_hashes),
        "record_id": str(record_id or ""),
        "timestamp": timestamp,
        "evtx_record_offset": candidate.offset,
        "evtx_declared_size": candidate.declared_size,
        "evtx_available_size": candidate.available_size,
        "evtx_record_sha256": hashlib.sha256(candidate.record_blob).hexdigest(),
        "evtx_record_integrity": integrity,
        "evtx_chunk_context": chunk_context,
        "evtx_recovery_context": recovery_context,
        "evtx_recovery_evidence": recovery_evidence,
        "evtx_recovery_validation_profile": recovery_validation_profile,
        "evtx_recovery_status": recovery_context["status"],
        "evtx_allocation_status": recovery_context["allocation_status"],
        "evtx_validation_checks": validation_checks,
        "evtx_validation_matrix": native_evtx_validation_matrix(integrity, chunk_context, recovery_context, {}),
        "evtx_native_capabilities": NATIVE_EVTX_CAPABILITIES,
        "parser_confidence": recovery_context["confidence"],
        "validation_required": True,
        "caution_labels": recovery_context["caution_labels"],
        "extracted_strings": strings[:MAX_NATIVE_EVTX_STRINGS],
        "extracted_string_count": len(strings),
        "native_indicators": indicators,
        "triage_recommendation": (
            "Treat this as a recovery candidate only. Validate with a second EVTX parser and adjacent chunk/file "
            "context before relying on it in a report."
        ),
    }
    details["evtx_report_grade_assessment"] = native_evtx_report_grade_assessment(details)
    details["core_accuracy_gates"] = native_evtx_core_accuracy_gates(details)
    details["commercial_uplift_evidence"] = native_evtx_commercial_uplift_evidence(details)
    details["evtx_recovery_report_citation_manifest"] = native_evtx_recovery_report_citation_manifest(details)
    details["evtx_recovery_report_citation_manifest_hash"] = details["evtx_recovery_report_citation_manifest"][
        "manifest_sha256"
    ]
    details["commercial_grade_ready"] = False
    details["commercial_grade_blockers"] = list(details["evtx_report_grade_assessment"]["blockers"])
    return event_record(path, "eventlog-record-candidate", details)


def native_evtx_chunk_record(
    path: Path,
    source_index: int,
    source_hashes: Mapping[str, str],
    blob: bytes,
    chunk: Mapping[str, object],
) -> ArtifactRecord:
    chunk_offset = int(chunk.get("chunk_offset") or 0)
    chunk_blob = chunk.get("chunk_blob") if isinstance(chunk.get("chunk_blob"), bytes) else b""
    header = native_evtx_chunk_header(chunk_blob, chunk_offset)
    integrity = native_evtx_chunk_integrity(chunk_blob, header)
    details = {
        "parser": "windows-eventlog-evtx-native-chunk",
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-evtx-chunk-structure",
        "reportability": "triage",
        "evidence_strength": "evtx-chunk-header",
        "source_path": str(path.resolve()),
        "source_format": "evtx",
        "source_index": source_index,
        "source_hashes": dict(source_hashes),
        "evtx_file_header": native_evtx_file_header(blob),
        "evtx_chunk_header": header,
        "evtx_chunk_integrity": integrity,
        "chunk_offset": chunk_offset,
        "chunk_size_observed": len(chunk_blob),
        "declared_chunk_count": chunk.get("declared_chunk_count", 0),
        "chunk_index": chunk.get("chunk_index", source_index),
        "parser_confidence": 0.78 if integrity.get("signature_valid") else 0.25,
        "validation_required": not integrity.get("structure_plausible", False),
        "validation_guidance": "Chunk rows validate EVTX chunk structure and slack bounds; use a second EVTX parser for report-grade message rendering.",
        "risk_flags": native_evtx_chunk_risk_flags(integrity),
        "risk_score": 35 if not integrity.get("structure_plausible", False) else 0,
        "raw_preview": f"chunk@0x{chunk_offset:x} records={header.get('first_event_record_identifier')}-{header.get('last_event_record_identifier')}",
    }
    return event_record(path, "eventlog-chunk", details)


def native_evtx_file_header(blob: bytes | mmap.mmap) -> dict[str, object]:
    header_size = read_u32(blob, 32) or (min(EVTX_FILE_HEADER_SIZE, len(blob)))
    checksum = read_u32(blob, 124)
    return {
        "signature_valid": blob_startswith(blob, EVTX_FILE_SIGNATURE),
        "header_size": header_size,
        "file_size": len(blob),
        "oldest_chunk_number": read_u64(blob, 8),
        "current_chunk_number": read_u64(blob, 16),
        "next_record_identifier": read_u64(blob, 24),
        "minor_version": read_u16(blob, 36),
        "major_version": read_u16(blob, 38),
        "header_block_size": read_u16(blob, 40),
        "chunk_count": read_u16(blob, 42),
        "header_flags": read_u32(blob, 120),
        "header_checksum": checksum,
        "header_checksum_present": checksum != 0,
        "validation_status": "signature-only" if checksum == 0 else "checksum-present-unverified",
    }


def native_evtx_chunk_header(chunk_blob: bytes, chunk_offset: int) -> dict[str, object]:
    signature_valid = blob_startswith(chunk_blob, EVTX_CHUNK_SIGNATURE)
    header_size = read_u32(chunk_blob, 40) if signature_valid else 0
    last_record_offset = read_u32(chunk_blob, 44) if signature_valid else 0
    free_space_offset = read_u32(chunk_blob, 48) if signature_valid else 0
    legacy_free_space_offset = read_u32(chunk_blob, 44) if signature_valid else 0
    if not free_space_offset and legacy_free_space_offset >= EVTX_CHUNK_HEADER_SIZE:
        free_space_offset = legacy_free_space_offset
    return {
        "signature_valid": signature_valid,
        "chunk_offset": chunk_offset,
        "first_event_record_number": read_u64(chunk_blob, 8) if signature_valid else 0,
        "last_event_record_number": read_u64(chunk_blob, 16) if signature_valid else 0,
        "first_event_record_identifier": read_u64(chunk_blob, 24) if signature_valid else 0,
        "last_event_record_identifier": read_u64(chunk_blob, 32) if signature_valid else 0,
        "header_size": header_size,
        "last_record_offset": last_record_offset,
        "free_space_offset": free_space_offset,
        "events_checksum": read_u32(chunk_blob, 52) if signature_valid else 0,
        "header_checksum": read_u32(chunk_blob, 124) if signature_valid else 0,
        "flags": read_u32(chunk_blob, 120) if signature_valid else 0,
        "computed_header_crc32": evtx_crc32(chunk_blob[:120]) if len(chunk_blob) >= 120 else 0,
        "computed_records_crc32": evtx_crc32(chunk_blob[EVTX_CHUNK_HEADER_SIZE:free_space_offset])
        if free_space_offset > EVTX_CHUNK_HEADER_SIZE and free_space_offset <= len(chunk_blob)
        else 0,
    }


def native_evtx_chunk_integrity(chunk_blob: bytes, header: Mapping[str, object]) -> dict[str, object]:
    signature_valid = bool(header.get("signature_valid"))
    header_size = int(header.get("header_size") or 0)
    last_record_offset = int(header.get("last_record_offset") or 0)
    free_space_offset = int(header.get("free_space_offset") or 0)
    first_record_id = int(header.get("first_event_record_identifier") or 0)
    last_record_id = int(header.get("last_event_record_identifier") or 0)
    header_size_plausible = header_size in {0, EVTX_CHUNK_HEADER_SIZE}
    offsets_plausible = (
        free_space_offset == 0
        or EVTX_CHUNK_HEADER_SIZE <= free_space_offset <= len(chunk_blob) <= EVTX_CHUNK_SIZE
    )
    last_record_plausible = last_record_offset == 0 or EVTX_CHUNK_HEADER_SIZE <= last_record_offset <= max(free_space_offset, len(chunk_blob))
    record_range_plausible = not first_record_id or not last_record_id or first_record_id <= last_record_id
    expected_header_checksum = int(header.get("header_checksum") or 0)
    expected_events_checksum = int(header.get("events_checksum") or 0)
    computed_header = int(header.get("computed_header_crc32") or 0)
    computed_events = int(header.get("computed_records_crc32") or 0)
    return {
        "signature_valid": signature_valid,
        "header_size_plausible": header_size_plausible,
        "offsets_plausible": offsets_plausible,
        "last_record_offset_plausible": last_record_plausible,
        "record_identifier_range_plausible": record_range_plausible,
        "header_checksum_present": expected_header_checksum != 0,
        "events_checksum_present": expected_events_checksum != 0,
        "header_checksum_match": expected_header_checksum != 0 and expected_header_checksum == computed_header,
        "events_checksum_match": expected_events_checksum != 0 and expected_events_checksum == computed_events,
        "structure_plausible": signature_valid and header_size_plausible and offsets_plausible and last_record_plausible and record_range_plausible,
        "checksum_status": "matched" if (expected_header_checksum and expected_header_checksum == computed_header) else ("present-unmatched-or-algorithm-variant" if expected_header_checksum else "not-present"),
    }


def native_evtx_chunk_risk_flags(integrity: Mapping[str, object]) -> list[str]:
    flags: list[str] = []
    if not integrity.get("signature_valid"):
        flags.append("evtx-chunk-signature-invalid")
    if not integrity.get("offsets_plausible"):
        flags.append("evtx-chunk-offsets-invalid")
    if not integrity.get("record_identifier_range_plausible"):
        flags.append("evtx-chunk-record-range-invalid")
    if integrity.get("header_checksum_present") and not integrity.get("header_checksum_match"):
        flags.append("evtx-chunk-checksum-unmatched")
    return flags


def evtx_crc32(value: bytes) -> int:
    return zlib.crc32(value) & 0xFFFFFFFF


def native_evtx_chunk_context(blob: bytes, record_offset: int, record_size: int = 0) -> dict[str, object]:
    if record_offset < EVTX_FILE_HEADER_SIZE:
        chunk_offset = 0
    else:
        chunk_offset = EVTX_FILE_HEADER_SIZE + ((record_offset - EVTX_FILE_HEADER_SIZE) // EVTX_CHUNK_SIZE) * EVTX_CHUNK_SIZE
    signature = blob[chunk_offset : chunk_offset + len(EVTX_CHUNK_SIGNATURE)]
    signature_valid = signature == EVTX_CHUNK_SIGNATURE
    header = native_evtx_chunk_header(blob[chunk_offset : min(len(blob), chunk_offset + EVTX_CHUNK_SIZE)], chunk_offset)
    return native_evtx_chunk_context_from_header(header, record_offset, record_size, signature_valid=signature_valid)


def native_evtx_chunk_context_from_header(
    header: Mapping[str, object],
    record_offset: int,
    record_size: int = 0,
    *,
    signature_valid: bool | None = None,
) -> dict[str, object]:
    """Record-in-chunk boundary context from an already parsed chunk header (computed once per chunk)."""
    chunk_offset = int(header.get("chunk_offset") or 0)
    if signature_valid is None:
        signature_valid = bool(header.get("signature_valid"))
    relative_offset = record_offset - chunk_offset
    relative_end_offset = relative_offset + max(record_size, 0)
    free_space_offset = int(header.get("free_space_offset") or 0)
    last_record_offset = int(header.get("last_record_offset") or 0)
    record_within_chunk = 0 <= relative_offset < EVTX_CHUNK_SIZE and relative_end_offset <= EVTX_CHUNK_SIZE
    record_after_free_space = bool(signature_valid and free_space_offset and relative_offset >= free_space_offset)
    record_crosses_free_space = bool(
        signature_valid
        and free_space_offset
        and relative_offset < free_space_offset < relative_end_offset
    )
    record_after_last_record = bool(signature_valid and last_record_offset and relative_offset > last_record_offset)
    if not signature_valid:
        boundary_status = "no-valid-chunk-header"
    elif not record_within_chunk:
        boundary_status = "record-outside-chunk-bounds"
    elif record_after_free_space or record_after_last_record:
        boundary_status = "slack-or-deleted-region"
    elif record_crosses_free_space:
        boundary_status = "record-crosses-free-space-boundary"
    else:
        boundary_status = "allocated-record-region"
    return {
        "chunk_offset": chunk_offset,
        "chunk_signature_valid": signature_valid,
        "chunk_validation_status": "header-present" if signature_valid else "missing-or-not-a-chunk-header",
        "record_relative_offset": relative_offset,
        "record_relative_end_offset": relative_end_offset,
        "record_size": record_size,
        "record_within_chunk_bounds": record_within_chunk,
        "record_after_free_space": record_after_free_space,
        "record_crosses_free_space": record_crosses_free_space,
        "record_after_last_record": record_after_last_record,
        "chunk_boundary_status": boundary_status,
        "first_event_record_number": header.get("first_event_record_number", 0),
        "last_event_record_number": header.get("last_event_record_number", 0),
        "first_event_record_identifier": header.get("first_event_record_identifier", 0),
        "last_event_record_identifier": header.get("last_event_record_identifier", 0),
        "header_size": header.get("header_size", 0),
        "last_record_offset": header.get("last_record_offset", 0),
        "free_space_offset": header.get("free_space_offset", 0),
        "events_checksum": header.get("events_checksum", 0),
        "header_checksum": header.get("header_checksum", 0),
        "computed_header_crc32": header.get("computed_header_crc32", 0),
        "computed_records_crc32": header.get("computed_records_crc32", 0),
    }


def native_evtx_sequence(record_id: int, previous_record_id: int | None) -> dict[str, object]:
    if not record_id:
        status = "missing-record-id"
    elif previous_record_id is None:
        status = "first-record"
    elif record_id == previous_record_id + 1:
        status = "contiguous"
    elif record_id > previous_record_id + 1:
        status = "gap"
    elif record_id <= previous_record_id:
        status = "non-monotonic"
    else:
        status = "unknown"
    return {
        "status": status,
        "previous_record_id": previous_record_id or "",
        "gap": record_id - previous_record_id - 1 if previous_record_id is not None and record_id > previous_record_id + 1 else 0,
    }


def native_evtx_indicators(strings: Sequence[str], path: Path) -> dict[str, object]:
    provider = first_matching_string(strings, "Microsoft-Windows-")
    channel = first_native_channel(strings) or channel_hint_from_path(path)
    command = first_command_string(strings)
    process_path = first_process_path(strings)
    ip_addresses = sorted(set(iter_ip_addresses(strings)))
    users = sorted(set(iter_user_candidates(strings)))
    urls = sorted(set(iter_url_candidates(strings)))
    paths = sorted(set(iter_path_candidates(strings)))
    # Identity/process/command values guessed from raw strings are kept only
    # as labelled ``*_candidate`` pivots; decoded BinXML fields replace them
    # (``merge_native_evtx_promoted_fields``) and nothing promotes a guess.
    return {
        "provider_name": provider,
        "channel": channel,
        "channel_hint_source": "record-string" if first_native_channel(strings) else "filename",
        "computer": first_matching_string(strings, "WIN-", ".local"),
        "command_line_candidate": command,
        "process_name_candidate": process_path,
        "source_ip_candidate": ip_addresses[0] if ip_addresses else "",
        "ip_addresses": ip_addresses[:20],
        "user_name_candidate": users[0] if users else "",
        "user_candidates": users[:20],
        "candidate_label": "string-scan-guess-not-identity",
        "candidate_label_ko": "문자열 추정값(신원·프로세스 필드로 쓰지 않음)",
        "url_candidates": urls[:20],
        "path_candidates": paths[:20],
        "string_count": len(strings),
    }


def native_evtx_parameter_candidates(
    indicators: Mapping[str, object],
    binxml: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    fields = (
        ("ProviderName", indicators.get("provider_name")),
        ("Channel", indicators.get("channel")),
        ("Computer", indicators.get("computer")),
        ("CommandLine", indicators.get("command_line") or indicators.get("command_line_candidate")),
        ("ProcessName", indicators.get("process_name") or indicators.get("process_name_candidate")),
        ("SourceIp", indicators.get("source_ip") or indicators.get("source_ip_candidate")),
        ("TargetUserName", indicators.get("user_name") or indicators.get("user_name_candidate")),
    )
    candidates = [
        {"name": name, "value": str(value), "confidence": "string-pivot"}
        for name, value in fields
        if value
    ]
    binxml_fields = binxml.get("value_fields", []) if isinstance(binxml, Mapping) else []
    if isinstance(binxml_fields, list):
        for item in binxml_fields:
            if not isinstance(item, Mapping):
                continue
            text = str(item.get("text") or "").strip()
            if not text:
                continue
            name = str(item.get("element_path") or item.get("element") or "BinXmlValue")
            candidates.append({"name": name, "value": text, "confidence": "binxml-value-text"})
    for value in indicators.get("url_candidates", []) if isinstance(indicators.get("url_candidates"), list) else []:
        candidates.append({"name": "Url", "value": str(value), "confidence": "string-pivot"})
    for value in indicators.get("path_candidates", []) if isinstance(indicators.get("path_candidates"), list) else []:
        candidates.append({"name": "Path", "value": str(value), "confidence": "string-pivot"})
    return candidates[:50]


def native_evtx_field_fidelity(binxml_status: str) -> str:
    if binxml_status == "template-substituted-partial":
        return "partial-binxml-template-substitution"
    if binxml_status != NATIVE_EVTX_BINXML_STATUS:
        return "partial-binxml-token-scan"
    return "partial-string-pivot"


def native_evtx_promoted_fields(binxml: Mapping[str, object]) -> dict[str, object]:
    value_fields = binxml.get("value_fields", []) if isinstance(binxml, Mapping) else []
    system_fields: dict[str, str] = {}
    event_data_fields: dict[str, str] = {}
    user_data_fields: dict[str, str] = {}
    flat_fields: dict[str, str] = {}
    event_data_sequence: list[dict[str, object]] = []
    event_data_values_by_name: dict[str, list[str]] = {}
    pending_event_data_name = ""
    event_data_index = 0

    if not isinstance(value_fields, list):
        value_fields = []

    for item in value_fields:
        if not isinstance(item, Mapping):
            continue
        path = str(item.get("element_path") or "").strip()
        text = str(item.get("text") or "").strip()
        if not path or not text:
            continue

        if path.startswith("Event/System/"):
            key = native_evtx_system_field_name(path.removeprefix("Event/System/"))
            if key:
                system_fields.setdefault(key, text)
            continue

        if path == "Event/EventData/Data/@Name":
            pending_event_data_name = text
            continue

        if path == "Event/EventData/Data":
            key = pending_event_data_name or f"Data{event_data_index}"
            event_data_index += 1
            pending_event_data_name = ""
            event_data_fields.setdefault(key, text)
            event_data_sequence.append(
                {
                    "index": event_data_index - 1,
                    "name": key,
                    "value": text,
                    "path": path,
                    "value_type": str(item.get("value_type") or ""),
                    "confidence": str(item.get("confidence") or ""),
                }
            )
            values = event_data_values_by_name.setdefault(key, [])
            if text not in values:
                values.append(text)
            continue

        if path.startswith("Event/EventData/"):
            key = native_evtx_leaf_field_name(path.removeprefix("Event/EventData/"))
            if key:
                event_data_fields.setdefault(key, text)
                event_data_sequence.append(
                    {
                        "index": event_data_index,
                        "name": key,
                        "value": text,
                        "path": path,
                        "value_type": str(item.get("value_type") or ""),
                        "confidence": str(item.get("confidence") or ""),
                    }
                )
                event_data_index += 1
                values = event_data_values_by_name.setdefault(key, [])
                if text not in values:
                    values.append(text)
            continue

        if path.startswith("Event/UserData/"):
            key = native_evtx_leaf_field_name(path.removeprefix("Event/UserData/"))
            if key:
                user_data_fields.setdefault(f"UserData.{key}", text)

    for key, value in system_fields.items():
        flat_fields.setdefault(key, value)
    for key, value in event_data_fields.items():
        flat_fields.setdefault(key, value)
    for key, value in user_data_fields.items():
        flat_fields.setdefault(key, value)

    return {
        "system_fields": system_fields,
        "event_data_fields": event_data_fields,
        "event_data_sequence": event_data_sequence[:200],
        "event_data_values_by_name": event_data_values_by_name,
        "user_data_fields": user_data_fields,
        "flat_fields": flat_fields,
    }


def native_evtx_system_field_name(path_suffix: str) -> str:
    normalized = path_suffix.strip("/")
    if not normalized or normalized.startswith("@"):
        return ""
    aliases = {
        "ProviderName": "ProviderName",
        "Provider/Name": "ProviderName",
        "Provider/@Name": "ProviderName",
        "EventID": "EventID",
        "EventID/Qualifiers": "EventIDQualifiers",
        "EventID/@Qualifiers": "EventIDQualifiers",
        "Version": "Version",
        "Level": "Level",
        "Task": "Task",
        "Opcode": "Opcode",
        "Keywords": "Keywords",
        "TimeCreated/SystemTime": "TimeCreated",
        "TimeCreated/@SystemTime": "TimeCreated",
        "EventRecordID": "EventRecordID",
        "Correlation/ActivityID": "CorrelationActivityID",
        "Correlation/@ActivityID": "CorrelationActivityID",
        "Correlation/RelatedActivityID": "CorrelationRelatedActivityID",
        "Correlation/@RelatedActivityID": "CorrelationRelatedActivityID",
        "Execution/ProcessID": "ProcessID",
        "Execution/@ProcessID": "ProcessID",
        "Execution/ThreadID": "ThreadID",
        "Execution/@ThreadID": "ThreadID",
        "Channel": "Channel",
        "Computer": "Computer",
        "Security/UserID": "UserID",
        "Security/@UserID": "UserID",
    }
    return aliases.get(normalized, normalized.split("/")[-1])


def native_evtx_leaf_field_name(path_suffix: str) -> str:
    normalized = path_suffix.strip("/")
    if not normalized or normalized.endswith("/@Name") or "/@" in normalized:
        return ""
    return normalized.rsplit("/", 1)[-1]


def merge_native_evtx_promoted_fields(
    indicators: Mapping[str, object],
    promoted: Mapping[str, object],
) -> dict[str, object]:
    output = dict(indicators)
    system = promoted.get("system_fields") if isinstance(promoted, Mapping) else {}
    event_data = promoted.get("event_data_fields") if isinstance(promoted, Mapping) else {}
    if not isinstance(system, Mapping):
        system = {}
    if not isinstance(event_data, Mapping):
        event_data = {}

    native_evtx_prefer(output, "provider_name", system.get("ProviderName"))
    native_evtx_prefer(output, "channel", system.get("Channel"))
    native_evtx_prefer(output, "computer", system.get("Computer"))
    native_evtx_prefer(output, "command_line", first_promoted_value(event_data, "CommandLine", "ProcessCommandLine", "ScriptBlockText"))
    native_evtx_prefer(output, "process_name", first_promoted_value(event_data, "NewProcessName", "ProcessName", "Image"))
    native_evtx_prefer(output, "source_ip", first_promoted_value(event_data, "IpAddress", "SourceAddress", "SourceIp", "SourceNetworkAddress"))
    native_evtx_prefer(output, "user_name", first_promoted_value(event_data, "TargetUserName", "SubjectUserName", "User"))
    output["promoted_system_field_count"] = len(system)
    output["promoted_event_data_field_count"] = len(event_data)
    return output


def first_promoted_value(fields: Mapping[str, object], *keys: str) -> str:
    for key in keys:
        value = str(fields.get(key) or "").strip()
        if value:
            return value
    return ""


def native_evtx_prefer(target: dict[str, object], key: str, value: object) -> None:
    text = str(value or "").strip()
    if text:
        target[key] = text


def parse_native_evtx_binxml(payload: bytes) -> dict[str, object]:
    if len(payload) < 4 or payload[0] != 0x0F:
        return {"status": NATIVE_EVTX_BINXML_STATUS, "reason": "missing-fragment-header"}

    offset = 0
    stack: list[dict[str, object]] = []
    elements: list[dict[str, object]] = []
    value_fields: list[dict[str, object]] = []
    template_values: list[dict[str, object]] = []
    template_ids: list[str] = []
    tokens: Counter[str] = Counter()
    rendered: list[str] = []
    version: dict[str, object] = {}
    warnings: list[str] = []

    while offset < len(payload) and sum(tokens.values()) < MAX_NATIVE_EVTX_BINXML_TOKENS:
        token = payload[offset]
        token_kind = token & 0xBF
        more = bool(token & 0x40)
        tokens[binxml_token_name(token)] += 1

        if token == 0x00:
            offset += 1
            break
        if token_kind == 0x0F:
            if offset + 4 > len(payload):
                warnings.append("truncated-fragment-header")
                break
            version = {
                "major_version": payload[offset + 1],
                "minor_version": payload[offset + 2],
                "flags": payload[offset + 3],
            }
            offset += 4
            continue
        if token_kind == 0x01:
            next_offset = offset + 1
            dependency_id = read_u16(payload, next_offset)
            byte_length = read_u32(payload, next_offset + 2)
            name, after_name = read_binxml_name(payload, next_offset + 6)
            if not name:
                warnings.append(f"truncated-start-element:{offset}")
                break
            path = "/".join([str(item.get("name") or "") for item in stack] + [name])
            stack.append({"name": name, "path": path, "open": False})
            elements.append(
                {
                    "name": name,
                    "path": path,
                    "offset": offset,
                    "dependency_id": dependency_id,
                    "byte_length": byte_length,
                    "has_attribute_list": more,
                }
            )
            rendered.append(f"<{name}")
            offset = after_name
            continue
        if token_kind == 0x06:
            name, after_name = read_binxml_name(payload, offset + 1)
            if not name:
                warnings.append(f"truncated-attribute:{offset}")
                break
            detail = read_inline_binxml_value_detail(payload, after_name)
            text = str(detail.get("text") or "")
            after_value = int(detail.get("next_offset") or after_name)
            value_type = str(detail.get("value_type") or "")
            current_path = str(stack[-1].get("path") or "") if stack else ""
            field = {
                "element": str(stack[-1].get("name") or "") if stack else "",
                "element_path": f"{current_path}/@{name}" if current_path else f"@{name}",
                "attribute": name,
                "text": text,
                "value_type": value_type,
                "offset": offset,
                "confidence": "binxml-attribute",
                "more": more,
            }
            if isinstance(detail.get("nested_binxml"), Mapping):
                field["nested_binxml"] = dict(detail["nested_binxml"])
            value_fields.append(field)
            rendered.append(f' {name}="{html.escape(text)}"')
            offset = after_value
            continue
        if token_kind == 0x02:
            if stack:
                stack[-1]["open"] = True
            rendered.append(">")
            offset += 1
            continue
        if token_kind == 0x03:
            rendered.append("/>")
            if stack:
                stack.pop()
            offset += 1
            continue
        if token_kind == 0x04:
            name = str(stack.pop().get("name") or "") if stack else ""
            rendered.append(f"</{name}>")
            offset += 1
            continue
        if token_kind == 0x05:
            detail = read_inline_binxml_value_detail(payload, offset)
            text = str(detail.get("text") or "")
            after_value = int(detail.get("next_offset") or offset + 1)
            value_type = str(detail.get("value_type") or "")
            current = stack[-1] if stack else {}
            current_path = str(current.get("path") or "")
            field = {
                "element": str(current.get("name") or ""),
                "element_path": current_path,
                "text": text,
                "value_type": value_type,
                "offset": offset,
                "confidence": "binxml-value-text",
                "more": more,
            }
            if isinstance(detail.get("nested_binxml"), Mapping):
                field["nested_binxml"] = dict(detail["nested_binxml"])
            value_fields.append(field)
            rendered.append(html.escape(text))
            offset = after_value
            continue
        if token_kind in {0x07, 0x08, 0x09, 0x0A, 0x0B}:
            current = stack[-1] if stack else {}
            parsed = parse_binxml_misc_token(payload, offset, current_path=str(current.get("path") or ""))
            warnings.extend(parsed["warnings"])
            value_fields.extend(parsed["value_fields"])
            rendered.append(str(parsed.get("rendered") or ""))
            offset = int(parsed.get("next_offset") or offset + 1)
            continue
        if token_kind == 0x0C:
            template = parse_binxml_template_instance(payload, offset)
            template_id = str(template.get("template_id") or "")
            if template_id:
                template_ids.append(template_id)
            elements.extend(item for item in template.get("elements", []) if isinstance(item, Mapping))
            value_fields.extend(item for item in template.get("value_fields", []) if isinstance(item, Mapping))
            template_values.extend(item for item in template.get("template_values", []) if isinstance(item, Mapping))
            rendered.append(str(template.get("rendered_preview") or ""))
            warnings.extend(str(item) for item in template.get("warnings", []) if str(item))
            template_counts = template.get("token_counts", [])
            if isinstance(template_counts, list):
                for item in template_counts:
                    if isinstance(item, Mapping):
                        tokens[str(item.get("value") or "unknown")] += int(item.get("count") or 0)
            offset = int(template.get("next_offset") or offset + 1)
            continue

        warnings.append(f"unsupported-token:0x{token:02x}@{offset}")
        offset += 1

    has_template_substitution = any(
        isinstance(item, Mapping) and item.get("confidence") == "binxml-template-substitution"
        for item in value_fields
    )
    status = "template-substituted-partial" if has_template_substitution else (
        "basic-rendered" if elements or value_fields else NATIVE_EVTX_BINXML_STATUS
    )
    if warnings and not has_template_substitution:
        status = "partial-tokenized" if elements or value_fields else NATIVE_EVTX_BINXML_STATUS
    return {
        "status": status,
        "version": version,
        "token_counts": counter_items(tokens),
        "elements": elements[:100],
        "value_fields": value_fields[:100],
        "value_field_map": binxml_value_field_map(value_fields),
        "decoded_value_type_counts": binxml_value_type_counts(value_fields),
        "template_values": template_values[:100],
        "template_ids": sorted(set(template_ids)),
        "template_value_count": len(template_values),
        "template_substitution_count": sum(
            1
            for item in value_fields
            if isinstance(item, Mapping) and item.get("confidence") == "binxml-template-substitution"
        ),
        "rendered_preview": "".join(rendered)[:4000],
        "token_count": sum(tokens.values()),
        "unsupported_token_count": sum(1 for item in warnings if str(item).startswith("unsupported")),
        "warnings": warnings[:25],
    }


def parse_binxml_template_instance(blob: bytes, offset: int) -> dict[str, object]:
    warnings: list[str] = []
    cursor = offset + 1
    if cursor >= len(blob) or blob[cursor] != 0xB0:
        return {
            "status": "template-header-invalid",
            "offset": offset,
            "next_offset": offset + 1,
            "warnings": [f"template-marker-missing:{offset}"],
            "elements": [],
            "value_fields": [],
            "rendered_preview": "",
            "token_counts": [],
        }
    if cursor + 21 > len(blob):
        return {
            "status": "template-header-truncated",
            "offset": offset,
            "next_offset": len(blob),
            "warnings": [f"template-header-truncated:{offset}"],
            "elements": [],
            "value_fields": [],
            "rendered_preview": "",
            "token_counts": [],
        }

    template_id = format_guid_le(blob[cursor + 1 : cursor + 17])
    template_length = read_u32(blob, cursor + 17)
    body_start = cursor + 21
    body_end = min(len(blob), body_start + template_length)
    if body_end <= body_start:
        warnings.append("template-definition-empty")
    if body_start + template_length > len(blob):
        warnings.append("template-definition-truncated")

    values, values_next_offset, value_warnings = read_binxml_template_values(blob, body_end)
    warnings.extend(value_warnings)
    fragment = parse_binxml_fragment_tokens(blob[body_start:body_end], substitutions=values)
    warnings.extend(str(item) for item in fragment.get("warnings", []) if str(item))
    value_fields = [
        {
            "element": "TemplateInstance",
            "element_path": "TemplateInstance",
            "text": template_id,
            "value_type": "TemplateInstance",
            "offset": offset,
            "confidence": "binxml-template-header",
            "template_marker": "0xb0",
            "template_id": template_id,
            "template_definition_length": template_length,
        }
    ]
    value_fields.extend(values)
    value_fields.extend(item for item in fragment.get("value_fields", []) if isinstance(item, Mapping))
    return {
        "status": "template-substituted-partial" if values else "template-tokenized",
        "offset": offset,
        "next_offset": values_next_offset,
        "template_id": template_id,
        "template_definition_length": template_length,
        "template_value_count": len(values),
        "template_values": values[:100],
        "elements": list(fragment.get("elements", []))[:100],
        "value_fields": value_fields[:150],
        "rendered_preview": str(fragment.get("rendered_preview") or "")[:4000],
        "token_counts": list(fragment.get("token_counts", [])),
        "warnings": warnings[:25],
    }


def parse_binxml_fragment_tokens(
    payload: bytes,
    *,
    substitutions: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:
    offset = 0
    stack: list[dict[str, object]] = []
    elements: list[dict[str, object]] = []
    value_fields: list[dict[str, object]] = []
    tokens: Counter[str] = Counter()
    rendered: list[str] = []
    version: dict[str, object] = {}
    warnings: list[str] = []
    substitution_values = list(substitutions or [])

    while offset < len(payload) and sum(tokens.values()) < MAX_NATIVE_EVTX_BINXML_TOKENS:
        token = payload[offset]
        token_kind = token & 0xBF
        more = bool(token & 0x40)
        tokens[binxml_token_name(token)] += 1
        if token == 0x00:
            offset += 1
            break
        if token_kind == 0x0F:
            if offset + 4 > len(payload):
                warnings.append("truncated-fragment-header")
                break
            version = {
                "major_version": payload[offset + 1],
                "minor_version": payload[offset + 2],
                "flags": payload[offset + 3],
            }
            offset += 4
            continue
        if token_kind == 0x01:
            next_offset = offset + 1
            dependency_id = read_u16(payload, next_offset)
            byte_length = read_u32(payload, next_offset + 2)
            name, after_name = read_binxml_name(payload, next_offset + 6)
            if not name:
                warnings.append(f"truncated-start-element:{offset}")
                break
            path = "/".join([str(item.get("name") or "") for item in stack] + [name])
            stack.append({"name": name, "path": path, "open": False})
            elements.append(
                {
                    "name": name,
                    "path": path,
                    "offset": offset,
                    "dependency_id": dependency_id,
                    "byte_length": byte_length,
                    "has_attribute_list": more,
                }
            )
            rendered.append(f"<{name}")
            offset = after_name
            continue
        if token_kind == 0x06:
            name, after_name = read_binxml_name(payload, offset + 1)
            if not name:
                warnings.append(f"truncated-attribute:{offset}")
                break
            detail = read_inline_binxml_value_detail(payload, after_name)
            text = str(detail.get("text") or "")
            after_value = int(detail.get("next_offset") or after_name)
            value_type = str(detail.get("value_type") or "")
            current_path = str(stack[-1].get("path") or "") if stack else ""
            field = {
                "element": str(stack[-1].get("name") or "") if stack else "",
                "element_path": f"{current_path}/@{name}" if current_path else f"@{name}",
                "attribute": name,
                "text": text,
                "value_type": value_type,
                "offset": offset,
                "confidence": "binxml-attribute",
                "more": more,
            }
            if isinstance(detail.get("nested_binxml"), Mapping):
                field["nested_binxml"] = dict(detail["nested_binxml"])
            value_fields.append(field)
            rendered.append(f' {name}="{html.escape(text)}"')
            offset = after_value
            continue
        if token_kind == 0x02:
            if stack:
                stack[-1]["open"] = True
            rendered.append(">")
            offset += 1
            continue
        if token_kind == 0x03:
            rendered.append("/>")
            if stack:
                stack.pop()
            offset += 1
            continue
        if token_kind == 0x04:
            name = str(stack.pop().get("name") or "") if stack else ""
            rendered.append(f"</{name}>")
            offset += 1
            continue
        if token_kind == 0x05:
            detail = read_inline_binxml_value_detail(payload, offset)
            text = str(detail.get("text") or "")
            after_value = int(detail.get("next_offset") or offset + 1)
            value_type = str(detail.get("value_type") or "")
            current = stack[-1] if stack else {}
            current_path = str(current.get("path") or "")
            field = {
                "element": str(current.get("name") or ""),
                "element_path": current_path,
                "text": text,
                "value_type": value_type,
                "offset": offset,
                "confidence": "binxml-value-text",
                "more": more,
            }
            if isinstance(detail.get("nested_binxml"), Mapping):
                field["nested_binxml"] = dict(detail["nested_binxml"])
            value_fields.append(field)
            rendered.append(html.escape(text))
            offset = after_value
            continue
        if token_kind in {0x07, 0x08, 0x09, 0x0A, 0x0B}:
            current = stack[-1] if stack else {}
            parsed = parse_binxml_misc_token(payload, offset, current_path=str(current.get("path") or ""))
            warnings.extend(parsed["warnings"])
            value_fields.extend(parsed["value_fields"])
            rendered.append(str(parsed.get("rendered") or ""))
            offset = int(parsed.get("next_offset") or offset + 1)
            continue
        if token_kind in {0x0D, 0x0E}:
            if offset + 4 > len(payload):
                warnings.append(f"truncated-substitution:{offset}")
                break
            substitution_id = read_u16(payload, offset + 1)
            expected_type = payload[offset + 3]
            current = stack[-1] if stack else {}
            current_path = str(current.get("path") or "")
            value = substitution_values[substitution_id] if substitution_id < len(substitution_values) else {}
            text = str(value.get("text") or "") if isinstance(value, Mapping) else ""
            value_type = str(value.get("value_type") or binxml_value_type_name(expected_type)) if isinstance(value, Mapping) else binxml_value_type_name(expected_type)
            optional = token_kind == 0x0E
            if not text and optional:
                offset += 4
                continue
            value_fields.append(
                {
                    "element": str(current.get("name") or ""),
                    "element_path": current_path,
                    "text": text,
                    "value_type": value_type,
                    "offset": offset,
                    "confidence": "binxml-template-substitution",
                    "substitution_id": substitution_id,
                    "expected_value_type": binxml_value_type_name(expected_type),
                    "optional": optional,
                }
            )
            if isinstance(value, Mapping) and isinstance(value.get("nested_binxml"), Mapping):
                value_fields[-1]["nested_binxml"] = dict(value["nested_binxml"])
            rendered.append(html.escape(text))
            offset += 4
            continue
        warnings.append(f"unsupported-template-token:0x{token:02x}@{offset}")
        offset += 1

    status = "basic-rendered" if elements or value_fields else NATIVE_EVTX_BINXML_STATUS
    if warnings:
        status = "partial-tokenized" if elements or value_fields else NATIVE_EVTX_BINXML_STATUS
    return {
        "status": status,
        "version": version,
        "token_counts": counter_items(tokens),
        "elements": elements,
        "value_fields": value_fields,
        "value_field_map": binxml_value_field_map(value_fields),
        "decoded_value_type_counts": binxml_value_type_counts(value_fields),
        "rendered_preview": "".join(rendered)[:4000],
        "token_count": sum(tokens.values()),
        "unsupported_token_count": sum(1 for item in warnings if str(item).startswith("unsupported")),
        "warnings": warnings[:25],
    }


def binxml_value_field_map(value_fields: Sequence[Mapping[str, object]]) -> dict[str, list[str]]:
    field_map: dict[str, list[str]] = {}
    for item in value_fields:
        if not isinstance(item, Mapping):
            continue
        path = str(item.get("element_path") or "").strip()
        text = str(item.get("text") or "").strip()
        if not path or not text:
            continue
        values = field_map.setdefault(path, [])
        if text not in values:
            values.append(text)
    return field_map


def binxml_value_type_counts(value_fields: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    counts: Counter[str] = Counter()
    for item in value_fields:
        if not isinstance(item, Mapping):
            continue
        value_type = str(item.get("value_type") or "unknown")
        counts[value_type] += 1
    return counter_items(counts)


def read_binxml_name(blob: bytes, offset: int) -> tuple[str, int]:
    if offset + 4 > len(blob):
        return "", offset
    char_count = read_u16(blob, offset + 2)
    start = offset + 4
    end = start + char_count * 2
    terminator_end = end + 2
    if terminator_end > len(blob):
        return "", offset
    name = decode_utf16le_string(blob[start:end])
    return name, terminator_end


def read_binxml_counted_utf16(blob: bytes, offset: int, *, include_terminator: bool = False) -> tuple[str, int]:
    if offset + 2 > len(blob):
        return "", offset
    char_count = read_u16(blob, offset)
    start = offset + 2
    end = start + char_count * 2
    terminator_end = end + 2 if include_terminator else end
    if terminator_end > len(blob):
        return "", len(blob)
    return decode_utf16le_string(blob[start:end]), terminator_end


def parse_binxml_misc_token(blob: bytes, offset: int, *, current_path: str) -> dict[str, object]:
    token = blob[offset]
    token_kind = token & 0xBF
    token_name = binxml_token_name(token)
    warnings: list[str] = []
    field_path = current_path or "BinXmlFragment"
    field: dict[str, object] = {
        "element": field_path.rsplit("/", 1)[-1],
        "element_path": field_path,
        "offset": offset,
        "more": bool(token & 0x40),
    }
    rendered = ""
    next_offset = offset + 1

    if token_kind == 0x07:
        text, next_offset = read_binxml_counted_utf16(blob, offset + 1)
        if next_offset <= offset + 1:
            warnings.append(f"truncated-cdata:{offset}")
        field.update(
            {
                "text": text,
                "value_type": "CDataSection",
                "confidence": "binxml-cdata-section",
            }
        )
        rendered = f"<![CDATA[{text}]]>"
    elif token_kind == 0x08:
        if offset + 3 > len(blob):
            warnings.append(f"truncated-character-reference:{offset}")
            text = ""
            next_offset = len(blob)
        else:
            code_point = read_u16(blob, offset + 1)
            if is_lone_surrogate(code_point):
                text = lone_surrogate_reference_text(code_point)
                warnings.append(f"{LONE_SURROGATE_CAUTION_LABEL}:{offset}")
            else:
                text = chr(code_point)
            next_offset = offset + 3
        field.update(
            {
                "text": text,
                "value_type": "CharacterReference",
                "confidence": "binxml-character-reference",
            }
        )
        rendered = html.escape(text)
    elif token_kind == 0x09:
        text, next_offset = read_binxml_name(blob, offset + 1)
        if not text:
            warnings.append(f"truncated-entity-reference:{offset}")
        field.update(
            {
                "text": text,
                "value_type": "EntityReference",
                "confidence": "binxml-entity-reference",
            }
        )
        rendered = f"&{html.escape(text)};" if text else ""
    elif token_kind == 0x0A:
        text, next_offset = read_binxml_name(blob, offset + 1)
        if not text:
            warnings.append(f"truncated-pi-target:{offset}")
        field.update(
            {
                "text": text,
                "value_type": "ProcessingInstructionTarget",
                "confidence": "binxml-processing-instruction-target",
            }
        )
        rendered = f"<?{html.escape(text)}" if text else ""
    elif token_kind == 0x0B:
        text, next_offset = read_binxml_counted_utf16(blob, offset + 1)
        if next_offset <= offset + 1:
            warnings.append(f"truncated-pi-data:{offset}")
        field.update(
            {
                "text": text,
                "value_type": "ProcessingInstructionData",
                "confidence": "binxml-processing-instruction-data",
            }
        )
        rendered = f" {html.escape(text)}?>" if text else "?>"
    else:
        warnings.append(f"unsupported-misc-token:0x{token:02x}@{offset}")
        field.update(
            {
                "text": "",
                "value_type": token_name,
                "confidence": "binxml-unsupported-misc-token",
            }
        )

    field["token_name"] = token_name
    return {
        "next_offset": next_offset,
        "rendered": rendered,
        "value_fields": [field] if field.get("text") or field.get("confidence") else [],
        "warnings": warnings,
    }


def read_inline_binxml_value_detail(blob: bytes, offset: int) -> dict[str, object]:
    if offset + 2 > len(blob):
        return {"text": "", "next_offset": offset + 1, "value_type": "truncated"}
    token = blob[offset]
    token_kind = token & 0xBF
    if token_kind != 0x05:
        return {"text": "", "next_offset": offset, "value_type": "missing-value-text-token"}
    value_type = blob[offset + 1]
    value_type_name = binxml_value_type_name(value_type)

    if value_type == 0x00:
        return {"text": "", "next_offset": offset + 2, "value_type": value_type_name}
    if value_type == 0x01:
        if offset + 4 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-string"}
        char_count = read_u16(blob, offset + 2)
        start = offset + 4
        end = start + char_count * 2
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-string"}
        text = decode_utf16le_string(blob[start:end])
        return {"text": text, "next_offset": end, "value_type": value_type_name}
    if value_type == 0x02:
        if offset + 4 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-ansi-string"}
        byte_count = read_u16(blob, offset + 2)
        start = offset + 4
        end = start + byte_count
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-ansi-string"}
        text, _ = decode_binxml_template_value(blob[start:end], value_type)
        return {"text": text, "next_offset": end, "value_type": value_type_name}
    if value_type in {0x0E, 0x21}:
        if offset + 4 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": f"truncated-{value_type_name.lower()}"}
        byte_count = read_u16(blob, offset + 2)
        start = offset + 4
        end = start + byte_count
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": f"truncated-{value_type_name.lower()}"}
        text, value = decode_binxml_template_value(blob[start:end], value_type)
        detail: dict[str, object] = {"text": text, "next_offset": end, "value_type": value_type_name}
        if value_type == 0x21 and isinstance(value, Mapping):
            detail["nested_binxml"] = dict(value)
        return detail
    if value_type == 0x13:
        start = offset + 2
        if start + 8 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-sid"}
        sub_authority_count = blob[start + 1]
        byte_count = 8 + sub_authority_count * 4
        end = start + byte_count
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-sid"}
        text, _ = decode_binxml_template_value(blob[start:end], value_type)
        return {"text": text, "next_offset": end, "value_type": value_type_name}

    fixed_lengths = {
        0x03: 1,
        0x04: 1,
        0x05: 2,
        0x06: 2,
        0x07: 4,
        0x08: 4,
        0x09: 8,
        0x0A: 8,
        0x0B: 4,
        0x0C: 8,
        0x0D: 4,
        0x0F: 16,
        0x11: 8,
        0x12: 16,
        0x14: 4,
        0x15: 8,
    }
    byte_count = fixed_lengths.get(value_type)
    if byte_count is None:
        return {"text": "", "next_offset": offset + 2, "value_type": f"unsupported-type-0x{value_type:02x}"}
    start = offset + 2
    end = start + byte_count
    if end > len(blob):
        return {"text": "", "next_offset": len(blob), "value_type": f"truncated-{value_type_name.lower()}"}
    text, _ = decode_binxml_template_value(blob[start:end], value_type)
    return {"text": text, "next_offset": end, "value_type": value_type_name}


def read_evtx_chunk_string(chunk_data: bytes, name_offset: int) -> tuple[str, int]:
    """Read a BinXML NameStringNode from chunk coordinates.

    Layout: dword next_offset, word hash, word char_count, UTF-16 name, word
    terminator. Returns (name, total_node_length) so inline instances can be
    skipped with the same math python-evtx uses.
    """
    if name_offset < 0 or name_offset + 8 > len(chunk_data):
        return "", 0
    char_count = read_u16(chunk_data, name_offset + 6)
    start = name_offset + 8
    end = start + char_count * 2
    terminator_end = end + 2
    if terminator_end > len(chunk_data):
        return "", 0
    return decode_utf16le_string(chunk_data[start:end]), 8 + char_count * 2 + 2


def read_evtx_chunk_name_or_inline(chunk_data: bytes, name_offset: int) -> tuple[str, int]:
    """Resolve a template name either from the chunk heap or inline.

    python-evtx treats a forward-pointing offset as an inline NameStringNode
    that follows the token; backward offsets index the chunk string heap.
    Callers compute inline-vs-heap by comparing name_offset with their own
    token offset.
    """
    return read_evtx_chunk_string(chunk_data, name_offset)


def walk_evtx_template_definition(
    chunk_data: bytes, tree_offset: int, tree_length: int
) -> tuple[dict[int, str], list[str]]:
    """Map substitution indexes to BinXML element/attribute paths.

    Walks the template definition tree that follows a TemplateNode header.
    Names are resolved through the chunk string heap; substitution tokens
    (0x0D normal / 0x0E conditional) record the element or attribute path
    they replace. Literal value tokens are collected separately because
    templates can bake constant text (for example ``<Computer>``) into the
    definition itself.
    """
    mapping: dict[int, str] = {}
    static_values: dict[str, str] = {}
    warnings: list[str] = []
    stack: list[str] = []
    pending_attribute = ""
    offset = tree_offset
    end = min(len(chunk_data), tree_offset + max(tree_length, 0))
    guard = 0
    while offset < end and guard < MAX_NATIVE_EVTX_BINXML_TOKENS:
        guard += 1
        token = chunk_data[offset]
        kind = token & 0x3F
        if kind == 0x00:
            break
        if kind == 0x0F:
            offset += 4
            continue
        if kind == 0x01:
            flags = token >> 4
            name_offset = read_u32(chunk_data, offset + 7)
            name, name_node_length = read_evtx_chunk_name_or_inline(chunk_data, name_offset)
            if not name:
                warnings.append(f"definition-open-start-element-unnamed:{offset}")
                break
            stack.append(name)
            inline_name = name_offset > offset
            offset += 11 + (4 if flags & 0x04 else 0) + (name_node_length if inline_name else 0)
            continue
        if kind == 0x06:
            name_offset = read_u32(chunk_data, offset + 1)
            name, name_node_length = read_evtx_chunk_name_or_inline(chunk_data, name_offset)
            if not name:
                warnings.append(f"definition-attribute-unnamed:{offset}")
                break
            pending_attribute = name
            inline_name = name_offset > offset
            offset += 5 + (name_node_length if inline_name else 0)
            continue
        if kind == 0x05:
            detail = read_inline_binxml_value_detail(chunk_data, offset)
            text = str(detail.get("text") or "")
            if text and stack and not isinstance(detail.get("nested_binxml"), Mapping):
                base = "/".join(stack)
                path = f"{base}/@{pending_attribute}" if pending_attribute else base
                static_values.setdefault(path, text)
            pending_attribute = ""
            offset = int(detail.get("next_offset") or offset + 2)
            continue
        if kind in (0x0D, 0x0E):
            if offset + 4 > end:
                break
            index = read_u16(chunk_data, offset + 1)
            if stack:
                base = "/".join(stack)
                mapping[index] = f"{base}/@{pending_attribute}" if pending_attribute else base
            pending_attribute = ""
            offset += 4
            continue
        if kind in (0x02, 0x03, 0x04):
            pending_attribute = ""
            if stack and kind in (0x03, 0x04):
                stack.pop()
            offset += 1
            continue
        warnings.append(f"definition-unsupported-token:0x{token:02x}@{offset}")
        break
    if guard >= MAX_NATIVE_EVTX_BINXML_TOKENS:
        warnings.append("definition-token-budget-exhausted")
    return mapping, static_values, warnings


def decode_evtx_system_section(
    chunk_data: bytes,
    record_chunk_offset: int,
    *,
    template_cache: dict[tuple[int, int], tuple[dict[int, str], dict[str, str], list[str]]] | None = None,
) -> dict[str, object]:
    """Decode the System section of a native EVTX record via its template.

    Resolves named System/EventData fields through the record's template
    definition and chunk string heap so rows carry provider, event id,
    record id, computer, and channel semantics without relying on
    string-scan heuristics.
    """
    result: dict[str, object] = {
        "profile_version": "evtx-system-decode-v1",
        "status": "not-attempted",
        "system_fields": {},
        "value_fields": [],
        "substitution_count": 0,
        "warnings": [],
    }
    payload_offset = record_chunk_offset + EVTX_RECORD_HEADER_SIZE
    if payload_offset >= len(chunk_data) or chunk_data[payload_offset] != 0x0F:
        result["status"] = "missing-fragment-header"
        return result
    if payload_offset + 14 > len(chunk_data) or (chunk_data[payload_offset + 4] & 0x3F) != 0x0C:
        result["status"] = "no-template-instance"
        return result
    template_offset = read_u32(chunk_data, payload_offset + 10)
    if template_offset <= 0 or template_offset + 24 > len(chunk_data):
        result["status"] = "template-offset-out-of-bounds"
        return result
    data_length = read_u32(chunk_data, template_offset + 20)
    if data_length <= 0 or template_offset + 24 + data_length > len(chunk_data):
        result["status"] = "template-length-out-of-bounds"
        return result
    cache_key = (template_offset, data_length)
    cached = template_cache.get(cache_key) if template_cache is not None else None
    if cached is None:
        cached = walk_evtx_template_definition(chunk_data, template_offset + 24, data_length)
        if template_cache is not None:
            template_cache[cache_key] = cached
    mapping, static_values, warnings = cached
    # Records carry two TemplateInstance layouts: the first record using a
    # template embeds the definition inline (u32 0 marker, then a 24-byte
    # template-entry header + definition); later records reference the chunk
    # template table and store the substitution value count directly.
    values_cursor = payload_offset + 14
    values_offset = values_cursor
    if values_cursor + 24 <= len(chunk_data) and read_u32(chunk_data, values_cursor) == 0:
        inline_length = read_u32(chunk_data, values_cursor + 20)
        if 0 < inline_length <= len(chunk_data) - (values_cursor + 24):
            values_offset = values_cursor + 24 + inline_length
    values, _, value_warnings = read_binxml_template_values(chunk_data, values_offset)
    result["warnings"] = [*warnings, *value_warnings]
    value_fields: list[dict[str, object]] = []
    for row in values:
        if not isinstance(row, Mapping):
            continue
        index = int(row.get("substitution_id") or 0)
        path = mapping.get(index)
        if not path:
            continue
        value_fields.append(
            {
                "element": path.split("/")[-1],
                "element_path": path,
                "text": str(row.get("text") or ""),
                "value": row.get("value"),
                "value_type": row.get("value_type"),
                "substitution_id": index,
                "confidence": "binxml-template-substitution-named",
            }
        )
    for path, text in static_values.items():
        if not path.startswith("Event/System/"):
            continue
        value_fields.append(
            {
                "element": path.split("/")[-1],
                "element_path": path,
                "text": text,
                "value": text,
                "value_type": "StringType",
                "confidence": "binxml-template-static-text",
            }
        )
    result["value_fields"] = value_fields[:200]
    result["static_field_count"] = len(static_values)
    result["substitution_count"] = sum(
        1 for row in value_fields if row.get("confidence") == "binxml-template-substitution-named"
    )
    promoted = native_evtx_promoted_fields({"value_fields": value_fields})
    system_fields = promoted.get("system_fields")
    result["system_fields"] = system_fields if isinstance(system_fields, Mapping) else {}
    event_data = promoted.get("event_data_fields")
    result["event_data_fields"] = event_data if isinstance(event_data, Mapping) else {}
    result["status"] = "decoded" if system_fields else "decoded-without-system-fields"
    return result


# ---------------------------------------------------------------------------
# Chunk-scoped native EVTX walker and BinXML decoder (parser-quality r1 / W1)
#
# Records are walked chunk by chunk (one 64 KiB chunk in memory at a time,
# no list of all records). Inside a chunk the BinXML of each record is
# decoded into a small element tree: template definitions (token 0x0C) are
# compiled once per chunk and cached by chunk offset, substitution arrays
# (normal 0x0D / optional 0x0E) are applied with typed value decoding, and
# nested BinXml values (type 0x21) are decoded recursively. System fields and
# the EventData/UserData name->value map are then read from the tree only --
# no string-scan heuristics feed identity fields.
# ---------------------------------------------------------------------------

EVTX_NATIVE_DECODER_VERSION = "evtx-chunk-binxml-decoder-v2"
EVTX_DECODED_BINXML_STATUS = "decoded"
EVTX_DECODED_FIELD_FIDELITY = "binxml-template-decoded"
EVTX_RECORD_STATE_LIVE = "live"
EVTX_RECORD_STATE_SLACK = "slack-recovered"
EVTX_RECORD_STATE_INACTIVE = "inactive-chunk"
EVTX_RECORD_STATE_UNCHUNKED = "outside-chunk"
# Record states that form the file's record-id sequence (slack and inactive
# chunk recoveries do not).
EVTX_SEQUENCED_RECORD_STATES = frozenset({EVTX_RECORD_STATE_LIVE, EVTX_RECORD_STATE_UNCHUNKED})
EVTX_BINXML_MAX_DEPTH = 12
EVTX_BINXML_MAX_TOKENS = 200_000
EVTX_TEMPLATE_MAX_SUBSTITUTIONS = 4096
EVTX_FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
# Slack/out-of-range guard: FILETIME values before 1980-01-01 or later than
# "now + 1 day" are labelled and kept out of first/last/sequence statistics.
EVTX_FILETIME_MIN_PLAUSIBLE = (dt.datetime(1980, 1, 1, tzinfo=dt.timezone.utc) - EVTX_FILETIME_EPOCH) // dt.timedelta(
    microseconds=1
) * 10
EVTX_ENTITY_REFERENCES = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}
EVTX_FIXED_VALUE_SIZES = {
    0x03: 1,
    0x04: 1,
    0x05: 2,
    0x06: 2,
    0x07: 4,
    0x08: 4,
    0x09: 8,
    0x0A: 8,
    0x0B: 4,
    0x0C: 8,
    0x0D: 4,
    0x0F: 16,
    0x11: 8,
    0x12: 16,
    0x14: 4,
    0x15: 8,
}
EVTX_INT_VALUE_FORMATS = {
    0x03: "<b",
    0x04: "<B",
    0x05: "<h",
    0x06: "<H",
    0x07: "<i",
    0x08: "<I",
    0x09: "<q",
    0x0A: "<Q",
}
EVTX_SYSTEM_ATTRIBUTE_FIELDS = {
    ("Provider", "Name"): "ProviderName",
    ("Provider", "Guid"): "ProviderGuid",
    ("Provider", "EventSourceName"): "ProviderEventSourceName",
    ("EventID", "Qualifiers"): "EventIDQualifiers",
    ("TimeCreated", "SystemTime"): "TimeCreated",
    ("Correlation", "ActivityID"): "CorrelationActivityID",
    ("Correlation", "RelatedActivityID"): "CorrelationRelatedActivityID",
    ("Execution", "ProcessID"): "ProcessID",
    ("Execution", "ThreadID"): "ThreadID",
    ("Execution", "ProcessorID"): "ProcessorID",
    ("Execution", "SessionID"): "SessionID",
    ("Execution", "KernelTime"): "KernelTime",
    ("Execution", "UserTime"): "UserTime",
    ("Execution", "ProcessorTime"): "ProcessorTime",
    ("Security", "UserID"): "UserID",
}
EVTX_SYSTEM_TEXT_FIELDS = {
    "EventID": "EventID",
    "Version": "Version",
    "Level": "Level",
    "Task": "Task",
    "Opcode": "Opcode",
    "Keywords": "Keywords",
    "EventRecordID": "EventRecordID",
    "Channel": "Channel",
    "Computer": "Computer",
    # Non-standard element spelling seen in synthetic/converted logs.
    "ProviderName": "ProviderName",
}


class EvtxDecodeError(ValueError):
    """BinXML structure could not be decoded (record falls back to the token scan)."""


class EvtxValue(NamedTuple):
    text: str
    raw: object
    value_type: int


class EvtxElement:
    __slots__ = ("attrs", "children", "name")

    def __init__(self, name: str) -> None:
        self.name = name
        self.attrs: list[tuple[str, EvtxValue]] = []
        self.children: list[EvtxElement | EvtxValue] = []

    def attr(self, name: str) -> EvtxValue | None:
        for key, value in self.attrs:
            if key == name:
                return value
        return None

    def child(self, name: str) -> EvtxElement | None:
        for item in self.children:
            if isinstance(item, EvtxElement) and item.name == name:
                return item
        return None

    def elements(self) -> list[EvtxElement]:
        return [item for item in self.children if isinstance(item, EvtxElement)]

    def text_value(self) -> EvtxValue:
        values = [item for item in self.children if isinstance(item, EvtxValue)]
        if len(values) == 1:
            return values[0]
        return EvtxValue("".join(item.text for item in values), None, 0x01 if values else 0x00)


class _EvtxTemplateElement:
    __slots__ = ("attrs", "children", "name")

    def __init__(self, name: str) -> None:
        self.name = name
        self.attrs: list[tuple[str, list[object]]] = []
        self.children: list[object] = []


class _EvtxSubstitution(NamedTuple):
    index: int
    value_type: int
    optional: bool


class _EvtxInstantiated(NamedTuple):
    items: tuple[object, ...]
    template_offset: int
    substitution_count: int


def filetime_to_iso_100ns(value: int) -> str:
    """FILETIME -> ``YYYY-MM-DDTHH:MM:SS.fffffffZ`` with integer arithmetic (100 ns kept)."""
    if value <= 0:
        return ""
    seconds, remainder = divmod(int(value), 10_000_000)
    try:
        moment = EVTX_FILETIME_EPOCH + dt.timedelta(seconds=seconds)
    except (OverflowError, ValueError):
        return ""
    return f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}.{remainder:07d}Z"


def filetime_now_plus_one_day() -> int:
    now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
    return (now - EVTX_FILETIME_EPOCH) // dt.timedelta(microseconds=1) * 10


def evtx_filetime_status(value: int, upper_bound: int) -> str:
    if value <= 0:
        return "missing"
    if value < EVTX_FILETIME_MIN_PLAUSIBLE:
        return "out-of-range-before-1980"
    if value > upper_bound:
        return "out-of-range-future"
    return "ok"


def _evtx_hex_upper(value: bytes) -> str:
    return value.hex().upper()


def _evtx_guid_text(value: bytes) -> str:
    return "{" + format_guid_le(value).upper() + "}"


def _evtx_systemtime_text(value: bytes) -> str:
    if len(value) < 16:
        return ""
    year, month, _weekday, day, hour, minute, second, millisecond = struct.unpack_from("<8H", value)
    try:
        dt.datetime(year, month, day, hour, minute, second)
    except ValueError:
        return value.hex()
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{millisecond:03d}Z"


def _evtx_ansi_text(value: bytes) -> str:
    value = value.rstrip(b"\x00")
    for encoding in ("cp949", "utf-8"):
        try:
            return value.decode(encoding)
        except UnicodeDecodeError:
            continue
    return value.decode("latin-1")


def _evtx_utf16_text(value: bytes) -> str:
    if len(value) % 2:
        value = value[:-1]
    return value.decode("utf-16le", errors="replace").rstrip("\x00")


def _evtx_real_text(value: float) -> str:
    text = repr(float(value))
    return text.removesuffix(".0")


class EvtxChunkDecoder:
    """Decode BinXML records of one 64 KiB chunk (all offsets chunk-relative)."""

    __slots__ = (
        "_lone_surrogates",
        "_names",
        "_template_lone_surrogates",
        "_templates",
        "_tokens",
        "chunk",
        "template_parse_count",
    )

    def __init__(self, chunk: bytes) -> None:
        self.chunk = chunk
        self._names: dict[int, tuple[str, int]] = {}
        self._templates: dict[int, tuple[list[object], int]] = {}
        self.template_parse_count = 0
        self._tokens = 0
        # Lone-surrogate character references in the current record (and per cached template body).
        self._lone_surrogates = 0
        self._template_lone_surrogates: dict[int, int] = {}

    # -- primitives -------------------------------------------------------
    def _u16(self, offset: int) -> int:
        if offset < 0 or offset + 2 > len(self.chunk):
            raise EvtxDecodeError(f"u16 out of bounds @{offset}")
        return self.chunk[offset] | (self.chunk[offset + 1] << 8)

    def _u32(self, offset: int) -> int:
        if offset < 0 or offset + 4 > len(self.chunk):
            raise EvtxDecodeError(f"u32 out of bounds @{offset}")
        return int.from_bytes(self.chunk[offset : offset + 4], "little")

    def _name(self, offset: int) -> tuple[str, int]:
        cached = self._names.get(offset)
        if cached is not None:
            return cached
        count = self._u16(offset + 6)
        start = offset + 8
        end = start + count * 2
        if end + 2 > len(self.chunk):
            raise EvtxDecodeError(f"name out of bounds @{offset}")
        result = (self.chunk[start:end].decode("utf-16le", errors="replace"), 8 + count * 2 + 2)
        self._names[offset] = result
        return result

    def value(self, offset: int, size: int, value_type: int, depth: int = 0) -> EvtxValue:
        end = offset + size
        if size < 0 or end > len(self.chunk):
            raise EvtxDecodeError(f"value out of bounds @{offset}+{size}")
        data = self.chunk[offset:end]
        if value_type == 0x00:
            return EvtxValue("", None, 0x00)
        if value_type == 0x01:
            text = _evtx_utf16_text(data)
            return EvtxValue(text, text, 0x01)
        if value_type == 0x02:
            text = _evtx_ansi_text(data)
            return EvtxValue(text, text, 0x02)
        if value_type in EVTX_INT_VALUE_FORMATS:
            width = EVTX_FIXED_VALUE_SIZES[value_type]
            if len(data) < width:
                raise EvtxDecodeError(f"short integer value @{offset}")
            number = struct.unpack_from(EVTX_INT_VALUE_FORMATS[value_type], data)[0]
            return EvtxValue(str(number), number, value_type)
        if value_type == 0x0B and len(data) >= 4:
            number = struct.unpack_from("<f", data)[0]
            return EvtxValue(_evtx_real_text(number), number, value_type)
        if value_type == 0x0C and len(data) >= 8:
            number = struct.unpack_from("<d", data)[0]
            return EvtxValue(_evtx_real_text(number), number, value_type)
        if value_type == 0x0D and data:
            flag = int.from_bytes(data[:4], "little") != 0
            return EvtxValue("true" if flag else "false", flag, value_type)
        if value_type == 0x0E:
            return EvtxValue(_evtx_hex_upper(data), data.hex(), value_type)
        if value_type == 0x0F and len(data) >= 16:
            text = _evtx_guid_text(data[:16])
            return EvtxValue(text, text, value_type)
        if value_type == 0x10:
            number = int.from_bytes(data[:8], "little") if data else 0
            return EvtxValue(f"0x{number:x}", number, value_type)
        if value_type == 0x11 and len(data) >= 8:
            filetime = int.from_bytes(data[:8], "little")
            return EvtxValue(filetime_to_iso_100ns(filetime), filetime, value_type)
        if value_type == 0x12 and len(data) >= 16:
            text = _evtx_systemtime_text(data[:16])
            return EvtxValue(text, text, value_type)
        if value_type == 0x13:
            text = sid_to_string(data)
            return EvtxValue(text, text, value_type)
        if value_type == 0x14 and len(data) >= 4:
            number = int.from_bytes(data[:4], "little")
            return EvtxValue(f"0x{number:x}", number, value_type)
        if value_type == 0x15 and len(data) >= 8:
            number = int.from_bytes(data[:8], "little")
            return EvtxValue(f"0x{number:x}", number, value_type)
        if value_type == 0x21:
            if depth >= EVTX_BINXML_MAX_DEPTH:
                raise EvtxDecodeError("nested BinXml too deep")
            try:
                nodes = self._parse(offset, end, depth=depth + 1, stop_after_instance=True)[0]
                items = self._instantiate(nodes, (), depth + 1)
            except EvtxDecodeError:
                return EvtxValue(_evtx_hex_upper(data), None, value_type)
            # Text of a nested fragment is only computed when it lands in an attribute.
            return EvtxValue("", tuple(items), value_type)
        if value_type & 0x80:
            return self._array_value(data, value_type & 0x7F)
        return EvtxValue(_evtx_hex_upper(data), data.hex(), value_type)

    def _array_value(self, data: bytes, item_type: int) -> EvtxValue:
        if item_type == 0x01:
            parts = _evtx_utf16_text(data).split("\x00") if data else []
            if parts and parts[-1] == "":
                parts.pop()
            items = parts
        elif item_type == 0x02:
            items = [_evtx_ansi_text(part) for part in data.rstrip(b"\x00").split(b"\x00")] if data else []
        else:
            width = EVTX_FIXED_VALUE_SIZES.get(item_type, 0)
            if item_type == 0x10:
                width = 8 if len(data) % 8 == 0 else 4
            if item_type == 0x13:
                items = []
                cursor = 0
                while cursor + 8 <= len(data):
                    length = 8 + data[cursor + 1] * 4
                    items.append(sid_to_string(data[cursor : cursor + length]))
                    cursor += length
                return EvtxValue(", ".join(items), items, 0x80 | item_type)
            if not width:
                return EvtxValue(_evtx_hex_upper(data), data.hex(), 0x80 | item_type)
            items = []
            for cursor in range(0, len(data) - width + 1, width):
                chunk_value = self._scalar_from_bytes(data[cursor : cursor + width], item_type)
                items.append(chunk_value)
        return EvtxValue(", ".join(items), items, 0x80 | item_type)

    @staticmethod
    def _scalar_from_bytes(data: bytes, item_type: int) -> str:
        if item_type in EVTX_INT_VALUE_FORMATS:
            return str(struct.unpack_from(EVTX_INT_VALUE_FORMATS[item_type], data)[0])
        if item_type == 0x0B:
            return _evtx_real_text(struct.unpack_from("<f", data)[0])
        if item_type == 0x0C:
            return _evtx_real_text(struct.unpack_from("<d", data)[0])
        if item_type == 0x0D:
            return "true" if int.from_bytes(data, "little") else "false"
        if item_type == 0x0F:
            return _evtx_guid_text(data)
        if item_type == 0x11:
            return filetime_to_iso_100ns(int.from_bytes(data, "little"))
        if item_type == 0x12:
            return _evtx_systemtime_text(data)
        if item_type in {0x10, 0x14, 0x15}:
            return f"0x{int.from_bytes(data, 'little'):x}"
        return _evtx_hex_upper(data)

    # -- token parser -----------------------------------------------------
    def _parse(self, pos: int, end: int, *, depth: int, stop_after_instance: bool) -> tuple[list[object], int]:
        chunk = self.chunk
        end = min(end, len(chunk))
        root = _EvtxTemplateElement("")
        stack = [root]
        attr_parts: list[object] | None = None
        while pos < end:
            self._tokens += 1
            if self._tokens > EVTX_BINXML_MAX_TOKENS:
                raise EvtxDecodeError("token budget exhausted")
            token = chunk[pos]
            kind = token & 0x0F
            if kind == 0x00:
                pos += 1
                break
            if kind == 0x0F:
                pos += 4
                continue
            if kind == 0x01:
                name_offset = self._u32(pos + 7)
                after = pos + 11
                name, name_length = self._name(name_offset)
                if name_offset == after:
                    # Inline NameStringNode precedes the attribute-list size.
                    after += name_length
                if token & 0x40:
                    after += 4
                element = _EvtxTemplateElement(name)
                stack[-1].children.append(element)
                stack.append(element)
                attr_parts = None
                pos = after
                continue
            if kind == 0x06:
                name_offset = self._u32(pos + 1)
                after = pos + 5
                name, name_length = self._name(name_offset)
                if name_offset == after:
                    after += name_length
                attr_parts = []
                stack[-1].attrs.append((name, attr_parts))
                pos = after
                continue
            if kind == 0x02:
                attr_parts = None
                pos += 1
                continue
            if kind in (0x03, 0x04):
                attr_parts = None
                if len(stack) > 1:
                    stack.pop()
                pos += 1
                continue
            target = attr_parts if attr_parts is not None else stack[-1].children
            if kind == 0x05:
                value_type = chunk[pos + 1] if pos + 1 < end else 0
                if value_type == 0x01:
                    count = self._u16(pos + 2)
                    start = pos + 4
                    target.append(self.value(start, count * 2, 0x01, depth))
                    pos = start + count * 2
                elif value_type in EVTX_FIXED_VALUE_SIZES:
                    size = EVTX_FIXED_VALUE_SIZES[value_type]
                    target.append(self.value(pos + 2, size, value_type, depth))
                    pos += 2 + size
                elif value_type == 0x13:
                    size = 8 + (chunk[pos + 3] * 4 if pos + 3 < end else 0)
                    target.append(self.value(pos + 2, size, value_type, depth))
                    pos += 2 + size
                else:
                    count = self._u16(pos + 2)
                    target.append(self.value(pos + 4, count, value_type, depth))
                    pos += 4 + count
                continue
            if kind == 0x07:
                count = self._u16(pos + 1)
                target.append(self.value(pos + 3, count * 2, 0x01, depth))
                pos += 3 + count * 2
                continue
            if kind == 0x08:
                code_point = self._u16(pos + 1)
                if is_lone_surrogate(code_point):
                    # Not a character (UTF-8 cannot encode it): kept as its reference text.
                    target.append(EvtxValue(lone_surrogate_reference_text(code_point), code_point, 0x01))
                    self._lone_surrogates += 1
                else:
                    target.append(EvtxValue(chr(code_point), code_point, 0x01))
                pos += 3
                continue
            if kind == 0x09:
                name_offset = self._u32(pos + 1)
                after = pos + 5
                name, name_length = self._name(name_offset)
                if name_offset == after:
                    after += name_length
                target.append(EvtxValue(EVTX_ENTITY_REFERENCES.get(name, f"&{name};"), name, 0x01))
                pos = after
                continue
            if kind == 0x0A:
                name_offset = self._u32(pos + 1)
                after = pos + 5
                _name, name_length = self._name(name_offset)
                if name_offset == after:
                    after += name_length
                pos = after
                continue
            if kind == 0x0B:
                count = self._u16(pos + 1)
                pos += 3 + count * 2
                continue
            if kind == 0x0C:
                instance, pos = self._template_instance(pos, depth)
                target.append(instance)
                if stop_after_instance and len(stack) == 1:
                    break
                continue
            if kind in (0x0D, 0x0E):
                if pos + 4 > end:
                    raise EvtxDecodeError(f"truncated substitution @{pos}")
                target.append(_EvtxSubstitution(self._u16(pos + 1), chunk[pos + 3], kind == 0x0E))
                pos += 4
                continue
            raise EvtxDecodeError(f"unexpected token 0x{token:02x} @{pos}")
        return root.children, pos

    def _template(self, template_offset: int, depth: int) -> tuple[list[object], int]:
        cached = self._templates.get(template_offset)
        if cached is not None:
            # The cached body's lone-surrogate references are part of this instance too.
            self._lone_surrogates += self._template_lone_surrogates.get(template_offset, 0)
            return cached
        data_length = self._u32(template_offset + 20)
        body = template_offset + 24
        if data_length <= 0 or body + data_length > len(self.chunk):
            raise EvtxDecodeError(f"template out of bounds @{template_offset}")
        before = self._lone_surrogates
        nodes, _ = self._parse(body, body + data_length, depth=depth, stop_after_instance=False)
        result = (nodes, data_length)
        self._templates[template_offset] = result
        if self._lone_surrogates != before:
            self._template_lone_surrogates[template_offset] = self._lone_surrogates - before
        self.template_parse_count += 1
        return result

    def _template_instance(self, pos: int, depth: int) -> tuple[_EvtxInstantiated, int]:
        template_offset = self._u32(pos + 6)
        cursor = pos + 10
        nodes, data_length = self._template(template_offset, depth)
        if template_offset == cursor:
            # Resident definition: the template is stored inline right here.
            cursor = template_offset + 24 + data_length
        count = self._u32(cursor)
        if count > EVTX_TEMPLATE_MAX_SUBSTITUTIONS:
            raise EvtxDecodeError(f"substitution count {count} @{cursor}")
        cursor += 4
        descriptors = []
        for _ in range(count):
            descriptors.append((self._u16(cursor), self.chunk[cursor + 2]))
            cursor += 4
        values: list[EvtxValue] = []
        for size, value_type in descriptors:
            values.append(self.value(cursor, size, value_type, depth))
            cursor += size
        items = self._instantiate(nodes, values, depth)
        return _EvtxInstantiated(tuple(items), template_offset, count), cursor

    # -- instantiation ----------------------------------------------------
    def _resolve(self, part: object, values: Sequence[EvtxValue]) -> list[object]:
        if isinstance(part, _EvtxSubstitution):
            if part.index >= len(values):
                return []
            value = values[part.index]
            if value.value_type == 0x00:
                return []
            if value.value_type == 0x21 and isinstance(value.raw, tuple):
                return list(value.raw)
            return [value]
        if isinstance(part, _EvtxInstantiated):
            return list(part.items)
        return [part]

    def _instantiate(self, nodes: Sequence[object], values: Sequence[EvtxValue], depth: int) -> list[object]:
        output: list[object] = []
        for node in nodes:
            if isinstance(node, _EvtxTemplateElement):
                element = EvtxElement(node.name)
                for name, parts in node.attrs:
                    resolved = []
                    for part in parts:
                        for item in self._resolve(part, values):
                            if isinstance(item, EvtxValue):
                                resolved.append(item)
                            elif isinstance(item, EvtxElement):
                                resolved.append(EvtxValue(" ".join(_evtx_flatten_text(item.children)), None, 0x01))
                    if not resolved:
                        # Optional/NULL substitution: the attribute is not rendered.
                        continue
                    element.attrs.append(
                        (name, resolved[0] if len(resolved) == 1 else EvtxValue("".join(item.text for item in resolved), None, 0x01))
                    )
                element.children = self._instantiate(node.children, values, depth)
                output.append(element)
            else:
                output.extend(self._resolve(node, values))
        return output

    # -- records ----------------------------------------------------------
    def decode_record(self, record_offset: int, record_size: int) -> dict[str, object]:
        self._tokens = 0
        self._lone_surrogates = 0
        body_start = record_offset + EVTX_RECORD_HEADER_SIZE
        body_end = record_offset + record_size - 4
        nodes, _ = self._parse(body_start, body_end, depth=0, stop_after_instance=True)
        template_offsets = [node.template_offset for node in nodes if isinstance(node, _EvtxInstantiated)]
        substitution_count = sum(node.substitution_count for node in nodes if isinstance(node, _EvtxInstantiated))
        roots = [item for item in self._instantiate(nodes, (), 0) if isinstance(item, EvtxElement)]
        if not roots:
            raise EvtxDecodeError("record has no root element")
        decoded = extract_evtx_event_fields(roots[0])
        decoded["template_offsets"] = template_offsets
        decoded["substitution_count"] = substitution_count
        decoded["root"] = roots[0]
        if self._lone_surrogates:
            decoded["lone_surrogate_references"] = self._lone_surrogates
        return decoded


def _evtx_flatten_text(items: Iterable[object]) -> list[str]:
    texts: list[str] = []
    for item in items:
        if isinstance(item, EvtxValue):
            if item.text:
                texts.append(item.text)
        elif isinstance(item, EvtxElement):
            texts.extend(_evtx_flatten_text(item.children))
    return texts


def _evtx_leaf_fields(element: EvtxElement, output: list[tuple[str, EvtxValue]], prefix: str = "") -> None:
    children = element.elements()
    if not children:
        value = element.text_value()
        output.append((element.name, value))
        return
    for child in children:
        _evtx_leaf_fields(child, output, prefix)


def _evtx_unique_key(fields: Mapping[str, object], key: str) -> str:
    if key not in fields:
        return key
    index = 2
    while f"{key}_{index}" in fields:
        index += 1
    return f"{key}_{index}"


def extract_evtx_event_fields(event: EvtxElement) -> dict[str, object]:
    """System fields + ordered EventData/UserData map from a decoded record tree."""
    system_fields: dict[str, str] = {}
    system_raw: dict[str, object] = {}
    system = event.child("System")
    if system is not None:
        for element in system.elements():
            text_key = EVTX_SYSTEM_TEXT_FIELDS.get(element.name)
            if text_key:
                value = element.text_value()
                if value.text or text_key not in system_fields:
                    system_fields[text_key] = value.text
                    system_raw[text_key] = value.raw
            for attribute, value in element.attrs:
                key = EVTX_SYSTEM_ATTRIBUTE_FIELDS.get((element.name, attribute))
                if key:
                    system_fields[key] = value.text
                    system_raw[key] = value.raw
    event_data: dict[str, str] = {}
    sequence: list[dict[str, object]] = []
    source = ""
    section_names = ("EventData", "UserData", "ProcessingErrorData", "DebugData", "BinaryEventData")
    for section_name in section_names:
        section = event.child(section_name)
        if section is None:
            continue
        source = source or section_name
        pairs: list[tuple[str, EvtxValue, str]] = []
        if section_name == "EventData":
            unnamed = 0
            for child in section.elements():
                if child.name == "Data":
                    name_value = child.attr("Name")
                    if name_value is not None and name_value.text:
                        key = name_value.text
                    else:
                        unnamed += 1
                        key = f"data_{unnamed}"
                    pairs.append((key, child.text_value(), f"Event/EventData/Data[{key}]"))
                else:
                    leaves: list[tuple[str, EvtxValue]] = []
                    _evtx_leaf_fields(child, leaves)
                    pairs.extend((name, value, f"Event/EventData/{name}") for name, value in leaves)
        else:
            leaves = []
            for child in section.elements():
                _evtx_leaf_fields(child, leaves)
            if not section.elements():
                leaves.append((section_name, section.text_value()))
            pairs.extend((name, value, f"Event/{section_name}/{name}") for name, value in leaves)
        for key, value, path in pairs:
            unique = _evtx_unique_key(event_data, key)
            event_data[unique] = value.text
            sequence.append(
                {
                    "index": len(sequence),
                    "name": unique,
                    "value": value.text,
                    "path": path,
                    "section": section_name,
                    "value_type": binxml_value_type_name(value.value_type),
                    "confidence": "binxml-template-decoded",
                }
            )
    return {
        "system_fields": system_fields,
        "system_raw": system_raw,
        "event_data": event_data,
        "event_data_sequence": sequence,
        "event_data_source": source,
        "root_name": event.name,
    }


def render_evtx_element_xml(element: EvtxElement, limit: int = 4000) -> str:
    parts: list[str] = []
    size = 0

    def emit(text: str) -> bool:
        nonlocal size
        parts.append(text)
        size += len(text)
        return size < limit

    def walk(node: EvtxElement) -> bool:
        attrs = "".join(f' {name}="{html.escape(value.text, quote=True)}"' for name, value in node.attrs)
        if not node.children:
            return emit(f"<{node.name}{attrs}/>")
        if not emit(f"<{node.name}{attrs}>"):
            return False
        for child in node.children:
            if isinstance(child, EvtxElement):
                if not walk(child):
                    return False
            elif not emit(html.escape(child.text, quote=False)):
                return False
        return emit(f"</{node.name}>")

    walk(element)
    return "".join(parts)[:limit]


class EvtxRecordSlot(NamedTuple):
    """One record position found while walking a chunk (chunk-relative offsets)."""

    relative_offset: int
    declared_size: int
    parseable: bool
    reason: str
    state: str


def native_evtx_chunk_free_space_offset(chunk: bytes) -> int:
    free_space = read_u32(chunk, 48)
    if not free_space:
        legacy = read_u32(chunk, 44)
        if legacy >= EVTX_CHUNK_HEADER_SIZE:
            free_space = legacy
    return free_space


def iter_evtx_chunk_record_slots(chunk: bytes, *, active: bool) -> Iterable[EvtxRecordSlot]:
    """Live records (header walk up to the free-space offset), then slack hits.

    ``active`` is False for chunks past the file header's chunk count; their
    records are labelled ``inactive-chunk``.
    """
    limit = min(len(chunk), EVTX_CHUNK_SIZE)
    free_space = native_evtx_chunk_free_space_offset(chunk)
    walk_end = min(free_space, limit) if free_space >= EVTX_CHUNK_HEADER_SIZE else EVTX_CHUNK_HEADER_SIZE
    state = EVTX_RECORD_STATE_LIVE if active else EVTX_RECORD_STATE_INACTIVE
    position = EVTX_CHUNK_HEADER_SIZE
    while position + EVTX_RECORD_HEADER_SIZE <= walk_end:
        if chunk[position : position + 4] != EVTX_RECORD_MAGIC:
            break
        size = read_u32(chunk, position + 4)
        if size < EVTX_RECORD_HEADER_SIZE + 4 or position + size > limit:
            break
        yield EvtxRecordSlot(position, size, True, "record-size-plausible", state)
        position += size
    cursor = position
    while True:
        hit = chunk.find(EVTX_RECORD_MAGIC, cursor, limit)
        if hit < 0 or hit + 8 > limit:
            return
        size = read_u32(chunk, hit + 4)
        if size < EVTX_RECORD_HEADER_SIZE + 4:
            yield EvtxRecordSlot(hit, size, False, "declared-size-too-small", EVTX_RECORD_STATE_SLACK)
            cursor = hit + 4
            continue
        if hit + size > limit:
            yield EvtxRecordSlot(hit, size, False, "record-extends-past-chunk", EVTX_RECORD_STATE_SLACK)
            cursor = hit + 4
            continue
        if read_u32(chunk, hit + size - 4) != size:
            yield EvtxRecordSlot(hit, size, False, "trailing-size-mismatch", EVTX_RECORD_STATE_SLACK)
            cursor = hit + 4
            continue
        yield EvtxRecordSlot(hit, size, True, "record-size-plausible", EVTX_RECORD_STATE_SLACK)
        cursor = hit + size


def iter_native_evtx_regions(blob: bytes | mmap.mmap) -> Iterable[tuple[str, int, int]]:
    """``("chunk", index, offset)`` for each ElfChnk slot, ``("gap", start, end)`` otherwise."""
    offset = EVTX_FILE_HEADER_SIZE
    index = 0
    gap_start: int | None = None
    total = len(blob)
    while offset + len(EVTX_CHUNK_SIGNATURE) <= total:
        if blob[offset : offset + 8] == EVTX_CHUNK_SIGNATURE:
            if gap_start is not None:
                yield ("gap", gap_start, offset)
                gap_start = None
            yield ("chunk", index, offset)
        elif gap_start is None:
            gap_start = offset
        offset += EVTX_CHUNK_SIZE
        index += 1
    if gap_start is not None:
        yield ("gap", gap_start, total)
    elif offset < total and total > EVTX_FILE_HEADER_SIZE and offset > EVTX_FILE_HEADER_SIZE:
        # Short trailing remainder smaller than a chunk signature.
        return


def native_evtx_active_chunk_count(blob: bytes | mmap.mmap, declared_chunks: int) -> int:
    """Chunks holding live records: the header's count, extended when the header is flagged dirty.

    The Event Log service rewrites the file header lazily, so a log copied while Windows runs can
    declare fewer chunks than it holds. A following chunk is live when its header checksum matches
    and its record ids continue the previous chunk's; anything else stays residue.
    """
    active = declared_chunks
    if not read_u32(blob, 120) & EVTX_FILE_FLAG_DIRTY:
        return active
    previous_last = 0
    if active:
        previous = native_evtx_chunk_header(blob_chunk(blob, active - 1), 0)
        previous_last = int(previous["last_event_record_identifier"])
        if not previous_last:
            return active
    while True:
        header = native_evtx_chunk_header(blob_chunk(blob, active), 0)
        if (
            not header["signature_valid"]
            or header["header_checksum"] != header["computed_header_crc32"]
            or (previous_last and header["first_event_record_identifier"] != previous_last + 1)
        ):
            return active
        previous_last = int(header["last_event_record_identifier"])
        active += 1


def blob_chunk(blob: bytes | mmap.mmap, index: int) -> bytes:
    offset = EVTX_FILE_HEADER_SIZE + index * EVTX_CHUNK_SIZE
    return bytes(blob[offset : offset + EVTX_CHUNK_SIZE])


def native_evtx_live_record_ids(blob: bytes | mmap.mmap, declared_chunks: int) -> set[int]:
    """Pass 1: record ids of live records (active chunks, header walk only)."""
    live: set[int] = set()
    for kind, index, offset in iter_native_evtx_regions(blob):
        if kind != "chunk" or index >= declared_chunks:
            continue
        chunk = bytes(blob[offset : offset + EVTX_CHUNK_SIZE])
        for slot in iter_evtx_chunk_record_slots(chunk, active=True):
            if slot.state != EVTX_RECORD_STATE_LIVE:
                break
            live.add(read_u64(chunk, slot.relative_offset + 8))
    return live


def read_binxml_template_values(blob: bytes, offset: int) -> tuple[list[dict[str, object]], int, list[str]]:
    warnings: list[str] = []
    values: list[dict[str, object]] = []
    if offset + 4 > len(blob):
        return values, offset, ["template-instance-data-missing"]
    value_count = read_u32(blob, offset)
    if value_count > 1024:
        return values, offset + 4, [f"template-value-count-too-large:{value_count}"]
    spec_offset = offset + 4
    value_offset = spec_offset + value_count * 4
    if value_offset > len(blob):
        return values, len(blob), ["template-value-spec-truncated"]

    specs: list[dict[str, int]] = []
    for index in range(value_count):
        entry_offset = spec_offset + index * 4
        length = read_u16(blob, entry_offset)
        value_type = blob[entry_offset + 2]
        reserved = blob[entry_offset + 3]
        if reserved != 0:
            warnings.append(f"template-value-spec-reserved-nonzero:{index}")
        specs.append({"length": length, "value_type": value_type})

    cursor = value_offset
    for index, spec in enumerate(specs):
        length = spec["length"]
        value_type = spec["value_type"]
        value_blob = blob[cursor : cursor + length]
        if cursor + length > len(blob):
            warnings.append(f"template-value-truncated:{index}")
            value_blob = blob[cursor:]
            cursor = len(blob)
        else:
            cursor += length
        text, normalized_value = decode_binxml_template_value(value_blob, value_type)
        value_row = {
            "element": "TemplateValue",
            "element_path": f"TemplateInstance/Value[{index}]",
            "text": text,
            "value": normalized_value,
            "value_type": binxml_value_type_name(value_type),
            "value_type_id": value_type,
            "value_length": length,
            "offset": cursor - len(value_blob),
            "confidence": "binxml-template-value",
            "substitution_id": index,
        }
        if value_type == 0x21 and isinstance(normalized_value, Mapping):
            value_row["nested_binxml"] = dict(normalized_value)
        values.append(value_row)
    return values, cursor, warnings


def decode_binxml_template_value(value_blob: bytes, value_type: int) -> tuple[str, object]:
    if value_type == 0x00:
        return "", None
    if value_type == 0x01:
        text = decode_utf16le_string(value_blob).rstrip("\x00")
        return text, text
    if value_type == 0x02:
        text = value_blob.rstrip(b"\x00").decode("latin-1", errors="replace")
        return text, text
    if value_type in {0x03, 0x04} and len(value_blob) >= 1:
        signed = value_type == 0x03
        value = int.from_bytes(value_blob[:1], "little", signed=signed)
        return str(value), value
    if value_type in {0x05, 0x06} and len(value_blob) >= 2:
        signed = value_type == 0x05
        value = int.from_bytes(value_blob[:2], "little", signed=signed)
        return str(value), value
    if value_type in {0x07, 0x08, 0x14} and len(value_blob) >= 4:
        signed = value_type == 0x07
        value = int.from_bytes(value_blob[:4], "little", signed=signed)
        text = f"0x{value:08x}" if value_type == 0x14 else str(value)
        return text, value
    if value_type in {0x09, 0x0A, 0x15} and len(value_blob) >= 8:
        signed = value_type == 0x09
        value = int.from_bytes(value_blob[:8], "little", signed=signed)
        text = f"0x{value:016x}" if value_type == 0x15 else str(value)
        return text, value
    if value_type == 0x0D and value_blob:
        value = value_blob[0] != 0
        return str(value).lower(), value
    if value_type == 0x0B and len(value_blob) >= 4:
        value = struct.unpack("<f", value_blob[:4])[0]
        return f"{value:.6g}", value
    if value_type == 0x0C and len(value_blob) >= 8:
        value = struct.unpack("<d", value_blob[:8])[0]
        return f"{value:.12g}", value
    if value_type == 0x0F and len(value_blob) >= 16:
        text = format_guid_le(value_blob[:16])
        return text, text
    if value_type == 0x11 and len(value_blob) >= 8:
        text = filetime_to_iso(int.from_bytes(value_blob[:8], "little", signed=False))
        return text, text
    if value_type == 0x12 and len(value_blob) >= 16:
        text = systime_to_iso(value_blob[:16])
        return text, text
    if value_type == 0x13:
        text = sid_to_string(value_blob)
        return text, text
    if value_type == 0x0E:
        text = value_blob.hex()
        return text, text
    if value_type == 0x21:
        nested = parse_nested_binxml_value(value_blob)
        text = str(nested.get("rendered_preview") or nested.get("value_text_preview") or value_blob.hex())
        return text[:1000], nested
    text = value_blob.hex()
    return text, text


def parse_nested_binxml_value(value_blob: bytes) -> dict[str, object]:
    if len(value_blob) > MAX_NATIVE_EVTX_NESTED_BINXML_BYTES:
        return {
            "profile_version": "evtx-nested-binxml-value-v1",
            "status": "nested-binxml-too-large",
            "byte_count": len(value_blob),
            "sha256": hashlib.sha256(value_blob).hexdigest(),
            "rendered_preview": "",
            "value_text_preview": "",
            "warnings": ["nested-binxml-size-cap-exceeded"],
        }
    parsed = parse_native_evtx_binxml(value_blob) if value_blob.startswith(b"\x0f") else parse_binxml_fragment_tokens(value_blob)
    value_fields = parsed.get("value_fields") if isinstance(parsed, Mapping) and isinstance(parsed.get("value_fields"), list) else []
    value_text_preview = " ".join(
        str(item.get("text") or "")
        for item in value_fields
        if isinstance(item, Mapping) and str(item.get("text") or "").strip()
    )[:1000]
    return {
        "profile_version": "evtx-nested-binxml-value-v1",
        "status": str(parsed.get("status") or NATIVE_EVTX_BINXML_STATUS) if isinstance(parsed, Mapping) else NATIVE_EVTX_BINXML_STATUS,
        "byte_count": len(value_blob),
        "sha256": hashlib.sha256(value_blob).hexdigest(),
        "rendered_preview": str(parsed.get("rendered_preview") or "")[:1000] if isinstance(parsed, Mapping) else "",
        "value_text_preview": value_text_preview,
        "value_field_count": len(value_fields),
        "value_field_map": dict(parsed.get("value_field_map")) if isinstance(parsed, Mapping) and isinstance(parsed.get("value_field_map"), Mapping) else {},
        "decoded_value_type_counts": list(parsed.get("decoded_value_type_counts", [])) if isinstance(parsed, Mapping) and isinstance(parsed.get("decoded_value_type_counts"), list) else [],
        "token_counts": list(parsed.get("token_counts", [])) if isinstance(parsed, Mapping) and isinstance(parsed.get("token_counts"), list) else [],
        "template_ids": list(parsed.get("template_ids", [])) if isinstance(parsed, Mapping) and isinstance(parsed.get("template_ids"), list) else [],
        "warnings": list(parsed.get("warnings", []))[:10] if isinstance(parsed, Mapping) and isinstance(parsed.get("warnings"), list) else [],
    }


def binxml_value_type_name(value_type: int) -> str:
    name = _BINXML_VALUE_TYPE_NAMES.get(value_type)
    if name is not None:
        return name
    if value_type & 0x80 and value_type & 0x7F in _BINXML_VALUE_TYPE_NAMES:
        return f"{_BINXML_VALUE_TYPE_NAMES[value_type & 0x7F]}Array"
    return f"UnknownType0x{value_type:02x}"


_BINXML_VALUE_TYPE_NAMES = {
        0x00: "NullType",
        0x01: "StringType",
        0x02: "AnsiStringType",
        0x03: "Int8Type",
        0x04: "UInt8Type",
        0x05: "Int16Type",
        0x06: "UInt16Type",
        0x07: "Int32Type",
        0x08: "UInt32Type",
        0x09: "Int64Type",
        0x0A: "UInt64Type",
        0x0B: "Real32Type",
        0x0C: "Real64Type",
        0x0D: "BoolType",
        0x0E: "BinaryType",
        0x0F: "GuidType",
        0x11: "FileTimeType",
        0x12: "SysTimeType",
        0x13: "SidType",
        0x14: "HexInt32Type",
        0x15: "HexInt64Type",
        0x10: "SizeTType",
        0x21: "BinXmlType",
    }


def format_guid_le(value: bytes) -> str:
    if len(value) < 16:
        return value.hex()
    return (
        f"{int.from_bytes(value[0:4], 'little'):08x}-"
        f"{int.from_bytes(value[4:6], 'little'):04x}-"
        f"{int.from_bytes(value[6:8], 'little'):04x}-"
        f"{value[8:10].hex()}-{value[10:16].hex()}"
    )


def sid_to_string(value: bytes) -> str:
    if len(value) < 8:
        return value.hex()
    revision = value[0]
    sub_authority_count = value[1]
    expected_length = 8 + sub_authority_count * 4
    if len(value) < expected_length:
        return value.hex()
    authority = int.from_bytes(value[2:8], "big", signed=False)
    sub_authorities = [
        str(int.from_bytes(value[8 + index * 4 : 12 + index * 4], "little", signed=False))
        for index in range(sub_authority_count)
    ]
    return "-".join([f"S-{revision}", str(authority), *sub_authorities])


def systime_to_iso(value: bytes) -> str:
    if len(value) < 16:
        return ""
    year = int.from_bytes(value[0:2], "little")
    month = int.from_bytes(value[2:4], "little")
    day = int.from_bytes(value[6:8], "little")
    hour = int.from_bytes(value[8:10], "little")
    minute = int.from_bytes(value[10:12], "little")
    second = int.from_bytes(value[12:14], "little")
    millisecond = int.from_bytes(value[14:16], "little")
    try:
        return dt.datetime(
            year,
            month,
            day,
            hour,
            minute,
            second,
            millisecond * 1000,
            tzinfo=dt.timezone.utc,
        ).isoformat()
    except ValueError:
        return ""


def binxml_token_name(token: int) -> str:
    names = {
        0x00: "EOFToken",
        0x01: "OpenStartElementToken",
        0x41: "OpenStartElementTokenMore",
        0x02: "CloseStartElementToken",
        0x03: "CloseEmptyElementToken",
        0x04: "EndElementToken",
        0x05: "ValueTextToken",
        0x45: "ValueTextTokenMore",
        0x06: "AttributeToken",
        0x46: "AttributeTokenMore",
        0x07: "CDataSectionToken",
        0x08: "CharRefToken",
        0x09: "EntityRefToken",
        0x0A: "PITargetToken",
        0x0B: "PIDataToken",
        0x0C: "TemplateInstanceToken",
        0x0D: "NormalSubstitutionToken",
        0x0E: "OptionalSubstitutionToken",
        0x0F: "FragmentHeaderToken",
    }
    return names.get(token, f"UnknownToken0x{token:02x}")


def native_evtx_message_preview(indicators: Mapping[str, object], strings: Sequence[str]) -> str:
    parts: list[str] = []
    labels = (
        ("provider", indicators.get("provider_name")),
        ("channel", indicators.get("channel")),
        ("computer", indicators.get("computer")),
        ("command", indicators.get("command_line")),
        ("process", indicators.get("process_name")),
        ("source_ip", indicators.get("source_ip")),
        ("user", indicators.get("user_name")),
    )
    for label, value in labels:
        text = str(value or "").strip()
        if text:
            parts.append(f"{label}={text}")
    seen = {part.split("=", 1)[-1] for part in parts}
    for value in strings:
        text = str(value or "").strip()
        if text and text not in seen:
            parts.append(text)
            seen.add(text)
        if len(parts) >= 20:
            break
    return " | ".join(parts)[:2000]


def first_native_channel(strings: Sequence[str]) -> str:
    for value in strings:
        lowered = value.lower()
        if "/operational" in lowered or "/admin" in lowered or "/debug" in lowered:
            return value
    for value in strings:
        if value in {"Security", "System", "Application", "Setup"}:
            return value
    return ""


def channel_hint_from_path(path: Path) -> str:
    stem = path.stem
    if not stem:
        return ""
    return stem.replace("%4", "/")


_COMMAND_STRING_PATTERNS = (
    r"\bpowershell(?:\.exe)?\s+",
    r"\bpwsh(?:\.exe)?\s+",
    r"\bcmd\.exe\s+",
    r"\bwscript(?:\.exe)?\s+",
    r"\bcscript(?:\.exe)?\s+",
    r"\brundll32(?:\.exe)?\s+",
    r"\bregsvr32(?:\.exe)?\s+",
    r"\bmshta(?:\.exe)?\s+",
    r"\bwevtutil(?:\.exe)?\s+",
    r"\bvssadmin(?:\.exe)?\s+",
    r"\bwmic(?:\.exe)?\s+",
)
# One alternation is equivalent to trying each pattern with re.search.
_COMMAND_STRING_RE = re.compile("|".join(_COMMAND_STRING_PATTERNS))


def first_command_string(strings: Sequence[str]) -> str:
    for value in strings:
        if _COMMAND_STRING_RE.search(value.lower()):
            return value
    return ""


def first_process_path(strings: Sequence[str]) -> str:
    for value in strings:
        lowered = value.lower()
        if lowered.endswith(".exe") or "\\system32\\" in lowered or "\\syswow64\\" in lowered:
            return value
    return ""


def iter_ip_addresses(strings: Sequence[str]) -> Iterable[str]:
    for value in strings:
        for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", value):
            parts = [int(part) for part in match.split(".") if part.isdigit()]
            if len(parts) == 4 and all(0 <= part <= 255 for part in parts):
                yield match


def iter_user_candidates(strings: Sequence[str]) -> Iterable[str]:
    for value in strings:
        if re.fullmatch(r"[A-Za-z0-9._$-]{3,64}", value) and not value.lower().endswith((".exe", ".dll")):
            if not value.lower().startswith(("microsoft-", "windows", "system32")):
                yield value
        domain_user = re.search(r"\b[A-Za-z0-9_.-]+\\[A-Za-z0-9._$-]{2,64}\b", value)
        if domain_user:
            yield domain_user.group(0)


def iter_url_candidates(strings: Sequence[str]) -> Iterable[str]:
    for value in strings:
        for match in re.findall(r"https?://[^\s\"'<>]+", value):
            yield match.rstrip(".,;)")


def iter_path_candidates(strings: Sequence[str]) -> Iterable[str]:
    for value in strings:
        if re.search(r"[A-Za-z]:\\", value) or value.startswith("\\\\"):
            yield value


def native_evtx_confidence(details: Mapping[str, object]) -> float:
    score = 0.55
    if details.get("record_id"):
        score += 0.05
    if details.get("timestamp"):
        score += 0.05
    if details.get("provider_name"):
        score += 0.05
    if details.get("channel"):
        score += 0.05
    integrity = details.get("evtx_record_integrity") if isinstance(details.get("evtx_record_integrity"), Mapping) else {}
    if integrity.get("declared_size_valid"):
        score += 0.05
    if integrity.get("trailing_size_valid"):
        score += 0.05
    if details.get("command_line") or details.get("source_ip") or details.get("user_name"):
        score += 0.05
    if details.get("evtx_binxml_status") in {"basic-rendered", "partial-tokenized"}:
        score += 0.05
    if details.get("evtx_binxml_status") == "decoded":
        score += 0.1
    recovery = details.get("evtx_recovery_context") if isinstance(details.get("evtx_recovery_context"), Mapping) else {}
    if recovery.get("status") in {"slack-or-deleted-record-candidate", "corrupt-record-candidate"}:
        score = min(score, float(recovery.get("confidence") or 0.6))
    return min(0.82, round(score, 2))


def iter_json_rows(
    suffix: str, stats: dict[str, object], source: HashedSnapshot
) -> Iterable[tuple[int | None, Mapping[str, object]]]:
    """``(1-based physical line or None, row)`` of a JSON/JSONL/NDJSON export.

    JSONL/NDJSON is read line by line. A ``.json`` file holding several documents (EvtxECmd
    ``--json`` writes one object per line, Hayabusa concatenates pretty-printed ones) is read
    as a sequence. An unparsable or non-object row is recorded in ``stats`` with its line
    number, a whole-file read/decode error as the file's read error.
    """
    try:
        with open_export_text(source, newline="\n") as handle:
            if suffix in {".jsonl", ".ndjson"}:
                for line_number, line in enumerate(handle, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except (json.JSONDecodeError, RecursionError) as exc:
                        record_export_row_failure(stats, {"line": line_number, "error": json_error_text(exc)})
                        continue
                    if isinstance(row, Mapping):
                        yield line_number, row
                    else:
                        record_export_row_failure(stats, {"line": line_number, "error": "not a JSON object"})
                return
            text = handle.read()
    except (OSError, UnicodeError) as exc:
        record_export_read_error(stats, exc)
        return
    try:
        payload = json.loads(text)
    except RecursionError as exc:
        record_export_read_error(stats, exc)
        return
    except json.JSONDecodeError as exc:
        if exc.msg != "Extra data":
            record_export_read_error(stats, exc)
            return
        yield from iter_concatenated_json(text, stats)
        return
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, Mapping):
        rows = payload.get("events") or payload.get("Events") or payload.get("records") or payload.get("Rows") or [payload]
    else:
        rows = []
    for element, row in enumerate(rows):
        if isinstance(row, Mapping):
            yield None, row
        else:
            record_export_row_failure(stats, {"element": element, "error": "not a JSON object"})


def json_error_text(exc: Exception) -> str:
    return f"{type(exc).__name__}: {exc.msg if isinstance(exc, json.JSONDecodeError) else 'nested too deeply'}"


def iter_concatenated_json(text: str, stats: dict[str, object]) -> Iterable[tuple[int, Mapping[str, object]]]:
    """Objects written one after another; a damaged one is skipped up to the next line starting with ``{``."""
    decoder = json.JSONDecoder()
    position = counted = 0
    line = 1
    while (match := _NON_SPACE_RE.search(text, position)) is not None:
        line += text.count("\n", counted, match.start())
        counted = position = match.start()
        try:
            row, position = decoder.raw_decode(text, position)
        except (json.JSONDecodeError, RecursionError) as exc:
            record_export_row_failure(stats, {"line": line, "error": json_error_text(exc)})
            position = text.find("\n{", position)
            if position < 0:
                return
            continue
        if isinstance(row, Mapping):
            yield line, row
        else:
            record_export_row_failure(stats, {"line": line, "error": "not a JSON object"})


_NON_SPACE_RE = re.compile(r"\S")


def export_node(value: object, name: str = "") -> object:
    """Text or attribute of one element in the JSON forms event tools write: a plain value, ``{"#text"}``/
    ``{"Value"}``, and attributes inline, ``@``-prefixed or under ``#attributes``."""
    if not isinstance(value, Mapping):
        return "" if name else value
    if not name:
        return next((value[key] for key in ("#text", "Value") if key in value), "")
    attributes = value.get("#attributes")
    for holder in (attributes, value):
        if isinstance(holder, Mapping):
            for key in (name, f"@{name}"):
                if key in holder:
                    return holder[key]
    return ""


def export_payload_fields(section: object) -> dict[str, object]:
    """Name -> value of a JSON ``EventData``/``UserData`` object (``Data`` lists keep their element names)."""
    fields: dict[str, object] = {}
    if not isinstance(section, Mapping):
        return fields
    for key, value in section.items():
        if str(key).startswith(("#", "@")):
            continue
        if key == "Data" and isinstance(value, (list, Mapping)):
            for index, item in enumerate(value if isinstance(value, list) else [value]):
                fields[str(export_node(item, "Name") or f"Data{index}")] = export_node(item)
        elif isinstance(value, Mapping) and not {"#text", "Value"} & set(value):
            fields.update(export_payload_fields(value))
        else:
            fields[str(key)] = export_node(value)
    return fields


def nested_event_export(row: Mapping[str, object]) -> tuple[dict[str, object], dict[str, object]] | None:
    """``(System fields, EventData/UserData fields)`` of an ``evtx_dump``/Velociraptor row, which keeps the
    event's XML nesting; ``None`` for a flat row."""
    event = row.get("Event") if isinstance(row.get("Event"), Mapping) else row
    system = event.get("System")  # type: ignore[union-attr]
    if not isinstance(system, Mapping) or "EventID" not in system:
        return None
    created = export_node(system.get("TimeCreated"), "SystemTime") or export_node(system.get("TimeCreated"))
    if isinstance(created, (int, float)):
        created = unix_to_iso(created)
    fields: dict[str, object] = {
        **{name: export_node(system.get(name, "")) for name in ("EventID", "EventRecordID", "Channel", "Computer", "Level", "Task", "Opcode", "Keywords")},
        "ProviderName": export_node(system.get("Provider"), "Name"),
        "ProviderGuid": export_node(system.get("Provider"), "Guid"),
        "TimeCreated": created,
        "UserSid": export_node(system.get("Security"), "UserID"),
        "ProcessID": export_node(system.get("Execution"), "ProcessID"),
    }
    data = {**export_payload_fields(event.get("EventData")), **export_payload_fields(event.get("UserData"))}  # type: ignore[union-attr]
    message = event.get("Message") or row.get("Message")  # type: ignore[union-attr]
    return fields, {**data, "Message": message} if message else data


def details_from_mapping(
    row: Mapping[str, object],
    *,
    parser: str,
    source_format: str,
    source_path: Path,
    source_index: int,
    source_hashes: Mapping[str, str],
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
) -> dict[str, object]:
    nested = nested_event_export(row)
    data = nested[1] if nested is not None else dict(row)
    payload = row.get("Payload")
    if nested is None and isinstance(payload, str) and payload.startswith("{"):
        try:
            parsed = json.loads(payload)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, Mapping):
            fields = {**export_payload_fields(parsed.get("EventData")), **export_payload_fields(parsed.get("UserData"))}
            data = {**fields, **data}
    lowered = {normalize_key(key): value for key, value in (nested[0] if nested is not None else row).items()}
    event_id = first_value(lowered, "eventid", "event_id", "id", "eid")
    details = normalize_event_details(
        parser=parser,
        source_format=source_format,
        source_path=source_path,
        source_index=source_index,
        source_hashes=source_hashes,
        provider_name=str(first_value(lowered, "provider", "providername", "provider_name", "source") or ""),
        provider_guid=str(first_value(lowered, "providerguid") or ""),
        event_id=str(event_id or ""),
        record_id=str(first_value(lowered, "recordid", "record_id", "eventrecordid") or ""),
        channel=str(first_value(lowered, "channel", "logname", "evtxchannel") or ""),
        level=str(first_value(lowered, "level", "severity") or ""),
        computer=str(first_value(lowered, "computer", "computername", "hostname") or ""),
        event_created_at=str(first_value(lowered, "timestamp", "timecreated", "eventcreatedat", "datetime", "dateandtime", "date") or ""),
        data=data,
        raw_preview=json.dumps(row, ensure_ascii=False, sort_keys=True)[:2000],
        user_sid=str(first_value(lowered, "usersid", "user_sid", "subjectusersid", "targetusersid") or ""),
        user_name=str(first_value(lowered, "user", "username", "user_name", "subjectusername", "targetusername") or ""),
        process_id=str(first_value(lowered, "processid", "process_id") or ""),
        process_name=str(first_value(lowered, "processname", "process_name", "image") or ""),
        command_line=str(first_value(lowered, "commandline", "command_line", "processcommandline") or ""),
        task=str(first_value(lowered, "task", "taskcategory") or ""),
        opcode=str(first_value(lowered, "opcode") or ""),
        keywords=str(first_value(lowered, "keywords") or ""),
        rule_title=str(first_value(lowered, "ruletitle", "rule_title", "title", "detections", "detection") or ""),
        rule_id=str(first_value(lowered, "ruleid", "rule_id", "sigmaid", "sigma_id") or ""),
        rule_level=str(first_value(lowered, "rulelevel", "rule_level", "level", "severity", "criticality") or ""),
        mitre_tags=split_tags(first_value(lowered, "mitretags", "mitre_tags", "mitre", "tags")),
        message_catalog=message_catalog,
    )
    return details


def render_event_message(
    *,
    provider_name: str,
    provider_guid: str = "",
    event_id: str,
    category: str,
    data: Mapping[str, object],
    raw_preview: str,
    is_native_evtx: bool,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    rendered_message: str = "",
) -> dict[str, object]:
    # An exported XML event's RenderingInfo/Message is the sentence the exporting
    # system rendered; it outranks any payload item that only shares the name.
    if rendered_message:
        external_message = rendered_message
        message_source = "xml-renderinginfo-message"
        renderer = "xml-renderinginfo"
    else:
        external_message = first_data_text(data, "RenderedMessage", "Message", "MapDescription", "EventMessage")
        message_source = "imported-export-field"
        renderer = "external-export-field"
    template_ids = native_evtx_template_ids(data)
    if external_message:
        rendering: dict[str, object] = {
            "status": "external-message",
            "message": external_message[:4000],
            "message_source": message_source,
            "rendering_confidence": 0.98,
            "provider_resource_required": False,
            "provider_name": provider_name,
            "event_id": event_id,
            "event_category": category,
            "template_ids": template_ids,
            "validation_required": False,
            "rendering_limitations": [],
            "warnings": [],
            "provenance": event_message_provenance(
                data=data,
                is_native_evtx=is_native_evtx,
                message_source=message_source,
                renderer=renderer,
                validation_required=False,
            ),
        }
        if rendered_message:
            rendering["source_xml_path"] = "Event/RenderingInfo/Message"
        return rendering

    provider = resolved_event_provider(provider_name, provider_guid)
    catalog_entry = event_message_catalog_entry(message_catalog or {}, provider_name, event_id, provider_guid=provider_guid)
    if catalog_entry:
        message, missing_fields, used_fields = render_message_template(
            str(catalog_entry["message"]),
            data,
            field_value_maps=catalog_entry.get("manifest_field_value_maps")
            if isinstance(catalog_entry.get("manifest_field_value_maps"), Mapping)
            else {},
        )
        validation_required = bool(catalog_entry.get("validation_required", False))
        message_source = "provider-message-catalog"
        return {
            "status": "rendered-provider-catalog-template",
            "message": message[:4000],
            "message_source": message_source,
            "rendering_confidence": 0.91 if is_native_evtx else 0.94,
            "provider_resource_required": False,
            "provider_name": provider_name,
            "event_id": event_id,
            "event_category": category,
            "template_ids": template_ids,
            "used_fields": used_fields,
            "missing_fields": missing_fields,
            "available_field_summary": event_message_field_summary(data),
            "validation_required": validation_required,
            "rendering_limitations": [],
            "warnings": [str(item) for item in catalog_entry.get("warnings", []) if str(item)]
            if isinstance(catalog_entry.get("warnings"), list)
            else [],
            "provenance": event_message_provenance(
                data=data,
                is_native_evtx=is_native_evtx,
                message_source=message_source,
                renderer="provider-message-catalog",
                validation_required=validation_required,
                provider_message_resource_resolved=True,
                provider_message_resource_source={
                    "catalog_path": str(catalog_entry.get("catalog_path") or ""),
                    "source": str(catalog_entry.get("source") or catalog_entry.get("version") or ""),
                    "source_type": str(catalog_entry.get("source_type") or ""),
                    "locale": str(catalog_entry.get("locale") or ""),
                    "message_id": str(catalog_entry.get("message_id") or catalog_entry.get("resource_id") or ""),
                    "manifest_template_id": str(catalog_entry.get("manifest_template_id") or ""),
                    "manifest_template_fields": list(catalog_entry.get("manifest_template_fields") or [])
                    if isinstance(catalog_entry.get("manifest_template_fields"), list)
                    else [],
                    "manifest_template_field_specs": list(catalog_entry.get("manifest_template_field_specs") or [])
                    if isinstance(catalog_entry.get("manifest_template_field_specs"), list)
                    else [],
                    "manifest_value_map_fields": sorted(
                        str(key)
                        for key in (catalog_entry.get("manifest_field_value_maps") or {})
                        if isinstance(catalog_entry.get("manifest_field_value_maps"), Mapping)
                        and str(key)
                        and normalize_key(str(key)) != str(key)
                    )[:100],
                    "extraction_tool": str(catalog_entry.get("extraction_tool") or ""),
                    "template_sha256": str(catalog_entry.get("template_sha256") or ""),
                },
            ),
        }

    template = event_message_template(provider, event_id, category)
    if template:
        message, missing_fields, used_fields = render_message_template(template, data)
        message_source = "rapidtriage-builtin-event-template"
        return {
            "status": "rendered-builtin-template",
            "message": message[:4000],
            "message_source": message_source,
            "rendering_confidence": 0.72 if is_native_evtx else 0.84,
            "provider_resource_required": is_native_evtx,
            "provider_name": provider_name,
            "event_id": event_id,
            "event_category": category,
            "template_ids": template_ids,
            "used_fields": used_fields,
            "missing_fields": missing_fields,
            "available_field_summary": event_message_field_summary(data),
            "validation_required": is_native_evtx,
            "rendering_limitations": ["provider-resource-not-used"] if is_native_evtx else [],
            "warnings": ["validate-against-provider-message-resource"] if is_native_evtx else [],
            "provenance": event_message_provenance(
                data=data,
                is_native_evtx=is_native_evtx,
                message_source=message_source,
                renderer="rapidtriage-builtin-template",
                validation_required=is_native_evtx,
            ),
        }

    preview = str(data.get("native_message_preview") or raw_preview or "")
    warnings = ["provider-message-resource-not-resolved"] if is_native_evtx else []
    if template_ids and is_native_evtx:
        warnings.append("native-template-id-preserved")
    message_source = "binxml-rendered-preview" if preview else "unavailable"
    return {
        "status": "unresolved-provider-template" if is_native_evtx else "no-template-available",
        "message": preview[:4000],
        "message_source": message_source,
        "rendering_confidence": 0.42 if is_native_evtx and preview else 0.2,
        "provider_resource_required": is_native_evtx,
        "provider_name": provider_name,
        "event_id": event_id,
        "event_category": category,
        "template_ids": template_ids,
        "available_field_summary": event_message_field_summary(data),
        "validation_required": is_native_evtx,
        "rendering_limitations": ["provider-message-resource-not-resolved"] if is_native_evtx else [],
        "warnings": warnings,
        "provenance": event_message_provenance(
            data=data,
            is_native_evtx=is_native_evtx,
            message_source=message_source,
            renderer="native-binxml-preview" if is_native_evtx and preview else "unresolved",
            validation_required=is_native_evtx,
        ),
    }


def event_message_provenance(
    *,
    data: Mapping[str, object],
    is_native_evtx: bool,
    message_source: str,
    renderer: str,
    validation_required: bool,
    provider_message_resource_resolved: bool = False,
    provider_message_resource_source: Mapping[str, object] | None = None,
) -> dict[str, object]:
    provenance: dict[str, object] = {
        "message_source": message_source,
        "renderer": renderer,
        "provider_message_resource_resolved": provider_message_resource_resolved,
        "validation_required": validation_required,
    }
    if provider_message_resource_source:
        provenance["provider_message_resource_source"] = dict(provider_message_resource_source)
    if not is_native_evtx:
        provenance["provider_message_resource_resolved"] = (
            provider_message_resource_resolved
            or message_source in {"imported-export-field", "xml-renderinginfo-message"}
        )
        return provenance

    binxml = data.get("evtx_binxml") if isinstance(data.get("evtx_binxml"), Mapping) else {}
    provenance.update(
        {
            "native_binxml_status": str(data.get("evtx_binxml_status") or ""),
            "native_field_fidelity": str(data.get("evtx_field_fidelity") or ""),
            "native_recovery_status": str(data.get("evtx_recovery_status") or ""),
            "native_allocation_status": str(data.get("evtx_allocation_status") or ""),
            "template_ids": native_evtx_template_ids(data),
            "template_value_count": int(binxml.get("template_value_count") or 0) if isinstance(binxml, Mapping) else 0,
        }
    )
    return provenance


def event_message_field_summary(data: Mapping[str, object]) -> dict[str, object]:
    binxml = data.get("evtx_binxml") if isinstance(data.get("evtx_binxml"), Mapping) else {}
    system_fields = data.get("binxml_system_fields") if isinstance(data.get("binxml_system_fields"), Mapping) else {}
    event_data_fields = data.get("binxml_event_data_fields") if isinstance(data.get("binxml_event_data_fields"), Mapping) else {}
    user_data_fields = data.get("binxml_user_data_fields") if isinstance(data.get("binxml_user_data_fields"), Mapping) else {}
    event_data_sequence = data.get("binxml_event_data_sequence") if isinstance(data.get("binxml_event_data_sequence"), list) else []
    value_field_map = binxml.get("value_field_map") if isinstance(binxml.get("value_field_map"), Mapping) else {}
    return {
        "system_field_names": sorted(str(key) for key in system_fields),
        "event_data_field_names": sorted(str(key) for key in event_data_fields),
        "user_data_field_names": sorted(str(key) for key in user_data_fields),
        "event_data_sequence_count": len(event_data_sequence),
        "binxml_value_field_paths": sorted(str(key) for key in value_field_map)[:100],
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0) if isinstance(binxml, Mapping) else 0,
    }


def render_message_template(
    template: str,
    data: Mapping[str, object],
    *,
    field_value_maps: Mapping[str, object] | None = None,
) -> tuple[str, list[str], list[dict[str, str]]]:
    missing_fields: list[str] = []
    used_fields: list[dict[str, str]] = []
    positional_values = event_message_positional_values(data)
    value_maps = field_value_maps if isinstance(field_value_maps, Mapping) else {}

    def replace(match: re.Match[str]) -> str:
        expression = match.group(1)
        keys = [key.strip() for key in expression.split("|") if key.strip()]
        found = {key: value for key in keys if (value := first_data_text(data, key))}
        # WHY: Windows writes "-" for an event field without a value (MemberName of a local account): evidence
        # of the member is then in the next field (MemberSid).
        for key, value in found.items():
            if value.strip() != "-" or len(found) == 1:
                rendered_value, mapping = render_manifest_mapped_value(key, value, value_maps)
                used_field = {"expression": expression, "field": key}
                if mapping:
                    used_field.update(mapping)
                used_fields.append(used_field)
                return rendered_value
        missing_fields.append(expression)
        return ""

    def replace_position(match: re.Match[str]) -> str:
        expression = match.group(0)
        index = int(match.group(1)) - 1
        if 0 <= index < len(positional_values) and positional_values[index]:
            used_fields.append({"expression": expression, "field": f"positional[{index + 1}]"})
            return positional_values[index]
        missing_fields.append(expression)
        return ""

    rendered = re.sub(r"\{([^{}]+)\}", replace, template)
    rendered = re.sub(r"(?<!%)%([1-9]\d*)", replace_position, rendered)
    rendered = rendered.replace("%%", "%")
    return re.sub(r"\s+", " ", rendered).strip(), missing_fields, used_fields


def render_manifest_mapped_value(
    field_name: str,
    raw_value: str,
    field_value_maps: Mapping[str, object],
) -> tuple[str, dict[str, str]]:
    field_map = field_value_maps.get(field_name) or field_value_maps.get(normalize_key(field_name))
    if not isinstance(field_map, Mapping):
        return raw_value, {}
    entries = field_map.get("entries")
    if not isinstance(entries, Mapping):
        return raw_value, {}
    kind = str(field_map.get("kind") or "valuemap").lower()
    normalized_value = normalize_manifest_map_value(raw_value)
    if kind == "bitmap":
        labels = manifest_bitmap_labels(raw_value, entries)
        if labels:
            return ", ".join(labels), {
                "raw_value": raw_value,
                "mapped_value": ", ".join(labels),
                "manifest_map": str(field_map.get("map") or ""),
                "manifest_map_kind": kind,
            }
    entry = entries.get(normalized_value)
    if isinstance(entry, Mapping) and entry.get("label"):
        label = str(entry.get("label") or "")
        return label, {
            "raw_value": raw_value,
            "mapped_value": label,
            "manifest_map": str(field_map.get("map") or ""),
            "manifest_map_kind": kind,
        }
    return raw_value, {}


def manifest_bitmap_labels(raw_value: str, entries: Mapping[str, object]) -> list[str]:
    value = parse_manifest_int(raw_value)
    if value is None:
        return []
    labels: list[str] = []
    exact_entry = entries.get(str(value))
    if isinstance(exact_entry, Mapping) and exact_entry.get("label"):
        labels.append(str(exact_entry.get("label") or ""))
    for key, entry in entries.items():
        bit = parse_manifest_int(key)
        if bit is None or bit == value or bit == 0:
            continue
        if value & bit and isinstance(entry, Mapping) and entry.get("label"):
            labels.append(str(entry.get("label") or ""))
    return unique_texts(labels)


def parse_manifest_int(value: object) -> int | None:
    text = str(value or "").strip().lower()
    if not text:
        return None
    try:
        return int(text, 16) if text.startswith("0x") else int(text, 10)
    except ValueError:
        return None


def event_message_positional_values(data: Mapping[str, object]) -> list[str]:
    values: list[str] = []
    event_data_sequence = data.get("binxml_event_data_sequence")
    if isinstance(event_data_sequence, list):
        for item in event_data_sequence:
            if not isinstance(item, Mapping):
                continue
            text = str(item.get("value") or item.get("text") or "").strip()
            if text:
                values.append(text)
    if values:
        return values

    binxml = data.get("evtx_binxml") if isinstance(data.get("evtx_binxml"), Mapping) else {}
    template_values = binxml.get("template_values") if isinstance(binxml.get("template_values"), list) else []
    for item in template_values:
        if not isinstance(item, Mapping):
            continue
        text = str(item.get("text") or item.get("value") or "").strip()
        if text:
            values.append(text)
    return values


def event_message_template(provider_name: str, event_id: str, category: str) -> str:
    family = PROVIDER_MESSAGE_FAMILIES.get(provider_name.strip().casefold(), "")
    family_template = PROVIDER_EVENT_MESSAGE_TEMPLATES.get(family, {}).get(event_id)
    if family_template:
        return family_template
    template_category, template = EVENT_MESSAGE_TEMPLATES.get(event_id, ("", ""))
    return template if template_category and template_category == category else ""


def event_message_catalog_entry(
    catalog: Mapping[str, Mapping[str, Mapping[str, object]]],
    provider_name: str,
    event_id: str,
    *,
    provider_guid: str = "",
) -> Mapping[str, object] | None:
    if not catalog:
        return None
    normalized_event_id = normalize_event_id(event_id)
    keys = provider_catalog_keys(resolved_event_provider(provider_name, provider_guid))
    # WHY: older in-memory callers index explicit names by their compact spelling. A catalog loaded
    # from a file records its declared provider, so a legacy index lookup cannot substitute another
    # provider's EVTX message.
    candidates = [*keys, normalize_key(provider_name)] if provider_name.strip() else keys
    for key in candidates:
        provider_catalog = catalog.get(key)
        if not isinstance(provider_catalog, Mapping):
            continue
        entry = provider_catalog.get(normalized_event_id)
        if not isinstance(entry, Mapping) or not entry.get("message"):
            continue
        if "catalog_provider" not in entry or entry["catalog_provider"] in keys:
            return entry
    wildcard = catalog.get("*") or catalog.get("any")
    if isinstance(wildcard, Mapping):
        entry = wildcard.get(normalized_event_id)
        if isinstance(entry, Mapping) and entry.get("message"):
            return entry
    return None


def provider_catalog_keys(provider_name: str) -> list[str]:
    keys = [provider_name] if provider_name else []
    family = PROVIDER_MESSAGE_FAMILIES.get(provider_name)
    if family:
        keys.append(family)
    return keys


def native_evtx_template_ids(data: Mapping[str, object]) -> list[str]:
    binxml = data.get("evtx_binxml") if isinstance(data, Mapping) else {}
    if not isinstance(binxml, Mapping):
        return []
    candidates: list[str] = []
    if isinstance(binxml.get("template_ids"), list):
        candidates.extend(str(item) for item in binxml.get("template_ids", []) if str(item))
    template_id = str(binxml.get("template_id") or "")
    if template_id:
        candidates.append(template_id)
    for item in binxml.get("value_fields", []) if isinstance(binxml.get("value_fields"), list) else []:
        if isinstance(item, Mapping) and item.get("template_id"):
            candidates.append(str(item.get("template_id")))
    return sorted(set(candidates))


def event_semantics_profile(
    *,
    event_id: str,
    provider_name: str,
    channel: str,
    category: str,
    event_family: str,
    channel_family_value: str,
    data: Mapping[str, object],
    normalized_fields: Mapping[str, object],
    detected_terms: Sequence[str],
    risk_flags: Sequence[str],
    is_native_evtx: bool,
) -> dict[str, object]:
    catalog_key = EVENT_SEMANTICS_ALIASES.get(category, category)
    catalog = EVENT_SEMANTICS_CATALOG.get(catalog_key, {})
    severity = str(catalog.get("severity") or ("high" if category in HIGH_RISK_EVENT_CATEGORIES else "info"))
    primary_pivots = [str(item) for item in catalog.get("primary_pivots", []) if str(item)]
    source_values: dict[str, str] = {}
    for pivot in primary_pivots:
        value = str(normalized_fields.get(pivot) or "").strip()
        if not value:
            value = first_data_text(data, pivot, pivot[:1].upper() + pivot[1:])
        if value:
            source_values[pivot] = value[:500]

    semantic_risk_tags = [str(item) for item in catalog.get("risk_tags", []) if str(item)]
    if detected_terms:
        semantic_risk_tags.append("suspicious-text-present")
    if any(str(flag).startswith("high-value-event-id:") for flag in risk_flags):
        semantic_risk_tags.append("high-value-windows-event")
    if any("suspicious-term:" in str(flag) for flag in risk_flags):
        semantic_risk_tags.append("content-risk-term")

    validation_requirements = [
        "verify provider-rendered message text before quoting",
        "correlate with at least one independent artifact family for conclusions",
        "preserve source path, source hash, record ID, and timestamp in report citations",
    ]
    if is_native_evtx:
        validation_requirements.insert(0, "attach trusted EVTX parser diff for native row final reporting")

    return {
        "profile_version": "eventlog-analyst-semantics-v1",
        "event_id": event_id,
        "provider_name": provider_name,
        "channel": channel,
        "category": category,
        "catalog_key": catalog_key if catalog else "",
        "event_family": event_family,
        "channel_family": channel_family_value,
        "severity": severity,
        "summary": str(
            catalog.get("summary")
            or EVENT_CATEGORY_DESCRIPTIONS.get(category)
            or "Windows event of interest"
        ),
        "analyst_questions": list(catalog.get("analyst_questions") or generic_event_questions(event_family)),
        "primary_pivots": primary_pivots or generic_event_pivots(event_family),
        "source_field_values": source_values,
        "correlation_targets": list(catalog.get("correlation_targets") or generic_correlation_targets(event_family)),
        "risk_tags": sorted(set(semantic_risk_tags)),
        "detected_terms": list(detected_terms),
        "validation_requirements": validation_requirements,
        "report_guidance": (
            "Use this profile to decide what to review next; final testimony still depends on source hash, "
            "provider-rendered message validation, and cross-artifact corroboration."
        ),
    }


def generic_event_questions(event_family: str) -> list[str]:
    if event_family == "authentication":
        return [
            "Is the account/source/timing expected?",
            "Do failed and successful authentication events form a suspicious sequence?",
            "Is there corroborating process, RDP, or network activity?",
        ]
    if event_family == "execution":
        return [
            "What executable or script ran and under which account?",
            "Can execution be corroborated by Prefetch, Amcache, BAM, SRUM, MFT, or USN?",
            "Does the command line contain living-off-the-land or obfuscation indicators?",
        ]
    if event_family == "persistence":
        return [
            "What persistence object was created or modified?",
            "Which user/process made the change?",
            "Does registry, filesystem, task/service, or WMI evidence corroborate it?",
        ]
    return [
        "What entity, file, account, process, host, or network value is the main pivot?",
        "Is the activity expected for this user and system?",
        "Which independent artifact family can corroborate the event?",
    ]


def generic_event_pivots(event_family: str) -> list[str]:
    if event_family == "authentication":
        return ["user_name", "source_ip", "workstation_name", "logon_type"]
    if event_family == "execution":
        return ["process_name", "command_line", "parent_process_name", "user_name"]
    if event_family == "network":
        return ["process_name", "destination_ip", "destination_hostname", "destination_port"]
    return ["user_name", "computer", "process_name", "command_line"]


def generic_correlation_targets(event_family: str) -> list[str]:
    targets = {
        "authentication": ["security-logons", "rdp-events", "process-creation", "network-connections"],
        "execution": ["prefetch", "amcache", "bam-dam", "srum", "mft-usn"],
        "persistence": ["registry", "task-scheduler", "services", "wmi", "mft-usn"],
        "network": ["dns", "browser-history", "sysmon-network", "firewall", "ioc-ti"],
        "malware": ["defender-mplog", "quarantine", "mft-usn", "browser-downloads"],
    }
    return list(targets.get(event_family, ["timeline", "filesystem", "registry", "search-index"]))


def normalize_event_details(
    *,
    parser: str,
    source_format: str,
    source_path: Path,
    source_index: int,
    source_hashes: Mapping[str, str],
    provider_name: str,
    event_id: str,
    record_id: str,
    channel: str,
    level: str,
    computer: str,
    event_created_at: str,
    data: Mapping[str, object],
    raw_preview: str,
    provider_guid: str = "",
    user_sid: str = "",
    user_name: str = "",
    process_id: str = "",
    thread_id: str = "",
    process_name: str = "",
    command_line: str = "",
    task: str = "",
    opcode: str = "",
    keywords: str = "",
    rule_title: str = "",
    rule_id: str = "",
    rule_level: str = "",
    mitre_tags: list[str] | None = None,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    rendered_message: str = "",
) -> dict[str, object]:
    normalized_event_id = normalize_event_id(event_id)
    pick_data_text = data_text_picker(data)
    identity = resolve_event_identity(
        provider_name, channel, normalized_event_id, pick_data_text, provider_guid=provider_guid
    )
    target_user_name = identity["target_user_name"]
    subject_user_name = identity["subject_user_name"]
    target_domain_name = pick_data_text("TargetDomainName", "AccountDomain")
    logon_type = pick_data_text("LogonType")
    source_ip = identity["source_ip"] or pick_data_text("IpAddress", "SourceAddress", "SourceIp", "SourceNetworkAddress")
    source_port = pick_data_text("IpPort", "SourcePort")
    service_name = pick_data_text("ServiceName")
    service_file_name = pick_data_text("ServiceFileName", "ImagePath")
    service_account_name = identity["service_account_name"]
    new_process_name = pick_data_text("NewProcessName", "ProcessName", "Image")
    parent_process_name = pick_data_text("ParentProcessName", "CreatorProcessName")
    parent_command_line = pick_data_text("ParentCommandLine", "ParentProcessCommandLine")
    script_block_text = pick_data_text("ScriptBlockText")
    destination_ip = pick_data_text("DestinationIp", "DestAddress", "DestinationAddress")
    destination_hostname = pick_data_text("DestinationHostname", "DestinationHostName", "DestHost")
    destination_port = pick_data_text("DestinationPort", "DestPort")
    query_name = pick_data_text("QueryName", "Query", "DnsQuery")
    target_object = pick_data_text("TargetObject", "ObjectName", "ObjectValueName")
    image_loaded = pick_data_text("ImageLoaded", "LoadedImage")
    task_name = pick_data_text("TaskName", "TaskContent")
    workstation_name = pick_data_text("WorkstationName", "Workstation")
    logon_process_name = pick_data_text("LogonProcessName")
    authentication_package_name = pick_data_text("AuthenticationPackageName")
    status_code = pick_data_text("Status", "SubStatus", "ErrorCode")
    failure_reason = pick_data_text("FailureReason")
    share_name = pick_data_text("ShareName")
    relative_target_name = pick_data_text("RelativeTargetName", "FileName")
    device_instance_id = pick_data_text("DeviceInstanceId", "DeviceInstanceID", "DeviceId", "DeviceID")
    ssid = pick_data_text("SSID", "Ssid", "ProfileName", "ConnectionName")
    interface_guid = pick_data_text("InterfaceGuid", "InterfaceGUID", "InterfaceGuidString")
    # WHY: the artifact PrintService 307 (DocumentPrinted) is Param1 job ID, Param2 document, Param3 owner, Param4 client,
    # Param5 printer; other providers' Param1/Param2 (SCM 7036 service and state, RDP 1149 user) are no print job.
    printed = normalized_event_id == "307" and is_print_service_event(provider_name, provider_guid, channel)
    document_name = pick_data_text("DocumentName", *(("Param2",) if printed else ()))
    printer_name = pick_data_text("PrinterName", *(("Param5",) if printed else ()))
    job_id = pick_data_text("JobId", "JobID", "TransferId", "TransferID", *(("Param1",) if printed else ()), "DisplayName")
    url = pick_data_text("URL", "Url", "RemoteName", "OwnerUrl")
    remote_name = pick_data_text("RemoteName", "RemoteFileName", "RemoteUrl", "URL", "Url")
    local_file = pick_data_text("LocalFile", "LocalName", "FileName", "Path")
    if not user_sid:
        user_sid = pick_data_text("TargetUserSid", "SubjectUserSid", "UserSid")
    user_name_source = "caller"
    if not user_name:
        user_name = identity["user_name"]
        user_name_source = identity["user_name_source"]
        if not user_name and printed:
            user_name = pick_data_text("Param3")
            user_name_source = "Param3" if user_name else ""
    if not process_name:
        process_name = new_process_name
    if not command_line:
        command_line = pick_data_text("CommandLine", "ProcessCommandLine") or script_block_text
    category, description = event_category_for(normalized_event_id, channel, provider_name, data, provider_guid=provider_guid)
    channel_family_value = channel_family(channel)
    logon_id = identity["logon_id"]
    event_family = inferred_event_family(category, channel_family_value)
    detected_terms = suspicious_terms(data, command_line)
    risk_flags = []
    if category in HIGH_RISK_EVENT_CATEGORIES:
        risk_flags.append(f"high-value-event-id:{normalized_event_id}")
    if detected_terms:
        risk_flags.extend(f"suspicious-term:{term}" for term in detected_terms)
    if rule_title or rule_id:
        risk_flags.append("detection-rule-hit")
    is_native_evtx = parser == "windows-eventlog-evtx-native"
    reportability = "triage" if is_native_evtx else ("reportable" if source_format != "evtx" else "inventory-only")
    parser_confidence = parser_confidence_score(parser, source_format)
    normalized_timestamp = normalize_timestamp(event_created_at)
    # Integer UTC instant (FILETIME ticks) for ordering; native EVTX rows set it from the record FILETIME.
    timestamp_fields: dict[str, object] = {}
    if not is_native_evtx and str(event_created_at or "").strip():
        ticks, basis = event_timestamp_utc_ticks(event_created_at)
        timestamp_fields["timestamp_original"] = str(event_created_at).strip()
        timestamp_fields["timestamp_utc_basis"] = basis
        if ticks is not None:
            timestamp_fields["timestamp_utc_ticks"] = ticks
            timestamp_fields["timestamp_100ns"] = filetime_to_iso_100ns(ticks)
    message_rendering = render_event_message(
        provider_name=provider_name,
        provider_guid=provider_guid,
        event_id=normalized_event_id,
        category=category,
        data=data,
        raw_preview=raw_preview,
        is_native_evtx=is_native_evtx,
        message_catalog=message_catalog,
        rendered_message=rendered_message,
    )
    source_viewer_locator = eventlog_record_source_viewer_locator(
        source_path=source_path,
        source_format=source_format,
        source_hashes=source_hashes,
        record_id=str(record_id or ""),
        channel=channel,
        provider_name=provider_name,
        event_id=normalized_event_id,
        data=data,
        is_native_evtx=is_native_evtx,
    )
    normalized_field_values = {
        "computer": computer,
        "event_created_at": normalized_timestamp,
        "user_sid": user_sid,
        "user_name": user_name,
        "subject_user_name": subject_user_name,
        "target_user_name": target_user_name,
        "target_domain_name": target_domain_name,
        "logon_type": logon_type,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_hostname": destination_hostname,
        "destination_port": destination_port,
        "service_name": service_name,
        "service_file_name": service_file_name,
        "process_id": process_id,
        "thread_id": thread_id,
        "process_name": process_name,
        "new_process_name": new_process_name,
        "parent_process_name": parent_process_name,
        "parent_command_line": parent_command_line,
        "command_line": command_line,
        "script_block_text": script_block_text,
        "query_name": query_name,
        "target_object": target_object,
        "image_loaded": image_loaded,
        "task_name": task_name,
        "workstation_name": workstation_name,
        "logon_process_name": logon_process_name,
        "authentication_package_name": authentication_package_name,
        "status_code": status_code,
        "failure_reason": failure_reason,
        "share_name": share_name,
        "relative_target_name": relative_target_name,
        "device_instance_id": device_instance_id,
        "device_id": device_instance_id,
        "ssid": ssid,
        "interface_guid": interface_guid,
        "document_name": document_name,
        "printer_name": printer_name,
        "job_id": job_id,
        "url": url,
        "remote_name": remote_name,
        "local_file": local_file,
    }
    semantics_profile = event_semantics_profile(
        event_id=normalized_event_id,
        provider_name=provider_name,
        channel=channel,
        category=category,
        event_family=event_family,
        channel_family_value=channel_family_value,
        data=data,
        normalized_fields=normalized_field_values,
        detected_terms=detected_terms,
        risk_flags=risk_flags,
        is_native_evtx=is_native_evtx,
    )
    return {
        "parser": parser,
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-binary-partial" if is_native_evtx else ("detected-by-rule" if rule_title or rule_id else "mapped"),
        "reportability": reportability,
        "parser_confidence": parser_confidence,
        "evidence_strength": "partial-event-record" if is_native_evtx else "event-log-record",
        "source_path": resolved_path_text(source_path),
        "source_format": source_format,
        "source_index": source_index,
        "source_hashes": dict(source_hashes),
        "provider_name": provider_name,
        # WHY: native EVTX rows insert this field with their BinXML metadata, keeping the established JSONL order.
        **({"provider_guid": provider_guid} if provider_guid and not is_native_evtx else {}),
        "event_id": normalized_event_id,
        "event_category": category,
        "event_family": event_family,
        "event_tags": event_tags(normalized_event_id, category, event_family, channel_family_value, detected_terms),
        "event_description": description,
        "event_label_ko": EVENT_CATEGORY_LABELS_KO.get(category, EVENT_CATEGORY_LABELS_KO["event"]),
        "event_semantics_profile": semantics_profile,
        "event_message": message_rendering.get("message") or "",
        "message_rendering": message_rendering,
        "source_viewer_locator": source_viewer_locator,
        "eventlog_record_locator_profile": source_viewer_locator,
        "record_id": str(record_id or ""),
        "channel": channel,
        "channel_family": channel_family_value,
        "level": level,
        "computer": computer,
        "user_sid": user_sid,
        "user_name": user_name,
        "user_name_source": user_name_source,
        "subject_user_name": subject_user_name,
        "target_user_name": target_user_name,
        "target_domain_name": target_domain_name,
        "logon_type": logon_type,
        "logon_id": logon_id,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_hostname": destination_hostname,
        "destination_port": destination_port,
        "service_name": service_name,
        "service_file_name": service_file_name,
        "service_account_name": service_account_name,
        "process_id": process_id,
        "thread_id": thread_id,
        "process_name": process_name,
        "new_process_name": new_process_name,
        "parent_process_name": parent_process_name,
        "parent_command_line": parent_command_line,
        "command_line": command_line,
        "script_block_text": script_block_text,
        "query_name": query_name,
        "target_object": target_object,
        "image_loaded": image_loaded,
        "task_name": task_name,
        "workstation_name": workstation_name,
        "logon_process_name": logon_process_name,
        "authentication_package_name": authentication_package_name,
        "status_code": status_code,
        "failure_reason": failure_reason,
        "share_name": share_name,
        "relative_target_name": relative_target_name,
        "device_instance_id": device_instance_id,
        "device_id": device_instance_id,
        "ssid": ssid,
        "interface_guid": interface_guid,
        "document_name": document_name,
        "printer_name": printer_name,
        "job_id": job_id,
        "url": url,
        "remote_name": remote_name,
        "local_file": local_file,
        "task": task,
        "opcode": opcode,
        "keywords": keywords,
        "event_created_at": normalized_timestamp,
        "timestamp": normalized_timestamp,
        **timestamp_fields,
        "rule": {
            "title": rule_title,
            "id": rule_id,
            "level": rule_level,
            "mitre_tags": mitre_tags or [],
        },
        "risk_flags": risk_flags,
        "risk_score": event_risk_score(category, detected_terms, bool(rule_title or rule_id)),
        "triage_recommendation": triage_recommendation(category, detected_terms),
        "data": dict(data),
        "raw_preview": raw_preview,
    }


# Identity fields come from decoded/imported event fields only, chosen by
# (provider, EventID) semantics. "-" and empty values are no identity.
_IDENTITY_TARGET_EVENT_IDS = frozenset({"4624", "4625", "4634", "4647", "4768", "4769", "4771", "4776", "4800", "4801"})
_IDENTITY_SUBJECT_EVENT_IDS = frozenset(
    {
        "4616", "4648", "4656", "4663", "4672", "4688", "4697", "4698", "4699", "4700", "4701", "4702",
        "4719", "4720", "4722", "4724", "4725", "4726", "4728", "4732", "4738", "4740", "4741", "4756",
        "5140", "5145", "6416", "1102", "104",
    }
)
_IDENTITY_PLACEHOLDERS = frozenset({"", "-", "n/a", "null"})


def _identity_value(value: str) -> str:
    text = str(value or "").strip()
    return "" if text.lower() in _IDENTITY_PLACEHOLDERS else text


def resolve_event_identity(
    provider_name: str, channel: str, event_id: str, pick, *, provider_guid: str = ""
) -> dict[str, str]:
    """user_name / target / subject / logon_id by event semantics (no string guessing)."""
    provider = resolved_event_provider(provider_name, provider_guid)
    channel_only = not provider and not recorded_provider_identity(provider_guid)
    channel_key = normalize_key(channel)
    target = _identity_value(pick("TargetUserName", "TargetUser"))
    subject = _identity_value(pick("SubjectUserName", "SubjectUser"))
    result = {
        "user_name": "",
        "user_name_source": "",
        "target_user_name": target,
        "subject_user_name": subject,
        "logon_id": "",
        "source_ip": "",
        "service_account_name": "",
    }
    security = provider == PROVIDER_SECURITY_AUDITING.casefold() or (channel_only and channel_key == "security")
    eventlog = provider == PROVIDER_EVENTLOG.casefold()
    if security or eventlog:
        if event_id in {"4778", "4779"}:
            account = _identity_value(pick("AccountName"))
            result.update(user_name=account, user_name_source="AccountName", target_user_name=target or account)
            result["logon_id"] = _identity_value(pick("LogonID", "LogonId"))
            result["source_ip"] = _identity_value(pick("ClientAddress"))
            return result
        if event_id in _IDENTITY_TARGET_EVENT_IDS:
            result.update(user_name=target, user_name_source="TargetUserName" if target else "")
            result["logon_id"] = _identity_value(pick("TargetLogonId"))
            return result
        if event_id in _IDENTITY_SUBJECT_EVENT_IDS:
            result.update(user_name=subject, user_name_source="SubjectUserName" if subject else "")
            result["logon_id"] = _identity_value(pick("SubjectLogonId"))
            return result
    if provider == PROVIDER_SERVICE_CONTROL_MANAGER.casefold() or (
        channel_only and channel_key == "system" and event_id == "7045"
    ):
        # 7045 AccountName is the service run-as account, not the actor.
        result["service_account_name"] = _identity_value(pick("AccountName"))
        result["target_user_name"] = target
        return result
    if provider == PROVIDER_TERMINAL_LSM.casefold():
        user = _identity_value(pick("User", "UserData.User"))
        result.update(user_name=user, user_name_source="User" if user else "")
        address = _identity_value(pick("Address", "UserData.Address"))
        result["source_ip"] = "" if address.upper() == "LOCAL" else address
        return result
    if provider == PROVIDER_TERMINAL_RCM.casefold():
        user = _identity_value(pick("Param1", "UserData.Param1"))
        domain = _identity_value(pick("Param2", "UserData.Param2"))
        result.update(user_name=f"{domain}\\{user}" if user and domain else user, user_name_source="Param1" if user else "")
        result["source_ip"] = _identity_value(pick("Param3", "UserData.Param3"))
        return result
    if provider == PROVIDER_SYSMON.casefold():
        user = _identity_value(pick("User"))
        result.update(user_name=user, user_name_source="User" if user else "")
        return result
    for key in ("TargetUserName", "SubjectUserName", "UserName", "User", "AccountName", "Owner"):
        value = _identity_value(pick(key))
        if value:
            result.update(user_name=value, user_name_source=key)
            break
    if not result["target_user_name"] and result["user_name_source"] == "AccountName":
        result["target_user_name"] = result["user_name"]
    result["logon_id"] = _identity_value(pick("TargetLogonId", "LogonId", "SubjectLogonId"))
    return result


def eventlog_record_source_viewer_locator(
    *,
    source_path: Path,
    source_format: str,
    source_hashes: Mapping[str, str],
    record_id: str,
    channel: str,
    provider_name: str,
    event_id: str,
    data: Mapping[str, object],
    is_native_evtx: bool,
) -> dict[str, object]:
    offset = data.get("evtx_record_offset")
    offset_int = int_text(offset)
    source_sha256 = str(source_hashes.get("sha256") or "")
    validation_warnings = [
        "validate record locator with EvtxECmd/Hayabusa record-level diff before report use",
        "provider message rendering may require Windows provider resources",
    ]
    if is_native_evtx:
        validation_warnings.append("native EVTX BinXML parsing is partial and validation-required")
    if offset_int is None:
        validation_warnings.append("record byte offset unavailable for this exported event format")
    return {
        "profile_version": "eventlog-record-source-viewer-locator-v1",
        "qc_prep_item": 7,
        "viewer": "eventlog-record",
        "source_path": resolved_path_text(source_path),
        "source_format": source_format,
        "source_sha256": source_sha256,
        "record_id": str(record_id or ""),
        "channel": channel,
        "provider_name": provider_name,
        "event_id": event_id,
        "record_offset": offset_int,
        "record_offset_hex": f"0x{offset_int:x}" if offset_int is not None else "",
        "record_offset_available": offset_int is not None,
        "source_hash_available": bool(source_sha256),
        "validation_warning": " | ".join(validation_warnings),
        "required_before_report": [
            "open source viewer",
            "confirm record ID/channel/provider/event ID",
            "verify source hash",
            "attach trusted-tool record diff for report-grade EVTX claims",
        ],
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "trusted-tool-record-diff-required",
            "provider-message-rendering-diff-required",
        ],
    }


def build_eventlog_file_record(
    path: Path,
    *,
    native_record_count: int = 0,
    native_record_candidate_count: int = 0,
    native_chunk_count: int | None = None,
    structure_rows: bool = True,
    native_stats: Mapping[str, int] | None = None,
    engine_fields: Mapping[str, object] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord:
    stat_result = path.stat()
    # Decoder engine provenance (``EvtxEngineSelection.file_row_fields``).
    extra: dict[str, object] = dict(engine_fields or {})
    if native_chunk_count is not None:
        extra["native_chunk_count"] = native_chunk_count
    stats = native_stats or {}
    missing_chunks = int(stats.get("missing_declared_chunk_count", 0))
    missing_bytes = int(stats.get("missing_declared_byte_count", 0))
    short_chunks = int(stats.get("short_active_chunk_count", 0))
    declared_range_short = bool(missing_chunks or missing_bytes or short_chunks)
    chunk_walk = "partial-chunk-walk" if declared_range_short else "complete-chunk-walk"
    if native_stats is not None:
        decoded = int(stats.get("decoded_record_count", 0))
        fallback = int(stats.get("fallback_record_count", 0))
        if "declared_chunk_count" in stats:
            first_missing = int(stats.get("first_missing_declared_chunk_index", -1))
            extra.update(
                {
                    "native_declared_chunk_count": int(stats["declared_chunk_count"]),
                    "native_missing_declared_chunk_count": missing_chunks,
                    "native_short_active_chunk_count": short_chunks,
                    "native_first_missing_chunk_index": first_missing if first_missing >= 0 else None,
                    "native_first_missing_chunk_offset": (
                        EVTX_FILE_HEADER_SIZE + first_missing * EVTX_CHUNK_SIZE if first_missing >= 0 else None
                    ),
                    "native_declared_end_offset": int(stats.get("declared_end_offset", 0)),
                    "native_data_end_offset": int(stats.get("data_end_offset", 0)),
                    "native_missing_declared_byte_count": missing_bytes,
                    "native_chunk_walk_status": (
                        "declared-range-incomplete" if declared_range_short else "declared-range-complete"
                    ),
                }
            )
            undeclared = int(stats.get("undeclared_active_chunk_count", 0))
            if undeclared:
                extra["native_undeclared_active_chunk_count"] = undeclared
                extra["native_dirty_header_note_ko"] = (
                    f"파일 헤더가 갱신 전(dirty) 상태라 선언된 청크 {int(stats['declared_chunk_count'])}개 뒤에 레코드 ID가 "
                    f"이어지는 청크 {undeclared}개를 정상(live) 청크로 읽었습니다."
                )
            if declared_range_short:
                extra["native_truncation_note_ko"] = (
                    f"파일 헤더는 활성 청크 {int(stats['declared_chunk_count'])}개(끝 오프셋 "
                    f"{int(stats.get('declared_end_offset', 0))})를 선언하지만 실제 데이터는 오프셋 "
                    f"{int(stats.get('data_end_offset', 0))}에서 끝나며, 누락 청크 {missing_chunks}개·"
                    f"불완전 청크 {short_chunks}개입니다. 누락 구간의 레코드는 집계되지 않았습니다."
                )
        extra.update(
            {
                "native_live_record_count": int(stats.get("live_record_count", 0)),
                "native_slack_recovered_record_count": int(stats.get(f"{EVTX_RECORD_STATE_SLACK}_record_count", 0)),
                "native_inactive_chunk_record_count": int(stats.get(f"{EVTX_RECORD_STATE_INACTIVE}_record_count", 0)),
                "native_unchunked_record_count": int(stats.get(f"{EVTX_RECORD_STATE_UNCHUNKED}_record_count", 0)),
                "native_slack_duplicate_count": int(stats.get("slack_duplicate_count", 0)),
                "stale_below_first_record_count": int(stats.get("stale_below_first_record_count", 0)),
                "native_decoded_record_count": decoded,
                "native_fallback_record_count": fallback,
                "native_decode_error_count": int(stats.get("decode_error_count", 0)),
                "native_timestamp_out_of_range_count": int(stats.get("timestamp_out_of_range_count", 0)),
                "native_active_chunk_count": int(stats.get("active_chunk_count", 0)),
                "native_inactive_chunk_count": int(stats.get("inactive_chunk_count", 0)),
                "native_template_parse_count": int(stats.get("template_parse_count", 0)),
                "native_records_truncated": declared_range_short,
                "native_record_limit": None,
                "native_decoder_version": EVTX_NATIVE_DECODER_VERSION,
                "native_parse_note_ko": (
                    "모든 청크와 레코드를 상한 없이 순회했습니다. 정상(live) 레코드와 슬랙·비활성 청크 복구 레코드는 "
                    "evtx_record_state로 구분하며, 정상 레코드와 같은 ID의 슬랙 사본은 이벤트로 세지 않습니다."
                ),
            }
        )
    read_errno = int(stats.get("read_error_errno", 0))
    if read_errno or stats.get("invalid_file_signature"):
        # WHY: a locked, denied or damaged evidence log yields no rows; it must not look like an empty log.
        extra.update(
            {
                "parser_error": True,
                "reason": "unreadable" if read_errno else "invalid-evtx-signature",
                **({"errno": read_errno} if read_errno else {}),
                "error": os.strerror(read_errno) if read_errno else "EVTX file signature (ElfFile) missing; no record was read",
                "collection_status": "unreadable-partial",
                "native_parse_status": "unreadable" if read_errno else "invalid-file-signature",
            }
        )
    if not structure_rows:
        # Chunk/record-candidate rows were counted but not emitted
        # (``--eventlog-structure-rows`` restores them).
        extra["structure_rows_emitted"] = False
    return ArtifactRecord(
        provider=WindowsEventLogProvider.name,
        artifact_type="eventlog-file",
        path=str(path.resolve()),
        supported=False,
        details={
            "parser": "windows-eventlog-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "detected",
            "reportability": "inventory-only",
            "source_path": str(path.resolve()),
            "source_format": "evtx",
            "source_hashes": dict(source_hashes) if source_hashes is not None else file_hashes(path),
            "size": stat_result.st_size,
            "channel_hint": channel_hint_from_path(path),
            "native_record_count": native_record_count,
            "native_record_candidate_count": native_record_candidate_count,
            "native_parse_status": (
                (
                    f"{chunk_walk}-decoded"
                    if stats.get("decoded_record_count") and not stats.get("fallback_record_count")
                    else f"{chunk_walk}-partial-decode"
                    if stats.get("decoded_record_count")
                    else "partial-record-scan"
                )
                if native_record_count
                else ("candidate-record-scan" if native_record_candidate_count else "no-records-emitted")
            ),
            "native_parser_scope": NATIVE_EVTX_PARSE_SCOPE,
            "native_reader_strategy": NATIVE_EVTX_READER_STRATEGY,
            "native_binxml_status": (
                EVTX_DECODED_BINXML_STATUS
                if stats.get("decoded_record_count") and not stats.get("fallback_record_count")
                else NATIVE_EVTX_BINXML_STATUS
            ),
            "native_capabilities": NATIVE_EVTX_CAPABILITIES,
            "native_report_grade_blockers": NATIVE_EVTX_REPORT_GRADE_BLOCKERS,
            "native_validation_required": True,
            "recommended_parsers": ["EvtxECmd", "Hayabusa", "Chainsaw", "Velociraptor Windows.EventLogs.Evtx"],
            "note": "Binary EVTX detected. RapidTriage emits partial native record rows when record headers and BinXML fields are recoverable; import EvtxECmd/Hayabusa/Chainsaw/Velociraptor JSONL/CSV/XML output for report-grade provider message rendering.",
            **extra,
        },
    )


def build_etl_trace_inventory_record(path: Path) -> ArtifactRecord:
    source = hashed_source_or_refusal(
        WindowsEventLogProvider.name, path, algorithms=("sha256",), retain=ETL_SCAN_LIMIT
    )
    if isinstance(source, ArtifactRecord):
        return source
    stat_result = path.stat()
    blob = source.read()
    strings = unique_texts([*extract_ascii_strings(blob), *extract_utf16le_strings(blob)])
    provider_hints = [hint for hint in ETL_PROVIDER_HINTS if any(hint.lower() in value.lower() for value in strings)]
    url_candidates = regex_text_candidates(strings, ETL_URL_RE)[:50]
    path_candidates = regex_text_candidates(strings, ETL_WINDOWS_PATH_RE)[:50]
    ip_candidates = regex_text_candidates(strings, ETL_IP_RE)[:50]
    trace_families = etl_trace_families(provider_hints, strings)
    validation_checks = {
        "source_file_readable": bool(blob),
        "bounded_scan_completed": len(blob) >= source.size,
        "provider_hints_present": bool(provider_hints),
        "trace_decoder_available": False,
        "trusted_etl_parser_diff_available": False,
    }
    return event_record(
        path,
        "etl-trace-file",
        {
            "parser": "windows-etl-bounded-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "etl-provider-string-pivot",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "etl",
            "source_hashes": source.hashes,
            "size": source.size,
            "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
            "timestamp": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
            "timestamp_source": "etl_file_modified_at",
            "channel_hint": channel_hint_from_path(path),
            "scan_bytes": len(blob),
            "scan_truncated": len(blob) < source.size,
            "unscanned_bytes": max(0, source.size - len(blob)),
            "provider_hints": provider_hints[:50],
            "trace_families": trace_families,
            "url_candidates": url_candidates,
            "path_candidates": path_candidates,
            "ip_candidates": ip_candidates,
            "string_samples": strings[:50],
            "risk_flags": ["etl-trace-file"] + [f"etl-family:{family}" for family in trace_families],
            "validation_required": True,
            "validation_checks": validation_checks,
            "validation_guidance": (
                "ETL is inventoried with bounded provider/string pivots. Decode ETW headers/events with tracerpt, "
                "Windows Performance Toolkit, or a dedicated ETL parser before report-grade USB/WMI/network claims."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "etl-event-record-decoder-not-implemented",
                "provider-manifest-field-rendering-required",
                "trusted-etl-parser-diff-required",
            ],
            "recommended_parsers": ["tracerpt", "Windows Performance Toolkit", "Velociraptor Windows ETW artifacts"],
        },
    )


_TRIAGE_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _bounded_text(value: object, limit: int = EVENTLOG_TRIAGE_TEXT_MAX_CHARS) -> tuple[str, bool]:
    """Triage preview text: C0 control bytes (undecoded BinXML tokens) removed, then cut to ``limit``."""
    text = _TRIAGE_CONTROL_CHARS_RE.sub("", str(value or ""))
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def _bounded_event_data(data: Mapping[str, object]) -> tuple[dict[str, object], bool, list[str]]:
    """Bounded EventData: ``(fields, truncated, truncated_field_names)``.

    Payload fields (``EVENTLOG_PAYLOAD_EVENT_DATA_KEYS``) keep up to
    ``EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS``; other values are cut to the preview cap.
    """
    bounded: dict[str, object] = {}
    truncated = len(data) > EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS
    cut_fields: list[str] = []
    for key in list(data)[:EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS]:
        value = data[key]
        if isinstance(value, (Mapping, list)):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        if isinstance(value, str):
            limit = (
                EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS
                if str(key).lower() in EVENTLOG_PAYLOAD_EVENT_DATA_KEYS
                else EVENTLOG_TRIAGE_TEXT_MAX_CHARS
            )
            value, cut = _bounded_text(value, limit)
            if cut:
                truncated = True
                cut_fields.append(str(key))
        bounded[str(key)] = value
    return bounded, truncated, cut_fields


def _native_event_data_values(binxml: Mapping[str, object]) -> list[str]:
    """Template substitution values outside Event/System (unnamed EventData)."""
    values: list[str] = []
    for item in binxml.get("value_fields") or []:
        if not isinstance(item, Mapping):
            continue
        if str(item.get("element_path") or "").startswith("Event/System"):
            continue
        text = str(item.get("text") or "")
        if text:
            values.append(text)
    return values


def triage_eventlog_details(details: Mapping[str, object]) -> dict[str, object]:
    """Compact per-event projection (``record_detail="triage"``).

    Keeps identity, pivots (non-empty only), the rendered message and
    EventData values (bounded), the native record locator, and short
    validation status codes; per-event validation/report boilerplate and
    per-file context are omitted (``record_projection`` lists them).
    """
    slim: dict[str, object] = {key: details[key] for key in EVENTLOG_TRIAGE_IDENTITY_KEYS if key in details}
    for key in EVENTLOG_TRIAGE_PIVOT_KEYS:
        value = details.get(key)
        if value not in (None, "", [], {}):
            slim[key] = value
    for key, value in list(slim.items()):
        # Partially decoded native fields can carry kilobytes of garbage; payload pivots
        # (command lines, script blocks, service image paths) keep up to the payload cap.
        limit = EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS if key in EVENTLOG_PAYLOAD_PIVOT_KEYS else EVENTLOG_TRIAGE_TEXT_MAX_CHARS
        if isinstance(value, str) and len(value) > limit:
            slim[key] = value[:limit]
            slim[f"{key}_truncated"] = True
    raw_preview = str(details.get("raw_preview") or "")
    command_line = str(details.get("command_line") or "")
    if command_line and command_line != raw_preview:
        slim["command_line"], command_line_cut = _bounded_text(command_line, EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS)
        if command_line_cut:
            slim["command_line_truncated"] = True
    rule = details.get("rule")
    if isinstance(rule, Mapping) and (rule.get("title") or rule.get("id")):
        slim["rule"] = dict(rule)
    message, cut = _bounded_text(details.get("event_message") or "")
    if message:
        slim["event_message"] = message
        if cut:
            slim["event_message_truncated"] = True
    items = details.get("event_data_items")
    if isinstance(items, list) and items:
        # Duplicate Data names: the ordered (name, value) list keeps every element.
        slim["event_data_items"] = [
            {"name": str(item.get("name") or ""), "value": _bounded_text(item.get("value") or "")[0]}
            for item in items
            if isinstance(item, Mapping)
        ]
        cap_list_field(slim, "event_data_items", EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS)
    is_native = details.get("parser") == EVTX_NATIVE_PARSER
    event_data: Mapping[str, object] = {}
    if is_native:
        named = details.get("binxml_event_data_fields")
        event_data = named if isinstance(named, Mapping) else {}
    else:
        raw = details.get("data")
        event_data = raw if isinstance(raw, Mapping) else {}
    if event_data:
        bounded, truncated, cut_fields = _bounded_event_data(event_data)
        slim["event_data"] = bounded
        if truncated:
            slim["event_data_truncated"] = True
        if cut_fields:
            slim["event_data_truncated_fields"] = cut_fields
    elif is_native:
        binxml = details.get("evtx_binxml") if isinstance(details.get("evtx_binxml"), Mapping) else {}
        values = _native_event_data_values(binxml)
        if values:
            slim["event_data_values"] = [_bounded_text(value)[0] for value in values]
            cap_list_field(slim, "event_data_values", EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS)
        else:
            strings = [str(item) for item in details.get("extracted_strings") or [] if str(item)]
            if strings:
                slim["extracted_strings"] = [_bounded_text(item, EVENTLOG_TRIAGE_STRING_MAX_CHARS)[0] for item in strings]
                cap_list_field(slim, "extracted_strings", EVENTLOG_TRIAGE_STRING_MAX_ITEMS)
    if is_native:
        integrity = details.get("evtx_record_integrity") if isinstance(details.get("evtx_record_integrity"), Mapping) else {}
        sequence = details.get("evtx_record_sequence") if isinstance(details.get("evtx_record_sequence"), Mapping) else {}
        indicators = details.get("native_indicators") if isinstance(details.get("native_indicators"), Mapping) else {}
        chunk_context = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
        report_grade = (
            details.get("evtx_report_grade_assessment")
            if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
            else {}
        )
        chunk_offset = int_text(chunk_context.get("chunk_offset"))
        slim["evtx_integrity_status"] = (
            "trailing-size-valid" if integrity.get("trailing_size_valid") else "trailing-size-unverified"
        )
        slim["evtx_sequence_status"] = str(sequence.get("status") or "unknown")
        slim["evtx_channel_hint_source"] = str(indicators.get("channel_hint_source") or "unknown")
        slim["evtx_chunk_boundary_status"] = str(chunk_context.get("chunk_boundary_status") or "unknown")
        slim["evtx_report_grade_status"] = str(report_grade.get("status") or "unknown")
        if chunk_offset is not None and chunk_offset >= EVTX_FILE_HEADER_SIZE:
            slim["evtx_chunk_index"] = (chunk_offset - EVTX_FILE_HEADER_SIZE) // EVTX_CHUNK_SIZE
    slim["record_projection"] = _triage_record_projection()
    return slim


def _triage_record_projection() -> dict[str, object]:
    return {
        "profile_version": EVENTLOG_TRIAGE_PROJECTION_VERSION,
        "record_detail": EVENTLOG_RECORD_DETAIL_TRIAGE,
        "omitted_blocks": list(EVENTLOG_TRIAGE_OMITTED_BLOCKS),
        "full_detail_option": "collector option record_detail=full",
        "per_file_context_row": "eventlog-file",
    }


def count_triage_truncation(counter: Counter[str], details: Mapping[str, object]) -> None:
    """Per-file tally of triage text cuts (rows, payload rows, field names)."""
    cut_keys = [key for key, value in details.items() if key.endswith("_truncated") and value is True]
    if not cut_keys:
        return
    counter["__rows__"] += 1
    fields = [str(name) for name in details.get("event_data_truncated_fields") or []]
    payload = any(name.lower() in EVENTLOG_PAYLOAD_EVENT_DATA_KEYS for name in fields) or any(
        key.removesuffix("_truncated") in EVENTLOG_PAYLOAD_PIVOT_KEYS for key in cut_keys
    )
    if payload:
        counter["__payload_rows__"] += 1
    for key in cut_keys:
        if key == "event_data_truncated" and fields:
            continue
        counter[key.removesuffix("_truncated")] += 1
    for name in fields:
        counter[f"event_data.{name}"] += 1


def triage_truncation_fields(counter: Counter[str] | None) -> dict[str, object]:
    """``eventlog-file`` row keys disclosing triage text truncation for that file."""
    counter = counter or Counter()
    fields = Counter({key: value for key, value in counter.items() if not key.startswith("__")})
    return {
        "text_truncated_rows": counter["__rows__"],
        "payload_truncated_rows": counter["__payload_rows__"],
        "text_truncated_field_counts": counter_items(fields),
        "triage_text_limits": {
            "preview_max_chars": EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
            "payload_max_chars": EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
        },
    }


def triage_eventlog_detection_details(details: Mapping[str, object]) -> dict[str, object]:
    """Detection rows keep every populated field; empty pivot strings are dropped."""
    return {key: value for key, value in details.items() if value != ""}


def redact_record_secrets(record: ArtifactRecord, *, native: object = None) -> ArtifactRecord:
    """``record`` with checksum-valid BitLocker recovery passwords masked in every string field.

    ``native`` (``rapidcore_native``, opt-in EVTX engine) walks the row in Rust; every
    string that could hold a recovery password still goes through the Python
    ``redact_recovery_passwords``, so the result is identical.
    """
    if native is not None:
        details = native.redact_recovery_passwords_in(record.details, redact_recovery_passwords, redact_recovery_passwords_in)
    else:
        details = redact_recovery_passwords_in(record.details)
    if details is record.details:
        return record
    return dataclasses.replace(record, details=details)


def native_triage_projector(native: object) -> object:
    """``rapidcore_native.EventlogTriageProjector`` for ``triage_eventlog_details`` (Rust EVTX engine).

    ``project(details)`` returns the same dict, or ``None`` when the Python
    function must run. ``None`` without the native module.
    """
    if native is None:
        return None
    return native.EventlogTriageProjector(  # type: ignore[attr-defined]
        identity_keys=EVENTLOG_TRIAGE_IDENTITY_KEYS,
        pivot_keys=EVENTLOG_TRIAGE_PIVOT_KEYS,
        payload_pivot_keys=EVENTLOG_PAYLOAD_PIVOT_KEYS,
        payload_event_data_keys=EVENTLOG_PAYLOAD_EVENT_DATA_KEYS,
        text_max_chars=EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
        payload_max_chars=EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
        event_data_max_items=EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS,
        string_max_items=EVENTLOG_TRIAGE_STRING_MAX_ITEMS,
        string_max_chars=EVENTLOG_TRIAGE_STRING_MAX_CHARS,
        file_header_size=EVTX_FILE_HEADER_SIZE,
        chunk_size=EVTX_CHUNK_SIZE,
        native_parser=EVTX_NATIVE_PARSER,
        record_projection=_triage_record_projection(),
        int_text=int_text,
    )


def triage_eventlog_record(record: ArtifactRecord, *, projector: object = None) -> ArtifactRecord:
    """Triage form of an event/detection row; ``projector`` from ``native_triage_projector``."""
    details = record.details if isinstance(record.details, Mapping) else {}
    if record.artifact_type == "eventlog-event":
        slim = projector.project(details) if projector is not None else None  # type: ignore[attr-defined]
        if slim is None:
            slim = triage_eventlog_details(details)
    elif record.artifact_type == "eventlog-detection":
        slim = triage_eventlog_detection_details(details)
    else:
        return record
    return ArtifactRecord(
        provider=record.provider,
        artifact_type=record.artifact_type,
        path=record.path,
        supported=record.supported,
        details=slim,
    )


_LOGON_SESSION_INPUT_KEYS = (
    "event_id",
    "provider_name",
    "logon_id",
    "user_name_source",
    "event_category",
    "record_id",
    "channel",
    "computer",
    "user_name",
    "target_user_name",
    "subject_user_name",
    "target_domain_name",
    "logon_type",
    "source_ip",
    "workstation_name",
    "source_path",
    "source_index",
    "source_hashes",
    "timestamp",
    "event_created_at",
    "timestamp_utc_ticks",
    "timestamp_status",
    "timestamp_100ns",
    "evtx_record_state",
    "evtx_record_offset",
)
_LOGON_ID_DATA_KEYS = frozenset({"targetlogonid", "logonid", "subjectlogonid"})


def logon_session_input_record(record: ArtifactRecord) -> ArtifactRecord:
    """Keep only what ``build_logon_session_records`` reads from an event."""
    details = record.details if isinstance(record.details, Mapping) else {}
    light = {key: details[key] for key in _LOGON_SESSION_INPUT_KEYS if key in details}
    data = details.get("data") if isinstance(details.get("data"), Mapping) else {}
    light["data"] = {key: value for key, value in data.items() if normalize_key(key) in _LOGON_ID_DATA_KEYS}
    return ArtifactRecord(
        provider=record.provider,
        artifact_type=record.artifact_type,
        path=record.path,
        supported=record.supported,
        details=light,
    )


def is_logon_session_event(details: Mapping[str, object]) -> bool:
    """Security-Auditing logon/logoff/privilege/reconnect events (provider-keyed)."""
    if details.get("source_format") == "evt" or str(details.get("event_id") or "") not in LOGON_SESSION_EVENT_IDS:
        return False
    provider = normalize_key(details.get("provider_name") or "")
    if provider:
        return provider == normalize_key(PROVIDER_SECURITY_AUDITING)
    return normalize_key(details.get("channel") or "") == "security"


_LogonSessionEntry = tuple[dict[str, object], str, str]


def build_logon_session_records(root: Path, records: Sequence[ArtifactRecord]) -> list[ArtifactRecord]:
    """Logon sessions keyed by (computer, TargetUserName, TargetLogonId).

    4624 opens a session and 4634/4647 close it; 4672 (SubjectUserName,
    SubjectLogonId) and 4778/4779 (AccountName, LogonID) attach to the same
    key. Logon IDs are reused (for example 0x3e7 after every boot), so a key's
    events are split into one session per observed 4624 in UTC time order.
    Events without a logon id fall back to (computer, user, source, type).

    Only active events (live EVTX records, or exports without allocation
    state) open, close or time a session. Slack/inactive-chunk/outside-chunk
    recoveries of the same key are listed as ``recovery_candidate_events``
    (state, source file, offset) and never change status, end time or duration.
    """
    groups: dict[str, tuple[str, list[_LogonSessionEntry], list[_LogonSessionEntry]]] = {}
    # WHY: one record in two copies of a log (the live file and an exported one) is one artifact, not two logons.
    copies: dict[tuple[object, ...], set[str]] = {}
    for record in records:
        if record.artifact_type != "eventlog-event" or not isinstance(record.details, Mapping):
            continue
        details = record.details
        if not is_logon_session_event(details):
            continue
        key, key_basis = logon_session_key_and_basis(details)
        if not key:
            continue
        _, events, candidates = groups.setdefault(key, (key_basis, [], []))
        source_hashes = details.get("source_hashes")
        entry = (
            logon_session_event_ref(details),
            str(details.get("source_path") or record.path),
            str(source_hashes.get("sha256") or "") if isinstance(source_hashes, Mapping) else "",
        )
        active = is_active_event_record(details)
        if active and (identity := logon_event_identity(entry[0])) is not None:
            if identity in copies:
                copies[identity].add(entry[1])
                continue
            copies[identity] = {entry[1]}
        (events if active else candidates).append(entry)

    session_records: list[ArtifactRecord] = []
    for key, (key_basis, events, candidates) in groups.items():
        segments = split_logon_session_segments(sorted(events, key=logon_session_entry_order))
        candidates_by_segment = assign_logon_recovery_candidates(segments, sorted(candidates, key=logon_session_entry_order))
        if not segments:
            segments, candidates_by_segment = [[]], [sorted(candidates, key=logon_session_entry_order)]
        for occurrence, segment in enumerate(segments):
            session_records.append(
                build_logon_session_record(
                    root,
                    key,
                    key_basis,
                    occurrence,
                    segment,
                    len(session_records),
                    recovery_candidates=candidates_by_segment[occurrence],
                    copy_sources=sorted(
                        {
                            path
                            for entry in segment
                            for path in copies.get(logon_event_identity(entry[0]) or (), ())
                            if path != entry[1]
                        }
                    ),
                )
            )
    return session_records


def logon_event_identity(event: Mapping[str, object]) -> tuple[object, ...] | None:
    """(computer, channel, record id, event id, UTC ticks) of one stored event; ``None`` without id or time."""
    if not event.get("record_id") or event.get("timestamp_utc_ticks") is None:
        return None
    return tuple(event.get(key) for key in ("computer", "channel", "record_id", "event_id", "timestamp_utc_ticks"))


def logon_session_entry_order(entry: _LogonSessionEntry) -> tuple[bool, int, int]:
    ticks = entry[0].get("timestamp_utc_ticks")
    return (isinstance(ticks, int), ticks if isinstance(ticks, int) else 0, int_text(entry[0].get("record_id")) or 0)


def assign_logon_recovery_candidates(
    segments: Sequence[Sequence[_LogonSessionEntry]], candidates: Sequence[_LogonSessionEntry]
) -> list[list[_LogonSessionEntry]]:
    """Each recovery candidate goes to the latest session that started at or before it (else the first)."""
    assigned: list[list[_LogonSessionEntry]] = [[] for _ in segments]
    if not segments:
        return assigned
    starts = [logon_session_entry_order(segment[0]) for segment in segments]
    for candidate in candidates:
        order = logon_session_entry_order(candidate)
        position = max((index for index, start in enumerate(starts) if start <= order), default=0)
        assigned[position].append(candidate)
    return assigned


def split_logon_session_segments(entries: Sequence[tuple[dict[str, object], str, str]]) -> list[list[tuple[dict[str, object], str, str]]]:
    segments: list[list[tuple[dict[str, object], str, str]]] = []
    current: list[tuple[dict[str, object], str, str]] = []
    closed = False
    for entry in entries:
        event_id = str(entry[0].get("event_id") or "")
        if event_id == "4624" and (current and (closed or any(str(item[0].get("event_id")) == "4624" for item in current))):
            segments.append(current)
            current = []
            closed = False
        current.append(entry)
        if event_id in {"4634", "4647"}:
            closed = True
    if current:
        segments.append(current)
    return segments


def build_logon_session_record(
    root: Path,
    key: str,
    key_basis: str,
    occurrence: int,
    segment: Sequence[_LogonSessionEntry],
    index: int,
    *,
    recovery_candidates: Sequence[_LogonSessionEntry] = (),
    copy_sources: Sequence[str] = (),
) -> ArtifactRecord:
    events = [entry[0] for entry in segment]
    candidates = [{**entry[0], "source_sha256": entry[2]} for entry in recovery_candidates]
    identity_events = events or candidates
    source_files = sorted({entry[1] for entry in segment if entry[1]})
    source_hashes = {entry[1]: entry[2] for entry in segment if entry[1] and entry[2]}
    event_ids = [str(event.get("event_id") or "") for event in events]
    logon_events = [event for event in events if event.get("event_id") == "4624"]
    logoff_events = [event for event in events if event.get("event_id") in {"4634", "4647"}]
    started = bool(logon_events)
    ended = bool(logoff_events)
    started_at = str(logon_events[0].get("timestamp") or "") if started else ""
    ended_at = str(logoff_events[-1].get("timestamp") or "") if ended else ""
    duration_seconds = logon_session_duration_seconds(logon_events[0], logoff_events[-1]) if started and ended else None
    primary = logon_events[0] if started else identity_events[0]
    user_name = str(primary.get("user_name") or "") or first_nonempty(event.get("user_name") for event in identity_events)
    logon_type = first_nonempty(event.get("logon_type") for event in logon_events) or first_nonempty(
        event.get("logon_type") for event in identity_events
    )
    source_ip = first_nonempty(event.get("source_ip") for event in logon_events) or first_nonempty(
        event.get("source_ip") for event in identity_events
    )
    risk_flags = logon_session_risk_flags(logon_type, source_ip, event_ids)
    if not events:
        risk_flags.append("recovery-candidates-only")
        session_status = "recovery-candidates-only"
    elif started and ended:
        session_status = "closed"
    else:
        session_status = "open-or-not-observed" if started else "logoff-without-observed-logon"
    candidate_states = Counter(str(item.get("evtx_record_state") or "") for item in candidates)
    validation_checks = {
        "has_logon_event": started,
        "has_logoff_event": ended,
        "has_logon_id_or_fallback_key": bool(key),
        "keyed_by_target_user_and_logon_id": key_basis == "user-and-logon-id",
        "session_duration_available": duration_seconds is not None,
        "cross_artifact_correlation_available": False,
        "recovery_candidates_excluded": bool(candidates),
    }
    return ArtifactRecord(
        provider=WindowsEventLogProvider.name,
        artifact_type="eventlog-logon-session",
        path=str(root.resolve()),
        supported=True,
        details={
            "parser": "windows-eventlog-logon-session-builder",
            "parser_version": PARSER_VERSION,
            "coverage_status": "logon-events-correlated-by-logon-id-or-pivots",
            "reportability": "triage",
            "source_path": str(root.resolve()),
            "source_format": "eventlog-session-correlation",
            "source_index": index,
            "source_files": source_files,
            **({"duplicate_source_files": list(copy_sources)} if copy_sources else {}),
            "source_hashes_by_file": source_hashes,
            "session_key": key,
            "session_key_basis": key_basis,
            "session_occurrence": occurrence,
            "logon_id": first_nonempty(event.get("logon_id") for event in identity_events),
            "session_status": session_status,
            "user_name": user_name,
            "target_domain_name": first_nonempty(event.get("target_domain_name") for event in identity_events),
            "logon_type": logon_type,
            "source_ip": source_ip,
            "workstation_name": first_nonempty(event.get("workstation_name") for event in identity_events),
            "computer": first_nonempty(event.get("computer") for event in identity_events),
            "started_at": started_at,
            "ended_at": ended_at,
            "duration_seconds": duration_seconds,
            "event_ids": event_ids,
            "event_count": len(events),
            "events": events[:100],
            "events_truncated": len(events) > 100,
            "active_event_count": len(events),
            "recovery_candidate_count": len(candidates),
            "recovery_candidate_state_counts": counter_items(candidate_states),
            "recovery_candidate_source_files": sorted({entry[1] for entry in recovery_candidates if entry[1]}),
            "recovery_candidate_events": candidates[:100],
            "recovery_candidate_events_truncated": len(candidates) > 100,
            "recovery_candidate_policy": "excluded-from-session-status-time-and-duration",
            "timestamp": started_at or (str(events[0].get("timestamp") or "") if events else ""),
            "timestamp_source": (
                "logon-event" if started else "first_correlated_logon_event" if events else "recovery-candidates-only"
            ),
            "risk_flags": risk_flags,
            "validation_required": True,
            "validation_checks": validation_checks,
            "validation_guidance": (
                "Logon sessions are correlated from observed authentication events. Validate missing logoff, "
                "filtered exports, reused logon IDs, and RDP/network context before final timeline conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "complete-security-channel-export-required",
                "session-reuse-and-filtered-export-validation-required",
                "rdp-network-process-correlation-required",
            ],
        },
    )


def logon_session_key_and_basis(details: Mapping[str, object]) -> tuple[str, str]:
    data = details.get("data") if isinstance(details.get("data"), Mapping) else {}
    logon_id = str(details.get("logon_id") or "") or first_data_text(data, "TargetLogonId", "LogonId", "SubjectLogonId")
    computer = str(details.get("computer") or "")
    user = str(details.get("user_name") or details.get("target_user_name") or details.get("subject_user_name") or "")
    if logon_id:
        return "|".join(item for item in (computer, user.casefold(), logon_id.lower()) if item), "user-and-logon-id"
    key = "|".join(
        item
        for item in (
            computer,
            user.casefold(),
            str(details.get("source_ip") or ""),
            str(details.get("logon_type") or ""),
        )
        if item
    )
    return key, "fallback-pivots"


def logon_session_event_ref(details: Mapping[str, object]) -> dict[str, object]:
    data = details.get("data") if isinstance(details.get("data"), Mapping) else {}
    return {
        "timestamp": details.get("timestamp") or details.get("event_created_at") or "",
        "event_id": details.get("event_id") or "",
        "event_category": details.get("event_category") or "",
        "record_id": details.get("record_id") or "",
        "channel": details.get("channel") or "",
        "computer": details.get("computer") or "",
        "user_name": details.get("user_name") or details.get("target_user_name") or details.get("subject_user_name") or "",
        "target_domain_name": details.get("target_domain_name") or "",
        "logon_type": details.get("logon_type") or "",
        "logon_id": str(details.get("logon_id") or "") or first_data_text(data, "TargetLogonId", "LogonId", "SubjectLogonId"),
        "source_ip": details.get("source_ip") or "",
        "workstation_name": details.get("workstation_name") or "",
        "source_path": details.get("source_path") or "",
        "source_index": details.get("source_index") or 0,
        "timestamp_utc_ticks": event_order_ticks(details),
        "timestamp_100ns": details.get("timestamp_100ns") or "",
        "evtx_record_state": details.get("evtx_record_state") or "",
        **({"evtx_record_offset": details["evtx_record_offset"]} if details.get("evtx_record_offset") is not None else {}),
    }


def logon_session_duration_seconds(start: Mapping[str, object], end: Mapping[str, object]) -> int | None:
    """Whole seconds between two session event refs from their UTC FILETIME ticks."""
    start_ticks = start.get("timestamp_utc_ticks")
    end_ticks = end.get("timestamp_utc_ticks")
    if not isinstance(start_ticks, int) or not isinstance(end_ticks, int) or end_ticks < start_ticks:
        return None
    return (end_ticks - start_ticks) // 10_000_000


def logon_session_risk_flags(logon_type: str, source_ip: str, event_ids: Sequence[str]) -> list[str]:
    flags = ["logon-session"]
    if logon_type == "10":
        flags.append("rdp-logon-session")
    elif logon_type == "3":
        flags.append("network-logon-session")
    if source_ip and source_ip not in {"-", "::1", "127.0.0.1"}:
        flags.append("remote-source-ip")
    if "4672" in event_ids:
        flags.append("privileged-logon-session")
    if "4778" in event_ids or "4779" in event_ids:
        flags.append("rdp-reconnect-disconnect")
    return flags


def first_nonempty(values: Iterable[object]) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _builtin_rules_by_category() -> dict[str, tuple[Mapping[str, object], ...]]:
    index: dict[str, list[Mapping[str, object]]] = defaultdict(list)
    for rule in BUILTIN_EVENT_RULES:
        for category in rule.get("categories", ()):
            index[str(category)].append(rule)
    return {key: tuple(value) for key, value in index.items()}


_BUILTIN_RULES_BY_CATEGORY = _builtin_rules_by_category()
_BUILTIN_RULES_WITHOUT_CATEGORY = tuple(rule for rule in BUILTIN_EVENT_RULES if not rule.get("categories"))


def build_builtin_detection_records(records: Sequence[ArtifactRecord]) -> list[ArtifactRecord]:
    detections: list[ArtifactRecord] = []
    for record in records:
        if record.artifact_type != "eventlog-event" or not isinstance(record.details, Mapping):
            continue
        # Classic EVT identifiers are scoped to their source's message file.
        if record.details.get("source_format") == "evt":
            continue
        category = str(record.details.get("event_category") or "")
        candidates = (*_BUILTIN_RULES_BY_CATEGORY.get(category, ()), *_BUILTIN_RULES_WITHOUT_CATEGORY)
        # Keep the declared rule order for rows matching several rules.
        for rule in sorted(candidates, key=BUILTIN_EVENT_RULES.index) if len(candidates) > 1 else candidates:
            if builtin_rule_matches(rule, record.details):
                detections.append(build_builtin_detection_record(record, rule))
    return detections


def builtin_rule_matches(rule: Mapping[str, object], details: Mapping[str, object]) -> bool:
    event_id = str(details.get("event_id") or "")
    category = str(details.get("event_category") or "")
    providers = {str(item).casefold() for item in rule.get("providers", set())}
    guid = recorded_provider_identity(str(details.get("provider_guid") or ""))
    provider = resolved_event_provider(str(details.get("provider_name") or ""), guid)
    # WHY: only EVTX exports without either identifier rely on their (channel, EventID) category.
    if providers and (provider or guid) and provider not in providers:
        return False
    event_ids = {str(item) for item in rule.get("event_ids", set())}
    categories = {str(item) for item in rule.get("categories", set())}
    if event_ids and event_id not in event_ids:
        return False
    if categories and category not in categories:
        return False

    logon_types = {str(item) for item in rule.get("logon_types", set())}
    if logon_types and str(details.get("logon_type") or "") not in logon_types:
        return False

    terms = {str(item).lower() for item in rule.get("terms", set())}
    if terms:
        haystack = " ".join(
            str(details.get(key) or "")
            for key in ("command_line", "script_block_text", "process_name", "new_process_name", "raw_preview")
        ).lower()
        haystack = f"{haystack} {json.dumps(decoded_event_fields(details.get('data') or {}), ensure_ascii=False, sort_keys=True, default=str).lower()}"
        if not any(term in haystack for term in terms):
            return False

    return True


def build_builtin_detection_record(source_record: ArtifactRecord, rule: Mapping[str, object]) -> ArtifactRecord:
    details = source_record.details
    rule_level = str(rule.get("level") or "")
    rule_flags = [str(item) for item in rule.get("risk_flags", []) if str(item)]
    risk_flags = sorted(set(list(details.get("risk_flags") or []) + [f"builtin-rule:{rule.get('id')}", *rule_flags]))
    risk_score = max(int(details.get("risk_score") or 0), RULE_LEVEL_SCORES.get(rule_level.lower(), 40))
    detection_details = {
        "parser": "windows-eventlog-builtin-rulepack",
        "parser_version": PARSER_VERSION,
        "rulepack_version": BUILTIN_RULEPACK_VERSION,
        "coverage_status": "detected-by-rule",
        "reportability": "triage",
        "source_path": details.get("source_path") or source_record.path,
        "source_format": details.get("source_format") or "",
        "source_index": details.get("source_index"),
        "source_hashes": dict(details.get("source_hashes") or {}),
        "provider_name": details.get("provider_name") or "",
        "event_id": details.get("event_id") or "",
        "event_category": details.get("event_category") or "",
        "event_family": details.get("event_family") or "",
        "event_tags": list(details.get("event_tags") or []),
        "event_description": details.get("event_description") or "",
        "record_id": details.get("record_id") or "",
        "channel": details.get("channel") or "",
        "channel_family": details.get("channel_family") or "",
        "level": details.get("level") or "",
        "computer": details.get("computer") or "",
        "user_sid": details.get("user_sid") or "",
        "user_name": details.get("user_name") or "",
        "subject_user_name": details.get("subject_user_name") or "",
        "target_user_name": details.get("target_user_name") or "",
        "target_domain_name": details.get("target_domain_name") or "",
        "logon_type": details.get("logon_type") or "",
        "source_ip": details.get("source_ip") or "",
        "source_port": details.get("source_port") or "",
        "destination_ip": details.get("destination_ip") or "",
        "destination_hostname": details.get("destination_hostname") or "",
        "destination_port": details.get("destination_port") or "",
        "service_name": details.get("service_name") or "",
        "service_file_name": details.get("service_file_name") or "",
        "process_id": details.get("process_id") or "",
        "thread_id": details.get("thread_id") or "",
        "process_name": details.get("process_name") or "",
        "new_process_name": details.get("new_process_name") or "",
        "parent_process_name": details.get("parent_process_name") or "",
        "parent_command_line": details.get("parent_command_line") or "",
        "command_line": details.get("command_line") or "",
        "script_block_text": details.get("script_block_text") or "",
        "query_name": details.get("query_name") or "",
        "target_object": details.get("target_object") or "",
        "image_loaded": details.get("image_loaded") or "",
        "task_name": details.get("task_name") or "",
        "workstation_name": details.get("workstation_name") or "",
        "logon_process_name": details.get("logon_process_name") or "",
        "authentication_package_name": details.get("authentication_package_name") or "",
        "status_code": details.get("status_code") or "",
        "failure_reason": details.get("failure_reason") or "",
        "share_name": details.get("share_name") or "",
        "relative_target_name": details.get("relative_target_name") or "",
        "device_instance_id": details.get("device_instance_id") or "",
        "device_id": details.get("device_id") or "",
        "ssid": details.get("ssid") or "",
        "interface_guid": details.get("interface_guid") or "",
        "document_name": details.get("document_name") or "",
        "printer_name": details.get("printer_name") or "",
        "job_id": details.get("job_id") or "",
        "url": details.get("url") or "",
        "remote_name": details.get("remote_name") or "",
        "local_file": details.get("local_file") or "",
        "event_created_at": details.get("event_created_at") or "",
        "timestamp": details.get("timestamp") or "",
        "timestamp_status": details.get("timestamp_status") or "ok",
        "timestamp_utc_ticks": event_order_ticks(details),
        "timestamp_100ns": details.get("timestamp_100ns") or "",
        "evtx_record_state": details.get("evtx_record_state") or "",
        "evtx_record_offset": details.get("evtx_record_offset"),
        "logon_id": details.get("logon_id") or "",
        "event_label_ko": details.get("event_label_ko") or "",
        "rule": {
            "title": rule.get("title") or "",
            "id": rule.get("id") or "",
            "level": rule_level,
            "mitre_tags": list(rule.get("mitre_tags") or []),
            "description": rule.get("description") or "",
            "source": "rapidtriage-builtin",
        },
        "risk_flags": risk_flags,
        "risk_score": min(100, risk_score),
        "matched_fields": rule_matched_fields(rule, details),
        "false_positive_note": rule.get("false_positive_note") or "Validate expected administration, source host, account owner, and nearby activity before reporting.",
        "triage_recommendation": rule.get("triage_recommendation") or details.get("triage_recommendation") or "",
        "matched_event": {
            "artifact_type": source_record.artifact_type,
            "path": source_record.path,
            "source_index": details.get("source_index"),
            "record_id": details.get("record_id") or "",
            "evtx_record_state": details.get("evtx_record_state") or "",
            "evtx_record_offset": details.get("evtx_record_offset"),
            "source_hashes": dict(details.get("source_hashes") or {}),
        },
    }
    if details.get("parser") == EVTX_NATIVE_PARSER:
        # WHY: The viewer needs EVTX field and timestamp provenance to distinguish decoded
        # System values from inferred values when explaining a detection.
        indicators = details.get("native_indicators") if isinstance(details.get("native_indicators"), Mapping) else {}
        detection_details["evtx_binxml_status"] = str(details.get("evtx_binxml_status") or "")
        detection_details["evtx_channel_hint_source"] = str(
            details.get("evtx_channel_hint_source") or indicators.get("channel_hint_source") or "unknown"
        )
        detection_details["timestamp_source"] = str(details.get("timestamp_source") or "")
        if detection_details["timestamp_source"] == "record-header" and details.get("record_header_filetime"):
            detection_details["record_header_filetime"] = details.get("record_header_filetime")
            detection_details["timestamp_filetime"] = details.get("timestamp_filetime")
        if legacy_timestamp := details.get("evtx_legacy_display_timestamp"):
            detection_details["evtx_legacy_display_timestamp"] = legacy_timestamp
    return event_record(Path(source_record.path), "eventlog-detection", detection_details)


class EventlogSummaryAccumulator:
    """Streaming form of the ``eventlog-summary`` builder.

    Rows are added one at a time (the provider no longer keeps every event
    row), and ``build`` produces exactly what the list-based builder did:
    counters keep per-row-group insertion order (events, detections, record
    candidates, chunks) so ``most_common`` tie order is unchanged, first/last
    timestamps are tracked instead of sorting every timestamp, record ids are
    kept per channel as sets (``record_sequence_gaps`` de-duplicates anyway),
    and high-risk rows are pruned to a stable top ``HIGH_RISK_KEEP``.
    """

    GROUPS = ("event", "detection", "candidate", "chunk")
    HIGH_RISK_KEEP = 50
    RECOVERY_CANDIDATE_KEEP = 100

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.counters: dict[str, dict[str, Counter[str]]] = defaultdict(lambda: {group: Counter() for group in self.GROUPS})
        self.source_paths: set[str] = set()
        # (UTC FILETIME ticks, timestamp text) of the earliest/latest active event.
        self.first_event: tuple[int, str] | None = None
        self.last_event: tuple[int, str] | None = None
        self.recovery_candidates: list[dict[str, object]] = []
        # WHY: EventRecordID restarts per log and host, so ids of two computers are no evidence of a gap.
        self.record_ids_by_channel: dict[tuple[str, str], set[int]] = defaultdict(set)
        self.high_risk: dict[str, list[dict[str, object]]] = {"event": [], "detection": []}
        self.truncated_files: dict[str, int] = {}
        self.truncated_fields: Counter[str] = Counter()
        self.export_read_errors: list[dict[str, object]] = []

    def _inc(self, counter: str, group: str, value: str) -> None:
        if value:
            self.counters[counter][group][value] += 1

    def _merged(self, counter: str) -> Counter[str]:
        merged: Counter[str] = Counter()
        for group in self.GROUPS:
            merged.update(self.counters[counter][group])
        return merged

    def _timestamp(self, details: Mapping[str, object], timestamp: str) -> None:
        """Track first/last by integer UTC instant; the row's own timestamp text is reported."""
        ticks = event_order_ticks(details)
        if ticks is None:
            self.counts["timestamp_unordered"] += 1
            return
        if self.first_event is None or ticks < self.first_event[0]:
            self.first_event = (ticks, timestamp)
        if self.last_event is None or ticks > self.last_event[0]:
            self.last_event = (ticks, timestamp)

    def _recovery_candidate(self, details: Mapping[str, object], source_path: str, timestamp: str) -> None:
        """Slack/inactive/outside-chunk recoveries: counted and listed, never in the event time range."""
        self.counts["recovery_candidate_event"] += 1
        if len(self.recovery_candidates) < self.RECOVERY_CANDIDATE_KEEP:
            self.recovery_candidates.append(
                {
                    "evtx_record_state": str(details.get("evtx_record_state") or ""),
                    "source_path": source_path,
                    "evtx_record_offset": details.get("evtx_record_offset"),
                    "record_id": str(details.get("record_id") or ""),
                    "event_id": str(details.get("event_id") or ""),
                    "channel": str(details.get("channel") or ""),
                    "timestamp": timestamp,
                    "timestamp_100ns": str(details.get("timestamp_100ns") or ""),
                    "timestamp_status": str(details.get("timestamp_status") or "ok"),
                }
            )

    def _high_risk(self, group: str, row: dict[str, object]) -> None:
        rows = self.high_risk[group]
        rows.append(row)
        if len(rows) >= self.HIGH_RISK_KEEP * 20:
            self.high_risk[group] = _top_risk_events(rows)

    def add(self, record: ArtifactRecord) -> None:
        artifact_type = record.artifact_type
        if artifact_type == "eventlog-file":
            self.counts["inventory"] += 1
            if isinstance(record.details, Mapping):
                truncated_rows = int(record.details.get("text_truncated_rows") or 0)
                self.counts["text_truncated_rows"] += truncated_rows
                self.counts["payload_truncated_rows"] += int(record.details.get("payload_truncated_rows") or 0)
                self.counts["stale_below_first_record_count"] += int(record.details.get("stale_below_first_record_count") or 0)
                if truncated_rows:
                    self.truncated_files[str(record.details.get("source_path") or record.path)] = truncated_rows
                for item in record.details.get("text_truncated_field_counts") or []:
                    if isinstance(item, Mapping):
                        self.truncated_fields[str(item.get("value") or "")] += int(item.get("count") or 0)
                if record.details.get("parser_error") is True and record.details.get("source_format") != "evtx":
                    self.export_read_errors.append(
                        {
                            key: record.details.get(key)
                            for key in (
                                "source_path",
                                "export_read_status",
                                "error_type",
                                "error",
                                "export_row_count",
                                "export_failed_row_count",
                                "export_missing_row_count",
                            )
                        }
                    )
            return
        if not isinstance(record.details, Mapping):
            return
        if artifact_type == "eventlog-event":
            self.counts["event"] += 1
            self._add_event(record)
        elif artifact_type == "eventlog-detection":
            self.counts["detection"] += 1
            self._add_detection(record)
        elif artifact_type == "eventlog-record-candidate":
            self.counts["candidate"] += 1
            self._add_candidate(record)
        elif artifact_type == "eventlog-chunk":
            self.counts["chunk"] += 1
            self._add_chunk(record)

    def _add_event(self, record: ArtifactRecord) -> None:
        details = record.details
        event_id = str(details.get("event_id") or "")
        category = str(details.get("event_category") or "")
        family = str(details.get("event_family") or "")
        channel = str(details.get("channel") or "unknown")
        channel_family_value = str(details.get("channel_family") or "unknown")
        user_name = str(details.get("user_name") or details.get("target_user_name") or details.get("subject_user_name") or "")
        source_ip = str(details.get("source_ip") or "")
        process_name = str(details.get("process_name") or details.get("new_process_name") or "")
        source_path = str(details.get("source_path") or record.path)
        timestamp = str(details.get("timestamp") or details.get("event_created_at") or "")
        record_id = int_text(details.get("record_id"))

        # Breakdowns count live (allocated) records only; slack/inactive-chunk
        # recoveries are counted apart so they never read as normal events.
        if is_active_event_record(details):
            self._inc("event_id_counts", "event", event_id)
            self._inc("category_counts", "event", category)
            self._inc("family_counts", "event", family)
            self._inc("channel_counts", "event", channel)
            self._inc("channel_family_counts", "event", channel_family_value)
            self._inc("user_counts", "event", user_name)
            self._inc("source_ip_counts", "event", source_ip)
            self._inc("process_counts", "event", process_name)
        else:
            self._inc("recovery_candidate_event_id_counts", "event", event_id)
        if category == "logon-success":
            # Active logons and recovered (slack/inactive) logon candidates are
            # counted apart so a recovered 4624 never adds to the active total.
            state = "active" if is_active_event_record(details) else "recovery_candidate"
            self.counts[f"logon_success_{state}"] += 1
            self._inc(f"logon_success_{state}_type_counts", "event", str(details.get("logon_type") or "unknown"))
        self._inc("parser_status_counts", "event", str(details.get("coverage_status") or ""))
        self._inc("reportability_counts", "event", str(details.get("reportability") or ""))
        if details.get("parser") == "windows-eventlog-evtx-native":
            integrity = details.get("evtx_record_integrity") if isinstance(details.get("evtx_record_integrity"), Mapping) else {}
            sequence = details.get("evtx_record_sequence") if isinstance(details.get("evtx_record_sequence"), Mapping) else {}
            native_indicators = details.get("native_indicators") if isinstance(details.get("native_indicators"), Mapping) else {}
            # Triage-projected events carry the same labels as short codes.
            self._inc(
                "native_integrity_counts", "event",
                str(
                    details.get("evtx_integrity_status")
                    or ("trailing-size-valid" if integrity.get("trailing_size_valid") else "trailing-size-unverified")
                ),
            )
            self._inc(
                "native_sequence_counts", "event",
                str(details.get("evtx_sequence_status") or sequence.get("status") or "unknown"),
            )
            self._inc(
                "native_channel_hint_counts", "event",
                str(details.get("evtx_channel_hint_source") or native_indicators.get("channel_hint_source") or "unknown"),
            )
            self._inc("native_binxml_status_counts", "event", str(details.get("evtx_binxml_status") or "unknown"))
            self._inc("native_recovery_status_counts", "event", str(details.get("evtx_recovery_status") or "unknown"))
            self._inc("native_allocation_status_counts", "event", str(details.get("evtx_allocation_status") or "unknown"))
            chunk_context = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
            report_grade = (
                details.get("evtx_report_grade_assessment")
                if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
                else {}
            )
            self._inc(
                "native_boundary_status_counts", "event",
                str(details.get("evtx_chunk_boundary_status") or chunk_context.get("chunk_boundary_status") or "unknown"),
            )
            self._inc(
                "native_report_grade_status_counts", "event",
                str(details.get("evtx_report_grade_status") or report_grade.get("status") or "unknown"),
            )
        for flag in details.get("risk_flags") or []:
            text = str(flag)
            if text.startswith("suspicious-term:"):
                self._inc("risk_term_counts", "event", text.removeprefix("suspicious-term:"))
        self.source_paths.add(source_path)
        record_state = str(details.get("evtx_record_state") or "")
        timestamp_status = str(details.get("timestamp_status") or "ok")
        if record_state:
            self._inc("native_record_state_counts", "event", record_state)
        if timestamp_status != "ok":
            self.counts["timestamp_out_of_range"] += 1
            self._inc("timestamp_status_counts", "event", timestamp_status)
        if not is_active_event_record(details):
            self._recovery_candidate(details, source_path, timestamp)
        elif timestamp and timestamp_status == "ok":
            self._timestamp(details, timestamp)
        # Sequence gaps only over live records with plausible timestamps;
        # slack/inactive-chunk recoveries are not part of the live sequence.
        # The classic EVT walk already checks consecutive DWORD numbers per
        # file, including rollover. Sorting these with EVTX IDs invents gaps.
        if (details.get("source_format") != "evt" and record_id is not None
                and (not record_state or record_state in EVTX_SEQUENCED_RECORD_STATES) and timestamp_status == "ok"):
            self.record_ids_by_channel[(channel, str(details.get("computer") or ""))].add(record_id)
        if int(details.get("risk_score") or 0) >= 40 or details.get("risk_flags"):
            self._high_risk(
                "event",
                {
                    "timestamp": timestamp,
                    "event_id": event_id,
                    "event_category": category,
                    "channel": channel,
                    "user_name": user_name,
                    "source_ip": source_ip,
                    "process_name": process_name,
                    "risk_score": details.get("risk_score", 0),
                    "risk_flags": list(details.get("risk_flags") or []),
                    "rule": details.get("rule", {}),
                    "source_path": source_path,
                    "evtx_record_state": record_state,
                }
            )

    def _add_detection(self, record: ArtifactRecord) -> None:
        details = record.details
        channel = str(details.get("channel") or "unknown")
        source_path = str(details.get("source_path") or record.path)
        timestamp = str(details.get("timestamp") or details.get("event_created_at") or "")
        record_id = int_text(details.get("record_id"))
        rule = details.get("rule") if isinstance(details.get("rule"), Mapping) else {}
        rule_id = str(rule.get("id") or rule.get("title") or "")
        rule_level = str(rule.get("level") or "")
        # Live detections and detections on recovery candidates are counted apart.
        if is_active_event_record(details):
            self._inc("detection_rule_counts", "detection", rule_id)
        else:
            self._inc("recovery_candidate_detection_rule_counts", "detection", rule_id)
        self._inc("detection_level_counts", "detection", rule_level)
        self._inc("parser_status_counts", "detection", str(details.get("coverage_status") or ""))
        self._inc("reportability_counts", "detection", str(details.get("reportability") or ""))
        self.source_paths.add(source_path)
        record_state = str(details.get("evtx_record_state") or "")
        timestamp_status = str(details.get("timestamp_status") or "ok")
        if timestamp and timestamp_status == "ok" and is_active_event_record(details):
            self._timestamp(details, timestamp)
        if record_id is not None and (not record_state or record_state in EVTX_SEQUENCED_RECORD_STATES) and timestamp_status == "ok":
            self.record_ids_by_channel[(channel, str(details.get("computer") or ""))].add(record_id)
        if int(details.get("risk_score") or 0) >= 40 or details.get("risk_flags"):
            self._high_risk(
                "detection",
                {
                    "timestamp": timestamp,
                    "event_id": str(details.get("event_id") or ""),
                    "event_category": str(details.get("event_category") or ""),
                    "channel": channel,
                    "user_name": str(details.get("user_name") or details.get("target_user_name") or details.get("subject_user_name") or ""),
                    "source_ip": str(details.get("source_ip") or ""),
                    "process_name": str(details.get("process_name") or details.get("new_process_name") or ""),
                    "risk_score": details.get("risk_score", 0),
                    "risk_flags": list(details.get("risk_flags") or []),
                    "rule": rule,
                    "source_path": source_path,
                }
            )

    def _add_candidate(self, record: ArtifactRecord) -> None:
        # Record candidates (corrupt/slack-duplicate) are not events: they do
        # not move first/last event times.
        details = record.details
        source_path = str(details.get("source_path") or record.path)
        self.source_paths.add(source_path)
        if str(details.get("coverage_status") or "").startswith("slack-duplicate"):
            self.counts["slack_duplicate"] += 1
        self._inc("parser_status_counts", "candidate", str(details.get("coverage_status") or ""))
        self._inc("reportability_counts", "candidate", str(details.get("reportability") or ""))
        self._inc("native_recovery_status_counts", "candidate", str(details.get("evtx_recovery_status") or "unknown"))
        self._inc("native_allocation_status_counts", "candidate", str(details.get("evtx_allocation_status") or "unknown"))
        chunk_context = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
        report_grade = (
            details.get("evtx_report_grade_assessment")
            if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
            else {}
        )
        self._inc("native_boundary_status_counts", "candidate", str(chunk_context.get("chunk_boundary_status") or "unknown"))
        self._inc("native_report_grade_status_counts", "candidate", str(report_grade.get("status") or "unknown"))

    def _add_chunk(self, record: ArtifactRecord) -> None:
        details = record.details
        self.source_paths.add(str(details.get("source_path") or record.path))
        integrity = details.get("evtx_chunk_integrity") if isinstance(details.get("evtx_chunk_integrity"), Mapping) else {}
        self._inc(
            "native_chunk_integrity_counts", "chunk",
            "structure-plausible" if integrity.get("structure_plausible") else "structure-warning",
        )
        self._inc(
            "native_chunk_integrity_counts", "chunk",
            str(integrity.get("checksum_status") or "checksum-unknown"),
        )
        self._inc("parser_status_counts", "chunk", str(details.get("coverage_status") or ""))
        self._inc("reportability_counts", "chunk", str(details.get("reportability") or ""))

    def build(self, root: Path) -> ArtifactRecord | None:
        parsed = self.counts["event"] + self.counts["detection"] + self.counts["candidate"]
        if not parsed and not self.counts["inventory"]:
            return None
        sequence_gaps, sequence_gap_count = record_sequence_gaps(self.record_ids_by_channel)
        details = {
            "parser": "windows-eventlog-summary",
            "parser_version": PARSER_VERSION,
            "coverage_status": "summarized",
            "reportability": "triage",
            "source_path": str(root.resolve()),
            "source_format": "summary",
            # event_count = live + recovery-candidate rows; the live and
            # candidate parts are always stated separately.
            "event_count": self.counts["event"],
            "event_count_scope": "live-and-recovery-candidate-rows",
            "live_event_count": self.counts["event"] - self.counts["recovery_candidate_event"],
            "detection_count": self.counts["detection"],
            "parsed_row_count": self.counts["event"] + self.counts["detection"] + self.counts["candidate"],
            "inventory_count": self.counts["inventory"],
            "native_chunk_count": self.counts["chunk"],
            "record_candidate_count": self.counts["candidate"],
            "source_files": sorted(self.source_paths),
            "detection_rule_counts": counter_items(self._merged("detection_rule_counts")),
            "recovery_candidate_detection_rule_counts": counter_items(self._merged("recovery_candidate_detection_rule_counts")),
            "logon_success_counts": {
                "active_count": self.counts["logon_success_active"],
                "recovery_candidate_count": self.counts["logon_success_recovery_candidate"],
                "active_logon_type_counts": counter_items(self._merged("logon_success_active_type_counts")),
                "recovery_candidate_logon_type_counts": counter_items(
                    self._merged("logon_success_recovery_candidate_type_counts")
                ),
            },
            "event_id_counts": counter_items(self._merged("event_id_counts")),
            "event_breakdown_scope": "live-records-only",
            "recovery_candidate_event_id_counts": counter_items(self._merged("recovery_candidate_event_id_counts")),
            "event_category_counts": counter_items(self._merged("category_counts")),
            "event_family_counts": counter_items(self._merged("family_counts")),
            "channel_counts": counter_items(self._merged("channel_counts")),
            "channel_family_counts": counter_items(self._merged("channel_family_counts")),
            "user_counts": counter_items(self._merged("user_counts")),
            "source_ip_counts": counter_items(self._merged("source_ip_counts")),
            "process_counts": counter_items(self._merged("process_counts")),
            "parser_status_counts": counter_items(self._merged("parser_status_counts")),
            "reportability_counts": counter_items(self._merged("reportability_counts")),
            "risk_term_counts": counter_items(self._merged("risk_term_counts")),
            "native_integrity_counts": counter_items(self._merged("native_integrity_counts")),
            "native_sequence_counts": counter_items(self._merged("native_sequence_counts")),
            "native_channel_hint_counts": counter_items(self._merged("native_channel_hint_counts")),
            "native_binxml_status_counts": counter_items(self._merged("native_binxml_status_counts")),
            "native_recovery_status_counts": counter_items(self._merged("native_recovery_status_counts")),
            "native_allocation_status_counts": counter_items(self._merged("native_allocation_status_counts")),
            "native_boundary_status_counts": counter_items(self._merged("native_boundary_status_counts")),
            "native_report_grade_status_counts": counter_items(self._merged("native_report_grade_status_counts")),
            "native_chunk_integrity_counts": counter_items(self._merged("native_chunk_integrity_counts")),
            "native_record_state_counts": counter_items(self._merged("native_record_state_counts")),
            "timestamp_status_counts": counter_items(self._merged("timestamp_status_counts")),
            "timestamp_out_of_range_count": self.counts["timestamp_out_of_range"],
            "slack_duplicate_row_count": self.counts["slack_duplicate"],
            "text_truncated_rows": self.counts["text_truncated_rows"],
            "payload_truncated_rows": self.counts["payload_truncated_rows"],
            "text_truncated_files": [
                {"source_path": source, "text_truncated_rows": count} for source, count in sorted(self.truncated_files.items())
            ],
            "text_truncated_field_counts": counter_items(self.truncated_fields),
            "triage_text_limits": {
                "preview_max_chars": EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
                "payload_max_chars": EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
            },
            "stale_below_first_record_count": self.counts["stale_below_first_record_count"],
            # Exported XML/JSON/JSONL/CSV inputs that could not be read completely.
            "export_read_error_count": len(self.export_read_errors),
            "export_read_errors": self.export_read_errors[:200],
            "native_capabilities": NATIVE_EVTX_CAPABILITIES,
            "native_report_grade_blockers": NATIVE_EVTX_REPORT_GRADE_BLOCKERS,
            "detection_level_counts": counter_items(self._merged("detection_level_counts")),
            "first_event_at": self.first_event[1] if self.first_event else "",
            "last_event_at": self.last_event[1] if self.last_event else "",
            "first_event_at_100ns": filetime_to_iso_100ns(self.first_event[0]) if self.first_event else "",
            "last_event_at_100ns": filetime_to_iso_100ns(self.last_event[0]) if self.last_event else "",
            "timestamp_unordered_count": self.counts["timestamp_unordered"],
            "active_event_count": self.counts["event"] - self.counts["recovery_candidate_event"],
            "recovery_candidate_event_count": self.counts["recovery_candidate_event"],
            "recovery_candidate_events": list(self.recovery_candidates),
            "recovery_candidate_events_truncated": self.counts["recovery_candidate_event"] > len(self.recovery_candidates),
            "high_risk_events": _top_risk_events([*self.high_risk["event"], *self.high_risk["detection"]]),
            "record_sequence_gaps": sequence_gaps,
            "record_sequence_gap_count": sequence_gap_count,
            "summary_notes": [
                "Review record_sequence_gaps as triage hints only; filtered exports may naturally contain non-contiguous EventRecordID values.",
                "Binary EVTX rows include partial native record scans when recoverable; native_binxml_status_counts shows whether BinXML field decoding is complete.",
                "eventlog-record-candidate rows and evtx_recovery_context mark slack/deleted/corrupt candidates that require independent validation.",
                "eventlog-chunk rows expose native chunk bounds and checksum observations so recovery candidates can be reviewed against chunk slack/structure.",
                "Use message_rendering.validation_required and external parser exports to separate built-in fallback messages from report-grade provider resource rendering.",
                "first_event_at/last_event_at are the earliest/latest active events by UTC instant (100 ns FILETIME ticks; first_event_at_100ns/last_event_at_100ns). They and record_sequence_gaps exclude out-of-range timestamps (before 1980 or later than collection time + 1 day); the time range also excludes slack/inactive-chunk/outside-chunk recoveries, which are counted in recovery_candidate_event_count and listed with source file and offset in recovery_candidate_events.",
                "최초/최종 시각은 활성(live) 이벤트만 UTC 시각(100ns FILETIME 단위)으로 비교해 정했습니다. 시각 범위(1980년 이전 또는 수집 시각+1일 이후)를 벗어난 타임스탬프는 최초/최종 시각과 레코드 ID 간격 통계에서 제외했고, 슬랙·비활성 청크·청크 밖 복구 레코드는 시각 범위에 넣지 않고 복구 후보(recovery_candidate_events: 원본 파일·오프셋)로만 집계했습니다.",
                "event_count counts live and recovery-candidate rows together (live_event_count / recovery_candidate_event_count state each part); event_id/category/family/channel/user/IP/process breakdowns and detection_rule_counts count live records only, and recovery_candidate_event_id_counts / recovery_candidate_detection_rule_counts list the candidates.",
                "logon_success_counts: 활성(live) 로그온 성공과 복원 후보(슬랙·비활성 청크) 로그온 성공을 따로 셉니다. 복원 후보는 활성 로그온 합계에 넣지 않습니다.",
            ],
        }
        return ArtifactRecord(
            provider=WindowsEventLogProvider.name,
            artifact_type="eventlog-summary",
            path=str(root.resolve()),
            supported=True,
            details=details,
        )


def _top_risk_events(rows: Sequence[dict[str, object]]) -> list[dict[str, object]]:
    """Stable top-50 by risk score (ties keep arrival order)."""
    return sorted(rows, key=lambda item: int(item.get("risk_score") or 0), reverse=True)[: EventlogSummaryAccumulator.HIGH_RISK_KEEP]


@functools.lru_cache(maxsize=4096)
def resolved_path_text(path: Path) -> str:
    """``str(path.resolve())`` memoized: every event of a log shares one source file."""
    return str(path.resolve())


def event_record(path: Path, artifact_type: str, details: Mapping[str, object]) -> ArtifactRecord:
    return ArtifactRecord(
        provider=WindowsEventLogProvider.name,
        artifact_type=artifact_type,
        path=resolved_path_text(path),
        supported=True,
        details=dict(details),
    )


def is_detection_row(details: Mapping[str, object]) -> bool:
    rule = details.get("rule")
    return isinstance(rule, Mapping) and bool(rule.get("title") or rule.get("id"))


def guess_parser_name(row: Mapping[str, object], path: Path) -> str:
    keys = {normalize_key(key) for key in row}
    lowered_path = str(path).lower()
    if "hayabusa" in lowered_path or {"ruletitle", "rulelevel"} & keys:
        return "windows-eventlog-hayabusa-import"
    if "chainsaw" in lowered_path or {"sigmaid", "detections"} & keys:
        return "windows-eventlog-chainsaw-import"
    if "evtxecmd" in lowered_path or {"eventrecordid", "mapdescription"} & keys:
        return "windows-eventlog-evtxecmd-import"
    if "velociraptor" in lowered_path:
        return "windows-eventlog-velociraptor-import"
    return "windows-eventlog-export-import"


def normalize_event_id(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    match = re.search(r"\d+", text)
    return match.group(0) if match else text


def normalize_timestamp(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    match = re.match(r"^(?P<head>.+?\.)(?P<fraction>\d{7,})(?P<tail>Z|[+-]\d\d:?\d\d)?$", text)
    if match:
        text = f"{match.group('head')}{match.group('fraction')[:6]}{match.group('tail') or ''}"
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    return text


def event_order_ticks(details: Mapping[str, object]) -> int | None:
    """UTC FILETIME ticks used to order an event row (``timestamp_utc_ticks``, else its timestamp text).

    ``None`` when the time is unparseable or flagged out of range (``timestamp_status``).
    """
    if str(details.get("timestamp_status") or "ok") != "ok":
        return None
    ticks = details.get("timestamp_utc_ticks")
    if isinstance(ticks, int) and not isinstance(ticks, bool) and ticks > 0:
        return ticks
    return event_timestamp_utc_ticks(details.get("timestamp") or details.get("event_created_at"))[0]


def is_active_event_record(details: Mapping[str, object]) -> bool:
    """Live (allocated) record, or a row without allocation state (exports)."""
    state = str(details.get("evtx_record_state") or "")
    return not state or state == EVTX_RECORD_STATE_LIVE


def filetime_to_iso(value: int) -> str:
    if value <= 0:
        return ""
    try:
        base = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
        moment = base + dt.timedelta(microseconds=value // 10)
    except (OverflowError, TypeError, ValueError):
        return ""
    return moment.isoformat()


def extract_utf16le_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    strings: list[str] = []
    start: int | None = None
    cursor = 0
    while cursor + 1 < len(blob):
        code_unit = blob[cursor : cursor + 2]
        value = int.from_bytes(code_unit, "little", signed=False)
        printable = value in (9, 10, 13) or 32 <= value <= 0xD7FF or 0xE000 <= value <= 0xFFFD
        if printable and value != 0:
            if start is None:
                start = cursor
        else:
            if start is not None:
                text = decode_utf16le_string(blob[start:cursor])
                if len(text) >= min_chars:
                    strings.append(text)
                    if len(strings) >= MAX_NATIVE_EVTX_STRINGS:
                        return strings
                start = None
        cursor += 2
    if start is not None:
        text = decode_utf16le_string(blob[start:cursor])
        if len(text) >= min_chars:
            strings.append(text)
    return strings


def extract_ascii_strings(blob: bytes, *, min_chars: int = 5, limit: int = 250) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for byte in blob:
        if 32 <= byte <= 126:
            current.append(byte)
            continue
        if len(current) >= min_chars:
            strings.append(current.decode("ascii", errors="ignore").strip())
            if len(strings) >= limit:
                return strings
        current.clear()
    if len(current) >= min_chars:
        strings.append(current.decode("ascii", errors="ignore").strip())
    return strings


def unique_texts(values: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        output.append(text)
    return output


def regex_text_candidates(strings: Sequence[str], pattern: re.Pattern[str]) -> list[str]:
    candidates: list[str] = []
    for value in strings:
        for match in pattern.finditer(value):
            candidate = match.group(0).rstrip(".,);]")
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


def etl_trace_families(provider_hints: Sequence[str], strings: Sequence[str]) -> list[str]:
    haystack = " ".join([*provider_hints, *strings]).lower()
    families: list[str] = []
    family_terms = {
        "usb": ("usb", "usbstor", "kernel-pnp"),
        "wmi": ("wmi", "wmic", "wmi-activity"),
        "network": ("tcpip", "dns", "http://", "https://", "wlan", "wifi"),
        "execution": ("powershell", "taskscheduler", "process"),
    }
    for family, terms in family_terms.items():
        if any(term in haystack for term in terms):
            families.append(family)
    return families


def first_matching_string(values: Sequence[str], *needles: str) -> str:
    lowered_needles = [needle.lower() for needle in needles if needle]
    for value in values:
        lowered = value.lower()
        if any(needle in lowered for needle in lowered_needles):
            return value
    return ""


_NON_ALNUM_KEY_RE = re.compile(r"[^a-z0-9]")


def normalize_key(value: object) -> str:
    return _normalize_key_text(str(value))


@functools.lru_cache(maxsize=65536)
def _normalize_key_text(text: str) -> str:
    # Event field names repeat across every event; memoizing keeps the
    # per-event first_data_text() lookups off the regex engine.
    return _NON_ALNUM_KEY_RE.sub("", text.lower())


def first_value(row: Mapping[str, object], *keys: str) -> object:
    for key in keys:
        value = row.get(normalize_key(key))
        if value not in (None, ""):
            return value
    return ""


def first_data_text(row: Mapping[str, object], *keys: str) -> str:
    lowered = {normalize_key(key): value for key, value in row.items()}
    value = first_value(lowered, *keys)
    return str(value or "")


def data_text_picker(row: Mapping[str, object]):
    """``first_data_text`` bound to one row: its keys are normalized once."""
    lowered = {normalize_key(key): value for key, value in row.items()}

    def pick(*keys: str) -> str:
        return str(first_value(lowered, *keys) or "")

    return pick


def split_tags(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    text = str(value or "")
    return [item.strip() for item in re.split(r"[,;| ]+", text) if item.strip()]


_STRUCTURAL_DATA_KEY_PREFIXES = ("evtx_", "binxml_", "native_", "extracted_", "parameter_")


def decoded_event_fields(data: Mapping[str, object]) -> dict[str, object]:
    """Event fields only: drops native parser bookkeeping (evtx_*/binxml_*/native_* blocks)."""
    return {
        str(key): value
        for key, value in data.items()
        if not str(key).startswith(_STRUCTURAL_DATA_KEY_PREFIXES) and str(key) != "event_data_source"
    }


def suspicious_terms(data: Mapping[str, object], command_line: str = "") -> list[str]:
    fields = json.dumps(decoded_event_fields(data), ensure_ascii=False, sort_keys=True, default=str)
    haystack = f"{command_line}\n{fields}".lower()
    return [term for term in SUSPICIOUS_TERMS if term in haystack]


def event_risk_score(category: str, terms: list[str], has_rule: bool) -> int:
    score = 0
    if category in HIGH_RISK_EVENT_CATEGORIES:
        score += 40
    if terms:
        score += min(40, len(terms) * 15)
    if has_rule:
        score += 40
    return min(100, score)


def recorded_provider_identity(value: str) -> str:
    """A provider name or GUID as recorded. Exports write ``-`` for a missing value (the console reads it
    the same way); it identifies no provider."""
    text = value.strip()
    return "" if text == "-" else text


def resolved_event_provider(provider_name: str, provider_guid: str = "") -> str:
    """Prefer an explicit provider name. Resolve GUIDs only for nameless records."""
    name = recorded_provider_identity(provider_name).casefold()
    if name in SCM_PROVIDERS:
        return PROVIDER_SERVICE_CONTROL_MANAGER.casefold()
    if name:
        return name
    guid = recorded_provider_identity(provider_guid).casefold()
    if guid.startswith("{") and guid.endswith("}"):
        guid = guid[1:-1]
    return EVENT_PROVIDER_BY_GUID.get(guid, "").casefold()


def is_print_service_event(provider_name: str, provider_guid: str, channel: str) -> bool:
    source = resolved_event_provider(provider_name, provider_guid)
    if not source and not recorded_provider_identity(provider_guid):
        source = channel.partition("/")[0].strip().casefold()
    return PROVIDER_MESSAGE_FAMILIES.get(source) == "printservice"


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
    if parser == "windows-eventlog-evtx-native":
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


def rule_matched_fields(rule: Mapping[str, object], details: Mapping[str, object]) -> list[str]:
    fields: list[str] = []
    if rule.get("event_ids"):
        fields.append("event_id")
    if rule.get("categories"):
        fields.append("event_category")
    if rule.get("logon_types"):
        fields.append("logon_type")
    terms = {str(item).lower() for item in rule.get("terms", set())}
    if terms:
        for field in ("command_line", "script_block_text", "process_name", "new_process_name", "raw_preview", "data"):
            value = details.get(field)
            text = json.dumps(value, ensure_ascii=False, sort_keys=True).lower() if isinstance(value, Mapping) else str(value or "").lower()
            if any(term in text for term in terms):
                fields.append(field)
    return sorted(set(fields))


def int_text(value: object) -> int | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def record_sequence_gaps(
    record_ids_by_channel: Mapping[tuple[str, str], Iterable[int]], limit: int = 50
) -> tuple[list[dict[str, object]], int]:
    """``(first ``limit`` gaps, total gap count)`` of the record ids of each (channel, computer)."""
    gaps: list[dict[str, object]] = []
    total = 0
    for (channel, computer), record_ids in sorted(record_ids_by_channel.items()):
        unique_ids = sorted(set(record_ids))
        for previous, current in itertools.pairwise(unique_ids):
            if current - previous <= 1:
                continue
            total += 1
            if len(gaps) < limit:
                gaps.append(
                    {
                        "channel": channel,
                        "computer": computer,
                        "after_record_id": previous,
                        "before_record_id": current,
                        "missing_count": current - previous - 1,
                    }
                )
    return gaps, total


def strip_namespace(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def child_by_name(node: ET.Element | None, name: str) -> ET.Element | None:
    if node is None:
        return None
    for child in list(node):
        if strip_namespace(child.tag) == name:
            return child
    return None


def text_from_child(node: ET.Element | None, name: str) -> str:
    child = child_by_name(node, name)
    return (child.text or "").strip() if child is not None else ""


def attr_from_child(node: ET.Element | None, name: str, attribute: str) -> str:
    child = child_by_name(node, name)
    return str(child.attrib.get(attribute, "")) if child is not None else ""


def event_data_values(node: ET.Element | None) -> dict[str, str]:
    values: dict[str, str] = {}
    if node is None:
        return values
    for index, child in enumerate(list(node)):
        if strip_namespace(child.tag) != "Data":
            continue
        key = str(child.attrib.get("Name") or f"Data{index}")
        values[key] = (child.text or "").strip()
    return values


def event_data_items(node: ET.Element | None) -> list[dict[str, str]]:
    """Every ``EventData/Data`` element in document order: ``Name`` (``""`` when unnamed) and value."""
    if node is None:
        return []
    return [
        {"name": str(child.attrib.get("Name") or ""), "value": (child.text or "").strip()}
        for child in list(node)
        if strip_namespace(child.tag) == "Data"
    ]


def duplicate_event_data_names(items: Sequence[Mapping[str, str]]) -> list[str]:
    """Non-empty Data names that occur more than once (single-value fields keep only the last)."""
    counts = Counter(str(item.get("name") or "") for item in items)
    return sorted(name for name, count in counts.items() if name and count > 1)


def user_data_leaf_values(node: ET.Element) -> list[tuple[str, str]]:
    """(local name, text) of the text-bearing leaf elements under ``node``."""
    return [
        (strip_namespace(child.tag), (child.text or "").strip())
        for child in node.iter()
        if child is not node and len(child) == 0 and (child.text or "").strip()
    ]


def prefixed_xml_values(node: ET.Element, prefix: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for index, child in enumerate(node.iter()):
        if child is node:
            continue
        text = (child.text or "").strip()
        if not text:
            continue
        key = f"{prefix}.{strip_namespace(child.tag)}.{index}"
        values[key] = text
    return values
