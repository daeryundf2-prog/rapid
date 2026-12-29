"""Versions, file scopes, triage caps and EVTX binary layout of the Windows event log collector."""

from __future__ import annotations

import re

from ..._export_tables import TABLE_SUFFIXES

EVENT_LOG_ROOT = ("Windows", "System32", "winevt", "Logs")
PARSER_VERSION = "eventlog-normalized-v30"
PROVIDER_NAME = "windows-eventlog"
EVENT_EXPORT_SUFFIXES = {".xml", ".json", ".jsonl", ".ndjson", ".csv"} | TABLE_SUFFIXES
ETL_SUFFIXES = {".etl"}
EVENTLOG_SUFFIXES = EVENT_EXPORT_SUFFIXES | ETL_SUFFIXES | {".evtx", ".evt"}
# WHY: MPLog-*.log is evidence of Defender scan/detection/exclusion activity, UTF-16LE on a real host.
MPLOG_FILENAME_RE = re.compile(r"^mplog-.*\.log$", re.IGNORECASE)
MPLOG_DEFENDER_NAME_RE = re.compile(r"^mplog-\d{8}-\d{6}\b.*\.log$", re.IGNORECASE)
MPLOG_LINE_RE = re.compile(r"^(?P<time>\d{4}-\d{2}-\d{2}T[0-9:.]+Z?)\s+(?P<body>.+)$")
# WHY: in the MPLog format a path runs to the end of its field (``;``, ``, Key:``, another ``key:`` token or the line end):
# Windows paths hold spaces (C:\Program Files\...), and no path component holds a colon after a space.
MPLOG_PATH_RE = re.compile(r"[A-Za-z]:\\(?:(?!\s+[\w-]+:|,\s*[\w ]+:|;)[^\r\n])*")
MPLOG_PARSER_VERSION = "defender-mplog-v5"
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
EVENT_EXPORT_HINTS = ("event", "이벤트", "イベント", *EVENT_EXPORT_STRONG_HINTS)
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
        "taskcontent",  # WHY: evidence of the command a 4698/4702 task runs is at the end of its XML.
        "taskcontentnew",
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
    # WHY: a replaced .evt string must say so and keep its stored bytes also in the default (triage) collection.
    "evt_string_status",
    "evt_invalid_utf16_strings_hex",
)
# Pivot fields kept only when non-empty (consumers read them with .get()).
EVENTLOG_TRIAGE_PIVOT_KEYS = (
    "record_user_sid",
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
    "process_id_source",
    "record_process_id",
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


EVENTLOG_EXPORT_FAILED_LOCATIONS_MAX = 200
EVTX_RECORD_STATE_LIVE = "live"
EVTX_RECORD_STATE_SLACK = "slack-recovered"
EVTX_RECORD_STATE_INACTIVE = "inactive-chunk"
EVTX_RECORD_STATE_UNCHUNKED = "outside-chunk"
EVTX_RECORD_STATE_UNKNOWN = "chunk-activity-unknown"
# Record states that form the file's record-id sequence (slack and inactive
# chunk recoveries do not).
EVTX_SEQUENCED_RECORD_STATES = frozenset({EVTX_RECORD_STATE_LIVE, EVTX_RECORD_STATE_UNCHUNKED})
