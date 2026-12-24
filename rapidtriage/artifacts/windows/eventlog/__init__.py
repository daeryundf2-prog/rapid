"""Windows event logs: EVTX records decoded natively, exported logs, ETL and MPLog files."""

from __future__ import annotations

from ..._shared import (
    counter_items,
    decode_utf16le_string,
    file_hashes,
    read_prefix,
    read_u16,
    read_u32,
    read_u64,
    sha256_text,
)
from ..evtx_engine import NativeEvtxChunkDecoder
from .binxml_decoder import (
    EVTX_NATIVE_DECODER_VERSION,
    EvtxChunkDecoder,
    EvtxDecodeError,
    render_evtx_element_xml,
)
from .binxml_tokens import parse_binxml_misc_token, parse_native_evtx_binxml
from .binxml_values import binxml_value_field_map
from .constants import (
    EVENTLOG_TRIAGE_IDENTITY_KEYS,
    EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
    EVENTLOG_TRIAGE_PIVOT_KEYS,
    EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
    EVTX_CHUNK_SIGNATURE,
    EVTX_CHUNK_SIZE,
    EVTX_FILE_HEADER_SIZE,
    EVTX_RECORD_STATE_INACTIVE,
    EVTX_RECORD_STATE_LIVE,
    EVTX_RECORD_STATE_SLACK,
    EVTX_RECORD_STATE_UNCHUNKED,
)
from .detections import build_builtin_detection_record, build_builtin_detection_records
from .evtx_profiles import (
    native_evtx_binxml_grammar_coverage_profile,
    native_evtx_commercial_uplift_evidence,
    native_evtx_core_accuracy_gates,
    native_evtx_native_parse_profile,
)
from .evtx_regions import (
    EvtxRecordSlot,
    NativeEvtxRecordCandidate,
    iter_evtx_chunk_record_slots,
)
from .exports import collect_xml_events, exported_event_xml_shape
from .indicators import native_evtx_promoted_fields
from .logon_sessions import logon_session_risk_flags
from .message_catalog import load_event_message_catalog
from .messages import event_message_template, render_event_message
from .native_records import (
    collect_native_evtx_events,
    evtx_record_id_position,
    native_evtx_decoded_parts,
    sanitize_event_data_keys,
)
from .normalize import details_from_mapping, normalize_event_details
from .provider import WindowsEventLogProvider
from .provider_identity import (
    PROVIDER_DEFENDER,
    PROVIDER_FIREWALL,
    PROVIDER_PRINT_SERVICE,
    PROVIDER_SECURITY_AUDITING,
    PROVIDER_SERVICE_CONTROL_MANAGER,
    PROVIDER_SYSMON,
    PROVIDER_TERMINAL_LSM,
    PROVIDER_WMI_ACTIVITY,
)
from .semantics import event_semantics_profile
from .structure_rows import native_evtx_record_candidate_record
from .summary import EventlogSummaryAccumulator
from .taxonomy import (
    CHANNEL_FAMILY_HINTS,
    EVENT_CATEGORY_LABELS_KO,
    EVENT_FAMILY_BY_CATEGORY,
    channel_family,
    event_category_for,
    inferred_event_family,
)
from .triage_projection import (
    count_triage_truncation,
    native_triage_projector,
    triage_eventlog_details,
    triage_truncation_fields,
)
from .trusted_diff import (
    build_evtx_message_rendering_diff,
    build_evtx_recovery_corpus_diff,
    build_evtx_trusted_tool_record_diff,
)
from .values import (
    EVTX_FILETIME_EPOCH,
    event_record,
    filetime_to_iso_100ns,
    normalize_timestamp,
)

__all__ = [
    "CHANNEL_FAMILY_HINTS",
    "EVENTLOG_TRIAGE_IDENTITY_KEYS",
    "EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS",
    "EVENTLOG_TRIAGE_PIVOT_KEYS",
    "EVENTLOG_TRIAGE_TEXT_MAX_CHARS",
    "EVENT_CATEGORY_LABELS_KO",
    "EVENT_FAMILY_BY_CATEGORY",
    "EVTX_CHUNK_SIGNATURE",
    "EVTX_CHUNK_SIZE",
    "EVTX_FILETIME_EPOCH",
    "EVTX_FILE_HEADER_SIZE",
    "EVTX_NATIVE_DECODER_VERSION",
    "EVTX_RECORD_STATE_INACTIVE",
    "EVTX_RECORD_STATE_LIVE",
    "EVTX_RECORD_STATE_SLACK",
    "EVTX_RECORD_STATE_UNCHUNKED",
    "PROVIDER_DEFENDER",
    "PROVIDER_FIREWALL",
    "PROVIDER_PRINT_SERVICE",
    "PROVIDER_SECURITY_AUDITING",
    "PROVIDER_SERVICE_CONTROL_MANAGER",
    "PROVIDER_SYSMON",
    "PROVIDER_TERMINAL_LSM",
    "PROVIDER_WMI_ACTIVITY",
    "EventlogSummaryAccumulator",
    "EvtxChunkDecoder",
    "EvtxDecodeError",
    "EvtxRecordSlot",
    "NativeEvtxChunkDecoder",
    "NativeEvtxRecordCandidate",
    "WindowsEventLogProvider",
    "binxml_value_field_map",
    "build_builtin_detection_record",
    "build_builtin_detection_records",
    "build_evtx_message_rendering_diff",
    "build_evtx_recovery_corpus_diff",
    "build_evtx_trusted_tool_record_diff",
    "channel_family",
    "collect_native_evtx_events",
    "collect_xml_events",
    "count_triage_truncation",
    "counter_items",
    "decode_utf16le_string",
    "details_from_mapping",
    "event_category_for",
    "event_message_template",
    "event_record",
    "event_semantics_profile",
    "evtx_record_id_position",
    "exported_event_xml_shape",
    "file_hashes",
    "filetime_to_iso_100ns",
    "inferred_event_family",
    "iter_evtx_chunk_record_slots",
    "load_event_message_catalog",
    "logon_session_risk_flags",
    "native_evtx_binxml_grammar_coverage_profile",
    "native_evtx_commercial_uplift_evidence",
    "native_evtx_core_accuracy_gates",
    "native_evtx_decoded_parts",
    "native_evtx_native_parse_profile",
    "native_evtx_promoted_fields",
    "native_evtx_record_candidate_record",
    "native_triage_projector",
    "normalize_event_details",
    "normalize_timestamp",
    "parse_binxml_misc_token",
    "parse_native_evtx_binxml",
    "read_prefix",
    "read_u16",
    "read_u32",
    "read_u64",
    "render_event_message",
    "render_evtx_element_xml",
    "sanitize_event_data_keys",
    "sha256_text",
    "triage_eventlog_details",
    "triage_truncation_fields",
]
