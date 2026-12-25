"""Windows system artifacts: tasks, Defender, WER, WMI, USB, web servers and related stores."""

from __future__ import annotations

from ..._shared import read_prefix
from .app_activity import (
    build_activity_style_row_records,
    collect_activity_notification_uwp_artifacts,
)
from .constants import WMI_SCAN_LIMIT
from .defender import DEFENDER_SUPPORT_ROOT, collect_defender_support
from .explorer_cache import collect_explorer_cache_artifacts
from .network import (
    HOSTS_MAX_BYTES,
    collect_hosts_file,
    hosts_redirect_kind,
    hosts_risk_flags,
)
from .profile_attribution import windows_user_profile_attribution
from .provider import WindowsSystemArtifactsProvider
from .remote_control import (
    REMOTE_CONTROL_PRODUCTS,
    REMOTE_CONTROL_SCAN_LIMIT,
    remote_control_log_time,
    remote_control_product_for_path,
    remote_control_risk_flags,
    remote_control_session_profile,
    teamviewer_connection_sessions,
)
from .review import system_core_accuracy_gates
from .setupapi_usb import collect_setupapi_usb_artifacts, parse_setupapi_usb_entries
from .sqlite_inventory import (
    normalize_sqlite_time_value,
    sqlite_normalized_timeline_samples,
    sqlite_schema_inventory,
)
from .strings import (
    IP_RE,
    URL_RE,
    _extract_ascii_strings_python,
    _extract_utf16_strings_python,
    _string_extraction_native,
    extract_ascii_strings,
    extract_utf16_strings,
    unique_strings,
)
from .tasks import TASKS_ROOT, collect_task_scheduler
from .trusted_diff import build_system_trusted_diff
from .values import decode_text_auto, parse_key_value_file, preview_text
from .web_logs import web_request_basename_sources
from .webshell import (
    collect_webshell_and_server_log_artifacts,
    webshell_semantic_profile,
)
from .wer import collect_wer_reports, parse_minidump_header, wer_time_to_iso
from .wmi import (
    WMI_PERSISTENCE_CANDIDATE_LIMIT,
    WMI_PERSISTENCE_CLASS_MARKERS,
    collect_wmi_repository,
    wmi_persistence_candidates,
    wmi_repository_string_occurrences,
)
from .zone_identifier import ZONE_IDENTIFIER_PATTERN, collect_zone_identifier_ads

__all__ = [
    "DEFENDER_SUPPORT_ROOT",
    "HOSTS_MAX_BYTES",
    "IP_RE",
    "REMOTE_CONTROL_PRODUCTS",
    "REMOTE_CONTROL_SCAN_LIMIT",
    "TASKS_ROOT",
    "URL_RE",
    "WMI_PERSISTENCE_CANDIDATE_LIMIT",
    "WMI_PERSISTENCE_CLASS_MARKERS",
    "WMI_SCAN_LIMIT",
    "ZONE_IDENTIFIER_PATTERN",
    "WindowsSystemArtifactsProvider",
    "_extract_ascii_strings_python",
    "_extract_utf16_strings_python",
    "_string_extraction_native",
    "build_activity_style_row_records",
    "build_system_trusted_diff",
    "collect_activity_notification_uwp_artifacts",
    "collect_defender_support",
    "collect_explorer_cache_artifacts",
    "collect_hosts_file",
    "collect_setupapi_usb_artifacts",
    "collect_task_scheduler",
    "collect_webshell_and_server_log_artifacts",
    "collect_wer_reports",
    "collect_wmi_repository",
    "collect_zone_identifier_ads",
    "decode_text_auto",
    "extract_ascii_strings",
    "extract_utf16_strings",
    "hosts_redirect_kind",
    "hosts_risk_flags",
    "normalize_sqlite_time_value",
    "parse_key_value_file",
    "parse_minidump_header",
    "parse_setupapi_usb_entries",
    "preview_text",
    "read_prefix",
    "remote_control_log_time",
    "remote_control_product_for_path",
    "remote_control_risk_flags",
    "remote_control_session_profile",
    "sqlite_normalized_timeline_samples",
    "sqlite_schema_inventory",
    "system_core_accuracy_gates",
    "teamviewer_connection_sessions",
    "unique_strings",
    "web_request_basename_sources",
    "webshell_semantic_profile",
    "wer_time_to_iso",
    "windows_user_profile_attribution",
    "wmi_persistence_candidates",
    "wmi_repository_string_occurrences",
]
