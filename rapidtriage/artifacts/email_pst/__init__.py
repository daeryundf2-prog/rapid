"""Outlook PST/OST and .msg rows, plus ICS and vCard parsing.

``native`` turns the items ``core.pst`` reads into ``email-message``, ``email-attachment``, ``calendar-event`` and
``contact`` rows; ``pffexport`` and ``readpst`` do the same with the export folder of an external tool, used instead
when ``RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1`` and one is on PATH. Every container also gets one
``email-container-inventory`` row: the reader, the format version, the counts and what could not be read.
``native_msg`` gives the same rows for the one item of a ``.msg`` or ``.oft`` file, without an inventory row.

``.ics`` files are parsed in pure Python (RFC 5545 VEVENT) into ``calendar-event`` rows.
"""

from __future__ import annotations

from ...core.triage_rules.email import folder_is_deleted
from .calendar import fallback_utc_offset, parse_ics_events, parse_ics_time
from .constants import DST_TZ_RULES, EXPORT_ITEM_LIMIT, MAX_TOOL_TIMEOUT
from .containers import collect_ics_file, collect_outlook_container
from .external import external_tools_enabled, tool_timeout
from .inventory import container_inventory, damage_text
from .native_msg import enclosed_msg, msg_records
from .pffexport import normalize_pffexport_tree, pffexport_message
from .readpst import mbox_message, normalize_readpst_tree, split_mbox
from .records import (
    base_details,
    calendar_record,
    contact_record,
    file_attachment,
    message_records,
)
from .values import HEADER_POLICY, parse_tool_time, safe_folder

__all__ = [
    "DST_TZ_RULES",
    "EXPORT_ITEM_LIMIT",
    "HEADER_POLICY",
    "MAX_TOOL_TIMEOUT",
    "base_details",
    "calendar_record",
    "collect_ics_file",
    "collect_outlook_container",
    "contact_record",
    "container_inventory",
    "damage_text",
    "enclosed_msg",
    "external_tools_enabled",
    "fallback_utc_offset",
    "file_attachment",
    "folder_is_deleted",
    "mbox_message",
    "message_records",
    "msg_records",
    "normalize_pffexport_tree",
    "normalize_readpst_tree",
    "parse_ics_events",
    "parse_ics_time",
    "parse_tool_time",
    "pffexport_message",
    "safe_folder",
    "split_mbox",
    "tool_timeout",
]
