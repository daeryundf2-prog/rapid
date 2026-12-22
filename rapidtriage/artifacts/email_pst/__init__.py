"""Outlook PST/OST rows via pffexport/readpst output, plus ICS and vCard parsing (plan r2 §3.2 M2).

``email_external.run_email_external_parse`` runs libpff ``pffexport`` or libpst ``readpst``
(when one is on PATH) into a temporary folder; this module normalises that export tree into
``email-message``, ``email-attachment``, ``calendar-event`` and ``contact`` rows and always
adds one ``email-container-inventory`` row per container with the tool status. Without a
tool the inventory row carries the Korean reason and ``/doctor`` shows ``tools:email-pst``.

``.ics`` files are parsed in pure Python (RFC 5545 VEVENT) into ``calendar-event`` rows.
The pffexport text-file labels (``OutlookHeaders.txt``, ``Recipients.txt``, ``Appointment.txt``,
``Contact.txt``) are matched by lower-cased label aliases; parsing is bounded and a damaged
item is skipped with a counted error instead of stopping the run.
"""

from __future__ import annotations

from ...core.triage_rules.email import folder_is_deleted
from .calendar import fallback_utc_offset, parse_ics_events, parse_ics_time
from .constants import DST_TZ_RULES, EXPORT_ITEM_LIMIT, MAX_TOOL_TIMEOUT
from .containers import (
    collect_ics_file,
    collect_outlook_container,
    container_inventory,
    tool_timeout,
)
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
    "fallback_utc_offset",
    "file_attachment",
    "folder_is_deleted",
    "mbox_message",
    "message_records",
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
