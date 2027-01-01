"""The process and account an event is about, apart from those that wrote the record.

``System/Execution`` and ``System/Security`` name the process and account that logged the event: PID 4 for every
Security 4688, the Sysmon service (S-1-5-18) for every Sysmon event. The process and account the event reports are in
its EventData.
"""

from __future__ import annotations

import re
from collections.abc import Callable

NULL_SID = "S-1-0-0"
SERVICE_ACCOUNT_BY_SID = {"S-1-5-18": "system", "S-1-5-19": "local service", "S-1-5-20": "network service"}
PROCESS_CREATED_EVENT_ID = "4688"
# WHY: evidence: the SID must come from the same side of the event as the name it is shown with.
SID_FIELDS_BY_NAME_SOURCE = {
    "TargetUserName": ("TargetUserSid", "TargetSid"),
    "SubjectUserName": ("SubjectUserSid",),
}


def event_user_sid(pick: Callable[..., str], user_name: str, name_source: str, header_sid: str) -> dict[str, str]:
    """``user_sid`` of the named account, and ``record_user_sid`` when another account logged the event."""
    header_sid = _account_sid(header_sid)
    if user_name:
        sid = _first_sid(pick, SID_FIELDS_BY_NAME_SOURCE.get(name_source, ("UserSid",)))
        if not sid:
            account = user_name.rsplit("\\", 1)[-1].casefold()
            sid = header_sid if SERVICE_ACCOUNT_BY_SID.get(header_sid, account) == account else ""
    else:
        sid = header_sid or _first_sid(pick, ("TargetUserSid", "SubjectUserSid", "UserSid"))
    return {"user_sid": sid, **({"record_user_sid": header_sid} if header_sid and header_sid != sid else {})}


def _account_sid(value: str) -> str:
    # WHY: export format: the cell is the bare SID, "%{S-1-...}" as the record stores it, or the SID with its name in brackets.
    match = re.fullmatch(r"\s*(?:%?\{)?(S-1-(?:[0-9]+|0x[0-9a-f]+)(?:-[0-9]+)+)\}?(?:\s*\(.*\))?\s*", value, re.IGNORECASE)
    return "" if match is None or match[1].upper() == NULL_SID else match[1]


def _first_sid(pick: Callable[..., str], names: tuple[str, ...]) -> str:
    return next((sid for name in names if (sid := _account_sid(pick(name)))), "")


def event_process_id(
    pick: Callable[..., str], event_id: str, header_pid: str, *, header_is_apart: bool, names_process: bool
) -> dict[str, str]:
    """``process_id`` (decimal) of the process the event reports, with its source.

    A record whose event names a process but not its ID gets no ``process_id``: the writer's ID would read as that
    process's. ``record_process_id`` keeps the writer's. ``header_is_apart`` is false for flat exports, where the
    process ID column may be either.
    """
    if event_id == PROCESS_CREATED_EVENT_ID:
        # WHY: Security 4688 schema: NewProcessId is the created process, ProcessId its creator.
        own = pick("NewProcessId")
    elif header_is_apart:
        own = pick("ProcessId")
    else:
        own = header_pid
    if own:
        result = {"process_id": _decimal(own), "process_id_source": "event-data" if header_is_apart else "export-column"}
    elif header_pid and not names_process:
        result = {"process_id": header_pid, "process_id_source": "record-header"}
    else:
        result = {"process_id": ""}
    if header_is_apart and header_pid and header_pid != result["process_id"]:
        result["record_process_id"] = header_pid
    return result


def _decimal(value: str) -> str:
    text = value.strip()
    if text.lower().startswith("0x"):
        try:
            return str(int(text, 16))
        except ValueError:
            return text
    return text
