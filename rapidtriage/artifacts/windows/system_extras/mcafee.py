"""McAfee Endpoint Security and VirusScan detection logs."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import read_prefix
from .values import (
    base_details,
    decode_text,
    file_size,
    iter_lines,
    make_record,
    sha256_of,
)

MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_LOG_LINES = 500_000

MCAFEE_LOG_NAMES = frozenset(
    {
        "onaccessscanlog.txt",
        "ondemandscanlog.txt",
        "accessprotectionlog.txt",
        "bufferoverflowprotectionlog.txt",
        "emailondeliverylog.txt",
    }
)
AV_TIME = re.compile(
    r"^\s*(?P<date>\d{1,2}/\d{1,2}/\d{4}|\d{4}-\d{2}-\d{2})[ \tT]+(?:(?P<ampm_first>오전|오후)[ \t]*)?"
    r"(?P<time>\d{1,2}:\d{2}:\d{2})(?:[.,](?P<fraction>\d{1,6}))?(?:[ \t]*(?P<ampm>AM|PM|am|pm|오전|오후))?"
)
SLASH_DATE = re.compile(r"(?m)^[^\S\n]*(?P<first>\d{1,2})/(?P<second>\d{1,2})/\d{4}\b")
AV_NEGATIVE = re.compile(r"(?i)\bno (?:threats?|detections?|infections?|viruses)\b|\b0 (?:threats?|detections?|infected)\b|not found|탐지되지 않")
AV_DETECTION_TERMS = (
    "detected",
    "quarantin",
    "deleted",
    "cleaned",
    "blocked",
    "would be blocked",
    "access denied",
    "infected",
    "trojan",
    "탐지",
    "격리",
    "차단",
    "삭제",
)
AV_ACTIONS = (
    ("would be blocked", "would-block", "차단 예정(보고 모드)"),
    ("quarantin", "quarantined", "격리"),
    ("cleaned", "cleaned", "치료"),
    ("deleted", "deleted", "삭제"),
    ("blocked", "blocked", "차단"),
    ("access denied", "blocked", "차단"),
    ("격리", "quarantined", "격리"),
    ("차단", "blocked", "차단"),
    ("삭제", "deleted", "삭제"),
    ("detected", "detected", "탐지"),
    ("탐지", "detected", "탐지"),
)
WINDOWS_PATH = re.compile(r"(?i)^[a-z]:\\")
# A path inside free text ends at its file extension (ENS lines continue with "contains ...").
TEXT_PATH = re.compile(r"(?i)\b[a-z]:\\[^\t\r\n\"<>|*?:]*?\.[a-z0-9]{1,8}(?=$|[\s,;)\]])")
DRIVE_PATH_REST = re.compile(r"(?i)\b[a-z]:\\[^\s]*")
AV_THREAT_PATTERNS = (
    re.compile(r"(?i)threat\s*name\s*[:=]\s*(?P<threat>[^\t,;]+)"),
    re.compile(r"(?i)\bthreat\s*[:=]\s*(?P<threat>[^\t,;]+)"),
    re.compile(r"(?i)\bcontains\s+(?:the\s+)?(?P<threat>[A-Za-z0-9!_./:-]+(?:\s+\([^)]{1,60}\))?)"),
    re.compile(r"(?i)\bdetected\s+(?:as\s+)?(?P<threat>[A-Za-z0-9!_./:-]{3,}(?:\s+\([^)]{1,60}\))?)"),
)
AV_USER = re.compile(r"(?i)(?:<(?P<angle>[^<>\\]{1,64}(?:\\[^<>]{1,64})?)>|\b(?P<domain>(?:NT AUTHORITY|[A-Z0-9][A-Z0-9_.-]{0,30})\\[^\s\t\\]{1,64}))")


def slash_date_order(text: str) -> str:
    """Order of the ``n/n/yyyy`` dates of one log: McAfee writes the system locale's format without naming it.

    One date with a number above 12 settles the whole file; without one the usual month-first order is only assumed.
    """
    first_max = second_max = 0
    for match in SLASH_DATE.finditer(text):
        first_max = max(first_max, int(match.group("first")))
        second_max = max(second_max, int(match.group("second")))
    if first_max > 12 and second_max > 12:
        return "inconsistent"
    return "day-first" if first_max > 12 else "month-first" if second_max > 12 else "month-first-assumed"


def av_time_text(match: re.Match[str], date_order: str) -> str:
    date = match.group("date")
    if "/" in date:
        month, day, year = (int(part) for part in date.split("/"))
        if date_order == "day-first" or (date_order == "inconsistent" and month > 12):
            month, day = day, month
    else:
        year, month, day = (int(part) for part in date.split("-"))
    hour, minute, second = (int(part) for part in match.group("time").split(":"))
    ampm = (match.group("ampm") or match.group("ampm_first") or "").lower()
    if ampm in {"pm", "오후"} and hour < 12:
        hour += 12
    elif ampm in {"am", "오전"} and hour == 12:
        hour = 0
    try:
        stamp = f"{dt.date(year, month, day).isoformat()}T{dt.time(hour, minute, second).isoformat()}"
    except ValueError:
        return ""
    fraction = match.group("fraction")
    return f"{stamp}.{fraction[:6]}" if fraction else stamp


def without_paths(text: str) -> str:
    """``text`` without its file paths, whose folder names are neither accounts nor actions."""
    return DRIVE_PATH_REST.sub(" ", TEXT_PATH.sub(" ", text))


def av_account(text: str) -> str:
    match = AV_USER.search(text)
    return (match.group("angle") or match.group("domain") or "")[:130] if match else ""


def access_protection_fields(fields: list[str]) -> dict[str, str]:
    """Columns after date and time: status, user, process, trigger location, rule, action (plaso ``mcafee_protection``).

    The rule names a policy, never a threat."""
    _status, account, process, target, rule, operation = fields
    return {
        "threat_name": "",
        "object_path": target,
        "process_path": process,
        "account": account[:130],
        "rule_name": rule[:300],
        "blocked_operation": operation[:200],
    }


def mcafee_log_records(path: Path, provider: str) -> Iterable[ArtifactRecord]:
    product = "mcafee-ens" if path.name.lower().endswith("_activity.log") else "mcafee-virusscan"
    product_label = "McAfee Endpoint Security" if product == "mcafee-ens" else "McAfee VirusScan Enterprise"
    hashes = sha256_of(path)
    log_name = path.name
    text_value = decode_text(read_prefix(path, MAX_LOG_BYTES))
    date_order = slash_date_order(text_value)
    read_truncated = (file_size(path) or 0) > MAX_LOG_BYTES or text_value.count("\n") >= MAX_LOG_LINES
    for number, raw in iter_lines(text_value, MAX_LOG_LINES):
        line = raw.strip()
        lowered = without_paths(line).lower()
        if not line or not any(term in lowered for term in AV_DETECTION_TERMS) or AV_NEGATIVE.search(line):
            continue
        match = AV_TIME.match(line)
        if not match:
            continue
        stamp = av_time_text(match, date_order)
        rest = line[match.end() :].strip()
        fields = [field.strip() for field in rest.split("\t")] if "\t" in rest else []
        action, action_label = next(((code, label) for term, code, label in AV_ACTIONS if term in lowered), ("", ""))
        paths = [field for field in fields if WINDOWS_PATH.match(field)] if fields else TEXT_PATH.findall(rest)
        threat = ""
        for pattern in AV_THREAT_PATTERNS:
            found = pattern.search(rest)
            if found:
                threat = found.group("threat").strip()
                break
        if not threat and len(fields) >= 5:
            threat = next((field for field in reversed(fields) if field and not WINDOWS_PATH.match(field)), "")
        details = base_details(path, source_format="mcafee-log", hashes=False)
        details.update(
            {
                "source_hashes": hashes,
                "source_offset": number,
                "source_offset_unit": "line",
                "av_product": product,
                "av_product_label": product_label,
                "log_name": log_name,
                "log_read_truncated": read_truncated,
                "detected_at": stamp,
                "date_order": date_order if "/" in match.group("date") else "",
                "action": action,
                "action_label": action_label,
                "threat_name": threat[:200],
                "object_path": paths[-1] if paths else "",
                "process_path": paths[0] if len(paths) > 1 else "",
                "account": av_account(without_paths(rest)),
                "message": line[:1000],
                "field_extraction": "tab-separated" if fields else "heuristic",
                "timestamp": stamp,
                "timestamp_kind": "event" if stamp else "",
                "timestamp_timezone": "local-unknown" if stamp else "",
                "label": f"백신 탐지 로그({product_label})",
                "risk_flags": ["av-detection"],
                "evidence_note": "로그 시각은 현지 시각(시간대 표시 없음)입니다. 위협명·경로는 줄 텍스트에서 찾은 값이므로 원문(message)과 함께 확인하십시오.",
                "raw_preview": line[:500],
            }
        )
        if log_name.lower() == "accessprotectionlog.txt" and len(fields) == 6:
            details.update(access_protection_fields(fields))
        yield make_record(provider, "av-detection-log", path, details)
