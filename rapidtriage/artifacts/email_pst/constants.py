"""Export bounds, time zones, tool time formats and provider names."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable

PARSER_VERSION = "email-pst-normalizer-v1"
ICS_PARSER_VERSION = "ics-vevent-v1"
PROVIDER_NAME = "email-artifacts"
ICS_MAX_BYTES = 32 * 1024 * 1024
ICS_EVENT_LIMIT = 20_000
EXPORT_ITEM_LIMIT = 100_000
EXPORT_TEXT_LIMIT = 4 * 1024 * 1024
MAX_ENCLOSED_ITEM_DEPTH = 8
MBOX_MAX_BYTES = 512 * 1024 * 1024
BODY_PREVIEW_CHARS = 500
ATTACHMENT_HASH_LIMIT = 256 * 1024 * 1024
DEFAULT_TOOL_TIMEOUT = 900
MAX_TOOL_TIMEOUT = 4 * 3600
ITEM_DIR_RE = re.compile(
    r"^(?P<kind>Message|Email|Appointment|Meeting|Contact|Task|Note|Activity|DistributionList|Document|Item)(?P<number>\d{5})$",
    re.IGNORECASE,
)
# Deleted folders: ``folder_is_deleted`` / ``DELETED_FOLDER_NAMES`` live in core.triage_rules.email (shared with the rules).
# Outlook exports name Windows time zones in TZID; map the common ones to IANA names.
WINDOWS_TZ_NAMES = {
    "Korea Standard Time": "Asia/Seoul",
    "Tokyo Standard Time": "Asia/Tokyo",
    "China Standard Time": "Asia/Shanghai",
    "Taipei Standard Time": "Asia/Taipei",
    "Singapore Standard Time": "Asia/Singapore",
    "UTC": "UTC",
    "GMT Standard Time": "Europe/London",
    "W. Europe Standard Time": "Europe/Berlin",
    "Central Europe Standard Time": "Europe/Budapest",
    "Central European Standard Time": "Europe/Warsaw",
    "Romance Standard Time": "Europe/Paris",
    "Greenwich Standard Time": "Atlantic/Reykjavik",
    "Eastern Standard Time": "America/New_York",
    "US Eastern Standard Time": "America/Indiana/Indianapolis",
    "Central Standard Time": "America/Chicago",
    "Mountain Standard Time": "America/Denver",
    "US Mountain Standard Time": "America/Phoenix",
    "Pacific Standard Time": "America/Los_Angeles",
    "India Standard Time": "Asia/Kolkata",
    "SE Asia Standard Time": "Asia/Bangkok",
    "Arabian Standard Time": "Asia/Dubai",
}
# Fallback when the zoneinfo database is missing (Windows Python without the ``tzdata`` package):
# zones without daylight saving -> fixed UTC offset in minutes.
FIXED_TZ_OFFSETS = {
    "Asia/Seoul": 540,
    "Asia/Tokyo": 540,
    "Asia/Shanghai": 480,
    "Asia/Hong_Kong": 480,
    "Asia/Taipei": 480,
    "Asia/Singapore": 480,
    "Asia/Kolkata": 330,
    "Asia/Bangkok": 420,
    "Asia/Dubai": 240,
    "UTC": 0,
    "Etc/UTC": 0,
    "GMT": 0,
    "Etc/GMT": 0,
    "Atlantic/Reykjavik": 0,
    "America/Phoenix": -420,
}
# WHY: before these years the UTC offset of the zone was not constant (summer time or another standard time, IANA tz
# database: Seoul had summer time in 1987 and 1988), so an older timestamp stays unconverted.
FIXED_TZ_FIRST_YEAR = {
    "Asia/Seoul": 1989,
    "Asia/Tokyo": 1952,
    "Asia/Shanghai": 1992,
    "Asia/Hong_Kong": 1980,
    "Asia/Taipei": 1980,
    "Asia/Singapore": 1982,
    "Asia/Kolkata": 1946,
    "Asia/Bangkok": 1921,
    "Asia/Dubai": 1920,
    "Atlantic/Reykjavik": 1969,
    "America/Phoenix": 1968,
}
# Zones with daylight saving: (standard offset minutes, rule). "us" = US rule since 2007, "eu" = EU rule
# since 1996; other years are left unconverted (``timezone_status: unconverted``).
DST_TZ_RULES = {
    "America/New_York": (-300, "us"),
    "America/Indiana/Indianapolis": (-300, "us"),
    "America/Chicago": (-360, "us"),
    "America/Denver": (-420, "us"),
    "America/Los_Angeles": (-480, "us"),
    "Europe/London": (0, "eu"),
    "Europe/Berlin": (60, "eu"),
    "Europe/Paris": (60, "eu"),
    "Europe/Budapest": (60, "eu"),
    "Europe/Warsaw": (60, "eu"),
    "Europe/Amsterdam": (60, "eu"),
    "Europe/Madrid": (60, "eu"),
    "Europe/Rome": (60, "eu"),
    "Europe/Vienna": (60, "eu"),
    "Europe/Prague": (60, "eu"),
    "Europe/Zurich": (60, "eu"),
}
TOOL_REASON_MISSING = "외부 도구 없음 — pffexport(libpff)·readpst(libpst)가 PATH에 없어 메시지·약속·연락처를 풀지 않음(/doctor의 tools:email-pst 참고)"
ToolResolver = Callable[[str], str | None]
CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


TOOL_TIME_FORMATS = (
    "%b %d, %Y %H:%M:%S.%f",
    "%b %d, %Y %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
)
