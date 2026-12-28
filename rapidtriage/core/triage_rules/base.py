"""Triage-flag rule primitives (plan viewer-families §3.1).

A rule reads one row at a time (``apply(row, ctx)``) and returns a
:class:`RuleResult` or ``None``. Cross-row rules keep small per-row facts in
their own state while ``apply`` runs and emit their flags from
``finalize(ctx)`` once every source has been read (one pass over the run);
``prepare(ctx)`` runs once before the pass (thresholds, external sets).

Rows are wrapped in :class:`RowView`: ``kind`` is the source label the flag
is stored under (artifact kind, ``files:candidates``/``files:inventory`` or
``analysis:<analysis_id>``), ``index`` the record index readers use.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar

from ..command_terms import ENCODED_COMMAND
from ..evidence_zone import field_time_zone
from ..file_times import TimesByPath
from ..filetime import (
    LOCAL_TIMEZONE_LABELS,
    UNDECLARED_WALL_CLOCK_TIMEZONE,
    WALL_CLOCK_MAX_EAST,
    WALL_CLOCK_MAX_WEST,
    clock_in_window,
    is_date_only,
    iso_offset_seconds,
)

GRADES = ("A", "B", "C")
NO_FILE_TIME = "without_evidence_file_time"
LISTING_CUT = "file_listing_cut_at_the_limit"
LISTING_UNREAD = "file_listing_not_read"
LISTING_PARTIAL = "file_not_in_the_listing"
LISTING_WITHOUT_ORIGINS = "file_listing_without_time_origins"
ZONE_UNDETERMINED = "zone_undetermined_comparisons"
GRADE_RANK = {"A": 0, "B": 1, "C": 2}
EVIDENCE_TEXT_MAX = 300
EVENT_DATA_KEYS = ("event_data", "data", "user_data", "binxml_event_data_values_by_name", "event_data_values_by_name")

# WHY: ``parser`` of the artifact rows derived from an event of the same output (``eventlog.detections``).
BUILTIN_DETECTION_PARSER = "windows-eventlog-builtin-rulepack"

RowRef = tuple[str, int]


@dataclass(frozen=True)
class RuleResult:
    """One flag: ``evidence`` = the field values that triggered it (``{field: value}``)."""

    evidence: Mapping[str, object]
    note: str | None = None
    # Optional per-result grade cap (downgrade only): the flag gets the lower of the
    # catalogue grade and this one, e.g. carved log-only evidence capped at "B".
    grade: str | None = None


# --- row view ------------------------------------------------------------------


class RowView:
    """One row as rules see it (artifact row, files row or analysis row)."""

    __slots__ = ("_lower_event", "collection", "details", "index", "kind", "row", "source_kind", "type")

    def __init__(
        self,
        *,
        kind: str,
        collection: str,
        source_kind: str,
        index: int,
        row: Mapping[str, object],
        artifact_type: str | None = None,
    ) -> None:
        self.kind = kind
        self.collection = collection
        self.source_kind = source_kind
        self.index = index
        self.row = row
        details = row if collection == "files" else row.get("details")
        self.details: Mapping[str, object] = details if isinstance(details, Mapping) else {}
        self.type = artifact_type if artifact_type is not None else str(row.get("artifact_type") or "")
        self._lower_event: dict[str, object] | None = None

    @property
    def ref(self) -> RowRef:
        return (self.kind, self.index)

    def get(self, *keys: str) -> object:
        """First non-empty value among ``keys`` in the record fields (``details``; a files row's own keys), then EventData."""
        for key in keys:
            value = self.details.get(key)
            if not _empty(value):
                return value
        return self.ev(*keys) if self.collection == "artifacts" else None

    def text(self, *keys: str) -> str:
        value = self.get(*keys)
        if _empty(value) or isinstance(value, (Mapping, list, tuple)):
            return ""
        return str(value).strip()

    def event_fields(self) -> Mapping[str, object]:
        """EventData/UserData values by lower-case name without spaces."""
        if self._lower_event is None:
            merged: dict[str, object] = {}
            for key in EVENT_DATA_KEYS:
                data = self.details.get(key)
                if isinstance(data, Mapping):
                    for name, value in data.items():
                        if isinstance(value, list) and len(value) == 1:
                            value = value[0]
                        # WHY: some providers' event schema names fields with spaces (Defender 5007 "New Value").
                        merged.setdefault(str(name).lower().replace(" ", ""), value)
            self._lower_event = merged
        return self._lower_event

    def ev(self, *names: str) -> object:
        """First non-empty EventData/UserData value among ``names`` (without spaces, case-insensitive)."""
        fields = self.event_fields()
        for name in names:
            value = fields.get(name.lower())
            if not _empty(value) and value != "-":
                return value
        return None

    def ev_text(self, *names: str) -> str:
        value = self.ev(*names)
        return "" if _empty(value) or isinstance(value, (Mapping, list)) else str(value).strip()

    def raw(self, *paths: str) -> object:
        """First non-empty value of the source row kept under ``details.raw`` (``a.b`` paths, case-insensitive)."""
        raw = self.details.get("raw")
        if not isinstance(raw, Mapping):
            return None
        for path in paths:
            value: object = raw
            for part in path.split("."):
                if not isinstance(value, Mapping):
                    value = None
                    break
                lowered = part.lower()
                value = next((item for key, item in value.items() if str(key).lower() == lowered), None)
            if not _empty(value):
                return value
        return None

    def time(self, *keys: str) -> dt.datetime | None:
        """The first readable time among ``keys``; one whose zone the record leaves open is a wall clock (:data:`WALL_CLOCK`)."""
        for key in keys:
            value = self.get(key)
            moment = parse_time(value, self.time_zone(key))
            if moment is not None:
                return moment
        return None

    def time_zone(self, key: str) -> str:
        """Zone of an offset-free ``key``: the record's label or declaration. An event log export is read
        as UTC (``timestamp_utc_basis``), anything else without a statement as undetermined."""
        declared = field_time_zone(self.type, self.details, key)
        if declared and iso_offset_seconds(declared) is not None:
            return declared
        if self.collection == "files":
            return str(self.details.get("fs_timezone") or "UTC")
        if self.source_kind == "eventlog" or self.type in ("eventlog-event", "eventlog-detection"):
            return "UTC"
        return declared or UNDECLARED_WALL_CLOCK_TIMEZONE

    def number(self, *keys: str) -> float | None:
        return as_number(self.get(*keys))

    def flag(self, *keys: str) -> bool | None:
        return as_bool(self.get(*keys))

    def path(self) -> str:
        value = self.row.get("path") or self.details.get("source_path") or self.details.get("path")
        return str(value or "")

    def event_id(self) -> str:
        value = self.get("event_id", "eventId", "EventID")
        text = str(value or "").strip()
        return text.split(".")[0] if text else ""

    def channel(self) -> str:
        return self.text("channel", "Channel", "channel_family").lower()

    def provider(self) -> str:
        return self.text("provider_name", "ProviderName", "provider").lower()

    def is_duplicate(self) -> bool:
        """A second row of a counted event: a recovered EVTX copy of a live record, or the row a built-in
        detection rule adds beside its event. The rule pass skips it: the event is judged once, on its own row."""
        return as_bool(self.details.get("duplicate_of_live_record")) is True or (
            self.type == "eventlog-detection" and self.details.get("parser") == BUILTIN_DETECTION_PARSER
        )


def _empty(value: object) -> bool:
    return value is None or value == "" or value == [] or value == {}


# --- selection --------------------------------------------------------------------


@dataclass(frozen=True)
class Select:
    """Which rows a rule reads: collection + (artifact/analysis) kind + artifact type."""

    collections: frozenset[str] = frozenset({"artifacts"})
    kinds: frozenset[str] | None = None
    types: frozenset[str] | None = None
    prefixes: tuple[str, ...] = ()
    suffixes: tuple[str, ...] = ()

    def accepts(self, collection: str, source_kind: str, artifact_type: str) -> bool:
        if collection not in self.collections:
            return False
        if self.kinds is not None and source_kind not in self.kinds:
            return False
        if self.types is None and not self.prefixes and not self.suffixes:
            return True
        if self.types is not None and artifact_type in self.types:
            return True
        if self.prefixes and artifact_type.startswith(self.prefixes):
            return True
        return bool(self.suffixes) and artifact_type.endswith(self.suffixes)


def select(
    *,
    types: Iterable[str] | None = None,
    kinds: Iterable[str] | None = None,
    prefixes: Iterable[str] = (),
    suffixes: Iterable[str] = (),
    collections: Iterable[str] = ("artifacts",),
) -> Select:
    return Select(
        collections=frozenset(collections),
        kinds=frozenset(kinds) if kinds is not None else None,
        types=frozenset(types) if types is not None else None,
        prefixes=tuple(prefixes),
        suffixes=tuple(suffixes),
    )


EVENTLOG = select(kinds={"eventlog"}, types={"eventlog-event", "eventlog-detection"})


# --- rules ------------------------------------------------------------------------


RULE_CLASSES: dict[str, type[Rule]] = {}


def register(rule_id: str):
    """Class decorator: the implementation of catalogue rule ``rule_id``."""

    def wrap(cls: type[Rule]) -> type[Rule]:
        if rule_id in RULE_CLASSES:
            raise ValueError(f"duplicate triage rule implementation: {rule_id}")
        cls.rule_id = rule_id
        RULE_CLASSES[rule_id] = cls
        return cls

    return wrap


class Rule:
    """Base rule: ``selector`` picks rows; ``apply`` flags one row; ``finalize`` emits deferred flags."""

    rule_id: ClassVar[str] = ""
    selector: ClassVar[Select] = select()
    # WHY: evidence input the rule cannot judge without: ``incident-window``, ``file-listing`` or ``host-name``.
    needs: ClassVar[str] = ""

    def __init__(self, params: Mapping[str, Any] | None = None) -> None:
        self.params: dict[str, Any] = dict(params or {})

    def param(self, name: str, default: Any = None) -> Any:
        value = self.params.get(name, default)
        return default if value is None else value

    def accepts(self, collection: str, source_kind: str, artifact_type: str) -> bool:
        return self.selector.accepts(collection, source_kind, artifact_type)

    def missing_input(self, ctx: FlagContext) -> str:
        """The run-wide input this rule needed and did not get (``needs``), read after the pass; empty when it had all."""
        given = {
            "incident-window": ctx.has_incident_window,
            "file-listing": ctx.file_paths_known,
            "host-name": any(ctx.hostnames),
        }
        return self.needs if self.needs and not given[self.needs] else ""

    def prepare(self, ctx: FlagContext) -> None:
        """Called once before the pass."""

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        return iter(())


@dataclass
class FlagContext:
    """Run-wide inputs shared by the rules of one pass."""

    incident_start: dt.datetime | None = None
    incident_end: dt.datetime | None = None
    # Volume-relative, casefolded paths of the run's files (files output + MFT).
    file_paths: set[str] = field(default_factory=set)
    file_dirs: set[str] = field(default_factory=set)
    file_names: set[str] = field(default_factory=set)
    file_paths_known: bool = False
    hostnames: set[str] = field(default_factory=set)
    shared: dict[str, Any] = field(default_factory=dict)
    # WHY: a wall clock that only some UTC offsets put inside the incident window is counted, not decided.
    incident_undetermined: int = 0
    _undetermined: tuple[RowRef | None, set[dt.datetime]] = field(default_factory=lambda: (None, set()))

    def _count_undetermined(self, moment: dt.datetime, ref: RowRef | None) -> None:
        # WHY: several rules ask about one timestamp of a row, one row after the other; it is one time.
        if ref is None or ref != self._undetermined[0]:
            self._undetermined = (ref, set())
        if moment not in self._undetermined[1]:
            self._undetermined[1].add(moment)
            self.incident_undetermined += 1

    def in_incident(self, moment: dt.datetime | None, ref: RowRef | None = None) -> bool:
        """Whether ``moment``, a time of the row ``ref``, lies in the incident window."""
        if moment is None or (self.incident_start is None and self.incident_end is None):
            return False
        if is_wall_clock(moment):
            inside = clock_in_window(moment, self.incident_start, self.incident_end, day_only=is_day_only(moment))
            if inside is None:
                self._count_undetermined(moment, ref)
            return bool(inside)
        if self.incident_start is not None and moment < self.incident_start:
            return False
        return not (self.incident_end is not None and moment > self.incident_end)

    @property
    def has_incident_window(self) -> bool:
        return self.incident_start is not None or self.incident_end is not None

    def file_missing(self, raw_path: str) -> bool | None:
        """``True`` when a system-volume path is absent from the run's file listing although its folder
        was listed (``False``: listed; ``None``: cannot tell -- other volume, folder never listed)."""
        if not self.file_paths_known:
            return None
        drive, rest = split_windows_path(raw_path)
        if not rest or drive not in ("", "c", "volume"):
            return None
        if rest in self.file_paths:
            return False
        parent = rest.rsplit("\\", 1)[0] if "\\" in rest else ""
        return True if parent and parent in self.file_dirs else None


def shortcut_key(path: str) -> str:
    return path.replace("/", "\\").casefold()


def shortcut_written(row: RowView, ctx: FlagContext) -> dt.datetime | None:
    """When a shortcut file was last written: its own time, else the time the file listing of the image gives."""
    return row.time("modified_at") or evidence_file_time(row, ctx)


def evidence_file_time(row: RowView, ctx: FlagContext) -> dt.datetime | None:
    """When the evidence says the file of ``row`` was last modified; ``None`` when it does not say.

    WHY: a collector's row has the time of the file it read. For a file taken out of an image or a folder of copies that can
    be the time of the copying, and a comparison with it finds an anomaly of the analysis, not of the evidence."""
    return file_mtimes(ctx).of_row(row.path())


def file_mtimes(ctx: FlagContext) -> TimesByPath[dt.datetime]:
    """The times the file listing gives (``engine._files_context``); empty for a pass without one."""
    return ctx.shared.get("file_mtimes") or TimesByPath()


def count_without_file_time(ctx: FlagContext, rule_id: str, path: str) -> None:
    """State that ``rule_id`` had no time of the evidence for the file ``path``: the evidence has none, or the listing did not say."""
    times = file_mtimes(ctx)
    listed = times.file_of_row(path) in times
    count_not_compared(ctx, rule_id, key=NO_FILE_TIME if listed else str(ctx.shared.get("file_listing_gap") or NO_FILE_TIME))


def count_not_compared(ctx: FlagContext, rule_id: str, *, key: str = NO_FILE_TIME, count: int = 1) -> None:
    """State that ``rule_id`` left a comparison out, for the run summary (``stage.limit_messages``)."""
    limits = ctx.shared.setdefault("rule_limits", {}).setdefault(rule_id, {})
    limits[key] = limits.get(key, 0) + count


# --- value helpers -------------------------------------------------------------------

_FRACTION = re.compile(r"(\.\d{6})\d+")
_EPOCH_UTC = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


class _WallClock(dt.tzinfo):
    """Zone of a time whose UTC offset the evidence does not record: ordered by its own digits, never an instant."""

    def utcoffset(self, moment: dt.datetime | None) -> dt.timedelta:
        return dt.timedelta(0)

    def dst(self, moment: dt.datetime | None) -> dt.timedelta | None:
        return None

    def tzname(self, moment: dt.datetime | None) -> str:
        return UNDECLARED_WALL_CLOCK_TIMEZONE


WALL_CLOCK = _WallClock()
DAY_ONLY = _WallClock()
"""Zone of a recorded day: its midnight orders it, but the record holds no hour."""
_DAY = dt.timedelta(days=1)


def is_wall_clock(moment: dt.datetime) -> bool:
    return isinstance(moment.tzinfo, _WallClock)


def is_day_only(moment: dt.datetime) -> bool:
    return moment.tzinfo is DAY_ONLY


def comparable(one: dt.datetime, other: dt.datetime) -> bool:
    """Whether the distance of two times is known: both instants, or both read from one kind of clock."""
    return is_wall_clock(one) == is_wall_clock(other) and not is_day_only(one) and not is_day_only(other)


def parse_time(value: object, zone: str | None = None) -> dt.datetime | None:
    """ISO-8601 text (``Z``, 7-digit fractions) or epoch seconds -> aware UTC datetime. Text without an
    offset is UTC, or a wall clock when ``zone`` is a label of an undetermined zone. A time read for a record
    (``zone`` given) whose text is a date alone is that day (:data:`DAY_ONLY`)."""
    if isinstance(value, dt.datetime):
        return value
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number <= 0:
            return None
        if number > 1e14:  # microseconds
            number /= 1e6
        elif number > 1e11:  # milliseconds
            number /= 1e3
        try:
            return _EPOCH_UTC + dt.timedelta(seconds=number)
        except OverflowError:
            return None
    text = str(value).strip()
    if len(text) < 10 or not text[:4].isdigit():
        return None
    text = text.replace(" ", "T", 1) if len(text) > 10 and text[10] == " " else text
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = _FRACTION.sub(r"\1", text)
    try:
        moment = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        undetermined = WALL_CLOCK if zone in LOCAL_TIMEZONE_LABELS else dt.timezone.utc
        if zone and (seconds := iso_offset_seconds(zone)) is not None:
            undetermined = dt.timezone(dt.timedelta(seconds=seconds))
        moment = moment.replace(tzinfo=DAY_ONLY if zone is not None and is_date_only(text) else undetermined)
    if moment.year < 1971:
        return None  # 1601/1970 placeholders are "no time"
    if is_wall_clock(moment):
        return moment
    try:
        return moment.astimezone(dt.timezone.utc)
    except OverflowError:
        return None


def parse_local_time(value: object) -> dt.datetime | None:
    """EXIF-style local time (``YYYY:MM:DD HH:MM:SS``, no zone) as a naive datetime."""
    if value is None:
        return None
    text = str(value).strip()
    match = re.match(r"^(\d{4})[:\-](\d{2})[:\-](\d{2})[ T](\d{2}):(\d{2}):(\d{2})", text)
    if not match:
        return None
    try:
        return dt.datetime(*(int(part) for part in match.groups()))
    except ValueError:
        return None


def iso(moment: dt.datetime | None) -> str | None:
    return moment.isoformat() if moment is not None else None


def as_number(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).strip())
    except ValueError:
        return None


def as_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1", "y"}:
            return True
        if lowered in {"false", "no", "0", "n", ""}:
            return False
    return None


def as_list(value: object) -> list[object]:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def short(value: object) -> object:
    """Evidence value: strings cut to ``EVIDENCE_TEXT_MAX`` characters, lists to 10 items."""
    if isinstance(value, str):
        return value if len(value) <= EVIDENCE_TEXT_MAX else value[:EVIDENCE_TEXT_MAX] + "…"
    if isinstance(value, (list, tuple)):
        return [short(item) for item in list(value)[:10]]
    if isinstance(value, dt.datetime):
        if is_day_only(value):
            return value.date().isoformat()
        return value.replace(tzinfo=None).isoformat() if is_wall_clock(value) else value.isoformat()
    return value


def evidence(**values: object) -> dict[str, object]:
    return {key: short(value) for key, value in values.items() if not _empty(value)}


# --- network / mail helpers --------------------------------------------------------------

_IP_PORT = re.compile(r"(?:\[([0-9a-fA-F:.%\w]+)\](?::\d+)?|((?:::ffff:)?[0-9.]+):\d*)", re.IGNORECASE)


def clean_ip(value: object) -> str:
    """An IP from ``1.2.3.4``, ``1.2.3.4:3389``, ``[::1]:3389``, ``::ffff:1.2.3.4``; ``""`` when not an IP."""
    text = str(value or "").strip()
    if not text or text == "-":
        return ""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        match = _IP_PORT.fullmatch(text)
        if not match:
            return ""
        try:
            address = ipaddress.ip_address(match.group(1) or match.group(2))
        except ValueError:
            return ""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def is_public_ip(value: object) -> bool:
    """True for a global unicast address (not RFC1918/loopback/link-local/CGNAT/reserved/unspecified)."""
    text = clean_ip(value)
    if not text:
        return False
    address = ipaddress.ip_address(text)
    return bool(address.is_global) and not address.is_multicast


_EMAIL_ADDRESS = re.compile(r"[A-Za-z0-9._%+'\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")


def email_domain(value: object) -> str:
    """Domain of the (last) address in a header value; ``""`` when none."""
    text = str(value or "")
    matches = _EMAIL_ADDRESS.findall(text)
    return matches[-1].lower().rstrip(".") if matches else ""


def org_domain(domain: str) -> str:
    """Registrable-ish domain: last two labels (three for ``co.kr``-style second levels)."""
    labels = [label for label in domain.lower().strip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    second = labels[-2]
    if second in {"co", "or", "ne", "go", "ac", "re", "com", "net", "org", "gov", "edu"} and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def url_host(value: object) -> str:
    text = str(value or "").strip().lower()
    match = re.match(r"^[a-z][a-z0-9+.\-]*://([^/?#:]+)", text)
    return match.group(1).strip(".") if match else ""


def host_matches(host: str, domains: Iterable[str]) -> str:
    """The listed domain ``host`` equals or is a subdomain of (``""`` when none)."""
    host = host.lower().strip(".")
    for domain in domains:
        domain = str(domain).lower().strip(".")
        if domain and (host == domain or host.endswith("." + domain)):
            return domain
    return ""


# --- path helpers -------------------------------------------------------------------

_VOLUME_PREFIX = re.compile(r"^.?\\?(?:\\volume\{[^}]*\}|\\device\\harddiskvolume\d+)\\", re.IGNORECASE)
_DRIVE = re.compile(r"^([a-z]):\\", re.IGNORECASE)


def split_windows_path(raw: object) -> tuple[str, str]:
    """``(drive, rest)``: drive letter (lowercase), ``"unc"``, ``"volume"`` or ``""``; ``rest`` casefolded, ``\\``-joined.

    ``%APPDATA%``, ``%LOCALAPPDATA%``, ``%TEMP%``, ``%PUBLIC%`` and the other user-folder variables in ``rest`` are the
    folders they name (``users\\%username%\\appdata\\local\\…``)."""
    drive, rest = _split_windows_path(raw)
    if "%" in rest:
        # WHY: one expansion for every reader: the catalogue exclusions (\appdata\local\microsoft\) and the user-writable markers
        # must see the same evidence text, else a REG_EXPAND_SZ autostart passed the markers and missed the exclusions.
        for variable, folder in _USER_FOLDER_VARIABLES:
            rest = rest.replace(variable, folder)
        rest = rest.lstrip("\\")
    return drive, rest


def _split_windows_path(raw: object) -> tuple[str, str]:
    text = str(raw or "").strip().strip('"').replace("/", "\\")
    if not text:
        return "", ""
    lowered = text.casefold()
    for prefix in ("\\\\?\\", "\\??\\"):
        if lowered.startswith(prefix):
            lowered = lowered[len(prefix):]
            if lowered.startswith("unc\\"):
                lowered = "\\\\" + lowered[4:]
            break
    if lowered.startswith("\\\\"):
        return "unc", lowered[2:]
    volume = _VOLUME_PREFIX.match(lowered)
    if volume:
        return "volume", lowered[volume.end():]
    drive = _DRIVE.match(lowered)
    if drive:
        return drive.group(1), lowered[3:]
    # WHY: evidence of XP ProfileList: ProfileImagePath is stored unexpanded as %SystemDrive%\Documents and Settings\….
    for env, value in (("%systemroot%\\", "windows\\"), ("%windir%\\", "windows\\"), ("%programfiles%\\", "program files\\"), ("%systemdrive%\\", "")):
        if lowered.startswith(env):
            return "c", value + lowered[len(env):]
    return "", lowered.lstrip("\\")


USER_WRITABLE_MARKERS = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
    "\\programdata\\",
    "\\perflogs\\",
    "\\windows\\temp\\",
    "\\desktop\\",
)


# WHY: artifacts (task actions, services and Run values) store these unexpanded; each always names a folder below a user
# profile, Public or ProgramData, so it carries the marker its expanded path would.
_USER_FOLDER_VARIABLES = (
    ("%appdata%\\", "\\users\\%username%\\appdata\\roaming\\"),
    ("%localappdata%\\", "\\users\\%username%\\appdata\\local\\"),
    ("%temp%\\", "\\users\\%username%\\appdata\\local\\temp\\"),
    ("%tmp%\\", "\\users\\%username%\\appdata\\local\\temp\\"),
    ("%userprofile%\\", "\\users\\%username%\\"),
    ("%homepath%\\", "\\users\\%username%\\"),
    ("%public%\\", "\\users\\public\\"),
    ("%programdata%\\", "\\programdata\\"),
    ("%allusersprofile%\\", "\\programdata\\"),
)


def user_writable_marker(raw: object, markers: Iterable[str] = USER_WRITABLE_MARKERS) -> str:
    """The user-writable path marker in ``raw`` (``""`` when none); ``%APPDATA%``, ``%TEMP%``, ``%PUBLIC%`` and the
    other user-folder variables count as the folders they name."""
    _drive, rest = split_windows_path(raw)
    if not rest:
        return ""
    probe = "\\" + rest
    for marker in markers:
        if marker in probe:
            return marker.strip("\\")
    return ""


# Persistence/service targets: ProgramData and Desktop hold legitimate service binaries too often.
PERSISTENCE_MARKERS = tuple(marker for marker in USER_WRITABLE_MARKERS if marker not in {"\\programdata\\", "\\desktop\\"})

SYSTEM_DIR_PREFIXES = ("windows\\", "program files\\", "program files (x86)\\")


def under_system_dir(raw: object) -> bool:
    _drive, rest = split_windows_path(raw)
    return rest.startswith(SYSTEM_DIR_PREFIXES)


LOLBINS = (
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "wscript",
    "cscript",
    "msiexec",
    "installutil",
    "regasm",
    "regsvcs",
    "msbuild",
    "wmic",
    "forfiles",
    "hh.exe",
    "cmstp",
)
ENCODED_POWERSHELL = re.compile(
    ENCODED_COMMAND.pattern + r"|frombase64string|\biex\b|invoke-expression|downloadstring|-encodedcommand",
    re.IGNORECASE,
)


def lolbin_in(text: str) -> str:
    lowered = text.lower()
    for name in LOLBINS:
        if re.search(rf"(?:^|[\\/\s\"']){re.escape(name)}(?:\.exe)?(?:[\s\"']|$)", lowered):
            return name
    return ""


def suspicious_command(text: str, markers: Iterable[str] = USER_WRITABLE_MARKERS) -> list[str]:
    """Reasons a command line looks like a dropper/persistence payload."""
    reasons: list[str] = []
    marker = user_writable_marker(text, markers)
    if marker:
        reasons.append(f"사용자 쓰기 경로({marker})")
    if ENCODED_POWERSHELL.search(text):
        reasons.append("인코딩/다운로드 PowerShell")
    lolbin = lolbin_in(text)
    if lolbin:
        reasons.append(f"LOLBin({lolbin})")
    lowered = text.lower()
    if "cmd" in lowered and re.search(r"cmd(?:\.exe)?\"?\s+/c", lowered):
        reasons.append("cmd /c")
    if lowered.lstrip('"').startswith("\\\\"):
        reasons.append("UNC 경로")
    return reasons


def base_name(raw: object) -> str:
    text = str(raw or "").replace("/", "\\").rstrip("\\")
    return text.rsplit("\\", 1)[-1].casefold() if text else ""


def extension(raw: object) -> str:
    name = base_name(raw)
    return name.rsplit(".", 1)[-1] if "." in name else ""


def fix_mojibake(text: str) -> str:
    """Undo a cp949/UTF-8 string that was decoded as Latin-1 (LNK NetBIOS names)."""
    if not text or all(ord(char) < 128 for char in text):
        return text
    try:
        raw = text.encode("latin-1")
    except UnicodeEncodeError:
        return text
    for codec in ("utf-8", "cp949"):
        try:
            return raw.decode(codec)
        except UnicodeDecodeError:
            continue
    return text


def hamming64(left: int, right: int) -> int:
    return (left ^ right).bit_count()


def hex_hash(value: object) -> int | None:
    text = str(value or "").strip().lower().removeprefix("0x")
    if not text or len(text) > 32 or any(char not in "0123456789abcdef" for char in text):
        return None
    return int(text, 16)


def hour_of(moment: dt.datetime, offset_hours: float = 0.0) -> int | None:
    """Local hour of an instant ``offset_hours`` from UTC; a wall clock already shows it, a recorded day has none."""
    if is_day_only(moment):
        return None
    if is_wall_clock(moment):
        return moment.hour
    return (moment + dt.timedelta(hours=offset_hours)).hour


def least_gap(later: dt.datetime, earlier: dt.datetime) -> float:
    """Seconds between two times, sign kept; the least that an unknown offset or an unknown hour allows."""
    low = high = later - earlier
    if is_wall_clock(later) != is_wall_clock(earlier):
        # WHY: a wall clock read as UTC lies up to 14 h after and up to 12 h before the instant it stands for.
        after, before = (WALL_CLOCK_MAX_EAST, WALL_CLOCK_MAX_WEST) if is_wall_clock(later) else (WALL_CLOCK_MAX_WEST, WALL_CLOCK_MAX_EAST)
        low, high = low - after, high + before
    if is_day_only(later):
        high += _DAY
    if is_day_only(earlier):
        low -= _DAY
    return low.total_seconds() if low > dt.timedelta(0) else min(0.0, high.total_seconds())


def window_groups(
    items: list[tuple[dt.datetime, RowRef]], window: dt.timedelta, minimum: int
) -> list[list[tuple[dt.datetime, RowRef]]]:
    """Runs where at least ``minimum`` items fall within ``window``, windows sharing an item joined
    (items sorted in place). Instants and wall clocks are grouped apart: their distance is not known.
    A recorded day has no place within a window."""
    if any(is_day_only(item[0]) for item in items):
        return window_groups([item for item in items if not is_day_only(item[0])], window, minimum)
    clocks = [item for item in items if is_wall_clock(item[0])]
    if clocks and len(clocks) < len(items):
        instants = [item for item in items if not is_wall_clock(item[0])]
        return window_groups(instants, window, minimum) + window_groups(clocks, window, minimum)
    items.sort(key=lambda item: item[0])
    runs: list[list[int]] = []
    start = 0
    for end in range(len(items)):
        while items[end][0] - items[start][0] > window:
            start += 1
        if end - start + 1 < minimum:
            continue
        if runs and start <= runs[-1][1]:
            runs[-1][1] = end
        else:
            runs.append([start, end])
    return [items[first : last + 1] for first, last in runs]
