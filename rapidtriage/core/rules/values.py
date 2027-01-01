"""Term, timestamp and hash normalization shared by rule parsing and matching."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from ..filetime import (
    FILETIME_TICKS_PER_SECOND,
    clock_in_window,
    datetime_to_filetime,
    event_timestamp_utc_ticks,
    is_date_only,
    precise_time_value,
)
from ..provider_progress import raise_if_stage_cancelled
from ..stream_digest import update_digests
from ..textnorm import normalize_search_term
from .model import Rule, RuleConfigError

if TYPE_CHECKING:
    from ..timeline.field_map import TimelineField

# Rule IOC hashes: MD5, SHA-1 or SHA-256 (indicator rows carry all three;
# file content matching compares SHA-256 only).
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
# WHY: chat evidence writes a link as "<https://host|label>", so "|" ends a URL directly after "<"; elsewhere it is part of the URL.
URL_RE = re.compile(
    r"https?://(?:(?:(?<=<http://)|(?<=<https://))[^\s\]\[\)\(\}\{\"'<>|]+"
    r"|(?<!<http://)(?<!<https://)[^\s\]\[\)\(\}\{\"'<>]+)",
    re.IGNORECASE,
)
DOMAIN_LITERAL_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def is_domain_literal(value: str) -> bool:
    return bool(DOMAIN_LITERAL_RE.fullmatch(value)) and " " not in value and "/" not in value


def dedupe_rules(rules: Sequence[Rule]) -> list[Rule]:
    deduped: list[Rule] = []
    seen: set[tuple[object, ...]] = set()
    for rule in rules:
        key = (rule.id, rule.keywords, rule.hashes, rule.domains, rule.urls, rule.match_all)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(rule)
    return deduped


def match_urls(needles: Sequence[str], urls: Sequence[str], texts: Sequence[str]) -> list[str]:
    matched: list[str] = []
    for needle in needles:
        folded = normalize_search_term(needle)
        if any(folded in url for url in urls):
            matched.append(needle)
            continue
        if any(folded in text for text in texts):
            matched.append(needle)
    return matched


_DAY_LAST_TICK = 86_400 * FILETIME_TICKS_PER_SECOND - 1


def matches_timestamp(timestamp: str | None, rule: Rule, *, zone_unknown: bool = False) -> bool | None:
    """Whether the time of a record meets the date conditions; ``None`` when only its unknown zone decides."""
    if not any((rule.date_after, rule.date_before, rule.date_on)):
        return True
    if not timestamp:
        return False
    parsed = parse_timestamp(timestamp)
    if parsed is None:
        return False
    if zone_unknown:
        return _wall_clock_matches(parsed, rule, day_only=is_date_only(timestamp))
    start = _time_ticks(timestamp, parsed)
    end = start + _DAY_LAST_TICK if is_date_only(timestamp) else start
    if rule.date_after:
        after = parse_timestamp(rule.date_after)
        if after is None or start < _time_ticks(rule.date_after, after):
            return False
    if rule.date_before:
        before = parse_timestamp(rule.date_before)
        if before is None:
            return False
        # WHY: record format: a day is not after a bound that names the same day; a clock time of that day is after its midnight.
        if (start if is_date_only(rule.date_before) else end) > _time_ticks(rule.date_before, before):
            return False
    if rule.date_on:
        on_value = parse_timestamp(rule.date_on)
        if on_value is None or parsed.date() != on_value.date():
            return False
    return True


def _wall_clock_matches(clock: dt.datetime, rule: Rule, *, day_only: bool) -> bool | None:
    # WHY: a timestamp without a zone is some UTC instant within -12:00..+14:00 of its digits; most are far from the bounds and certain.
    verdicts: list[bool | None] = []
    last_of_day = dt.timedelta(days=1, microseconds=-1)
    if rule.date_after:
        after = parse_timestamp(rule.date_after)
        verdicts.append(after is not None and clock_in_window(clock, after, None, day_only=day_only))
    if rule.date_before:
        before = parse_timestamp(rule.date_before)
        if before is not None and day_only and is_date_only(rule.date_before):
            before += last_of_day
        verdicts.append(before is not None and clock_in_window(clock, None, before, day_only=day_only))
    if rule.date_on:
        on_value = parse_timestamp(rule.date_on)
        day = on_value.replace(hour=0, minute=0, second=0, microsecond=0) if on_value is not None else None
        verdicts.append(day is not None and clock_in_window(clock, day, day + last_of_day, day_only=day_only))
    return False if False in verdicts else None if None in verdicts else True


def _time_ticks(value: str, parsed: dt.datetime) -> int:
    ticks = event_timestamp_utc_ticks(value)[0]
    return ticks if ticks is not None else datetime_to_filetime(parsed)


def parse_timestamp(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        try:
            parsed = dt.datetime.fromisoformat(f"{value}T00:00:00")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    try:
        return parsed.astimezone(dt.timezone.utc)
    except OverflowError:
        return None


def compute_sha256(path: str) -> str | None:
    try:
        digest = hashlib.sha256()
        with Path(path).open("rb") as handle:
            update_digests(handle, digest, before_update=raise_if_stage_cancelled)
        return digest.hexdigest()
    except (FileNotFoundError, PermissionError, OSError):
        return None


def normalize_extensions(value: object) -> list[str]:
    normalized: list[str] = []
    for item in ensure_list(value):
        text = str(item).strip().lower()
        if not text:
            continue
        normalized.append(text if text.startswith(".") else f".{text}")
    return normalized


def normalize_hashes(value: object) -> list[str]:
    hashes: list[str] = []
    for item in ensure_list(value):
        text = str(item).strip().lower()
        if not text:
            continue
        if not HASH_RE.fullmatch(text):
            raise RuleConfigError(f"invalid MD5/SHA1/SHA256 IOC value: {item!r}")
        hashes.append(text)
    return hashes


def normalize_text_list(value: object) -> list[str]:
    normalized: list[str] = []
    for item in ensure_list(value):
        text = str(item).strip().lower()
        if text:
            normalized.append(text)
    return normalized


def normalize_optional_text(value: object) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None


def ensure_list(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return list(value)
    return [value]


def iter_scalar_strings(value: object) -> Iterable[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key:
                yield str(key)
            yield from iter_scalar_strings(item)
        return
    if isinstance(value, list):
        for item in value:
            yield from iter_scalar_strings(item)
        return
    if value is None:
        return
    yield str(value)


def find_primary_timestamp(details: object, artifact_type: str = "") -> tuple[str | None, bool]:
    """``(time of a record for a date condition, its zone is unknown)``: a common time key, else the first top-level field
    that the timeline maps for ``artifact_type`` (``sent_at`` of a mail), else the first common time key nested deeper.

    The zone is that of the value's own offset, else the row's ``<field>_timezone``, else the one the timeline declares
    for the field, else UTC for a key the timeline does not map. A wall clock of unknown zone is taken only when no
    top-level field of the row gives an instant."""
    if isinstance(details, dict):
        wall_clock = None
        fields: dict[str, TimelineField] = {}
        if artifact_type:
            # WHY: the timeline package imports the rule engine, so its map of artifact time fields is read when first needed.
            from ..timeline.field_map import TIMELINE_FIELD_MAP

            fields = {field.path: field for field in TIMELINE_FIELD_MAP.get(artifact_type, ())}
        for key in ("modified_at", "last_visited_at", "started_at", "ended_at", "timestamp"):
            text, zone_unknown = _record_time(details, key, fields.get(key))
            if text and not zone_unknown:
                return text, False
            wall_clock = wall_clock or text
        for field in fields.values():
            text, zone_unknown = _record_time(details, field.path, field)
            if text and not zone_unknown:
                return text, False
            wall_clock = wall_clock or text
        if wall_clock:
            return wall_clock, True
        for item in details.values():
            nested = find_primary_timestamp(item)
            if nested[0]:
                return nested
        return None, False
    if isinstance(details, list):
        for item in details:
            nested = find_primary_timestamp(item)
            if nested[0]:
                return nested
    return None, False


def _record_time(details: Mapping[str, object], key: str, field: TimelineField | None) -> tuple[str | None, bool]:
    """``(ISO text of details[key], its zone is unknown)`` in the zone the timeline gives it; ``None`` when the value is
    absent or unreadable."""
    value = details.get(key)
    if not isinstance(value, str) or not value:
        return None, False
    from ..timeline.field_map import field_timezone
    from ..timeline.times import normalize_event_time

    if field is not None:
        timezone = field_timezone(field, details)
    else:
        declared = details.get(f"{key}_timezone")
        timezone = declared.strip() if isinstance(declared, str) and declared.strip() else "UTC"
    value = precise_time_value(details, key, value)
    normalized = normalize_event_time(value, stats=None, event_type="", field_path=key, timezone=timezone)
    if normalized is None:
        return None, False
    return (normalized[0][:10] if is_date_only(value) else normalized[0]), normalized[1] != "UTC"


def extract_urls(text_values: Sequence[str]) -> list[str]:
    urls: set[str] = set()
    for value in text_values:
        for match in URL_RE.findall(value):
            urls.add(match.strip())
    return sorted(urls)


def extract_domains(text_values: Sequence[str], urls: Sequence[str]) -> list[str]:
    domains: set[str] = set()
    for url in set(urls).union(extract_urls(text_values)):
        try:
            host = urlparse(url).hostname
        except ValueError:
            continue
        if host:
            domains.add(host.lower())
    return sorted(domains)


def string_or_none(value: object) -> str | None:
    return str(value) if isinstance(value, str) and value else None
