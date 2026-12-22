"""Text, timestamp and key helpers shared by the event log readers."""

from __future__ import annotations

import datetime as dt
import functools
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.filetime import event_timestamp_utc_ticks
from ....core.models import ArtifactRecord
from ..._shared import decode_utf16le_string, sha256_text
from .constants import EVTX_RECORD_STATE_LIVE, MAX_NATIVE_EVTX_STRINGS, PROVIDER_NAME


def stable_eventlog_json_sha256(value: Mapping[str, object] | Sequence[object] | str) -> str:
    return sha256_text(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")))


EVTX_FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
# Slack/out-of-range guard: FILETIME values before 1980-01-01 or later than
# "now + 1 day" are labelled and kept out of first/last/sequence statistics.
EVTX_FILETIME_MIN_PLAUSIBLE = (dt.datetime(1980, 1, 1, tzinfo=dt.timezone.utc) - EVTX_FILETIME_EPOCH) // dt.timedelta(
    microseconds=1
) * 10


def filetime_to_iso_100ns(value: int) -> str:
    """FILETIME -> ``YYYY-MM-DDTHH:MM:SS.fffffffZ`` with integer arithmetic (100 ns kept)."""
    if value <= 0:
        return ""
    seconds, remainder = divmod(int(value), 10_000_000)
    try:
        moment = EVTX_FILETIME_EPOCH + dt.timedelta(seconds=seconds)
    except (OverflowError, ValueError):
        return ""
    return f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}.{remainder:07d}Z"


def filetime_now_plus_one_day() -> int:
    now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
    return (now - EVTX_FILETIME_EPOCH) // dt.timedelta(microseconds=1) * 10


def evtx_filetime_status(value: int, upper_bound: int) -> str:
    if value <= 0:
        return "missing"
    if value < EVTX_FILETIME_MIN_PLAUSIBLE:
        return "out-of-range-before-1980"
    if value > upper_bound:
        return "out-of-range-future"
    return "ok"


def _evtx_hex_upper(value: bytes) -> str:
    return value.hex().upper()


def channel_hint_from_path(path: Path) -> str:
    stem = path.stem
    if not stem:
        return ""
    return stem.replace("%4", "/")


def first_nonempty(values: Iterable[object]) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


@functools.lru_cache(maxsize=4096)
def resolved_path_text(path: Path) -> str:
    """``str(path.resolve())`` memoized: every event of a log shares one source file."""
    return str(path.resolve())


def event_record(path: Path, artifact_type: str, details: Mapping[str, object]) -> ArtifactRecord:
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=resolved_path_text(path),
        supported=True,
        details=dict(details),
    )


def is_detection_row(details: Mapping[str, object]) -> bool:
    rule = details.get("rule")
    return isinstance(rule, Mapping) and bool(rule.get("title") or rule.get("id"))


def guess_parser_name(row: Mapping[str, object], path: Path) -> str:
    keys = {normalize_key(key) for key in row}
    lowered_path = str(path).lower()
    if "hayabusa" in lowered_path or {"ruletitle", "rulelevel"} & keys:
        return "windows-eventlog-hayabusa-import"
    if "chainsaw" in lowered_path or {"sigmaid", "detections"} & keys:
        return "windows-eventlog-chainsaw-import"
    if "evtxecmd" in lowered_path or {"eventrecordid", "mapdescription"} & keys:
        return "windows-eventlog-evtxecmd-import"
    if "velociraptor" in lowered_path:
        return "windows-eventlog-velociraptor-import"
    return "windows-eventlog-export-import"


def normalize_event_id(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    match = re.search(r"\d+", text)
    return match.group(0) if match else text


def normalize_timestamp(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    match = re.match(r"^(?P<head>.+?\.)(?P<fraction>\d{7,})(?P<tail>Z|[+-]\d\d:?\d\d)?$", text)
    if match:
        text = f"{match.group('head')}{match.group('fraction')[:6]}{match.group('tail') or ''}"
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    return text


def event_order_ticks(details: Mapping[str, object]) -> int | None:
    """UTC FILETIME ticks used to order an event row (``timestamp_utc_ticks``, else its timestamp text).

    ``None`` when the time is unparseable or flagged out of range (``timestamp_status``).
    """
    if str(details.get("timestamp_status") or "ok") != "ok":
        return None
    ticks = details.get("timestamp_utc_ticks")
    if isinstance(ticks, int) and not isinstance(ticks, bool) and ticks > 0:
        return ticks
    return event_timestamp_utc_ticks(details.get("timestamp") or details.get("event_created_at"))[0]


def is_active_event_record(details: Mapping[str, object]) -> bool:
    """Live (allocated) record, or a row without allocation state (exports)."""
    state = str(details.get("evtx_record_state") or "")
    return not state or state == EVTX_RECORD_STATE_LIVE


def filetime_to_iso(value: int) -> str:
    if value <= 0:
        return ""
    try:
        base = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
        moment = base + dt.timedelta(microseconds=value // 10)
    except (OverflowError, TypeError, ValueError):
        return ""
    return moment.isoformat()


def extract_utf16le_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    strings: list[str] = []
    start: int | None = None
    cursor = 0
    while cursor + 1 < len(blob):
        code_unit = blob[cursor : cursor + 2]
        value = int.from_bytes(code_unit, "little", signed=False)
        printable = value in (9, 10, 13) or 32 <= value <= 0xD7FF or 0xE000 <= value <= 0xFFFD
        if printable and value != 0:
            if start is None:
                start = cursor
        else:
            if start is not None:
                text = decode_utf16le_string(blob[start:cursor])
                if len(text) >= min_chars:
                    strings.append(text)
                    if len(strings) >= MAX_NATIVE_EVTX_STRINGS:
                        return strings
                start = None
        cursor += 2
    if start is not None:
        text = decode_utf16le_string(blob[start:cursor])
        if len(text) >= min_chars:
            strings.append(text)
    return strings


def extract_ascii_strings(blob: bytes, *, min_chars: int = 5, limit: int = 250) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for byte in blob:
        if 32 <= byte <= 126:
            current.append(byte)
            continue
        if len(current) >= min_chars:
            strings.append(current.decode("ascii", errors="ignore").strip())
            if len(strings) >= limit:
                return strings
        current.clear()
    if len(current) >= min_chars:
        strings.append(current.decode("ascii", errors="ignore").strip())
    return strings


def unique_texts(values: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        output.append(text)
    return output


def regex_text_candidates(strings: Sequence[str], pattern: re.Pattern[str]) -> list[str]:
    candidates: list[str] = []
    for value in strings:
        for match in pattern.finditer(value):
            candidate = match.group(0).rstrip(".,);]")
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


def first_matching_string(values: Sequence[str], *needles: str) -> str:
    lowered_needles = [needle.lower() for needle in needles if needle]
    for value in values:
        lowered = value.lower()
        if any(needle in lowered for needle in lowered_needles):
            return value
    return ""


_NON_ALNUM_KEY_RE = re.compile(r"[^a-z0-9]")


def normalize_key(value: object) -> str:
    return _normalize_key_text(str(value))


@functools.lru_cache(maxsize=65536)
def _normalize_key_text(text: str) -> str:
    # Event field names repeat across every event; memoizing keeps the
    # per-event first_data_text() lookups off the regex engine.
    return _NON_ALNUM_KEY_RE.sub("", text.lower())


def mapping_field(source: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``source[key]`` when it is a mapping, else an empty one."""
    value = source.get(key)
    return value if isinstance(value, Mapping) else {}


def list_field(source: Mapping[str, object], key: str) -> list[object]:
    """``source[key]`` when it is a list, else an empty one."""
    value = source.get(key)
    return value if isinstance(value, list) else []


def first_value(row: Mapping[str, object], *keys: str) -> object:
    for key in keys:
        value = row.get(normalize_key(key))
        if value not in (None, ""):
            return value
    return ""


def first_data_text(row: Mapping[str, object], *keys: str) -> str:
    lowered = {normalize_key(key): value for key, value in row.items()}
    value = first_value(lowered, *keys)
    return str(value or "")


def data_text_picker(row: Mapping[str, object]):
    """``first_data_text`` bound to one row: its keys are normalized once."""
    lowered = {normalize_key(key): value for key, value in row.items()}

    def pick(*keys: str) -> str:
        return str(first_value(lowered, *keys) or "")

    return pick


def split_tags(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    text = str(value or "")
    return [item.strip() for item in re.split(r"[,;| ]+", text) if item.strip()]


_STRUCTURAL_DATA_KEY_PREFIXES = ("evtx_", "binxml_", "native_", "extracted_", "parameter_")


def decoded_event_fields(data: Mapping[str, object]) -> dict[str, object]:
    """Event fields only: drops native parser bookkeeping (evtx_*/binxml_*/native_* blocks)."""
    return {
        str(key): value
        for key, value in data.items()
        if not str(key).startswith(_STRUCTURAL_DATA_KEY_PREFIXES) and str(key) != "event_data_source"
    }


def int_text(value: object) -> int | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None
