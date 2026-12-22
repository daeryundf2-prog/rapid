"""Path, number, timestamp, and hash values shared by the execution decoders."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..._shared import parse_hex_bytes
from ..registry import filetime_to_iso_ticks


def stable_execution_json_sha256(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()


def execution_file_name(path: str) -> str:
    if not path:
        return ""
    return re.split(r"[\\/]", path)[-1]


def bounded_execution_value(value: object) -> object:
    if isinstance(value, (str, int, float, bool)) or value is None:
        text = str(value)
        return text[:1000] if len(text) > 1000 else value
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return str(value)[:1000]
    if len(text) <= 2000:
        return value
    return {"truncated_json_preview": text[:2000], "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def first_hash_value(values: Mapping[str, str], length: int) -> str:
    for name, value in values.items():
        haystack = f"{name} {value}"
        match = re.search(rf"(?i)\b[0-9a-f]{{{length}}}\b", haystack)
        if match:
            return match.group(0).lower()
    return ""


def execution_first_value(row: Mapping[str, object], *keys: str) -> object:
    for key in keys:
        if key in row and row[key] not in (None, ""):
            return row[key]
    lowered = {str(key).lower(): value for key, value in row.items()}
    for key in keys:
        value = lowered.get(key.lower())
        if value not in (None, ""):
            return value
    return ""


def normalize_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return text.lower()


def normalize_number_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        number = float(text)
    except ValueError:
        return text.lower()
    if number.is_integer():
        return str(int(number))
    return format(number, "g")


def counter_items_from_mapping(values: Mapping[str, int]) -> list[dict[str, object]]:
    return [
        {"value": key, "count": int(count)}
        for key, count in sorted(values.items(), key=lambda item: (-int(item[1]), str(item[0])))
    ]


def numeric_total(*values: object) -> int | float | str:
    """Sum counters exactly: integers stay integers (no binary-float rounding
    past 2**53). Absent values ("") are skipped; any invalid value, or no
    present value at all, yields "" (unknown) rather than 0."""
    numbers: list[int | float] = []
    for value in values:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            numbers.append(value)
        elif value != "":
            return ""
    if not numbers:
        return ""
    if all(isinstance(value, int) for value in numbers):
        return sum(numbers)
    total = math.fsum(numbers)
    return int(total) if total.is_integer() else total


def normalize_execution_path(value: str) -> str:
    cleaned = value.strip().strip('"').replace("/", "\\")
    display_name = display_name_for_execution_key(cleaned)
    return (display_name or cleaned).lower()


def display_name_for_execution_key(value: str) -> str:
    tail = value.replace("/", "\\").rsplit("\\", 1)[-1]
    return tail or value


def executable_path_from_candidate(value: str) -> str:
    match = re.search(r"(?i)([a-z]:\\[^\x00\r\n\t\"'<>|]{1,240}\.(?:exe|dll|ps1|bat|cmd|scr))", value)
    if match:
        return match.group(1)
    if re.fullmatch(r"(?i)[\w .-]+\.(?:exe|dll|ps1|bat|cmd|scr)", value.strip()):
        return value.strip()
    return ""


def first_url(value: str) -> str:
    match = re.search(r"(?i)https?://[^\s\x00\"'<>]{4,300}", value)
    return match.group(0).rstrip(".,);]") if match else ""


def counter_items_from_sequence(values: Iterable[str]) -> list[dict[str, object]]:
    counts: dict[str, int] = {}
    for value in values:
        if not value:
            continue
        counts[value] = counts.get(value, 0) + 1
    return counter_items_from_mapping(counts)


def normalize_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def first_value(row: Mapping[str, object], *keys: str) -> object:
    for key in keys:
        value = row.get(normalize_key(key))
        if value not in (None, ""):
            return value
    return ""


def number_value(value: object) -> int | float | str:
    """Parse a counter without a float round-trip so integers above 2**53 stay
    exact. Absent -> "", unparseable -> the original text."""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return str(value)
        return int(value) if value.is_integer() else value
    text = str(value if value is not None else "").strip()
    if not text:
        return ""
    if re.fullmatch(r"[+-]?\d+", text):
        return int(text)
    try:
        number = float(text)
    except ValueError:
        return text
    if not math.isfinite(number):
        return text
    return int(number) if number.is_integer() else number


def execution_device_path(path: str) -> str:
    """``path`` when it is an NT device path, else ``""``."""
    return path if path.lower().startswith("\\device\\") else ""


def looks_like_executable_path(value: str) -> bool:
    lowered = value.lower()
    return any(token in lowered for token in (".exe", ".dll", ".ps1", ".bat", ".cmd", ".scr"))


def unique_preserve_order(values: Iterable[str]) -> Iterable[str]:
    seen: set[str] = set()
    for value in values:
        cleaned = " ".join(str(value).split()).strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        yield cleaned


def parse_timestamp_value(value: str) -> str:
    text = value.strip().strip('"')
    if re.match(r"^\d{4}-\d\d-\d\d[T ]", text):
        return text.replace("Z", "+00:00")
    embedded_iso = re.search(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d)?", text)
    if embedded_iso:
        return embedded_iso.group(0).replace("Z", "+00:00")
    if text.lower().startswith("hex(b):"):
        raw = parse_hex_bytes(text[7:])
        if len(raw) >= 8:
            filetime = int.from_bytes(raw[:8], "little", signed=False)
            return filetime_to_iso(filetime)
    return ""


def filetime_to_iso(value: int) -> str:
    return filetime_to_iso_ticks(value)


def path_modified_at(path: Path) -> str:
    try:
        modified = path.stat().st_mtime
    except OSError:
        return ""
    return dt.datetime.fromtimestamp(modified, tz=dt.timezone.utc).isoformat()
