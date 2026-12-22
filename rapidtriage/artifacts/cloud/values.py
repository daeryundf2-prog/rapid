"""Cloud export file loaders and value normalizers."""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path


def load_json(path: Path) -> object | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def load_json_bytes(data: bytes) -> object | None:
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def load_csv_rows(path: Path, *, limit: int) -> list[Mapping[str, object]]:
    rows: list[Mapping[str, object]] = []
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            for index, row in enumerate(reader):
                if index >= limit:
                    break
                rows.append({str(key): value for key, value in row.items() if key is not None})
    except (OSError, UnicodeDecodeError, csv.Error):
        return []
    return rows


def load_csv_rows_bytes(data: bytes, *, limit: int) -> list[Mapping[str, object]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
    rows: list[Mapping[str, object]] = []
    try:
        reader = csv.DictReader(io.StringIO(text))
        for index, row in enumerate(reader):
            if index >= limit:
                break
            rows.append({str(key): value for key, value in row.items() if key is not None})
    except csv.Error:
        return []
    return rows


def normalize_cloud_actor(value: object) -> str:
    """Return the most useful review label from Graph/Purview-style actor objects."""
    if isinstance(value, Mapping):
        user = value.get("user") if isinstance(value.get("user"), Mapping) else value
        email_value = first_value(
            user,
            (
                "userPrincipalName",
                "email",
                "mail",
                "address",
                "id",
                "displayName",
            ),
        )
        if email_value:
            return optional_text(email_value)
        application = mapping_field(value, "application")
        app_value = first_value(application, ("displayName", "id"))
        if app_value:
            return optional_text(app_value)
        return preview_json(value, limit=300)
    return optional_text(value)


def sequence_value(row: Mapping[str, object], keys: Iterable[str]) -> list[object]:
    value = first_value(row, keys)
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if value in (None, ""):
        return []
    return [value]


def nested_value(row: Mapping[str, object], path: Sequence[str]) -> object:
    current: object = row
    for key in path:
        if not isinstance(current, Mapping):
            return ""
        if key in current:
            current = current[key]
            continue
        normalized_key = normalize_key(key)
        match = next((value for candidate, value in current.items() if normalize_key(candidate) == normalized_key), "")
        current = match
    return current


def preview_json(value: object, *, limit: int = 1000) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        return value[:limit]
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:limit]
    except TypeError:
        return str(value)[:limit]


def first_value(row: Mapping[str, object], keys: Iterable[str]) -> object:
    normalized = {normalize_key(key): value for key, value in row.items()}
    for key in keys:
        for candidate in (key, normalize_key(key)):
            if candidate in row and row[candidate] not in (None, ""):
                return row[candidate]
            if candidate in normalized and normalized[candidate] not in (None, ""):
                return normalized[candidate]
    return ""


def zip_datetime_iso(info: zipfile.ZipInfo) -> str:
    """ZIP DOS times are writer-local wall-clock time: emit naive ISO only.

    Callers publish ``*_timezone: "local-unknown"`` next to the value; the
    value is never presented as UTC.
    """

    try:
        return dt.datetime(*info.date_time).isoformat()
    except (TypeError, ValueError):
        return ""


def normalize_key(value: object) -> str:
    return "".join(character for character in str(value).lower() if character.isalnum())


def stable_cloud_json_sha256(value: Mapping[str, object] | list[object] | str) -> str:
    if isinstance(value, str):
        payload = value
    else:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def e7_to_decimal(value: object) -> float | None:
    try:
        return round(float(value) / 10_000_000, 7)
    except (TypeError, ValueError):
        return None


def normalize_timestamp(value: object) -> str:
    text = optional_text(value)
    if not text:
        return ""
    if text.isdigit():
        try:
            timestamp = int(text)
            if timestamp > 10_000_000_000:
                timestamp = timestamp // 1000
            return dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            # WHY: an out-of-range epoch timestamp keeps its evidence row, verbatim, and the rest of the export.
            return text
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).isoformat()
    except ValueError:
        return text


def normalize_products(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    if value:
        return [str(value)]
    return []


def optional_text(value: object) -> str:
    if value in (None, ""):
        return ""
    return str(value)


def mapping_field(source: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``source[key]`` when it is a mapping, else an empty mapping."""
    value = source.get(key)
    return value if isinstance(value, Mapping) else {}


def text_fields(source: Mapping[str, object], keys: Iterable[str]) -> dict[str, str]:
    """The non-empty ``keys`` of ``source`` as text."""
    return {key: text for key in keys if (text := optional_text(source.get(key)))}


def present_pivots(details: Mapping[str, object], expected: Iterable[str]) -> list[str]:
    return [
        pivot
        for pivot in expected
        if optional_text(details.get(pivot)) or details.get(pivot) not in (None, "", [])
    ]
