from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import TextIO

from .constants import (
    CHAT_KEYS,
)
from .detect import (
    detect_artifact_type,
)
from .helpers import (
    first_value,
    normalize_keys,
)

# WHY: The csv module rejects a field over 131,072 characters; a long message or a base64-encoding attachment is longer.
CSV_FIELD_LIMIT = 64 * 1024 * 1024


def load_rows(
    path: Path, *, stream: TextIO | None = None, issues: list[str] | None = None
) -> list[Mapping[str, object]]:
    """Rows of an export; what could not be parsed is described in ``issues`` (rows before the damage are kept)."""
    return _load_rows(path, path.suffix.lower(), stream, issues)


def load_csv_rows(path: Path) -> list[Mapping[str, object]]:
    return _load_rows(path, ".csv")


def load_jsonl_rows(path: Path) -> list[Mapping[str, object]]:
    return _load_rows(path, ".jsonl")


def load_json_rows(path: Path) -> list[Mapping[str, object]]:
    return _load_rows(path, ".json")


def _csv_row_has_text(row: Mapping[str | None, object]) -> bool:
    # WHY: DictReader puts the cells of a malformed CSV format row beyond the header in a list under the key None.
    return any(
        (cell or "").strip() for value in row.values() for cell in (value if isinstance(value, list) else [value])
    )


def _load_rows(
    path: Path, suffix: str, stream: TextIO | None = None, issues: list[str] | None = None
) -> list[Mapping[str, object]]:
    rows: list[Mapping[str, object]] = []
    issues = [] if issues is None else issues
    try:
        source = nullcontext(stream) if stream is not None else path.open(
            "r", encoding="utf-8-sig", errors="replace", newline="" if suffix == ".csv" else None,
        )
        with source as handle:
            if suffix == ".csv":
                csv.field_size_limit(max(csv.field_size_limit(), CSV_FIELD_LIMIT))
                rows.extend(dict(row) for row in csv.DictReader(handle) if _csv_row_has_text(row))
                return rows
            if suffix not in {".jsonl", ".ndjson"}:
                return list(extract_mapping_rows(json.load(handle)))
            damaged = total = 0
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                total += 1
                try:
                    value = json.loads(line)
                except (json.JSONDecodeError, RecursionError):
                    damaged += 1
                    continue
                if isinstance(value, Mapping):
                    rows.append(flatten_mapping(value))
            if damaged:
                issues.append(f"{damaged} of {total} JSON lines are damaged and were skipped")
            return rows
    except OSError:
        if stream is not None:
            # WHY: The collector needs the snapshot read error to report unreadable evidence.
            raise
        return []
    except (csv.Error, json.JSONDecodeError, RecursionError) as exc:
        issues.append(f"parsing stopped: {type(exc).__name__}: {exc}"[:240])
        return rows


_ROOM_ID_KEYS = ("conversationid", "chatid", "threadid", "roomid", "groupid", "id")
_ROOM_TITLE_KEYS = ("conversationname", "chatname", "chattitle", "roomname", "groupname", "title", "name")


def extract_mapping_rows(value: object) -> Iterable[Mapping[str, object]]:
    if isinstance(value, Mapping):
        if looks_like_row(value):
            yield flatten_mapping(value)
        for child in value.values():
            if isinstance(child, (list, tuple)):
                for item in child:
                    if isinstance(item, Mapping):
                        yield from _item_rows(item, {})
            elif isinstance(child, Mapping):
                yield from extract_mapping_rows(child)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, Mapping):
                yield from _item_rows(item, {})


def _item_rows(item: Mapping[str, object], room: Mapping[str, object]) -> Iterable[Mapping[str, object]]:
    """A list item, then the records nested in it when the item itself is only their container."""
    row = flatten_mapping(item)
    keys = normalize_keys(row)
    if room and not CHAT_KEYS.intersection(keys):
        row.update(room)
    nested = [] if looks_like_row(item) else list(_nested_records(item))
    yield row
    # WHY: The Telegram export format keeps each room's messages in a list inside the room object; as one
    # flattened row the whole conversation was a JSON string in an unclassified row.
    if nested:
        inner_room = {
            key: value
            for key, value in (
                ("chat_id", first_value(keys, _ROOM_ID_KEYS)),
                ("chat_name", first_value(keys, _ROOM_TITLE_KEYS)),
            )
            if value != ""
        }
        for record in nested:
            yield from _item_rows(record, inner_room or room)


def _nested_records(item: Mapping[str, object]) -> Iterable[Mapping[str, object]]:
    for child in item.values():
        if isinstance(child, Mapping):
            yield from _nested_records(child)
        elif isinstance(child, (list, tuple)):
            yield from (record for record in child if isinstance(record, Mapping))


def flatten_mapping(value: Mapping[str, object], *, prefix: str = "") -> dict[str, object]:
    flattened: dict[str, object] = {}
    for key, item in value.items():
        joined = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, Mapping):
            flattened.update(flatten_mapping(item, prefix=joined))
        elif isinstance(item, (list, tuple)):
            flattened[joined] = json.dumps(item, ensure_ascii=False, default=str)
        else:
            flattened[joined] = item
    return flattened


def looks_like_row(value: Mapping[str, object]) -> bool:
    normalized = normalize_keys(value)
    return bool(detect_artifact_type(normalized, Path("")))
