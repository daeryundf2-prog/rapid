from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import TextIO

from .._shared import CSV_EXTRA_FIELDS_KEY
from .detect import (
    detect_artifact_type,
)
from .helpers import (
    normalize_keys,
)


def load_rows(path: Path, *, stream: TextIO | None = None, errors: list[str] | None = None) -> list[Mapping[str, object]]:
    """Rows of an export; a CSV that breaks keeps the rows before the break, and the reason goes to ``errors``."""
    suffix = path.suffix.lower()
    rows: list[Mapping[str, object]] = []
    try:
        source = nullcontext(stream) if stream is not None else path.open(
            "r", encoding="utf-8-sig", errors="replace", newline="" if suffix == ".csv" else None,
        )
        with source as handle:
            if suffix == ".csv":
                for row in csv.DictReader(handle, restkey=CSV_EXTRA_FIELDS_KEY):
                    extra = row.get(CSV_EXTRA_FIELDS_KEY)
                    cells = [*row.values(), *extra] if isinstance(extra, list) else row.values()
                    if any(cell.strip() for cell in cells if isinstance(cell, str)):
                        rows.append(row)
                return rows
            if suffix not in {".jsonl", ".ndjson"}:
                return list(extract_mapping_rows(json.load(handle)))
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, Mapping):
                    rows.append(flatten_mapping(value))
            return rows
    except OSError:
        if stream is not None:
            # WHY: The collector needs the snapshot read error to report unreadable evidence.
            raise
        return []
    except csv.Error as exc:
        if errors is not None:
            errors.append(f"csv: {exc}")
        return rows
    except json.JSONDecodeError:
        return []


def extract_mapping_rows(value: object) -> Iterable[Mapping[str, object]]:
    if isinstance(value, Mapping):
        if looks_like_row(value):
            yield flatten_mapping(value)
        for child in value.values():
            if isinstance(child, (list, tuple)):
                yield from _listed_rows(child)
            elif isinstance(child, Mapping):
                yield from extract_mapping_rows(child)
    elif isinstance(value, list):
        yield from _listed_rows(value)


def _listed_rows(items: Iterable[object]) -> Iterable[Mapping[str, object]]:
    """A row per object, and a row per message of an object that is a conversation with its own ``messages`` list.

    A full Telegram Desktop export lists its conversations in ``chats.list`` (and ``left_chats.list``). Message ids
    repeat between conversations, so each message row also names its conversation as ``chat.id`` / ``chat.name``.
    """
    for item in items:
        if not isinstance(item, Mapping):
            continue
        yield flatten_mapping(item)
        messages = item.get("messages")
        if isinstance(messages, list):
            chat = {f"chat.{key}": item[key] for key in ("id", "name", "type") if isinstance(item.get(key), (str, int))}
            for message in messages:
                if isinstance(message, Mapping):
                    yield {**chat, **flatten_mapping(message)}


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
