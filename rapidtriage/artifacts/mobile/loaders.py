from __future__ import annotations

import csv
import json
import re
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

# WHY: the export format of Telegram Desktop (export_output_json.cpp, TypeString) gives a single exported chat one of these types.
TELEGRAM_CHAT_TYPES = (
    "saved_messages", "replies", "verification_codes", "personal_chat", "bot_chat", "private_group",
    "private_supergroup", "public_supergroup", "private_channel", "public_channel",
)


def load_rows(path: Path, *, stream: TextIO | None = None, errors: list[str] | None = None) -> list[Mapping[str, object]]:
    """Rows of an export; one that breaks keeps the whole records before the break, and the reason goes to ``errors``."""
    errors = [] if errors is None else errors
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
            damaged: list[int] = []
            for number, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                    if isinstance(value, Mapping):
                        rows.append(flatten_mapping(value))
                except (json.JSONDecodeError, RecursionError):
                    damaged.append(number)
            if damaged:
                errors.append(f"jsonl: {len(damaged)} unreadable line(s), first at line {damaged[0]}")
            return rows
    except OSError:
        if stream is not None:
            # WHY: The collector needs the snapshot read error to report unreadable evidence.
            raise
        return []
    except csv.Error as exc:
        errors.append(f"csv: {exc}")
        return rows
    except json.JSONDecodeError as exc:
        if exc.doc.strip():
            errors.append(f"json: {exc}")
        try:
            return list(extract_mapping_rows(_json_before(exc.doc[: exc.pos])))
        except RecursionError:
            return []
    except RecursionError:
        errors.append("json: nested too deeply")
        return []


# WHY: marks every object that a cut JSON evidence file left open; no row may be made of such a half record.
_CUT = "\0cut"
_JSON_EVENT_RE = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z)|[\[\]{},]', re.DOTALL)


def _json_before(text: str) -> object:
    """The value that ``text``, the readable start of a JSON document, holds up to its last whole member or element."""
    opened: list[str] = []
    end = 0
    for match in _JSON_EVENT_RE.finditer(text):
        event = match[0]
        if event in ("[", "{"):
            opened.append(event)
            end = match.end()
        elif event in ("]", "}"):
            opened.pop()
            end = match.end()
        elif event == ",":
            end = match.start()
    if not end:
        return None
    closing = []
    fresh = text[end - 1] == "{"
    for bracket in reversed(opened):
        closing.append("]" if bracket == "[" else ("" if fresh else ",") + json.dumps(_CUT) + ":true}")
        fresh = False
    return json.loads(text[:end] + "".join(closing))


def extract_mapping_rows(value: object) -> Iterable[Mapping[str, object]]:
    if isinstance(value, Mapping):
        if _CUT not in value and looks_like_row(value):
            yield flatten_mapping(value)
        one_chat = value.get("type") in TELEGRAM_CHAT_TYPES
        for key, child in value.items():
            if one_chat and key == "messages" and isinstance(child, list):
                yield from _message_rows(value)
            elif isinstance(child, (list, tuple)):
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
        if _CUT not in item:
            yield flatten_mapping(item)
        if isinstance(item.get("messages"), list):
            yield from _message_rows(item)


def _message_rows(chat: Mapping[str, object]) -> Iterable[Mapping[str, object]]:
    origin = {f"chat.{key}": chat[key] for key in ("id", "name", "type") if isinstance(chat.get(key), (str, int))}
    for message in chat["messages"]:  # type: ignore[attr-defined]
        if isinstance(message, Mapping) and _CUT not in message:
            yield {**origin, **flatten_mapping(message)}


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
