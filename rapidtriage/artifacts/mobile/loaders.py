from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import BinaryIO, TextIO

from ...core.evidence_json import evidence_json
from .._export_rows import DAMAGED_TEXT_ERRORS, export_text_reading
from .._json_prefix import CUT_MARK, json_until_break
from .._shared import CSV_EXTRA_FIELDS_KEY, JSON_READ_ERRORS, normalize_key
from .constants import CHAT_KEYS, MESSAGE_ID_KEYS
from .detect import (
    ACCOUNT_SECTION,
    EXPORT_SECTION_KEY,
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


def export_text(binary: BinaryIO, path: Path, encoding: str, damage: str, errors: list[str]) -> io.TextIOWrapper:
    """Text of an export read in ``encoding`` (see :func:`export_text_reading`); with ``damage`` the bytes that do not
    decode are U+FFFD (a cut last UTF-16 byte is left out) and ``damage`` goes to ``errors``.

    ``""`` (neither UTF-16, UTF-8 nor cp949) reads UTF-8 with U+FFFD for the bytes that do not decode, and says so in ``errors``.
    """
    if not encoding:
        errors.append("text encoding is neither UTF-8, UTF-16 nor cp949: bytes that do not decode as UTF-8 are shown as U+FFFD")
    elif damage:
        errors.append(damage)
    return io.TextIOWrapper(
        binary,
        encoding=encoding or "utf-8-sig",
        errors=("replace" if not encoding else DAMAGED_TEXT_ERRORS if damage else "strict"),
        newline="" if path.suffix.lower() == ".csv" else None,
    )


def load_rows(path: Path, *, hint: Path | None = None, stream: TextIO | None = None, errors: list[str] | None = None) -> list[Mapping[str, object]]:
    """Rows of an export; one that breaks keeps the whole records before the break, and the reason goes to ``errors``."""
    errors = [] if errors is None else errors
    suffix = path.suffix.lower()
    rows: list[Mapping[str, object]] = []
    try:
        if stream is not None:
            source = nullcontext(stream)
        else:
            binary = path.open("rb")
            encoding, damage = export_text_reading(binary)
            binary.seek(0)
            source = export_text(binary, path, encoding, damage, errors)
        with source as handle:
            if suffix == ".csv":
                reader = csv.DictReader(handle, restkey=CSV_EXTRA_FIELDS_KEY)
                reader.fieldnames, repeated = _distinct_headers(list(reader.fieldnames or []))
                for row in reader:
                    for name, columns in repeated:
                        # WHY: evidence: the last filled cell stands for the name; every cell also stays under its column number.
                        row[name] = next((cell for column in reversed(columns) if (cell := row.get(column)) and cell.strip()), "")
                    extra = row.get(CSV_EXTRA_FIELDS_KEY)
                    cells = [*row.values(), *extra] if isinstance(extra, list) else row.values()
                    if any(cell.strip() for cell in cells if isinstance(cell, str)):
                        rows.append(row)
                return rows
            if suffix not in {".jsonl", ".ndjson"}:
                return list(extract_mapping_rows(json_until_break(handle.read(), errors), hint or Path(path.name)))
            damaged: list[int] = []
            for number, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    value = evidence_json(line)
                    if isinstance(value, Mapping):
                        rows.append(_listed_row(value, hint or Path(path.name)))
                except JSON_READ_ERRORS:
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
    except RecursionError:
        errors.append("json: nested too deeply")
        return []


def _distinct_headers(headers: list[str]) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """``headers`` with ``<name> column <number>`` for each header of a repeated name, and ``(name, its columns)``.

    Names repeat when the collector reads them as one: ``Phone,Phone``, ``E-mail,Email``.
    """
    places: dict[str, list[int]] = {}
    for index, name in enumerate(headers):
        places.setdefault(normalize_key(name), []).append(index)
    distinct, repeated = list(headers), []
    for key, indexes in places.items():
        own = [f"{headers[index]} column {index + 1}".strip() for index in indexes]
        if len(indexes) > 1:
            if key:
                repeated.append((headers[indexes[0]], own))
        elif headers[indexes[0]] != CSV_EXTRA_FIELDS_KEY:
            continue
        for index, name in zip(indexes, own, strict=True):
            while normalize_key(name) in places:
                name += " again"
            own[indexes.index(index)] = distinct[index] = name
    return distinct, repeated


def extract_mapping_rows(value: object, hint: Path = Path()) -> Iterable[Mapping[str, object]]:
    if isinstance(value, Mapping):
        is_row = CUT_MARK not in value and looks_like_row(value, hint)
        if is_row:
            yield flatten_mapping(value)
        one_chat = value.get("type") in TELEGRAM_CHAT_TYPES
        # WHY: format: the file name says what a wrapped record is, but not what a part of a record (a quoted message, a
        # company) or the settings beside a list of records are.
        lists_rows = any(isinstance(child, (list, tuple)) and any(isinstance(item, Mapping) for item in child) for child in value.values())
        child_hint = Path() if is_row or lists_rows else hint
        for key, child in value.items():
            if is_row and key in {"text", "text_entities"}:
                continue
            if key == ACCOUNT_SECTION and isinstance(child, Mapping):
                # WHY: the Telegram Desktop "Export Telegram data" format (result.json) keeps the exporting account in
                # "personal_information" beside its "contacts" list; the owner is the account, not a contact.
                if CUT_MARK not in child:
                    yield {EXPORT_SECTION_KEY: ACCOUNT_SECTION, **flatten_mapping(child)}
            elif one_chat and key == "messages" and isinstance(child, list):
                yield from _message_rows(value)
            elif isinstance(child, (list, tuple)):
                yield from _listed_rows(child, hint)
            elif isinstance(child, Mapping):
                yield from extract_mapping_rows(child, child_hint)
    elif isinstance(value, list):
        yield from _listed_rows(value, hint)


def _listed_row(item: Mapping[str, object], hint: Path) -> dict[str, object]:
    """The row of one listed object; of ``{"record": {...}}`` the record, unless the object is a row as it stands."""
    row = flatten_mapping(item)
    only = next(iter(item.values())) if len(item) == 1 else None
    if isinstance(only, Mapping) and CUT_MARK not in only and not looks_like_row(row, hint):
        return flatten_mapping(only)
    return row


def _listed_rows(items: Iterable[object], hint: Path) -> Iterable[Mapping[str, object]]:
    """A row per object, and a row per message of an object that is a conversation with its own ``messages`` list.

    A full Telegram Desktop export lists its conversations in ``chats.list`` (and ``left_chats.list``). Message ids
    repeat between conversations, so each message row also names its conversation as ``chat.id`` / ``chat.name``.
    """
    for item in items:
        if not isinstance(item, Mapping):
            continue
        if CUT_MARK not in item:
            yield _listed_row(item, hint)
        if isinstance(item.get("messages"), list):
            yield from _message_rows(item)


def _message_rows(chat: Mapping[str, object]) -> Iterable[Mapping[str, object]]:
    origin = {f"chat.{key}": chat[key] for key in ("id", "name", "type") if isinstance(chat.get(key), (str, int))}
    for message in chat["messages"]:  # type: ignore[attr-defined]
        if isinstance(message, Mapping) and CUT_MARK not in message:
            row = flatten_mapping(message)
            if isinstance(message.get("text"), list):
                row["text"] = _telegram_text(message["text"])
            yield {**origin, **row}


def _is_formatted_text(parts: list[object]) -> bool:
    """Whether ``parts`` is a Telegram ``text`` array; in other formats an array of strings alone is a list of lines."""
    return any(isinstance(part, Mapping) for part in parts) and all(
        isinstance(part, str) or (isinstance(part, Mapping) and isinstance(part.get("text"), str)) for part in parts
    )


def _telegram_text(parts: list[object]) -> str:
    """The plain text of a Telegram Desktop ``text`` array.

    WHY: the export format writes ``text`` as an array of strings and ``{"type", "text"}`` entity objects whenever a
    message has a link, mention or formatting; the message text (and its digest) is those pieces joined, not the JSON.
    """
    pieces: list[str] = []
    for part in parts:
        if isinstance(part, str):
            pieces.append(part)
        elif isinstance(part, Mapping) and isinstance(part.get("text"), str):
            pieces.append(part["text"])
    return "".join(pieces)


def flatten_mapping(value: Mapping[str, object], *, prefix: str = "") -> dict[str, object]:
    flattened: dict[str, object] = {}
    for key, item in value.items():
        joined = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, Mapping):
            flattened.update(flatten_mapping(item, prefix=joined))
        elif key == "text" and isinstance(item, list) and _is_formatted_text(item):
            flattened[joined] = _telegram_text(item)
        elif isinstance(item, (list, tuple)):
            flattened[joined] = json.dumps(item, ensure_ascii=False, default=str)
        else:
            flattened[joined] = item
    return flattened


MESSAGE_IDENTITY_KEYS = (
    *MESSAGE_ID_KEYS, *sorted(CHAT_KEYS), "sender", "from", "fromid", "fromphone", "author", "recipient", "to", "tophone",
    "address", "phone", "phonenumber", "number", "direction",
)


def looks_like_row(value: Mapping[str, object], hint: Path = Path()) -> bool:
    normalized = normalize_keys(value)
    artifact_type = detect_artifact_type(normalized, hint)
    # WHY: Settings and chat artifacts can both have text and dates. Only messages identify a party or conversation.
    if artifact_type == "mobile-message" and not detect_artifact_type(normalized, Path()):
        return any(normalized.get(key) not in (None, "") for key in MESSAGE_IDENTITY_KEYS)
    return bool(artifact_type)
