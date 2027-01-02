from __future__ import annotations

import codecs
import csv
import io
import json
import re
from collections import deque
from collections.abc import Iterable, Iterator, Mapping
from contextlib import ExitStack
from pathlib import Path
from typing import BinaryIO, TextIO

from ...core.doc_text import detect_and_decode_text
from ...core.evidence_json import evidence_json
from .._json_prefix import CUT_MARK, json_until_break
from .._shared import CSV_EXTRA_FIELDS_KEY, JSON_READ_ERRORS, normalize_key
from .constants import CONTACT_FIELDS, CSV_SUFFIXES, MESSAGE_KEYS
from .detect import detect_artifact_type
from .helpers import TelegramMessage, normalize_keys

# WHY: These labels follow the Telegram Desktop export format in export_output_json.cpp (TypeString).
TELEGRAM_CHAT_TYPES = (
    "saved_messages", "replies", "verification_codes", "personal_chat", "bot_chat", "private_group",
    "private_supergroup", "public_supergroup", "private_channel", "public_channel",
)


def csv_encoding(stream: BinaryIO, *, errors: list[str] | None = None) -> str:
    """The encoding of a CSV file, which is left at its start: what its mark says, else UTF-8 or, when that fails, CP949.

    WHY: format: Excel and Korean tools write a CSV in the code page of a Korean Windows."""
    prefix = stream.read(3)
    if prefix[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
        encodings = ("utf-16",)
    elif prefix == codecs.BOM_UTF8:
        encodings = ("utf-8-sig",)
    else:
        encodings = ("utf-8-sig", "cp949")
    try:
        for encoding in encodings:
            stream.seek(0)
            decoder = codecs.getincrementaldecoder(encoding)()
            try:
                while chunk := stream.read(1024 * 1024):
                    decoder.decode(chunk)
                decoder.decode(b"", final=True)
            except UnicodeDecodeError:
                continue
            return encoding
        if errors is not None:
            errors.append("csv: undecodable bytes replaced")
        if len(encodings) == 1:
            return encodings[0]
        stream.seek(0)
        _, codec = detect_and_decode_text(stream.read(64 * 1024), final=False)
        return "cp949" if codec == "cp949" else "utf-8-sig"
    finally:
        stream.seek(0)


class RecoveredCsvRow(dict[str, object]):
    """An estimated record. Keep its line number separate from the supplied column names."""

    def __init__(self, row: dict[str, object], line: int) -> None:
        super().__init__(row)
        self.line = line


DELIMITER_ERROR = "csv: cannot determine delimiter from header"
# WHY: format: a table without headings or with one plain heading reads the same with every separator.
_ONE_HEADING = re.compile(r'[\w\s"]*')


def _header_delimiter(source: Iterator[str], pending: deque[str], errors: list[str] | None) -> str:
    """Keep the header for the reader, including any line breaks within a quoted heading."""
    separators: set[str] = set()
    quoted = False
    start = True
    for line in source:
        pending.append(line)
        if not quoted and not line.rstrip("\r\n"):
            continue
        for char in line:
            if char == '"' and (start or quoted):
                quoted = not quoted
                # WHY: format: a doubled quote in a CSV heading is a literal quote, so the pair leaves the field open.
                start = True
            elif not quoted and char in ",;\t":
                separators.add(char)
                start = True
            else:
                start = False
        if not quoted:
            break
    if len(separators) == 1:
        return separators.pop()
    if errors is not None and not _ONE_HEADING.fullmatch("".join(pending)):
        errors.append(DELIMITER_ERROR)
    return ","


def _loose_csv_record(lines: list[str], delimiter: str) -> list[str]:
    try:
        return next(csv.reader([*lines[:-1], lines[-1].rstrip("\r\n")], delimiter=delimiter), [])
    except csv.Error:
        return []


def _csv_records(lines: Iterable[str], errors: list[str] | None, strict: bool) -> Iterator[tuple[list[str], int]]:
    """Retry only the failed record. The evidence stream is hashed on read and cannot be rewound."""
    source = iter(lines)
    pending: deque[str] = deque()
    delimiter = _header_delimiter(source, pending, errors)
    record: list[str] = []

    def capture() -> Iterator[str]:
        while True:
            line = pending.popleft() if pending else next(source, None)
            if line is None:
                return
            record.append(line)
            yield line

    reader = csv.reader(capture(), delimiter=delimiter, strict=strict)
    number = 1
    width = 0
    while True:
        record.clear()
        recovered = 0
        try:
            cells = next(reader)
        except StopIteration:
            return
        except csv.Error as exc:
            if not strict:
                raise
            recovered = number
            # WHY: An unclosed quote can consume every later source record as part of one field.
            cells = _loose_csv_record(record, delimiter)
            merged = len(record) - 1
            for index in range(1, len(record)):
                candidate = _loose_csv_record([record[index]], delimiter)
                if candidate and len(candidate) == (width or len(cells)):
                    pending.extendleft(reversed(record[index:]))
                    del record[index:]
                    cells = _loose_csv_record(record, delimiter)
                    break
            reader = csv.reader(capture(), delimiter=delimiter, strict=True)
            if errors is not None:
                action = "read permissively" if cells else "skipped"
                errors.append(f"csv: line {number}: {exc}; {action}; {merged} additional row(s) possibly merged")
        number += len(record)
        if not width:
            width = len(cells)
        if cells:
            yield cells, recovered


def csv_rows(lines: Iterable[str], *, errors: list[str] | None = None, strict: bool = True) -> Iterable[dict[str, object]]:
    records = _csv_records(lines, errors, strict)
    fields, header_error = next(records, ([], 0))
    positions: dict[str, list[int]] = {}
    for index, field in enumerate(fields):
        positions.setdefault(normalize_key(field), []).append(index)
    reserved = normalize_key(CSV_EXTRA_FIELDS_KEY)
    used = set(positions)
    duplicates: dict[str, list[str]] = {}
    padding: list[str] = []
    for key, indices in positions.items():
        if len(indices) == 1 and key != reserved:
            continue
        first = fields[indices[0]]
        blank = not any(fields[i].strip() for i in indices)
        if errors is not None and not blank:
            columns = ", ".join(str(i + 1) for i in indices)
            errors.append(f"csv: duplicate or reserved heading at column(s) {columns}")
        for i in indices:
            label = f"{fields[i]}__column{i + 1}"
            while normalize_key(label) in used:
                label += "x"
            used.add(normalize_key(label))
            fields[i] = label
        if blank:
            padding = [fields[i] for i in indices]
        elif key != reserved:
            duplicates[first] = [fields[i] for i in indices]
    for cells, recovered in records:
        row: dict[str, object] = dict.fromkeys(fields)
        row.update(zip(fields, cells))
        if len(cells) > len(fields):
            row[CSV_EXTRA_FIELDS_KEY] = cells[len(fields):]
        if padding and errors is not None and any((row[k] or "").strip() for k in padding):
            columns = ", ".join(str(i + 1) for i in positions[""])
            errors.append(f"csv: data under unnamed headings at column(s) {columns}")
            padding = []
        for field, labels in duplicates.items():
            row[field] = next((row[k] for k in labels if (row[k] or "").strip()), row[labels[0]])
        yield RecoveredCsvRow(row, recovered or header_error) if recovered or header_error else row


def load_rows(
    path: Path, *, stream: TextIO | None = None, errors: list[str] | None = None, hint: Path | None = None
) -> list[Mapping[str, object]]:
    """Rows of an export; one that breaks keeps the whole records before the break, and the reason goes to ``errors``."""
    errors = [] if errors is None else errors
    suffix = path.suffix.lower()
    rows: list[Mapping[str, object]] = []
    try:
        with ExitStack() as stack:
            handle = stream
            if handle is None:
                raw = stack.enter_context(path.open("rb"))
                is_csv = suffix in CSV_SUFFIXES
                encoding = csv_encoding(raw, errors=errors) if is_csv else "utf-8-sig"
                handle = stack.enter_context(io.TextIOWrapper(raw, encoding=encoding, errors="replace", newline="" if is_csv else None))
            if suffix in CSV_SUFFIXES:
                for row in csv_rows(handle, errors=errors):
                    extra = row.get(CSV_EXTRA_FIELDS_KEY)
                    cells = [*row.values(), *extra] if isinstance(extra, list) else row.values()
                    if any(cell.strip() for cell in cells if isinstance(cell, str)):
                        rows.append(row)
                return rows
            if suffix not in {".jsonl", ".ndjson"}:
                return list(extract_mapping_rows(json_until_break(handle.read(), errors), hint=hint or Path(path.name)))
            damaged: list[int] = []
            for number, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    value = evidence_json(line)
                    if isinstance(value, Mapping):
                        rows.append(flatten_mapping(value))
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


def extract_mapping_rows(value: object, *, hint: Path = Path("")) -> Iterable[Mapping[str, object]]:
    """Classify a single record with the collector's relative hint. Nested metadata has no file name of its own."""
    if isinstance(value, Mapping):
        normalized = normalize_keys(value)
        use_hint = not MESSAGE_KEYS.isdisjoint(normalized) or any(key in normalized for key in CONTACT_FIELDS)
        is_record = detect_artifact_type(normalized, hint if use_hint else Path(""))
        if CUT_MARK not in value and is_record:
            yield flatten_mapping(value)
        one_chat = value.get("type") in TELEGRAM_CHAT_TYPES
        for key, child in value.items():
            if one_chat and key == "messages" and isinstance(child, list):
                yield from _message_rows(value)
            elif isinstance(child, (list, tuple)):
                yield from _listed_rows(child)
            elif isinstance(child, Mapping):
                yield from extract_mapping_rows(child, hint=Path("") if is_record else hint)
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
        if CUT_MARK not in item:
            yield flatten_mapping(item)
        if isinstance(item.get("messages"), list):
            yield from _message_rows(item)


def _message_rows(chat: Mapping[str, object]) -> Iterable[Mapping[str, object]]:
    origin = {f"chat.{key}": chat[key] for key in ("id", "name", "type") if isinstance(chat.get(key), (str, int))}
    telegram_chat = chat.get("type") in TELEGRAM_CHAT_TYPES and origin.get("chat.id") not in (None, "")
    for message in chat["messages"]:  # type: ignore[attr-defined]
        if isinstance(message, Mapping) and CUT_MARK not in message:
            row = {**origin, **flatten_mapping(message)}
            if (
                telegram_chat and message.get("id") not in (None, "")
                and (message.get("type") in ("message", "service") or ("type" not in message and "date_unixtime" in message))
                and all(
                    str(value or "").strip().lower() in ("", "telegram")
                    for key, value in message.items()
                    if key.lower() in ("service", "app", "appname", "app_name", "application", "platform")
                )
            ):
                row = TelegramMessage(row)
                if isinstance(message.get("text"), list):
                    row["text"] = message["text"]
            yield row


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
