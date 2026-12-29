"""Cloud export file loaders and value normalizers."""

from __future__ import annotations

import contextlib
import csv
import io
import itertools
import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO

from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .._export_columns import ExportFields, export_fields
from .._export_rows import ExportRows
from .._export_tables import csv_table
from .._json_prefix import json_until_break
from .._shared import (
    mapping_field,
    normalize_key,
    optional_text,
)
from .._text_encoding import (
    codec_and_errors,
    decode_export_text,
    detect_text_encoding,
)
from .._written_time import ZONE_UNRECORDED, DayMonthOrder, read_time

CSV_HEAD_BYTES = 64 * 1024
CSV_LINE_MAX_CHARS = 8 * 1024 * 1024
# WHY: a .json outside an export root is no evidence until its head shows an audit schema; a multi-GB
# app dump must not be read whole into memory just to learn that.
JSON_HEAD_BYTES = 64 * 1024
_normalized_key = lru_cache(maxsize=4096)(normalize_key)


def cloud_columns(row: Mapping[str, object], kind: str = "") -> Mapping[str, object]:
    if all(key.isascii() for key in row):
        return row
    fields = export_fields(row, kind)
    if not isinstance(fields, ExportFields) or not fields.family:
        return row
    aliases = {
        "mail": {"recipient": "to", "messagetext": "body", "senttime": "sentdatetime", "receivedtime": "receiveddatetime"},
        "message": {"senttime": "createddatetime"},
        "file": {"filesize": "size", "modified": "modifiedtime", "created": "createdtime"},
        "account": {"accountname": "name"},
    }
    for source, target in aliases.get(fields.family, {}).items():
        if source in fields:
            fields.setdefault(target, fields[source])
    return fields


def parse_json_export(data: bytes) -> tuple[object | None, str, str]:
    """``(payload, encoding, error)`` of an exported JSON document.

    With an ``error`` the payload is what stands before the break (see :func:`json_until_break`): only
    ``whole_cloud_records`` of it may become rows.
    """
    text, encoding = decode_export_text(data)
    errors: list[str] = []
    payload = json_until_break(text, errors)
    return payload, encoding, "; ".join(errors)


def load_json(path: Path) -> object | None:
    try:
        payload, _encoding, error = parse_json_export(path.read_bytes())
    except OSError:
        return None
    return None if error else payload


class CsvExportRows:
    """Rows of an exported CSV, one at a time, in the encoding the whole file decodes in.

    The first ``limit`` rows are handed out and the rest only counted: after the iteration ``read`` and
    ``total`` are the two counts and ``error`` says why the reading stopped early, if it did.
    """

    def __init__(self, open_stream: Callable[[], AbstractContextManager[BinaryIO]], *, limit: int, suffix: str = ".csv") -> None:
        self._open_stream = open_stream
        self._limit = limit
        self.suffix = suffix
        self.encoding = detect_text_encoding(open_stream) if suffix == ".csv" else ""
        self.read = 0
        self.total = 0
        self.error = ""

    def _rows(self, handle: BinaryIO) -> Iterator[Mapping[str, object]]:
        if self.suffix == ".csv":
            yield from _csv_rows(handle, self.encoding)
            return
        table = ExportRows(handle, self.suffix)
        self.encoding = table.encoding
        yield from table
        self.error = table.error

    def __iter__(self) -> Iterator[Mapping[str, object]]:
        with self._open_stream() as handle:
            try:
                for row in self._rows(handle):
                    self.total += 1
                    if self.read < self._limit:
                        self.read += 1
                        yield row
            except (csv.Error, UnicodeError) as exc:
                self.error = str(exc)

    def reread(self) -> Iterator[Mapping[str, object]]:
        """The rows handed out, once more and without touching the counts."""
        with self._open_stream() as handle, contextlib.suppress(csv.Error, UnicodeError):
            yield from itertools.islice(self._rows(handle), self._limit)


def _csv_rows(handle: BinaryIO, encoding: str) -> Iterator[Mapping[str, object]]:
    codec, errors = codec_and_errors(encoding)
    text = io.TextIOWrapper(handle, encoding=codec, errors=errors, newline="")
    found: list[str] = []
    yield from csv_table(_csv_lines(text), found, keep_joined=False)[1]
    if found:
        raise csv.Error("; ".join([*found[:10], *([f"{len(found) - 10:,} more"] if len(found) > 10 else [])]))


def _csv_lines(text: io.TextIOWrapper) -> Iterator[str]:
    for line in iter(lambda: text.readline(CSV_LINE_MAX_CHARS), ""):
        # WHY: csv ends a record where its input item ends, so a cut line would become rows that the evidence does not hold.
        if len(line) == CSV_LINE_MAX_CHARS and not line.endswith(("\r", "\n")):
            raise csv.Error(f"line longer than {CSV_LINE_MAX_CHARS:,} characters")
        yield line


def csv_header(path: Path) -> Mapping[str, object] | None:
    """The header of a CSV file, from its first 64 KiB, to tell whether it is a known export at all."""
    try:
        encoding = detect_text_encoding(lambda: path.open("rb"), head_bytes=CSV_HEAD_BYTES)
        with path.open("rb") as handle:
            head = handle.read(CSV_HEAD_BYTES)
        codec, _errors = codec_and_errors(encoding)
        return dict.fromkeys(csv_table(io.StringIO(head.decode(codec, "ignore"), newline=""), [], keep_joined=False)[0])
    except (OSError, UnicodeError, csv.Error):
        return None


def json_export_head(path: Path, limit: int = JSON_HEAD_BYTES) -> object | None:
    """The records in the bounded prefix of a JSON file, to tell whether it is a known export at all.

    Objects the cut left open carry ``CUT_MARK`` (see :func:`whole_cloud_records`)."""
    try:
        encoding = detect_text_encoding(lambda: path.open("rb"), head_bytes=JSON_HEAD_BYTES)
        with path.open("rb") as handle:
            head = handle.read(limit)
    except OSError:
        return None
    codec, _errors = codec_and_errors(encoding)
    return json_until_break(head.decode(codec, "ignore"), [])


def normalize_cloud_actor(value: object) -> str:
    """Return the most useful review label from Graph/Purview-style actor objects."""
    if isinstance(value, (list, tuple)):
        return ", ".join(filter(None, map(normalize_cloud_actor, value)))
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
    value = next((item for key in keys if (item := first_value(row, (key,))) not in (None, "", [], (), {})), "")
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
    normalized = {_normalized_key(key): value for key, value in row.items()}
    for key in keys:
        for candidate in (key, _normalized_key(key)):
            if candidate in row and row[candidate] not in (None, ""):
                return row[candidate]
            if candidate in normalized and normalized[candidate] not in (None, ""):
                return normalized[candidate]
    return ""


def scalar_text(row: Mapping[str, object], keys: Iterable[str]) -> str:
    """Text of the first ``keys`` field that holds one; a list or an object is no text.

    Azure writes coded fields as ``{"value": …, "localizedValue": …}``: the code is the text.
    """
    for key in keys:
        value = first_value(row, (key,))
        if isinstance(value, Mapping):
            value = value.get("value") or value.get("localizedValue")
        if value not in (None, "") and not isinstance(value, (Mapping, list, tuple)):
            return str(value)
    return ""


def flag_value(value: object) -> bool | None:
    """A yes/no cell of an export (a CSV writes ``False`` as text); None for anything else."""
    if isinstance(value, bool):
        return value
    return {"true": True, "yes": True, "1": True, "false": False, "no": False, "0": False}.get(str(value).strip().lower())


def cloud_time_fields(value: object, order: DayMonthOrder | None = None, *, utc_by_format: bool = False) -> dict[str, str]:
    """``timestamp`` of an export cell, the text itself when it is no time, and the zone when the cell names none.

    ``order`` reads the cells of the same file. ``utc_by_format``: the provider documents the field as UTC, so a time without an offset is UTC.
    """
    raw = optional_text(value).strip()
    if not raw:
        return {"timestamp": ""}
    text, status = order.read(raw) if order else read_time(raw)
    if not text:
        return {"timestamp": raw, "timestamp_status": status}
    # WHY: evidence time: ISO validation through datetime keeps only microseconds. The source may distinguish events within one.
    if fraction := re.search(r"[Tt ]\d\d:?\d\d:?\d\d[.,](\d{7,})(?:Z| ?[+-]\d\d(?::?\d\d)?)?$", raw):
        text = re.sub(r"(?<=T\d\d:\d\d:\d\d)(?:\.\d+)?", "." + fraction[1], text, count=1)
    if not status:
        return {"timestamp": text}
    if utc_by_format and status == ZONE_UNRECORDED:
        return {"timestamp": f"{text}+00:00", "timestamp_raw": raw}
    return {
        "timestamp": text,
        "timestamp_raw": raw,
        "timestamp_status": status,
        "timestamp_timezone": UNDECLARED_WALL_CLOCK_TIMEZONE,
    }


def e7_to_decimal(value: object) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    # WHY: Takeout Records.json is known to write negative E7 values as unsigned 32-bit integers
    # (4252147296 = -4.282°); no valid latitude/longitude E7 exceeds 1,800,000,000 in that format.
    if number > 1_800_000_000:
        number -= 2**32
    return round(number / 10_000_000, 7)


def normalize_products(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    if value:
        return [str(value)]
    return []


def text_fields(source: Mapping[str, object], keys: Iterable[str]) -> dict[str, str]:
    """The non-empty ``keys`` of ``source`` as text."""
    return {key: text for key in keys if (text := optional_text(source.get(key)))}


def present_pivots(details: Mapping[str, object], expected: Iterable[str]) -> list[str]:
    return [
        pivot
        for pivot in expected
        if optional_text(details.get(pivot)) or details.get(pivot) not in (None, "", [])
    ]
