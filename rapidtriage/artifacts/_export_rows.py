"""Rows of CSV and JSON files exported by another tool, with what could not be read."""

from __future__ import annotations

import codecs
import csv
import io
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import BinaryIO

from ..core.evidence_json import evidence_json
from ..core.models import ArtifactRecord
from ._export_tables import csv_table, html_rows, worksheet_rows
from ._shared import JSON_READ_ERRORS
from ._text_encoding import unmarked_utf16

EXPORT_JSON_LINES_SUFFIXES = frozenset({".jsonl", ".ndjson"})
_READ_SIZE = 1 << 20
_BYTE_ORDER_MARKS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)
_UNDECODED_BYTE = re.compile("[\udc80-\udcff]")
_NOT_ASCII = re.compile("[^\x00-\x7f]")
DAMAGED_TEXT_ERRORS = "rapidtriage.damaged-export-text"


def _damaged_text_errors(error: UnicodeError) -> tuple[str, int]:
    if not isinstance(error, UnicodeDecodeError):
        raise error
    # WHY: the single byte after the last whole UTF-16 code unit of a file copied one byte short is no character; as
    # U+FFFD it made one more CSV row. It is left out and named in the read errors (export_text_reading).
    return ("" if error.reason == "truncated data" else "\ufffd"), error.end


codecs.register_error(DAMAGED_TEXT_ERRORS, _damaged_text_errors)


def _decodes(stream: BinaryIO, encoding: str, size: int | None = None) -> bool:
    """The whole of ``stream``, or its first ``size`` bytes, decodes in ``encoding``."""
    decoder = codecs.getincrementaldecoder(encoding)("strict")
    stream.seek(0)
    left = size
    try:
        while block := stream.read(_READ_SIZE if left is None else min(_READ_SIZE, left)):
            if left is not None:
                left -= len(block)
            decoder.decode(block)
        decoder.decode(b"", final=True)
    except UnicodeError:
        return False
    return True


def _mostly_utf8(stream: BinaryIO) -> bool:
    """More characters of ``stream`` are UTF-8 multibyte sequences than bytes fail to decode as UTF-8.

    WHY: a UTF-8 Latin letter (``C3 A9``) is a cp949 character too, so UTF-8 text with one damaged byte decoded as cp949
    and every other message changed; cp949 Hangul is mostly no UTF-8 at all (its lead bytes B0-C8 are UTF-8 trail bytes).
    """
    decoder = codecs.getincrementaldecoder("utf-8")("surrogateescape")
    stream.seek(0)
    multibyte = undecoded = 0
    while True:
        block = stream.read(_READ_SIZE)
        text = decoder.decode(block, final=not block)
        undecoded_here = sum(1 for _ in _UNDECODED_BYTE.finditer(text))
        undecoded += undecoded_here
        multibyte += sum(1 for _ in _NOT_ASCII.finditer(text)) - undecoded_here
        if not block:
            return multibyte > undecoded


def export_text_reading(stream: BinaryIO) -> tuple[str, str]:
    """``(encoding, damage)`` to read ``stream`` in; ``damage`` is empty when the whole of it decodes in ``encoding``.

    PowerShell 5.1 (``>``, ``Export-Csv -Encoding Unicode``) and regedit write UTF-16, Excel "CSV" the ANSI code page.
    cp949 is the ANSI code page RapidTriage assumes everywhere; a file that is not valid cp949 is not guessed at.
    With ``damage`` the file is UTF-16 or UTF-8 by its mark, or mostly UTF-8, but does not decode in full: it is read in
    ``encoding`` with :data:`DAMAGED_TEXT_ERRORS` (U+FFFD for the bytes that do not decode, a single byte after the last
    whole UTF-16 unit left out), and ``damage`` says so. ``encoding`` ``""``: none fits.
    """
    stream.seek(0)
    head = stream.read(4096)
    marked = next((encoding for mark, encoding in _BYTE_ORDER_MARKS if head.startswith(mark)), "")
    # WHY: format detection: UTF-16 text without a mark is valid UTF-8 with NUL characters; exports start with ASCII.
    if not marked and len(head) >= 2 and 0 in head[:2]:
        marked = "utf-16-le" if head[1] == 0 else "utf-16-be"
    if not marked:
        marked = unmarked_utf16(head)
    if marked:
        if _decodes(stream, marked):
            return marked, ""
        if marked == "utf-8-sig":
            return marked, "UTF-8 text (byte order mark) with bytes that do not decode: they are shown as U+FFFD"
        # WHY: a UTF-16 file copied one byte short still is UTF-16; read as UTF-8 it split each record into several rows.
        size = stream.seek(0, io.SEEK_END)
        flaws = []
        if size % 2:
            stream.seek(size - 1)
            flaws.append(f"ends in a single byte (0x{stream.read(1).hex()}), which is left out")
        if not size % 2 or not _decodes(stream, marked, size - 1):
            flaws.append("holds bytes that are no UTF-16 character, shown as U+FFFD")
        return marked, "UTF-16 text " + " and ".join(flaws)
    if _decodes(stream, "utf-8"):
        return "utf-8", ""
    if _mostly_utf8(stream):
        return "utf-8", "UTF-8 text with bytes that do not decode: they are shown as U+FFFD (most of it is UTF-8, so it is not read as cp949)"
    if _decodes(stream, "cp949"):
        return "cp949", ""
    return "", ""


class ExportRows:
    """Iterates the row objects of one export; afterwards ``error`` and ``unreadable_row_count`` say what is missing."""

    def __init__(self, stream: BinaryIO, suffix: str) -> None:
        self._stream = stream
        self._suffix = suffix.lower()
        self.encoding, damage = ("xlsx", "") if self._suffix == ".xlsx" else export_text_reading(stream)
        self._errors = DAMAGED_TEXT_ERRORS if damage else "strict"
        self.error = damage if self.encoding else "text encoding is neither UTF-8, UTF-16 nor cp949"
        self.unreadable_row_count = 0
        self.first_unreadable_line = 0

    def __iter__(self) -> Iterator[Mapping[str, object]]:
        if not self.encoding:
            return
        self._stream.seek(0)
        if self._suffix == ".xlsx":
            errors: list[str] = []
            yield from worksheet_rows(self._stream, errors)
            self.error = "; ".join(errors)
            return
        # WHY: file format: csv needs line breaks untouched; in JSON Lines only "\n" ends a line (jsonlines.org).
        text = io.TextIOWrapper(
            self._stream, encoding=self.encoding, errors=self._errors, newline="" if self._suffix == ".csv" else "\n"
        )
        try:
            if self._suffix == ".csv":
                yield from csv_table(text)[1]
            elif self._suffix in {".html", ".htm"}:
                yield from html_rows(text)
            elif self._suffix in EXPORT_JSON_LINES_SUFFIXES:
                yield from self._json_lines(text)
            else:
                yield from self._json_document(text)
        except csv.Error as exc:
            self.error = f"csv.Error: {exc}"
        finally:
            text.detach()

    def _json_lines(self, text: io.TextIOWrapper) -> Iterator[Mapping[str, object]]:
        for number, line in enumerate(text, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = evidence_json(line)
            except JSON_READ_ERRORS:
                row = None
            if isinstance(row, Mapping):
                yield row
            else:
                self.unreadable_row_count += 1
                self.first_unreadable_line = self.first_unreadable_line or number

    def _json_document(self, text: io.TextIOWrapper) -> Iterator[Mapping[str, object]]:
        try:
            payload = evidence_json(text.read())
        except JSON_READ_ERRORS as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            return
        rows = payload.get("rows") if isinstance(payload, Mapping) else payload
        found = [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []
        yield from found
        if found:
            self.unreadable_row_count = len(rows) - len(found)

    def error_record(self, provider: str, path: Path) -> ArtifactRecord | None:
        """Parser-error row that names what could not be read, or None when everything was."""
        if not self.error and not self.unreadable_row_count:
            return None
        name = str(path.absolute())
        return ArtifactRecord(
            provider=provider,
            artifact_type="collection-error",
            path=name,
            supported=True,
            details={
                "source_path": name,
                "parser_error": True,
                "reason": "export-unreadable" if self.error else "export-rows-unreadable",
                "error": self.error or f"{self.unreadable_row_count} rows are not JSON objects",
                "source_encoding": self.encoding,
                "unreadable_row_count": self.unreadable_row_count,
                "first_unreadable_line": self.first_unreadable_line or "",
                "collection_status": "unreadable-partial",
            },
        )
