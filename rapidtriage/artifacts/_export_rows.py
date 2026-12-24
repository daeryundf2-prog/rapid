"""Rows of CSV and JSON files exported by another tool, with what could not be read."""

from __future__ import annotations

import codecs
import csv
import io
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import BinaryIO

from ..core.evidence_json import evidence_json
from ..core.models import ArtifactRecord
from ._shared import CSV_EXTRA_FIELDS_KEY, JSON_READ_ERRORS

EXPORT_JSON_LINES_SUFFIXES = frozenset({".jsonl", ".ndjson"})
_READ_SIZE = 1 << 20
_BYTE_ORDER_MARKS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def _decodes(stream: BinaryIO, encoding: str) -> bool:
    decoder = codecs.getincrementaldecoder(encoding)("strict")
    stream.seek(0)
    try:
        while block := stream.read(_READ_SIZE):
            decoder.decode(block)
        decoder.decode(b"", final=True)
    except UnicodeError:
        return False
    return True


def export_text_encoding(stream: BinaryIO) -> str:
    """Encoding under which the whole of ``stream`` decodes, or ``""``.

    PowerShell 5.1 (``>``, ``Export-Csv -Encoding Unicode``) and regedit write UTF-16, Excel "CSV" the ANSI code page.
    cp949 is the ANSI code page RapidTriage assumes everywhere; a file that is not valid cp949 is not guessed at.
    """
    stream.seek(0)
    head = stream.read(4)
    candidates = [encoding for mark, encoding in _BYTE_ORDER_MARKS if head.startswith(mark)]
    if not candidates:
        # WHY: format detection: UTF-16 text without a mark is valid UTF-8 with NUL characters; exports start with ASCII.
        if len(head) >= 2 and 0 in head[:2]:
            candidates = ["utf-16-le" if head[1] == 0 else "utf-16-be"]
        else:
            candidates = ["utf-8", "cp949"]
    return next((encoding for encoding in candidates if _decodes(stream, encoding)), "")


class ExportRows:
    """Iterates the row objects of one export; afterwards ``error`` and ``unreadable_row_count`` say what is missing."""

    def __init__(self, stream: BinaryIO, suffix: str) -> None:
        self._stream = stream
        self._suffix = suffix.lower()
        self.encoding = export_text_encoding(stream)
        self.error = "" if self.encoding else "text encoding is neither UTF-8, UTF-16 nor cp949"
        self.unreadable_row_count = 0
        self.first_unreadable_line = 0

    def __iter__(self) -> Iterator[Mapping[str, object]]:
        if not self.encoding:
            return
        self._stream.seek(0)
        # WHY: file format: csv needs line breaks untouched; in JSON Lines only "\n" ends a line (jsonlines.org).
        text = io.TextIOWrapper(self._stream, encoding=self.encoding, newline="" if self._suffix == ".csv" else "\n")
        try:
            if self._suffix == ".csv":
                yield from csv.DictReader(text, restkey=CSV_EXTRA_FIELDS_KEY)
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
