"""Fallback PDF string extraction and RTF text."""

from __future__ import annotations

import re
import zlib
from pathlib import Path
from typing import NamedTuple

from ..doc_text import read_document_bytes
from ..doc_text.decoding import code_page_codec
from ..rules import _extract_pdf_literal_strings
from .formats import MAX_PDF_STREAM_DECOMPRESSED_BYTES, TextExtractionTooLarge


def _extract_pdf_text(
    path: Path,
    *,
    max_stream_decompressed_bytes: int = MAX_PDF_STREAM_DECOMPRESSED_BYTES,
) -> str:
    """Literal strings shown by PDF text objects (``BT`` ... ``ET``).

    Each stream is inflated when it is Flate-compressed (raw otherwise) and
    only strings inside text objects are kept: scanning compressed bytes or
    font/image streams for ``(...)`` produced megabytes of binary noise per
    PDF (and a multi-GB docs index) without adding readable text. A file
    without any stream (rare hand-written PDFs) is still scanned whole.
    """
    data = read_document_bytes(path)
    snippets: list[str] = []
    found_stream = False
    for match in _PDF_STREAM_RE.finditer(data):
        found_stream = True
        stream = match.group(1)
        try:
            content = _decompress_pdf_stream(stream, max_decompressed_bytes=max_stream_decompressed_bytes)
        except zlib.error:
            content = stream
        snippets.extend(_extract_pdf_text_object_strings(content))
    if not found_stream:
        snippets.extend(_extract_pdf_literal_strings(data))
    return " ".join(snippets)


_PDF_TEXT_OBJECT_RE = re.compile(rb"\bBT\b(.*?)\bET\b", re.DOTALL)
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)


def _extract_pdf_text_object_strings(content: bytes) -> list[str]:
    if b"BT" not in content:
        return []
    found: list[str] = []
    for block in _PDF_TEXT_OBJECT_RE.findall(content):
        found.extend(_extract_pdf_literal_strings(block))
    return found


def _decompress_pdf_stream(stream: bytes, *, max_decompressed_bytes: int) -> bytes:
    if max_decompressed_bytes <= 0:
        return zlib.decompress(stream)
    decompressor = zlib.decompressobj()
    data = decompressor.decompress(stream, max_decompressed_bytes + 1)
    if len(data) > max_decompressed_bytes or decompressor.unconsumed_tail:
        raise TextExtractionTooLarge("pdf stream expands beyond text extraction size limit")
    tail = decompressor.flush()
    if len(data) + len(tail) > max_decompressed_bytes:
        raise TextExtractionTooLarge("pdf stream expands beyond text extraction size limit")
    return data + tail


_RTF_TOKEN_RE = re.compile(
    rb"\\([A-Za-z]+)(-?[0-9]+)? ?|\\'([0-9A-Fa-f]{2})|\\(.)|([{}])|([\r\n]+)|([^\\{}\r\n]+)", re.DOTALL
)
# WHY: RTF specification, Font Table: \fcharset names the character set of a font and so the encoding of its \'hh bytes.
# ANSI (0) and default (1) are read with the document's \ansicpg; a symbol font (2) gives pictures, only its ASCII is kept.
_RTF_CHARSET_CODE_PAGES = {
    2: 20127, 77: 10000, 128: 932, 129: 949, 130: 1361, 134: 936, 136: 950, 161: 1253, 162: 1254, 163: 1258,
    177: 1255, 178: 1256, 186: 1257, 204: 1251, 222: 874, 238: 1250, 254: 437,
}  # fmt: skip
_RTF_CHARACTER_SET_CODE_PAGES = {b"mac": 10000, b"pc": 437, b"pca": 850}
# WHY: RTF specification, Special Characters: the control words that stand for text or end a line, cell or paragraph.
_RTF_CHARACTER_WORDS = {
    **dict.fromkeys((b"par", b"line", b"sect", b"page", b"column", b"tab", b"cell", b"nestcell", b"row", b"nestrow"), " "),
    **dict.fromkeys((b"emspace", b"enspace", b"qmspace"), " "),
    b"emdash": "\u2014", b"endash": "\u2013", b"bullet": "\u2022",
    b"lquote": "\u2018", b"rquote": "\u2019", b"ldblquote": "\u201c", b"rdblquote": "\u201d",
}  # fmt: skip
# WHY: RTF specification, destinations: groups whose text is not part of the line they stand in. The first set holds
# running text of its own, the second tables, properties and data whose parts are separate items.
_RTF_TEXT_DESTINATIONS = frozenset({
    b"footnote", b"annotation", b"shptxt", b"header", b"headerl", b"headerr", b"headerf", b"footer", b"footerl", b"footerr", b"footerf",
})  # fmt: skip
_RTF_DATA_DESTINATIONS = frozenset({
    b"fonttbl", b"colortbl", b"stylesheet", b"filetbl", b"revtbl", b"info", b"fldinst",
    b"listtable", b"listoverridetable", b"shp", b"shpgrp", b"bkmkstart", b"bkmkend", b"xe", b"tc", b"atnid", b"atnauthor",
})  # fmt: skip
# WHY: RTF specification, "\*" destinations: a reader skips a starred group it does not know. Word writes picture, object,
# theme and style data as hex or name lists (themedata, datastore, latentstyles), so only these starred groups are read.
_RTF_STARRED_DESTINATIONS = _RTF_TEXT_DESTINATIONS | _RTF_DATA_DESTINATIONS | {b"shpinst", b"ud", b"company"}
# WHY: RTF specification, Pictures and Objects: these groups hold picture and object bytes as hex, never text.
_RTF_IGNORED_DESTINATIONS = frozenset({b"pict", b"nonshppict", b"objdata"})


class _RtfGroup(NamedTuple):
    """What a closing brace restores: where text goes, whether its parts are items, the ``\\uc`` count, the font and
    whether the group's text is dropped."""

    out: list[str]
    items: bool = False
    skip_count: int = 1
    font: int | None = None
    font_table: bool = False
    ignored: bool = False


class _RtfReader:
    """Text of an RTF document: the body, then each destination that stands outside it."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.destinations: list[list[str]] = [[]]
        self.pending = bytearray()
        self.codec = "cp1252"
        self.font_codecs: dict[int | None, str] = {}
        self.default_font: int | None = None
        self.group = _RtfGroup(self.destinations[0])
        self.stack: list[_RtfGroup] = []
        self.skip = 0
        try:
            data.decode("utf-8")
            self.raw_utf8 = True
        except UnicodeDecodeError:
            self.raw_utf8 = False

    def flush(self) -> None:
        if self.pending:
            self.group.out.append(self.pending.decode(self.font_codecs.get(self.group.font, self.codec), errors="replace"))
            self.pending.clear()

    def text(self) -> str:
        position = 0
        opened = star = False
        while match := _RTF_TOKEN_RE.search(self.data, position):
            position = match.end()
            word, number, hex_byte, symbol, brace, line_end, raw = match.groups()
            if line_end:
                # WHY: a line end without a backslash is no text by the RTF specification; writers put it anywhere, also inside words.
                if self.group.items:
                    self.pending += b" "
                continue
            at_start, opened = opened, brace == b"{" or symbol == b"*"
            starred, star = star, symbol == b"*" and at_start
            if brace:
                self.flush()
                self.skip = 0
                if self.group.items:
                    self.group.out.append(" ")
                if brace == b"{":
                    self.stack.append(self.group)
                elif self.stack:
                    self.group = self.stack.pop()
            elif raw:
                self._raw(raw)
            elif word == b"u":
                self._unicode(int((number or b"0")[:12]))
            elif word == b"bin":
                length = int((number or b"0")[:12])
                # WHY: a damaged \bin count that points behind the last byte would hide the rest of the document.
                position += length if 0 < length <= len(self.data) - position else 0
                self.skip = max(0, self.skip - 1)
            elif self.skip:
                self.skip -= 1
            elif hex_byte:
                self.pending.append(int(hex_byte, 16))
            elif symbol:
                self._symbol(symbol)
            elif word == b"uc":
                self.group = self.group._replace(skip_count=max(0, int((number or b"1")[:12])))
            else:
                self.flush()
                destination = word in _RTF_TEXT_DESTINATIONS or word in _RTF_DATA_DESTINATIONS or word in _RTF_IGNORED_DESTINATIONS
                if at_start and (starred or destination):
                    ignored = word in _RTF_IGNORED_DESTINATIONS or (starred and word not in _RTF_STARRED_DESTINATIONS)
                    self._destination(items=word not in _RTF_TEXT_DESTINATIONS, ignored=ignored)
                self.group.out.append(_RTF_CHARACTER_WORDS.get(word, " " if self.group.items else ""))
                self._property(word, int((number or b"-1")[:12]))
        self.flush()
        text = " ".join("".join(out) for out in self.destinations)
        # WHY: \uN is a signed 16-bit value (RTF specification, Unicode RTF), so a character above U+FFFF comes as two of them.
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")

    def _destination(self, *, items: bool, ignored: bool = False) -> None:
        self.flush()
        if ignored or self.group.ignored:
            self.group = self.group._replace(out=[], items=items, ignored=True)
            return
        self.destinations.append([])
        self.group = self.group._replace(out=self.destinations[-1], items=items)

    def _raw(self, raw: bytes) -> None:
        """Add plain text after the skipped fallback characters."""
        text: bytes | str = raw.decode("utf-8") if self.raw_utf8 and not raw.isascii() else raw
        skipped = min(self.skip, len(text))
        self.skip -= skipped
        text = text[skipped:]
        if isinstance(text, str):
            self.flush()
            self.group.out.append(text)
        else:
            self.pending += text

    def _unicode(self, value: int) -> None:
        self.flush()
        if -0x8000 <= value < 0:
            value += 0x10000
        self.group.out.append(chr(value) if 0 <= value <= 0x10FFFF else "\ufffd")
        self.skip = self.group.skip_count

    def _symbol(self, symbol: bytes) -> None:
        if symbol in (b"\\", b"{", b"}"):
            self.pending += symbol
        elif symbol == b"_":
            self.pending += b"-"
        elif symbol in b"~\r\n\t":
            self.pending += b" "
        elif symbol == b"'":
            self.flush()
            self.group.out.append("\ufffd")

    def _property(self, word: bytes, value: int) -> None:
        if word == b"ansicpg" and value > 0:
            self.codec = code_page_codec(value)
        elif word in _RTF_CHARACTER_SET_CODE_PAGES:
            self.codec = code_page_codec(_RTF_CHARACTER_SET_CODE_PAGES[word])
        elif word == b"fonttbl":
            self.group = self.group._replace(font_table=True)
        elif word == b"f":
            self.group = self.group._replace(font=value)
        elif word == b"deff":
            self.default_font = value
            self.group = self.group._replace(font=value)
        elif word == b"plain":
            self.group = self.group._replace(font=self.default_font)
        elif self.group.font_table and word == b"fcharset" and value in _RTF_CHARSET_CODE_PAGES:
            self.font_codecs[self.group.font] = code_page_codec(_RTF_CHARSET_CODE_PAGES[value])
        elif self.group.font_table and word == b"cpg" and value > 0:
            self.font_codecs[self.group.font] = code_page_codec(value)


def _extract_rtf_text(path: Path) -> str:
    return re.sub(r"\s+", " ", _RtfReader(read_document_bytes(path)).text()).strip()
