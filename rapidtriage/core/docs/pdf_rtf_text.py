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


class _RtfGroup(NamedTuple):
    """The properties a closing brace restores: characters to skip after ``\\u``, the font, the font table."""

    skip_count: int = 1
    font: int | None = None
    font_table: bool = False


class _RtfReader:
    """Text of an RTF document; control words and groups separate words as white space does."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.out: list[str] = []
        self.pending = bytearray()
        self.codec = "cp1252"
        self.font_codecs: dict[int | None, str] = {}
        self.default_font: int | None = None
        self.group = _RtfGroup()
        self.stack: list[_RtfGroup] = []
        self.skip = 0
        try:
            data.decode("utf-8")
            self.raw_utf8 = True
        except UnicodeDecodeError:
            self.raw_utf8 = False

    def flush(self) -> None:
        if self.pending:
            self.out.append(self.pending.decode(self.font_codecs.get(self.group.font, self.codec), errors="replace"))
            self.pending.clear()

    def text(self) -> str:
        position = 0
        after_escape = False
        while match := _RTF_TOKEN_RE.search(self.data, position):
            position = match.end()
            word, number, hex_byte, symbol, brace, line_end, raw = match.groups()
            if line_end:
                # WHY: line ends are no text by the RTF specification; one between two encoded characters must not separate them.
                if not after_escape and not self.skip:
                    self.pending += b" "
            elif brace:
                self.flush()
                self.out.append(" ")
                self.skip = 0
                after_escape = False
                if brace == b"{":
                    self.stack.append(self.group)
                elif self.stack:
                    self.group = self.stack.pop()
            elif raw:
                after_escape = self._raw(raw) and after_escape
            elif word == b"u":
                self._unicode(int((number or b"0")[:12]))
                after_escape = True
            elif word == b"bin":
                length = int((number or b"0")[:12])
                # WHY: a damaged \bin count that points behind the last byte would hide the rest of the document.
                position += length if 0 < length <= len(self.data) - position else 0
                if self.skip:
                    self.skip -= 1
                else:
                    self.pending += b" "
            elif self.skip:
                self.skip -= 1
            elif hex_byte:
                self.pending.append(int(hex_byte, 16))
                after_escape = True
            elif symbol:
                self._symbol(symbol)
                after_escape = False
            elif word == b"uc":
                self.group = self.group._replace(skip_count=max(0, int((number or b"1")[:12])))
            else:
                self.flush()
                self.out.append(" ")
                self._property(word, int((number or b"-1")[:12]))
                after_escape = False
        self.flush()
        text = "".join(self.out)
        # WHY: \uN is a signed 16-bit value (RTF specification, Unicode RTF), so a character above U+FFFF comes as two of them.
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")

    def _raw(self, raw: bytes) -> bool:
        """Add plain text after the skipped fallback characters; whether nothing was left to add."""
        text: bytes | str = raw.decode("utf-8") if self.raw_utf8 and not raw.isascii() else raw
        skipped = min(self.skip, len(text))
        self.skip -= skipped
        text = text[skipped:]
        if isinstance(text, str):
            self.flush()
            self.out.append(text)
        else:
            self.pending += text
        return not text

    def _unicode(self, value: int) -> None:
        self.flush()
        if -0x8000 <= value < 0:
            value += 0x10000
        self.out.append(chr(value) if 0 <= value <= 0x10FFFF else "\ufffd")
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
            self.out.append("\ufffd")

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
