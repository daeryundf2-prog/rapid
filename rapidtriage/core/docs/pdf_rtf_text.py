"""Fallback PDF string extraction and RTF text."""

from __future__ import annotations

import re
import zlib
from pathlib import Path

from ..doc_text import read_document_bytes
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


def _extract_rtf_text(path: Path) -> str:
    text = read_document_bytes(path).decode("utf-8", errors="ignore")
    text = re.sub(r"\\'[0-9a-fA-F]{2}", " ", text)
    text = re.sub(r"\\[a-zA-Z]+\d* ?", " ", text)
    text = text.replace("{", " ").replace("}", " ")
    return re.sub(r"\s+", " ", text).strip()
