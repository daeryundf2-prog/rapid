"""Bounded text extraction from files that rules match."""

from __future__ import annotations

import re
import zipfile
import zlib
from pathlib import Path
from xml.etree import ElementTree as ET

from ..doc_text.decoding import decode_text_bytes
from ..doc_text.inflate import (
    MAX_DECOMPRESSED_STREAM_BYTES,
    ZIP_MEMBER_ERRORS,
    _inflate,
    read_zip_member,
)
from ..doc_text.pdf_syntax import _pdf_literal_bytes, _pdf_loose_literals
from ..safe_xml import UnsafeXmlError, safe_xml_fromstring

# WHY: Word splits one word over runs (w:r) in the document format, so only these elements separate evidence text.
_DOCX_SPACES = {"p": "\n", "br": "\n", "cr": "\n", "tab": "\t"}
PDF_INFLATED_TOTAL_BYTES = 4 * MAX_DECOMPRESSED_STREAM_BYTES
TEXT_EXTS = {".txt", ".md", ".log", ".json", ".csv", ".tsv", ".xml"}


def extract_text_for_rule_matching(path: Path) -> list[str]:
    suffix = path.suffix.lower()
    if suffix in TEXT_EXTS:
        try:
            return [decode_text_bytes(path.read_bytes())]
        except (FileNotFoundError, PermissionError, OSError):
            return []
    if suffix == ".docx":
        return [_extract_docx_text(path)]
    if suffix == ".pdf":
        return [_extract_pdf_text(path)]
    return []


def _extract_docx_text(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as archive:
            xml_data = read_zip_member(archive, "word/document.xml")
    except ZIP_MEMBER_ERRORS:
        return ""
    try:
        root = safe_xml_fromstring(xml_data)
    except (ET.ParseError, UnsafeXmlError):
        return ""
    texts = []
    for node in root.iter():
        name = str(node.tag).rpartition("}")[2]
        if name == "t":
            texts.append(node.text or "")
        elif name in _DOCX_SPACES:
            texts.append(_DOCX_SPACES[name])
    return "".join(texts).strip()


def _extract_pdf_text(path: Path) -> str:
    try:
        data = path.read_bytes()
    except (FileNotFoundError, PermissionError, OSError):
        return ""
    snippets: list[str] = []
    # WHY: one budget for all streams of an evidence file.
    left = PDF_INFLATED_TOTAL_BYTES
    for stream in re.findall(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        candidates = [stream]
        try:
            if left:
                candidates.append(_inflate(stream, raw=False, limit=min(left, MAX_DECOMPRESSED_STREAM_BYTES)))
                left -= len(candidates[-1])
        except zlib.error:
            pass
        for item in candidates:
            snippets.extend(_extract_pdf_literal_strings(item))
    if not snippets:
        snippets.extend(_extract_pdf_literal_strings(data))
    return " ".join(snippets)


def _extract_pdf_literal_strings(blob: bytes) -> list[str]:
    found = []
    for literal in _pdf_loose_literals(blob):
        cleaned = _pdf_literal_bytes(literal).decode("latin-1", errors="ignore").strip()
        if cleaned:
            found.append(cleaned)
    return found
