"""Bounded text extraction from files that rules match."""

from __future__ import annotations

import re
import zipfile
import zlib
from pathlib import Path
from xml.etree import ElementTree as ET

from ..safe_xml import UnsafeXmlError, safe_xml_fromstring

TEXT_EXTS = {".txt", ".md", ".log", ".json", ".csv", ".tsv", ".xml"}
DOC_EXTS = {".docx", ".pdf"}


def extract_text_for_rule_matching(path: Path) -> list[str]:
    suffix = path.suffix.lower()
    if suffix in TEXT_EXTS:
        try:
            return [path.read_text(encoding="utf-8", errors="ignore")]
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
            with archive.open("word/document.xml") as handle:
                xml_data = handle.read()
    except (FileNotFoundError, PermissionError, OSError, zipfile.BadZipFile, KeyError):
        return ""
    try:
        root = safe_xml_fromstring(xml_data)
    except (ET.ParseError, UnsafeXmlError):
        return ""
    texts = []
    for node in root.iter():
        if node.tag.endswith("}t") and node.text:
            texts.append(node.text)
    return " ".join(texts)


def _extract_pdf_text(path: Path) -> str:
    try:
        data = path.read_bytes()
    except (FileNotFoundError, PermissionError, OSError):
        return ""
    snippets: list[str] = []
    for stream in re.findall(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        candidates = [stream]
        try:
            candidates.append(zlib.decompress(stream))
        except zlib.error:
            pass
        for item in candidates:
            snippets.extend(_extract_pdf_literal_strings(item))
    if not snippets:
        snippets.extend(_extract_pdf_literal_strings(data))
    return " ".join(snippets)


def _extract_pdf_literal_strings(blob: bytes) -> list[str]:
    found = []
    for raw in re.findall(rb"\((.*?)(?<!\\)\)", blob, re.DOTALL):
        text = (
            raw.replace(b"\\n", b"\n")
            .replace(b"\\r", b"\r")
            .replace(b"\\t", b"\t")
            .replace(b"\\(", b"(")
            .replace(b"\\)", b")")
            .replace(b"\\\\", b"\\")
        )
        cleaned = text.decode("latin-1", errors="ignore").strip()
        if cleaned:
            found.append(cleaned)
    return found
