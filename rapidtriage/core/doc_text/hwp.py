"""Hancom HWP and HWPX text."""

from __future__ import annotations

import re
import struct
import zipfile
import zlib
from collections.abc import Iterator, Sequence
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from xml.etree import ElementTree as ET

from .. import collection_index
from ..safe_xml import safe_xml_fromstring
from ..zip_names import ZIP_DIRECTORY_ERRORS
from .decoding import DocumentText, finalize
from .inflate import (
    MAX_DECOMPRESSED_STREAM_BYTES,
    ZIP_MEMBER_ERRORS,
    _inflate,
    read_zip_member,
)
from .ole import OleError, open_ole

# --- HWP 5.0 ------------------------------------------------------------------

HWPTAG_BEGIN = 0x10
HWPTAG_PARA_TEXT = HWPTAG_BEGIN + 51
_HWP_CHAR_CONTROLS = frozenset({0, 10, 13, *range(24, 32)})


def iter_hwp_records(data: bytes) -> Iterator[tuple[int, int, bytes]]:
    """Yield ``(tag_id, level, payload)`` from an HWP record stream."""
    offset = 0
    length = len(data)
    while offset + 4 <= length:
        header = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        tag = header & 0x3FF
        level = (header >> 10) & 0x3FF
        size = (header >> 20) & 0xFFF
        if size == 0xFFF:
            if offset + 4 > length:
                return
            size = struct.unpack_from("<I", data, offset)[0]
            offset += 4
        payload = data[offset : offset + size]
        offset += size
        yield tag, level, payload


def hwp_para_text(payload: bytes) -> str:
    """Decode HWPTAG_PARA_TEXT (UTF-16LE) dropping inline/extended controls.

    Char controls (1 WCHAR): 0, 10 (line break), 13 (paragraph end), 24 (hyphen), 25-29 (reserved),
    30 (nonbreaking blank), 31 (fixed-width blank).
    Inline/extended controls (codes 1-9, 11, 12, 14-23) occupy 8 WCHARs.
    """
    out: list[str] = []
    count = len(payload) // 2
    index = 0
    while index < count:
        code = payload[index * 2] | (payload[index * 2 + 1] << 8)
        if code >= 32:
            if 0xD800 <= code <= 0xDBFF and index + 1 < count:
                low = payload[index * 2 + 2] | (payload[index * 2 + 3] << 8)
                out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)) if 0xDC00 <= low <= 0xDFFF else " ")
                index += 2
                continue
            out.append(chr(code))
            index += 1
            continue
        if code in _HWP_CHAR_CONTROLS:
            if code in (10, 13):
                out.append("\n")
            elif code == 24:
                out.append("-")
            elif code in (30, 31):
                out.append(" ")
            index += 1
            continue
        if code == 9:
            out.append("\t")
        index += 8
    return "".join(out)


def _hwp_section_text(stream: bytes, compressed: bool, limit: int) -> tuple[str, int]:
    """``(text, record bytes)`` of one section; more than ``limit`` record bytes: the text of the first ``limit``."""
    data = stream
    if compressed:
        try:
            data = _inflate(stream, raw=True, limit=limit + 1)
        except zlib.error:
            data = _inflate(stream, raw=False, limit=limit + 1)
    parts = [hwp_para_text(payload) for tag, _level, payload in iter_hwp_records(data[:limit]) if tag == HWPTAG_PARA_TEXT]
    return "".join(parts), len(data)


def extract_hwp_text(path: Path) -> DocumentText:
    try:
        ole = open_ole(path)
    except OleError as exc:
        return DocumentText("", status="unsupported", method="hwp5-ole", reason=f"HWP 5.0(OLE) 형식 아님: {exc}")
    if not ole.exists("FileHeader"):
        return DocumentText("", status="unsupported", method="hwp5-ole", reason="FileHeader 스트림 없음")
    header = ole.read("FileHeader")
    if not header.startswith(b"HWP Document File"):
        return DocumentText("", status="unsupported", method="hwp5-ole", reason="HWP 시그니처 불일치")
    flags = struct.unpack_from("<I", header, 36)[0] if len(header) >= 40 else 0
    compressed = bool(flags & 0x1)
    password = bool(flags & 0x2)
    distribution = bool(flags & 0x4)
    warnings: list[str] = []
    sections = sorted(
        (name for name in ole.list_streams() if name.startswith("bodytext/section")),
        key=lambda name: int(re.sub(r"\D", "", name.rsplit("/", 1)[-1]) or 0),
    )
    texts: list[str] = []
    losses: list[str] = []
    remaining = MAX_DECOMPRESSED_STREAM_BYTES
    if not password and not distribution:
        for name in sections:
            if remaining <= 0:
                losses.append(f"{name}(압축 해제 상한 {MAX_DECOMPRESSED_STREAM_BYTES:,}바이트 초과)")
                continue
            try:
                section, size = _hwp_section_text(ole.read(name), compressed, remaining)
            except (zlib.error, OleError, struct.error) as exc:
                warnings.append(f"{name}: {type(exc).__name__}")
                losses.append(f"{name}({type(exc).__name__})")
                continue
            texts.append(section)
            if size > remaining:
                losses.append(f"{name}(압축 해제 상한 {MAX_DECOMPRESSED_STREAM_BYTES:,}바이트 초과)")
            remaining -= size
    text = "\n".join(item for item in texts if item)
    method = "hwp5-bodytext"
    if not text.strip() and ole.exists("PrvText"):
        text = ole.read("PrvText").decode("utf-16le", errors="ignore")
        method = "hwp5-prvtext"
        warnings.append("본문 대신 미리보기(PrvText) 텍스트 사용")
        losses.append("본문 대신 미리보기(PrvText) 텍스트 사용")
    if password or distribution:
        reason = "암호 설정 HWP 문서" if password else "배포용(DRM) HWP 문서: ViewText 암호화"
        return finalize(text, method=method, encrypted=True, empty_reason=reason, warnings=warnings)
    return _with_losses(finalize(text, method=method, warnings=warnings), losses)


# --- HWPX ---------------------------------------------------------------------


# WHY: KS X 6101 (OWPML), ParaList schema: characters that are elements inside the mixed content of a ``t`` element.
_HWPX_TEXT_ELEMENTS = {"tab": "\t", "lineBreak": "\n", "hyphen": "-", "nbSpace": " ", "fwSpace": " "}


def _hwpx_paragraph_text(paragraph: ET.Element, deleted: set[ET.Element]) -> tuple[str, list[str]]:
    """``(text, tracked deletions)`` of the paragraph's own runs; paragraphs inside its tables, boxes and notes are
    paragraphs of their own, and join ``deleted`` when a deletion covers them.

    A deletion runs from ``deleteBegin`` to the ``deleteEnd`` with the same ``Id``, possibly in a later run. One
    without its end in the paragraph deletes nothing."""
    parts: list[str | ET.Element] = []
    pending = list(reversed(paragraph))
    while pending:
        element = pending.pop()
        name = element.tag.rsplit("}", 1)[-1]
        if name == "p":
            parts.append(element)
            continue
        if name != "t":
            pending.extend(reversed(element))
            continue
        parts.append(element.text or "")
        for child in element:
            parts.extend((child, child.tail or ""))
    ends = {
        part.get("Id"): index for index, part in enumerate(parts) if isinstance(part, ET.Element) and part.tag.endswith("deleteEnd")
    }
    live: list[str] = []
    deletions: list[list[str]] = [[]] if paragraph in deleted else []
    end = len(parts) if paragraph in deleted else -1
    for index, part in enumerate(parts):
        if isinstance(part, ET.Element):
            name = part.tag.rsplit("}", 1)[-1]
            if name == "p" and index < end:
                deleted.add(part)
            elif name == "deleteBegin" and index > end and ends.get(part.get("Id"), -1) > index:
                end = ends[part.get("Id")]
                deletions.append([])
            part = _HWPX_TEXT_ELEMENTS.get(name, "")
        (deletions[-1] if index < end else live).append(part)
    return "".join(live).strip(), [text for pieces in deletions if (text := "".join(pieces).strip())]


def extract_hwpx_text(path: Path, *, max_member_bytes: int = 64 * 1024 * 1024) -> DocumentText:
    with ExitStack() as handles:
        stream = handles.enter_context(collection_index.open_content(path))
        try:
            archive = handles.enter_context(zipfile.ZipFile(stream))
        except ZIP_DIRECTORY_ERRORS as exc:
            return DocumentText("", status="error", method="hwpx-zip", reason=f"ZIP 아님: {exc}")
        names = archive.namelist()
        warnings: list[str] = []
        if "META-INF/manifest.xml" in names:
            try:
                manifest = read_zip_member(archive, "META-INF/manifest.xml", max_member_bytes)
            except collection_index.ChangedDuringCollectionError:
                raise
            except ZIP_MEMBER_ERRORS as exc:
                manifest = b""
                warnings.append(f"META-INF/manifest.xml: {type(exc).__name__}")
            if b"encryption-data" in manifest or b"encrypt" in manifest.lower():
                return finalize("", method="hwpx-zip", encrypted=True, empty_reason="암호화된 HWPX(manifest encryption-data)")
        sections = sorted(
            (name for name in names if re.match(r"(?i)^contents/section\d+\.xml$", name)),
            key=lambda name: int(re.sub(r"\D", "", name) or 0),
        )
        texts: list[str] = []
        deletions: list[str] = []
        damaged: list[Exception] = []
        unparsed: list[str] = []
        for name in sections:
            info = archive.getinfo(name)
            if info.file_size > max_member_bytes:
                warnings.append(f"{name}: too large")
                unparsed.append(name)
                continue
            try:
                xml_data = archive.read(name)
            except collection_index.ChangedDuringCollectionError:
                raise
            except ZIP_MEMBER_ERRORS as exc:
                warnings.append(f"{name}: {type(exc).__name__}")
                damaged.append(exc)
                continue
            try:
                root = safe_xml_fromstring(xml_data)
            except (ET.ParseError, ValueError) as exc:
                warnings.append(f"{name}: {type(exc).__name__}")
                unparsed.append(name)
                continue
            deleted_paragraphs: set[ET.Element] = set()
            for paragraph in root.iter():
                if not paragraph.tag.endswith("}p"):
                    continue
                line, removed = _hwpx_paragraph_text(paragraph, deleted_paragraphs)
                deletions.extend(removed)
                if line:
                    texts.append(line)
        if not sections and "Preview/PrvText.txt" in names:
            try:
                preview = read_zip_member(archive, "Preview/PrvText.txt", max_member_bytes)
            except collection_index.ChangedDuringCollectionError:
                raise
            except ZIP_MEMBER_ERRORS as exc:
                warnings.append(f"Preview/PrvText.txt: {type(exc).__name__}")
                damaged.append(exc)
            else:
                texts.append(preview.decode("utf-8", errors="ignore"))
                warnings.append("본문 대신 Preview/PrvText.txt 사용")
    if damaged and not texts and not deletions:
        raise damaged[0]
    result = finalize("\n".join([*texts, *deletions]), method="hwpx-section-xml", warnings=warnings)
    notes: list[str] = []
    if damaged:
        notes.append(f"손상되어 읽지 못한 구역 {len(damaged)}개(전체 {len(sections)}개): 그 본문은 검색되지 않음")
    if deletions:
        notes.append(f"변경 추적으로 삭제된 텍스트 {len(deletions):,}곳: 본문 뒤에 따로 실음(현재 본문 아님)")
    if notes and result.status == "ok":
        result = replace(result, reason=" · ".join(notes))
    return _with_losses(result, unparsed)


def _with_losses(result: DocumentText, losses: Sequence[str]) -> DocumentText:
    """``result`` naming in its reason the parts whose text is missing.

    The docs output carries ``reason``, not ``warnings``: a partly read document must not look complete.
    """
    if not losses:
        return result
    note = "본문 일부 누락 가능: " + ", ".join(losses[:5])
    return replace(result, reason=f"{result.reason}; {note}" if result.reason else note)
