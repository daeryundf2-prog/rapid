"""Hancom HWP and HWPX text."""

from __future__ import annotations

import posixpath
import re
import struct
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from xml.etree import ElementTree as ET

from .. import collection_index
from ..safe_xml import safe_xml_fromstring
from ..zip_names import ZIP_DIRECTORY_ERRORS
from .decoding import DocumentText, finalize
from .inflate import ZIP_MEMBER_ERRORS, _inflate, read_zip_member
from .ole import OleError, open_ole

# --- HWP 5.0 ------------------------------------------------------------------

HWPTAG_BEGIN = 0x10
HWPTAG_PARA_TEXT = HWPTAG_BEGIN + 51
_HWP_CHAR_CONTROLS = frozenset({0, 10, 13, *range(24, 32)})


def iter_hwp_records(data: bytes, *, warnings: list[str] | None = None) -> Iterator[tuple[int, int, bytes]]:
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
                offset -= 4
                break
            size = struct.unpack_from("<I", data, offset)[0]
            offset += 4
        payload = data[offset : offset + size]
        offset += size
        yield tag, level, payload
    if offset != length and warnings is not None:
        warnings.append("레코드 본문 잘림" if offset > length else "레코드 헤더 잘림")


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
        start = index
        while index < count:
            code = payload[index * 2] | (payload[index * 2 + 1] << 8)
            if code < 32:
                break
            index += 1
        if index > start:
            out.append(payload[2 * start : 2 * index].decode("utf-16le", "replace"))
        if index == count:
            break
        if code in _HWP_CHAR_CONTROLS:
            if code in (10, 13):
                out.append("\n")
            elif code == 24:
                out.append("-")
            elif code in (30, 31):
                out.append(" ")
            index += 1
        else:
            if code == 9:
                out.append("\t")
            index += 8
    return "".join(out)


def _hwp_section_text(stream: bytes, compressed: bool, warnings: list[str]) -> str:
    data = stream
    if compressed:
        try:
            data = _inflate(stream, raw=True)
        except zlib.error:
            data = _inflate(stream, raw=False)
    parts = [hwp_para_text(payload) for tag, _level, payload in iter_hwp_records(data, warnings=warnings) if tag == HWPTAG_PARA_TEXT]
    return "".join(parts)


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
    if not password and not distribution:
        for name in sections:
            try:
                issues: list[str] = []
                texts.append(_hwp_section_text(ole.read(name), compressed, issues))
                warnings.extend(f"{name}: {issue}" for issue in issues)
            except (zlib.error, OleError, struct.error) as exc:
                warnings.append(f"{name}: {type(exc).__name__}")
    text = "\n".join(item for item in texts if item)
    method = "hwp5-bodytext"
    if not text.strip() and ole.exists("PrvText"):
        text = ole.read("PrvText").decode("utf-16le", errors="ignore")
        method = "hwp5-prvtext"
        warnings.append("본문 대신 미리보기(PrvText) 텍스트 사용")
    if password or distribution:
        reason = "암호 설정 HWP 문서" if password else "배포용(DRM) HWP 문서: ViewText 암호화"
        return finalize(text, method=method, encrypted=True, empty_reason=reason, warnings=warnings)
    result = finalize(text, method=method, warnings=warnings)
    return replace(result, reason=" · ".join(warnings)) if warnings and result.text else result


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


_DUPLICATE_NOTE = "구역 번호 중복: 어느 본문이 최신인지 알 수 없음"
_ORDER_NOTE = "구역 목록을 읽지 못해 번호순으로 표시"
_MANIFEST = "META-INF/manifest.xml"
_PACKAGE = "Contents/content.hpf"


def _hwpx_locked_parts(manifest: ET.Element) -> set[str]:
    """An encryption marker belongs to the file-entry containing it. An unspecified path covers the package."""
    locked = set()
    for entry in manifest.iter():
        if entry.find("{*}encryption-data") is None:
            continue
        path = next((value for key, value in entry.attrib.items() if key.rpartition("}")[2] == "full-path"), "/")
        locked.add(posixpath.normpath("/" + path).lstrip("/").lower())
    return locked


def _hwpx_spine(package: ET.Element) -> dict[str, int]:
    targets: dict[str, str] = {}
    for item in package.iterfind("./{*}manifest/{*}item"):
        if (key := item.get("id")) and (href := item.get("href")):
            name = posixpath.normpath(href).lstrip("/").lower()
            targets[key] = name if "/" in name else f"contents/{name}"
    order: dict[str, int] = {}
    for ref in package.iterfind("./{*}spine/{*}itemref"):
        if name := targets.get(ref.get("idref", "")):
            order.setdefault(name, len(order))
    return order


class HwpxSections:
    """Read each section independently so a damaged one cannot hide the rest of the document."""

    def __init__(self, archive: zipfile.ZipFile, limit: int) -> None:
        indexed = [
            (int(match[1]), info)
            for info in archive.infolist()
            if (match := re.fullmatch(r"(?i)contents/section(\d+)\.xml", info.filename))
        ]
        indexed.sort(key=lambda pair: pair[0])
        self.parts = [info for _, info in indexed]
        self.duplicate = len(indexed) != len({number for number, _ in indexed})
        self.warnings: list[str] = []
        self.metadata_warnings: dict[str, str] = {}
        names = archive.namelist()
        manifest = self._metadata(archive, _MANIFEST, limit) if _MANIFEST in names else None
        self.locked = _hwpx_locked_parts(manifest) if manifest is not None else set()
        self.encrypted = "" in self.locked or (
            all(info.filename.lower() in self.locked for info in self.parts) if self.parts else "preview/prvtext.txt" in self.locked
        )
        if not self.encrypted and len(self.parts) > 1 and _PACKAGE in names:
            package = None if _PACKAGE.lower() in self.locked else self._metadata(archive, _PACKAGE, limit)
            if package is not None:
                order = _hwpx_spine(package)
                # Stable order keeps every duplicate and leaves unlisted sections in number order.
                self.parts.sort(key=lambda info: order.get(info.filename.lower(), len(order)))

    def _metadata(self, archive: zipfile.ZipFile, name: str, limit: int) -> ET.Element | None:
        try:
            return safe_xml_fromstring(read_zip_member(archive, name, limit))
        except collection_index.ChangedDuringCollectionError:
            raise
        except (*ZIP_MEMBER_ERRORS, ET.ParseError, LookupError) as exc:
            self.metadata_warnings[name] = f"{name}: {type(exc).__name__}"
            return None

    def read(self, archive: zipfile.ZipFile, limit: int) -> Iterator[ET.Element]:
        zip_error: Exception | None = None
        for info in self.parts:
            if info.filename.lower() in self.locked:
                self.warnings.append(f"{info.filename}: 암호화")
                continue
            try:
                root = safe_xml_fromstring(read_zip_member(archive, info, limit))
            except collection_index.ChangedDuringCollectionError:
                raise
            except (*ZIP_MEMBER_ERRORS, ET.ParseError, LookupError) as exc:
                self.warnings.append(f"{info.filename}: {type(exc).__name__}")
                if zip_error is None and isinstance(exc, ZIP_MEMBER_ERRORS):
                    zip_error = exc.with_traceback(None)
                continue
            yield root
        if zip_error is not None and self.unreadable:
            raise zip_error

    @property
    def unreadable(self) -> bool:
        return bool(self.parts) and len(self.warnings) == len(self.parts)

    @property
    def note(self) -> str:
        notes = []
        if _PACKAGE in self.metadata_warnings or _PACKAGE.lower() in self.locked:
            notes.append(_ORDER_NOTE)
        if self.locked:
            notes.append("암호화된 항목은 읽지 않음")
        if self.duplicate:
            notes.append(_DUPLICATE_NOTE)
        if self.warnings:
            notes.append(f"읽지 못한 구역 {len(self.warnings)}개(전체 {len(self.parts)}개)")
        return " · ".join(notes)


def extract_hwpx_text(path: Path, *, max_member_bytes: int = 64 * 1024 * 1024) -> DocumentText:
    with ExitStack() as handles:
        stream = handles.enter_context(collection_index.open_content(path))
        try:
            archive = handles.enter_context(zipfile.ZipFile(stream))
        except ZIP_DIRECTORY_ERRORS as exc:
            return DocumentText("", status="error", method="hwpx-zip", reason=f"ZIP 아님: {exc}")
        sections = HwpxSections(archive, max_member_bytes)
        if sections.encrypted:
            return finalize("", method="hwpx-zip", encrypted=True, empty_reason="암호화된 HWPX(manifest encryption-data)")
        warnings = list(sections.metadata_warnings.values())
        texts: list[str] = []
        deletions: list[str] = []
        for root in sections.read(archive, max_member_bytes):
            deleted_paragraphs: set[ET.Element] = set()
            for paragraph in root.iter():
                if not paragraph.tag.endswith("}p"):
                    continue
                line, removed = _hwpx_paragraph_text(paragraph, deleted_paragraphs)
                deletions.extend(removed)
                if line:
                    texts.append(line)
        if sections.duplicate:
            warnings.append(_DUPLICATE_NOTE)
        warnings.extend(sections.warnings)
        if sections.unreadable:
            return DocumentText("", status="error", method="hwpx-section-xml", reason=sections.note, warnings=warnings)
        if not sections.parts and "Preview/PrvText.txt" in archive.namelist():
            preview = read_zip_member(archive, "Preview/PrvText.txt", max_member_bytes)
            texts.append(preview.decode("utf-8", errors="ignore"))
            warnings.append("본문 대신 Preview/PrvText.txt 사용")
    result = finalize("\n".join([*texts, *deletions]), method="hwpx-section-xml", warnings=warnings)
    notes = []
    if note := sections.note:
        notes.append(f"{note}: 그 본문은 검색되지 않음" if sections.warnings else note)
    if deletions:
        notes.append(f"변경 추적으로 삭제된 텍스트 {len(deletions):,}곳: 본문 뒤에 따로 실음(현재 본문 아님)")
    return replace(result, reason=" · ".join(filter(None, [result.reason, *notes]))) if notes else result
