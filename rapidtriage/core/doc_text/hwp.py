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
        code = payload[index * 2] | (payload[index * 2 + 1] << 8)
        if code >= 32:
            if 0xD800 <= code <= 0xDFFF:
                low = payload[index * 2 + 2] | (payload[index * 2 + 3] << 8) if code <= 0xDBFF and index + 1 < count else 0
                # WHY: carved evidence can end in or hold half a UTF-16 pair; a lone surrogate fails the case DB's UTF-8 insert.
                if 0xDC00 <= low <= 0xDFFF:
                    out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                    index += 2
                else:
                    out.append("\ufffd")
                    index += 1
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
        return DocumentText("", status=exc.text_status, method="hwp5-ole", reason=f"HWP 5.0(OLE) 형식 아님: {exc}")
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


def extract_hwpx_text(path: Path, *, max_member_bytes: int = 64 * 1024 * 1024) -> DocumentText:
    with ExitStack() as handles:
        stream = handles.enter_context(collection_index.open_content(path))
        try:
            archive = handles.enter_context(zipfile.ZipFile(stream))
        except ZIP_DIRECTORY_ERRORS as exc:
            return DocumentText("", status="error", method="hwpx-zip", reason=f"ZIP 아님: {exc}")
        names = archive.namelist()
        warnings: list[str] = []
        encrypted: set[str] = set()
        if "META-INF/manifest.xml" in names:
            try:
                manifest = read_zip_member(archive, "META-INF/manifest.xml", max_member_bytes)
            except collection_index.ChangedDuringCollectionError:
                raise
            except ZIP_MEMBER_ERRORS as exc:
                manifest = b""
                warnings.append(f"META-INF/manifest.xml: {type(exc).__name__}")
            if manifest:
                try:
                    entries = safe_xml_fromstring(manifest)
                except (ET.ParseError, ValueError, LookupError) as exc:
                    warnings.append(f"META-INF/manifest.xml: {type(exc).__name__}")
                else:
                    for entry in entries.iterfind(".//{*}file-entry"):
                        if entry.find("{*}encryption-data") is not None:
                            path_value = next((v for k, v in entry.attrib.items() if k.rsplit("}", 1)[-1] == "full-path"), "")
                            encrypted.add(posixpath.normpath(path_value).lstrip("/").lower())
                    if not encrypted and entries.find(".//{*}encryption-data") is not None:
                        encrypted.add("")
        numbered = [(int(match[1]), info) for info in archive.infolist()
                    if (match := re.fullmatch(r"contents/section([0-9]+)\.xml", info.filename, re.IGNORECASE))]
        numbered.sort(key=lambda item: item[0])
        sections = [info for _, info in numbered]
        if len({number for number, _ in numbered}) < len(sections):
            warnings.append("중복 구역 번호: ZIP 항목별로 한 번씩 읽음")
        if "Contents/content.hpf" in names:
            try:
                package = safe_xml_fromstring(read_zip_member(archive, "Contents/content.hpf", max_member_bytes))
            except collection_index.ChangedDuringCollectionError:
                raise
            except (*ZIP_MEMBER_ERRORS, LookupError, ET.ParseError) as exc:
                warnings.append(f"Contents/content.hpf: {type(exc).__name__}")
            else:
                paths = {info.filename for info in sections}
                items: dict[str, str] = {}
                for item in package.iterfind(".//{*}manifest/{*}item"):
                    href = posixpath.normpath(item.get("href", "")).lstrip("/")
                    items[item.get("id", "")] = href if href in paths else posixpath.normpath("Contents/" + href)
                order: dict[str, int] = {}
                for ref in package.iterfind(".//{*}spine/{*}itemref"):
                    target = items.get(ref.get("idref", ""), "")
                    if target in paths:
                        order.setdefault(target, len(order))
                if order:
                    sections.sort(key=lambda info: order.get(info.filename, len(order)))
                if paths - order.keys():
                    warnings.append("구역 순서 일부 미확인: 목록 밖 구역은 번호순으로 실음")
        texts: list[str] = []
        deletions: list[str] = []
        damaged: list[Exception] = []
        locked = {info.filename for info in sections if info.filename.lower() in encrypted or encrypted.intersection({"", "."})}
        if locked and all(info.filename in locked for info in sections):
            return finalize("", method="hwpx-zip", encrypted=True, empty_reason="암호화된 HWPX(manifest encryption-data)")
        for info in sections:
            name = info.filename
            if name in locked:
                warnings.append(f"{name}: 암호화된 구역")
                continue
            if info.file_size > max_member_bytes:
                damaged.append(ValueError("section too large"))
                warnings.append(f"{name}: too large")
                continue
            try:
                xml_data = archive.read(info)
            except collection_index.ChangedDuringCollectionError:
                raise
            except ZIP_MEMBER_ERRORS as exc:
                warnings.append(f"{name}: {type(exc).__name__}")
                damaged.append(exc)
                continue
            try:
                root = safe_xml_fromstring(xml_data)
            except (ET.ParseError, ValueError, LookupError) as exc:
                damaged.append(exc)
                warnings.append(f"{name}: {type(exc).__name__}")
                continue
            deleted_paragraphs: set[ET.Element] = set()
            for paragraph in root.iter():
                if not paragraph.tag.endswith("}p"):
                    continue
                line, removed = _hwpx_paragraph_text(paragraph, deleted_paragraphs)
                deletions.extend(removed)
                if line:
                    texts.append(line)
        method = "hwpx-section-xml"
        if not texts and not deletions and (not sections or len(damaged) == len(sections)) and "Preview/PrvText.txt" in names and "preview/prvtext.txt" not in encrypted:
            try:
                preview = read_zip_member(archive, "Preview/PrvText.txt", max_member_bytes)
            except collection_index.ChangedDuringCollectionError:
                raise
            except ZIP_MEMBER_ERRORS as exc:
                warnings.append(f"Preview/PrvText.txt: {type(exc).__name__}")
                damaged.append(exc)
            else:
                method = "hwpx-prvtext"
                texts.append(preview.decode("utf-8-sig", errors="replace"))
                warnings.append("본문 대신 Preview/PrvText.txt 사용")
    if damaged and not texts and not deletions:
        raise damaged[0]
    result = finalize("\n".join([*texts, *deletions]), method=method, warnings=warnings)
    notes: list[str] = []
    if locked:
        notes.append(f"암호화된 구역 {len(locked)}개는 검색되지 않음")
    if damaged:
        notes.append(f"손상되어 읽지 못한 구역 {len(damaged)}개(전체 {len(sections)}개): 그 본문은 검색되지 않음")
    if deletions:
        notes.append(f"변경 추적으로 삭제된 텍스트 {len(deletions):,}곳: 본문 뒤에 따로 실음(현재 본문 아님)")
    return replace(result, reason=" · ".join(notes)) if notes and result.status == "ok" else result
