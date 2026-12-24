"""Native (stdlib) text extraction for binary office formats and PDF.

Parser-quality r1 (findings Major 5/6). Every extractor returns a
:class:`DocumentText` with the text plus an honest status:

* ``ok`` - text extracted;
* ``encrypted`` - the document is password/DRM protected (``encrypted=True``,
  any unencrypted preview text such as HWP ``PrvText`` is kept);
* ``no-text`` - parsed, but the document holds no extractable text
  (scanned PDF, empty document) - ``reason`` says why;
* ``binary-rejected`` - the decoded text was mostly non-printable and was
  dropped rather than indexed as noise;
* ``unsupported`` / ``error`` - format variant not handled / parse failure.

Formats: HWP 5.0 (OLE: FileHeader flags, BodyText/Section* raw-deflate,
record headers, HWPTAG_PARA_TEXT UTF-16LE with control characters
stripped; PrvText fallback), HWPX (zip ``Contents/section*.xml``), OLE2
Word ``.doc`` (FIB + piece table in 0Table/1Table; text-run fallback),
Excel ``.xls`` (BIFF8 SST/LABEL/BOUNDSHEET with CONTINUE handling),
PowerPoint ``.ppt`` (TextCharsAtom/TextBytesAtom) and PDF (indirect
objects + object streams, FlateDecode, page content streams
Tj/TJ/'/" with ToUnicode CMaps bfchar/bfrange and simple encodings; image
and font streams skipped). Composite (Type0) fonts without a ToUnicode map
go through :mod:`core.pdf_cid` (predefined CJK CMaps, Adobe character
collections, embedded TrueType/CFF programs); glyphs none of them maps are
left out and disclosed as ``glyph-only`` in the reason/warnings.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import re
import struct
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from xml.etree import ElementTree as ET

from . import collection_index, pdf_cid
from .aes_cbc import aes_cbc_decrypt
from .safe_xml import safe_xml_fromstring

__all__ = [
    "DocumentText",
    "OleError",
    "OleFile",
    "clean_extracted_text",
    "decode_text_bytes",
    "decode_text_with",
    "detect_and_decode_text",
    "extract_doc_text",
    "extract_hwp_text",
    "extract_hwpx_text",
    "extract_pdf_document_text",
    "extract_ppt_text",
    "extract_xls_text",
    "hwp_para_text",
    "iter_hwp_records",
    "printable_ratio",
]

OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAX_BINARY_RATIO = 0.20
MAX_DECOMPRESSED_STREAM_BYTES = 64 * 1024 * 1024


@dataclass
class DocumentText:
    text: str
    status: str = "ok"
    method: str = ""
    encrypted: bool = False
    reason: str = ""
    warnings: list[str] = field(default_factory=list)

    def as_metadata(self) -> dict[str, object]:
        meta: dict[str, object] = {
            "text_status": self.status,
            "extraction_method": self.method,
            "encrypted": self.encrypted,
            "text_length": len(self.text),
        }
        if self.reason:
            meta["text_reason"] = self.reason
        if self.warnings:
            meta["text_warnings"] = list(self.warnings[:10])
        return meta


# --- text hygiene -----------------------------------------------------------

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f￾￿﻿]")
_SPACE_RUN_RE = re.compile(r"[ \t]{2,}")
_BLANK_LINES_RE = re.compile(r"\n{3,}")


_REPLACEMENT_CHAR = "�"
_NONCHARACTERS = "￾￿"


def _is_binary_char(char: str) -> bool:
    code = ord(char)
    return (code < 32 and char not in "\n\r\t") or 0xE000 <= code <= 0xF8FF or char in _NONCHARACTERS


def printable_ratio(text: str) -> float:
    """Share of printable characters in decoded text.

    U+FFFD (a decoder's replacement for one bad byte) is excluded from both
    the count and the total: it marks lossy decoding, not binary content.
    """
    if not text:
        return 1.0
    total = len(text) - text.count(_REPLACEMENT_CHAR)
    if total <= 0:
        return 0.0
    bad = sum(1 for char in text if _is_binary_char(char))
    return 1.0 - bad / total


def decode_text_bytes(data: bytes) -> str:
    """Decode a plain-text file: BOM (UTF-8/16/32), BOM-less UTF-16 (NUL in
    every other byte: WER/setup logs), strict UTF-8, strict CP949 (Korean
    ANSI), else UTF-8 or CP949 with U+FFFD replacements (not counted as binary)."""
    return detect_and_decode_text(data)[0]


def detect_and_decode_text(data: bytes, *, final: bool = True) -> tuple[str, str]:
    """``(text, codec)``: ``data`` decoded as :func:`decode_text_bytes` does, and the codec chosen.

    ``final`` False: ``data`` is a prefix cut by a byte cap. A character the cut splits is left
    out instead of failing a strict codec (which would switch the codec) or becoming U+FFFD.
    """
    for bom, codec in (
        (b"\xef\xbb\xbf", "utf-8-sig"),
        (b"\xff\xfe\x00\x00", "utf-32"),
        (b"\x00\x00\xfe\xff", "utf-32"),
        (b"\xff\xfe", "utf-16"),
        (b"\xfe\xff", "utf-16"),
    ):
        if data.startswith(bom):
            return decode_text_with(data, codec, final=final), codec
    sample = data[:8192]
    if len(sample) >= 16:
        even_nul = sample[0::2].count(0) / max(1, len(sample[0::2]))
        odd_nul = sample[1::2].count(0) / max(1, len(sample[1::2]))
        if odd_nul > 0.3 and even_nul < 0.05:
            return decode_text_with(data, "utf-16-le", final=final), "utf-16-le"
        if even_nul > 0.3 and odd_nul < 0.05:
            return decode_text_with(data, "utf-16-be", final=final), "utf-16-be"
    for codec in ("utf-8", "cp949"):
        try:
            return codecs.getincrementaldecoder(codec)().decode(data, final), codec
        except UnicodeDecodeError:
            continue
    utf8 = decode_text_with(data, "utf-8", final=final)
    cp949 = decode_text_with(data, "cp949", final=final)
    # WHY: one cut or damaged byte in a CP949 evidence file fails both strict codecs; UTF-8 would then
    # replace all its Korean text, CP949 only that byte.
    if cp949.count(_REPLACEMENT_CHAR) * 4 < utf8.count(_REPLACEMENT_CHAR):
        return cp949, "cp949"
    return utf8, "utf-8"


def decode_text_with(data: bytes, codec: str, *, final: bool = True) -> str:
    """``data`` in ``codec`` (as :func:`detect_and_decode_text` chose it), U+FFFD for bad bytes.

    ``final`` as in :func:`detect_and_decode_text`. Decoding a longer read of the same file with the
    codec chosen for its prefix keeps the prefix's text as the start of the result.
    """
    if codec in {"utf-16-le", "utf-16-be"} and final:
        # BOM-less UTF-16: an odd last byte is dropped, not replaced.
        data = data[: len(data) - len(data) % 2]
    return codecs.getincrementaldecoder(codec)(errors="replace").decode(data, final)


MIN_SALVAGED_WORD_CHARS = 64
MIN_SALVAGED_WORD_SHARE = 0.6


def _is_word_char(char: str) -> bool:
    code = ord(char)
    return (
        (char.isascii() and char.isalnum())
        or 0xAC00 <= code <= 0xD7A3  # Hangul syllables
        or 0x1100 <= code <= 0x11FF  # Hangul Jamo
        or 0x3130 <= code <= 0x318F  # Hangul compatibility Jamo
        or 0x4E00 <= code <= 0x9FFF  # CJK unified ideographs
        or 0x3040 <= code <= 0x30FF  # kana
    )


def salvage_text(text: str) -> tuple[str, int] | None:
    """Text with binary characters removed when the rest is real text.

    PDF pages often mix decodable fonts with glyph-id runs of fonts without
    a ToUnicode map; rejecting the whole document then loses the real text.
    Line by line: a line is kept when it is mostly printable and mostly
    letters/digits (Hangul, CJK, ASCII); the document is kept when at least
    ``MIN_SALVAGED_WORD_CHARS`` such characters survive and they are the
    majority of the kept non-space text. Returns ``(text, removed count)``.
    """
    kept_lines: list[str] = []
    words_total = 0
    visible_total = 0
    for line in text.split("\n"):
        bad = sum(1 for char in line if _is_binary_char(char) and char not in "\r\t")
        clean = "".join(char for char in line if not _is_binary_char(char) and char != _REPLACEMENT_CHAR)
        visible = [char for char in clean if not char.isspace()]
        if not visible or (len(visible) == 1 and (visible[0].isascii() or not _is_word_char(visible[0]))):
            continue  # empty or a lone glyph-id artifact ("K", "y")
        words = sum(1 for char in visible if _is_word_char(char))
        if bad > len(visible) * MAX_BINARY_RATIO or words < len(visible) * MIN_SALVAGED_WORD_SHARE:
            continue
        kept_lines.append(clean)
        words_total += words
        visible_total += len(visible)
    if words_total < MIN_SALVAGED_WORD_CHARS or not visible_total or words_total / visible_total < MIN_SALVAGED_WORD_SHARE:
        return None
    kept = "\n".join(kept_lines)
    return kept, max(0, len(text) - len(kept))


def clean_extracted_text(text: str) -> str:
    """Strip control characters and collapse whitespace runs."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CONTROL_RE.sub(" ", text)
    text = _SPACE_RUN_RE.sub(" ", text)
    return _BLANK_LINES_RE.sub("\n\n", text).strip()


# Binary-text salvage (dropping glyph-id/binary lines and indexing the rest)
# is for container formats whose text is decoded from structured streams:
# PDF content streams, HWP/HWPX sections, OLE Word/Excel/PowerPoint and
# OOXML parts. Plain files read as text (``<ext>-text``: log/ini/xml/csv/
# json/txt ...) are never salvaged: a LevelDB/ESE ``.log`` or a SQLite file
# with a text extension stays ``binary-rejected``.
SALVAGE_METHOD_PREFIXES: tuple[str, ...] = ("pdf", "hwp", "doc-", "xls-", "ppt-", "docx-", "xlsx-", "pptx-")


def salvage_allowed(method: str) -> bool:
    return method.startswith(SALVAGE_METHOD_PREFIXES) and not method.endswith("-text")


def finalize(text: str, *, method: str, encrypted: bool = False, empty_reason: str = "", warnings: list[str] | None = None) -> DocumentText:
    ratio = printable_ratio(text)
    if text and ratio < 1.0 - MAX_BINARY_RATIO and salvage_allowed(method):
        salvaged = salvage_text(text)
        if salvaged is not None:
            kept, removed = salvaged
            warnings = [
                *(warnings or []),
                f"비인쇄 문자 {removed}개(비율 {1.0 - ratio:.0%})를 제거하고 나머지 텍스트를 색인함",
            ]
            text, ratio = kept, 1.0
    if text and ratio < 1.0 - MAX_BINARY_RATIO:
        return DocumentText(
            "",
            status="binary-rejected",
            method=method,
            encrypted=encrypted,
            reason=f"비인쇄 문자 비율 {1.0 - ratio:.0%} > {MAX_BINARY_RATIO:.0%}: 바이너리 본문으로 판단해 색인하지 않음",
            warnings=list(warnings or []),
        )
    cleaned = clean_extracted_text(text)
    if encrypted:
        return DocumentText(
            cleaned,
            status="encrypted",
            method=method,
            encrypted=True,
            reason=empty_reason or "암호화/배포용 문서: 본문 복호화 불가",
            warnings=list(warnings or []),
        )
    if not cleaned:
        return DocumentText("", status="no-text", method=method, reason=empty_reason or "추출 가능한 텍스트 없음", warnings=list(warnings or []))
    return DocumentText(cleaned, status="ok", method=method, warnings=list(warnings or []))


def _with_losses(result: DocumentText, losses: Sequence[str]) -> DocumentText:
    """``result`` naming in its reason the parts whose text is missing.

    The docs output carries ``reason``, not ``warnings``: a partly read document must not look complete.
    """
    if not losses:
        return result
    note = "본문 일부 누락 가능: " + ", ".join(losses[:5])
    return replace(result, reason=f"{result.reason}; {note}" if result.reason else note)


# --- OLE2 / CFB reader --------------------------------------------------------


class OleError(ValueError):
    pass


_FREESECT = 0xFFFFFFFF
_ENDOFCHAIN = 0xFFFFFFFE
_MAX_SECT = 0xFFFFFFFA


class OleFile:
    """Minimal read-only Compound File Binary reader (MS-CFB)."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 512 or not data.startswith(OLE_SIGNATURE):
            raise OleError("not an OLE2 compound file")
        self.data = data
        sector_shift = struct.unpack_from("<H", data, 0x1E)[0]
        mini_shift = struct.unpack_from("<H", data, 0x20)[0]
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise OleError("unsupported OLE sector size")
        self.sector_size = 1 << sector_shift
        self.mini_sector_size = 1 << mini_shift
        num_fat = struct.unpack_from("<I", data, 0x2C)[0]
        first_dir = struct.unpack_from("<I", data, 0x30)[0]
        self.mini_cutoff = struct.unpack_from("<I", data, 0x38)[0]
        first_minifat = struct.unpack_from("<I", data, 0x3C)[0]
        first_difat = struct.unpack_from("<I", data, 0x44)[0]
        num_difat = struct.unpack_from("<I", data, 0x48)[0]
        difat = list(struct.unpack_from("<109I", data, 0x4C))
        sector = first_difat
        file_sectors = len(data) // self.sector_size
        seen: set[int] = set()
        # WHY: every FAT sector lies in the file once, so a looping DIFAT chain in damaged evidence
        # bytes ends here instead of repeating one sector until memory runs out.
        while sector < _MAX_SECT and sector not in seen and len(seen) <= min(num_difat, file_sectors):
            seen.add(sector)
            raw = self._sector(sector)
            entries = struct.unpack(f"<{self.sector_size // 4}I", raw)
            difat.extend(entries[:-1])
            sector = entries[-1]
        fat_sectors = [item for item in difat if item < _MAX_SECT][: min(num_fat or file_sectors, file_sectors)]
        fat_bytes = b"".join(self._sector(item) for item in fat_sectors)
        self.fat = list(struct.unpack(f"<{len(fat_bytes) // 4}I", fat_bytes))
        dir_bytes = self._chain_bytes(first_dir, self.fat, self.sector_size, self._sector)
        self.entries: list[dict[str, object]] = []
        for offset in range(0, len(dir_bytes) - 127, 128):
            raw = dir_bytes[offset : offset + 128]
            name_len = struct.unpack_from("<H", raw, 0x40)[0]
            name = raw[: max(0, name_len - 2)].decode("utf-16le", errors="replace")
            entry_type = raw[0x42]
            left, right, child = struct.unpack_from("<III", raw, 0x44)
            start = struct.unpack_from("<I", raw, 0x74)[0]
            size = struct.unpack_from("<Q", raw, 0x78)[0]
            if self.sector_size == 512:
                size &= 0xFFFFFFFF
            self.entries.append(
                {"name": name, "type": entry_type, "left": left, "right": right, "child": child, "start": start, "size": size}
            )
        if not self.entries:
            raise OleError("empty OLE directory")
        root = self.entries[0]
        self.ministream = self._chain_bytes(int(root["start"]), self.fat, self.sector_size, self._sector)[: int(root["size"])]
        minifat_bytes = self._chain_bytes(first_minifat, self.fat, self.sector_size, self._sector) if first_minifat < _MAX_SECT else b""
        self.minifat = list(struct.unpack(f"<{len(minifat_bytes) // 4}I", minifat_bytes))
        self.paths = self._build_paths()

    def _sector(self, index: int) -> bytes:
        offset = (index + 1) * self.sector_size
        chunk = self.data[offset : offset + self.sector_size]
        if len(chunk) < self.sector_size:
            chunk = chunk.ljust(self.sector_size, b"\x00")
        return chunk

    def _mini_sector(self, index: int) -> bytes:
        offset = index * self.mini_sector_size
        return self.ministream[offset : offset + self.mini_sector_size]

    def _chain_bytes(self, start: int, table: Sequence[int], size: int, reader) -> bytes:  # type: ignore[no-untyped-def]
        chunks: list[bytes] = []
        seen: set[int] = set()
        sector = start
        # WHY: a chain visits each sector of the file at most once; entries past the file's end hold no evidence bytes.
        limit = len(self.data) // size + 1
        while sector < _MAX_SECT and sector < len(table) + 1 and sector not in seen and len(seen) < limit:
            seen.add(sector)
            chunks.append(reader(sector))
            if sector >= len(table):
                break
            sector = table[sector]
        return b"".join(chunks)

    def _build_paths(self) -> dict[str, int]:
        paths: dict[str, int] = {}
        seen: set[int] = set()

        def visit(index: int, prefix: str, depth: int) -> None:
            stack = [index]
            while stack:
                current = stack.pop()
                if current >= len(self.entries) or current in seen or current == _FREESECT:
                    continue
                seen.add(current)
                entry = self.entries[current]
                name = str(entry["name"])
                full = f"{prefix}{name}"
                paths[full.lower()] = current
                if entry["type"] == 1 and depth < 32:  # storage
                    visit(int(entry["child"]), f"{full}/", depth + 1)
                stack.append(int(entry["left"]))
                stack.append(int(entry["right"]))

        visit(int(self.entries[0]["child"]), "", 0)
        return paths

    def exists(self, path: str) -> bool:
        return path.lower() in self.paths

    def list_streams(self) -> list[str]:
        return sorted(name for name, index in self.paths.items() if self.entries[index]["type"] == 2)

    def read(self, path: str) -> bytes:
        index = self.paths.get(path.lower())
        if index is None:
            raise OleError(f"OLE stream not found: {path}")
        entry = self.entries[index]
        size = int(entry["size"])
        start = int(entry["start"])
        if size < self.mini_cutoff:
            data = self._chain_bytes(start, self.minifat, self.mini_sector_size, self._mini_sector)
        else:
            data = self._chain_bytes(start, self.fat, self.sector_size, self._sector)
        return data[:size]


def read_document_bytes(path: Path) -> bytes:
    with collection_index.open_content(path) as stream:
        return stream.read()


def open_ole(path: Path) -> OleFile:
    return OleFile(read_document_bytes(path))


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

    Char controls (1 WCHAR): 0, 10 (line break), 13 (paragraph end), 24 (hyphen), 25-31.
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


class TextTooLarge(ValueError):
    """A stream inflates past the extraction limit (docs.TextExtractionTooLarge)."""


def _inflate(data: bytes, *, raw: bool, limit: int = MAX_DECOMPRESSED_STREAM_BYTES, label: str = "") -> bytes:
    decompressor = zlib.decompressobj(-15 if raw else 15)
    out = decompressor.decompress(data, limit + 1 if limit > 0 else 0)
    if limit > 0 and (len(out) > limit or decompressor.unconsumed_tail):
        if label:
            raise TextTooLarge(f"{label} expands beyond text extraction size limit")
        return out[:limit]
    return out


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


_HWPX_INLINE_TEXT = {"tab": "\t", "lineBreak": "\n", "nbSpace": " ", "fwSpace": " ", "hyphen": "-"}


def _hwpx_paragraph_text(paragraph: ET.Element) -> str:
    """Text runs (``hp:t``) of one paragraph; a paragraph nested in it (table cell, text box) is its own line."""
    parts: list[str] = []
    stack = list(reversed(paragraph))
    while stack:
        node = stack.pop()
        if node.tag.endswith("}p"):
            continue
        if not node.tag.endswith("}t"):
            stack.extend(reversed(node))
            continue
        # WHY: the OWPML format mixes text and elements in hp:t (tab, line break, highlight, change
        # marks); the text after such an element is its tail.
        parts.append(node.text or "")
        for child in node.iter():
            if child is not node:
                parts.append(_HWPX_INLINE_TEXT.get(child.tag.rsplit("}", 1)[-1], ""))
                parts.append(child.text or "")
                parts.append(child.tail or "")
    return "".join(parts).strip()


def _zip_text_member(archive: zipfile.ZipFile, name: str, limit: int) -> bytes:
    if archive.getinfo(name).file_size > limit:
        raise TextTooLarge(f"archive member exceeds text extraction size limit: {name}")
    return archive.read(name)


def extract_hwpx_text(path: Path, *, max_member_bytes: int = 64 * 1024 * 1024) -> DocumentText:
    with ExitStack() as handles:
        stream = handles.enter_context(collection_index.open_content(path))
        try:
            archive = handles.enter_context(zipfile.ZipFile(stream))
        except zipfile.BadZipFile as exc:
            return DocumentText("", status="error", method="hwpx-zip", reason=f"ZIP 아님: {exc}")
        names = archive.namelist()
        if "META-INF/manifest.xml" in names:
            manifest = _zip_text_member(archive, "META-INF/manifest.xml", max_member_bytes)
            if b"encryption-data" in manifest or b"encrypt" in manifest.lower():
                return finalize("", method="hwpx-zip", encrypted=True, empty_reason="암호화된 HWPX(manifest encryption-data)")
        sections = sorted(
            (name for name in names if re.match(r"(?i)^contents/section\d+\.xml$", name)),
            key=lambda name: int(re.sub(r"\D", "", name) or 0),
        )
        texts: list[str] = []
        warnings: list[str] = []
        losses: list[str] = []
        remaining = max_member_bytes
        for name in sections:
            info = archive.getinfo(name)
            if info.file_size > remaining:
                warnings.append(f"{name}: too large")
                losses.append(f"{name}(압축 해제 상한 {max_member_bytes:,}바이트 초과)")
                continue
            remaining -= info.file_size
            try:
                root = safe_xml_fromstring(archive.read(name))
            except (ET.ParseError, ValueError) as exc:
                warnings.append(f"{name}: {type(exc).__name__}")
                losses.append(f"{name}({type(exc).__name__})")
                continue
            for paragraph in root.iter():
                if not paragraph.tag.endswith("}p"):
                    continue
                line = _hwpx_paragraph_text(paragraph)
                if line:
                    texts.append(line)
        if not texts and (losses or not sections) and "Preview/PrvText.txt" in names:
            texts.append(_zip_text_member(archive, "Preview/PrvText.txt", max_member_bytes).decode("utf-8", errors="ignore"))
            warnings.append("본문 대신 Preview/PrvText.txt 사용")
            losses.append("본문 대신 미리보기(PrvText) 텍스트 사용")
    return _with_losses(finalize("\n".join(texts), method="hwpx-section-xml", warnings=warnings), losses)


# --- Word .doc (OLE2) -------------------------------------------------------------


def _word_piece_text(word: bytes, table: bytes, fc_clx: int, lcb_clx: int) -> str | None:
    clx = table[fc_clx : fc_clx + lcb_clx]
    position = 0
    while position < len(clx) and clx[position] == 0x01:  # Prc entries
        if position + 3 > len(clx):
            return None
        cb = struct.unpack_from("<H", clx, position + 1)[0]
        position += 3 + cb
    if position >= len(clx) or clx[position] != 0x02:
        return None
    lcb = struct.unpack_from("<I", clx, position + 1)[0]
    plc = clx[position + 5 : position + 5 + lcb]
    count = (len(plc) - 4) // 12
    if count <= 0:
        return None
    cps = struct.unpack_from(f"<{count + 1}I", plc, 0)
    pieces: list[str] = []
    for index in range(count):
        pcd_offset = (count + 1) * 4 + index * 8
        fc_raw = struct.unpack_from("<I", plc, pcd_offset + 2)[0]
        length = max(0, cps[index + 1] - cps[index])
        if fc_raw & 0x40000000:
            start = (fc_raw & 0x3FFFFFFF) // 2
            pieces.append(word[start : start + length].decode("cp1252", errors="replace"))
        else:
            start = fc_raw
            pieces.append(word[start : start + length * 2].decode("utf-16le", errors="replace"))
    return "".join(pieces)


_FIELD_INSTRUCTION_RE = re.compile("\x13[^\x13\x14\x15]*\x14?")


def _clean_word_text(text: str) -> str:
    text = _FIELD_INSTRUCTION_RE.sub("", text).replace("\x15", "")
    text = text.replace("\x07", "\t").replace("\x0b", "\n").replace("\x0c", "\n").replace("\r", "\n")
    return text


def _utf16_runs(data: bytes, *, min_chars: int = 4) -> list[str]:
    runs: list[str] = []
    for match in re.finditer(rb"(?:[\x20-\x7e\t\r\n]\x00|[\x00-\xff][\xac-\xd7]){%d,}" % min_chars, data):
        runs.append(match.group(0).decode("utf-16le", errors="ignore"))
    return runs


def extract_doc_text(path: Path) -> DocumentText:
    try:
        ole = open_ole(path)
    except OleError as exc:
        return DocumentText("", status="unsupported", method="doc-ole", reason=f"OLE2 문서 아님: {exc}")
    if not ole.exists("WordDocument"):
        return DocumentText("", status="unsupported", method="doc-ole", reason="WordDocument 스트림 없음")
    word = ole.read("WordDocument")
    if len(word) < 0x1AA or struct.unpack_from("<H", word, 0)[0] != 0xA5EC:
        return DocumentText("", status="unsupported", method="doc-ole", reason="Word FIB 시그니처 불일치")
    flags = struct.unpack_from("<H", word, 0x0A)[0]
    if flags & 0x0100:
        return finalize("", method="doc-fib", encrypted=True, empty_reason="암호 설정 Word 문서(fEncrypted)")
    table_name = "1Table" if flags & 0x0200 else "0Table"
    fc_clx, lcb_clx = struct.unpack_from("<II", word, 0x01A2)
    warnings: list[str] = []
    text: str | None = None
    if ole.exists(table_name) and lcb_clx:
        try:
            text = _word_piece_text(word, ole.read(table_name), fc_clx, lcb_clx)
        except (struct.error, OleError) as exc:
            warnings.append(f"piece table: {type(exc).__name__}")
    method = "doc-piece-table"
    if text is None:
        text = "\n".join(_utf16_runs(word[0x200:]))
        method = "doc-text-runs"
        warnings.append("piece table 해석 실패: UTF-16 텍스트 처리 작업으로 대체")
    losses = ["본문 구조(piece table) 해석 실패로 문자열만 수집"] if method == "doc-text-runs" else []
    return _with_losses(finalize(_clean_word_text(text), method=method, warnings=warnings), losses)


# --- Excel .xls (BIFF8) -----------------------------------------------------------------


def _iter_biff_records(data: bytes) -> Iterator[tuple[int, bytes]]:
    offset = 0
    while offset + 4 <= len(data):
        record_type, length = struct.unpack_from("<HH", data, offset)
        yield record_type, data[offset + 4 : offset + 4 + length]
        offset += 4 + length


class _ContinuedReader:
    """Reads across a record and its CONTINUE records (BIFF8 string rules)."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.chunk = 0
        self.pos = 0

    def _ensure(self) -> bool:
        while self.chunk < len(self.chunks) and self.pos >= len(self.chunks[self.chunk]):
            self.chunk += 1
            self.pos = 0
        return self.chunk < len(self.chunks)

    def read(self, size: int) -> bytes:
        out = bytearray()
        while size > 0 and self._ensure():
            current = self.chunks[self.chunk]
            take = min(size, len(current) - self.pos)
            out += current[self.pos : self.pos + take]
            self.pos += take
            size -= take
        return bytes(out)

    def read_chars(self, count: int, high_byte: bool) -> str:
        parts: list[str] = []
        while count > 0 and self.chunk < len(self.chunks):
            current = self.chunks[self.chunk]
            width = 2 if high_byte else 1
            available = (len(current) - self.pos) // width
            if available <= 0:
                # Character data continued in a CONTINUE record restarts with
                # a fresh option byte (fHighByte may change mid-string).
                self.chunk += 1
                self.pos = 0
                if self.chunk >= len(self.chunks) or not self.chunks[self.chunk]:
                    break
                high_byte = bool(self.chunks[self.chunk][0] & 0x01)
                self.pos = 1
                continue
            take = min(count, available)
            raw = current[self.pos : self.pos + take * width]
            parts.append(raw.decode("utf-16le" if high_byte else "latin-1", errors="replace"))
            self.pos += take * width
            count -= take
        return "".join(parts)

    def unicode_string(self) -> str:
        header = self.read(3)
        if len(header) < 3:
            return ""
        cch, option = struct.unpack("<HB", header)
        runs = struct.unpack("<H", self.read(2))[0] if option & 0x08 else 0
        ext = struct.unpack("<I", self.read(4))[0] if option & 0x04 else 0
        text = self.read_chars(cch, bool(option & 0x01))
        self.read(4 * runs + ext)
        return text


def _biff_text(payload: bytes, offset: int, count: int, biff5_codec: str | None) -> str:
    """``count`` characters at ``offset``: BIFF8 has an option byte first, BIFF5 is bytes of the workbook code page."""
    if biff5_codec is not None:
        return payload[offset : offset + count].decode(biff5_codec, errors="replace")
    wide = bool(payload[offset : offset + 1] and payload[offset] & 1)
    raw = payload[offset + 1 : offset + 1 + count * (2 if wide else 1)]
    return raw.decode("utf-16le" if wide else "latin-1", errors="replace")


def _biff_codepage(payload: bytes) -> str:
    number = struct.unpack_from("<H", payload)[0] if len(payload) >= 2 else 1252
    try:
        return codecs.lookup(f"cp{number}").name
    except LookupError:
        return "mac_roman" if number in (10000, 0x8000) else "cp1252"


def extract_xls_text(path: Path) -> DocumentText:
    try:
        ole = open_ole(path)
    except OleError as exc:
        return DocumentText("", status="unsupported", method="xls-biff8", reason=f"OLE2 문서 아님: {exc}")
    stream_name = "Workbook" if ole.exists("Workbook") else ("Book" if ole.exists("Book") else "")
    if not stream_name:
        return DocumentText("", status="unsupported", method="xls-biff8", reason="Workbook 스트림 없음")
    data = ole.read(stream_name)
    records = list(_iter_biff_records(data))
    texts: list[str] = []
    sheet_names: list[str] = []
    warnings: list[str] = []
    index = 0
    # WHY: Excel 5.0/95 ("Book", BOF version 0x0500) stores strings in the CODEPAGE encoding without
    # the BIFF8 option byte; read as BIFF8 its Korean text is garbled.
    biff5_codec: str | None = None
    if records and records[0][0] == 0x0809 and records[0][1][:2] == b"\x00\x05":
        biff5_codec = next((_biff_codepage(payload) for kind, payload in records if kind == 0x0042), "cp1252")
    method = "xls-biff8" if biff5_codec is None else "xls-biff5"
    while index < len(records):
        record_type, payload = records[index]
        if record_type == 0x002F:  # FILEPASS
            return finalize("\n".join(sheet_names), method=method, encrypted=True, empty_reason="암호 설정 Excel 문서(FILEPASS)")
        if record_type == 0x0085 and len(payload) > 7:  # BOUNDSHEET
            sheet_names.append(_biff_text(payload, 7, payload[6], biff5_codec))
        elif record_type == 0x00FC:  # SST (+ CONTINUE)
            chunks = [payload[8:]]
            total_unique = struct.unpack_from("<I", payload, 4)[0] if len(payload) >= 8 else 0
            while index + 1 < len(records) and records[index + 1][0] == 0x003C:
                index += 1
                chunks.append(records[index][1])
            reader = _ContinuedReader(chunks)
            for _ in range(total_unique):
                if not reader._ensure():
                    break
                try:
                    value = reader.unicode_string()
                except struct.error:
                    warnings.append("SST truncated")
                    break
                if value.strip():
                    texts.append(value)
        elif record_type in (0x0204, 0x00D6) and len(payload) > 8:  # LABEL, RSTRING
            value = _biff_text(payload, 8, struct.unpack_from("<H", payload, 6)[0], biff5_codec)
            if value.strip():
                texts.append(value)
        elif record_type == 0x0207 and len(payload) > 2:
            # WHY: the BIFF format stores the cached text result of a FORMULA record in a STRING record of its own.
            value = _biff_text(payload, 2, struct.unpack_from("<H", payload)[0], biff5_codec)
            if value.strip():
                texts.append(value)
        index += 1
    body = "\n".join([*(f"[{name}]" for name in sheet_names), *texts])
    result = finalize(body, method=method, warnings=warnings, empty_reason="문자열 셀 없음(숫자만 있거나 빈 통합 문서)")
    if warnings:
        result = _with_losses(result, warnings)
    if result.status == "ok" and not texts:
        # Only sheet names: the cells (numbers, or nothing) were not read as text. Saying "ok" with
        # a few characters would rank a numbers-only ledger with the hollow files; the sheet names
        # stay in the text so a search still finds them.
        return replace(result, status="no-text", reason="문자열 셀 없음(숫자만 있거나 빈 통합 문서)")
    return result


# --- PowerPoint .ppt -------------------------------------------------------------------


def extract_ppt_text(path: Path) -> DocumentText:
    try:
        ole = open_ole(path)
    except OleError as exc:
        return DocumentText("", status="unsupported", method="ppt-records", reason=f"OLE2 문서 아님: {exc}")
    if not ole.exists("PowerPoint Document"):
        return DocumentText("", status="unsupported", method="ppt-records", reason="PowerPoint Document 스트림 없음")
    # WHY: the CurrentUserAtom header token 0xF3D1C4DF ([MS-PPT] format) marks an encrypted presentation;
    # its other records are ciphertext, so no crypt container can be found by walking them.
    current_user = ole.read("Current User") if ole.exists("Current User") else b""
    if ole.exists("EncryptedSummary") or current_user[12:16] == b"\xdf\xc4\xd1\xf3":
        return finalize("", method="ppt-records", encrypted=True, empty_reason="암호 설정 PowerPoint 문서")
    data = ole.read("PowerPoint Document")
    texts: list[str] = []
    offset = 0
    while offset + 8 <= len(data):
        ver_inst, record_type, length = struct.unpack_from("<HHI", data, offset)
        if (ver_inst & 0x0F) == 0x0F:  # container: descend
            offset += 8
            continue
        payload = data[offset + 8 : offset + 8 + length]
        if record_type == 0x0FA0:  # TextCharsAtom
            texts.append(payload.decode("utf-16le", errors="replace"))
        elif record_type == 0x0FA8:  # TextBytesAtom
            texts.append(payload.decode("latin-1", errors="replace"))
        offset += 8 + length
    return finalize("\n".join(texts), method="ppt-records")


# --- RTF --------------------------------------------------------------------------------

_RTF_TOKEN_RE = re.compile(rb"\\([A-Za-z]{1,32})(-?\d{1,10})? ?|((?:\\'[0-9A-Fa-f]{2})+)|\\([^A-Za-z])|([{}])|[\r\n]+|([^\\{}\r\n]+)|\\", re.DOTALL)
_RTF_CHARSET_CODECS = {
    128: "cp932", 129: "cp949", 130: "johab", 134: "gbk", 136: "cp950", 161: "cp1253", 162: "cp1254", 163: "cp1258",
    177: "cp1255", 178: "cp1256", 186: "cp1257", 204: "cp1251", 222: "cp874", 238: "cp1250", 77: "mac_roman",
}
_RTF_SKIPPED_GROUPS = frozenset({
    b"fonttbl", b"colortbl", b"stylesheet", b"listtable", b"listoverridetable", b"rsidtbl", b"themedata",
    b"colorschememapping", b"latentstyles", b"datastore", b"pict", b"objdata", b"xmlnstbl", b"generator",
})
_RTF_OWN_LINE_GROUPS = frozenset({
    b"title", b"subject", b"author", b"operator", b"keywords", b"comment", b"doccomm", b"company", b"manager",
    b"header", b"headerl", b"headerr", b"headerf", b"footer", b"footerl", b"footerr", b"footerf", b"footnote", b"annotation", b"shptxt",
})
_RTF_WORD_TEXT = {
    b"par": "\n", b"line": "\n", b"sect": "\n", b"page": "\n", b"row": "\n", b"cell": "\t", b"tab": "\t",
    b"lquote": "\u2018", b"rquote": "\u2019", b"ldblquote": "\u201c", b"rdblquote": "\u201d",
    b"emdash": "\u2014", b"endash": "\u2013", b"bullet": "\u2022",
}


def rtf_text(data: bytes) -> str:
    """Text of an RTF document; bytes that are not RTF are decoded as a plain text file."""
    if not data.lstrip().startswith(b"{\\rtf"):
        return decode_text_bytes(data)
    out: list[str] = []
    pending = bytearray()
    pending_codec = "cp1252"
    ansi_codec = "cp1252"
    font_codecs: dict[int, str] = {}
    default_font = font = 0
    skip = False
    fallback_width = 1
    fallback_left = 0
    own_line = False
    groups: list[tuple[int, bool, int, bool]] = []

    def flush() -> None:
        if pending:
            out.append(pending.decode(pending_codec, errors="replace"))
            pending.clear()

    position = 0
    while match := _RTF_TOKEN_RE.match(data, position):
        position = match.end()
        word, number, hexadecimal, symbol, brace, raw = match.groups()
        value = int(number) if number else None
        if brace == b"{":
            groups.append((font, skip, fallback_width, own_line))
            own_line = False
            fallback_left = 0
            continue
        if brace == b"}":
            if own_line and not skip:
                flush()
                out.append("\n")
            if groups:
                font, skip, fallback_width, own_line = groups.pop()
            fallback_left = 0
            continue
        if hexadecimal:
            raw = bytes.fromhex(hexadecimal.replace(b"\\'", b"").decode("ascii"))
        # WHY: the RTF format spells one character twice: \uN, then \ucN fallback bytes in the font's charset.
        if fallback_left and (word or symbol or raw):
            dropped = min(fallback_left, len(raw)) if raw else 1
            fallback_left -= dropped
            raw = raw[dropped:] if raw else None
            if not raw:
                position += value if word == b"bin" and value and value > 0 else 0
                continue
        text = ""
        if word == b"ansicpg" and value:
            with suppress(LookupError):
                ansi_codec = codecs.lookup(f"cp{value}").name
        elif word == b"deff":
            default_font = font = value or 0
        elif word == b"f":
            font = value or 0
        elif word == b"plain":
            font = default_font
        elif word == b"fcharset":
            if value in _RTF_CHARSET_CODECS:
                font_codecs[font] = _RTF_CHARSET_CODECS[value]
        elif word == b"uc":
            fallback_width = max(0, min(value or 0, 16))
        elif word == b"bin":
            position += max(0, value or 0)
        elif word in _RTF_SKIPPED_GROUPS:
            skip = True
        elif word == b"u" and value is not None:
            fallback_left = fallback_width
            text = chr(value & 0xFFFF)
        elif word:
            text = _RTF_WORD_TEXT.get(word, "")
            if word in _RTF_OWN_LINE_GROUPS:
                own_line = True
                text = "\n"
        elif symbol:
            text = {b"~": " ", b"_": "-", b"\r": "\n", b"\n": "\n"}.get(symbol, "")
            raw = symbol if symbol in b"\\{}" else None
        if skip:
            continue
        if raw:
            codec = font_codecs.get(font, ansi_codec)
            if codec != pending_codec:
                flush()
                pending_codec = codec
            # WHY: a double-byte character may be split between \'xx escapes and a plain trail byte.
            pending += raw
        elif text:
            flush()
            out.append(text)
    flush()
    # WHY: \uN holds UTF-16 code units, so a character past U+FFFF is two of them in the byte stream.
    return "".join(out).encode("utf-16-le", "surrogatepass").decode("utf-16-le", errors="replace")


# --- PDF --------------------------------------------------------------------------------

_PDF_OBJ_START_RE = re.compile(rb"(?<!\d)(\d{1,10})\s+(\d{1,5})\s+obj\b")
_PDF_OBJ_END_RE = re.compile(rb"\bendobj")
_PDF_REF_RE = re.compile(rb"(\d+)\s+(\d+)\s+R\b")
_PDF_STREAM_SPLIT_RE = re.compile(rb"\bstream\r?\n", re.DOTALL)
_PDF_ENDSTREAM_RE = re.compile(rb"\r?\n?endstream\s*$", re.DOTALL)
MAX_PDF_INFLATED_BYTES = 8 * MAX_DECOMPRESSED_STREAM_BYTES


@dataclass
class _PdfObject:
    dictionary: bytes
    stream: bytes | None
    number: int = 0
    generation: int = 0
    offset: int = 0
    """File offset of the object, or of the object stream that holds it."""


def _iter_pdf_objects(data: bytes) -> Iterator[_PdfObject]:
    """Every ``n g obj ... endobj`` in file order; linear in the file size whatever the bytes are."""
    position = 0
    while (start := _PDF_OBJ_START_RE.search(data, position)) and (end := _PDF_OBJ_END_RE.search(data, start.end())):
        body = data[start.end() : end.start()]
        position = end.end()
        parts = _PDF_STREAM_SPLIT_RE.split(body, maxsplit=1)
        stream = _PDF_ENDSTREAM_RE.sub(b"", parts[1]) if len(parts) == 2 else None
        yield _PdfObject(parts[0], stream, int(start.group(1)), int(start.group(2)), start.start())


def _pdf_dict_value(dictionary: bytes, key: bytes) -> bytes | None:
    match = re.search(rb"/" + re.escape(key) + rb"(?![A-Za-z0-9])\s*", dictionary)
    if not match:
        return None
    rest = dictionary[match.end() :]
    if rest.startswith(b"<<"):
        depth = 0
        index = 0
        while index < len(rest) - 1:
            pair = rest[index : index + 2]
            if pair == b"<<":
                depth += 1
                index += 2
                continue
            if pair == b">>":
                depth -= 1
                index += 2
                if depth == 0:
                    return rest[:index]
                continue
            index += 1
        return rest
    if rest.startswith(b"["):
        end = rest.find(b"]")
        return rest[: end + 1] if end >= 0 else rest
    ref = re.match(rb"(\d+)\s+(\d+)\s+R", rest)
    if ref:
        return ref.group(0)
    token = re.match(rb"(/[^\s/<>\[\]()]+|[^\s/<>\[\]()]+)", rest)
    return token.group(0) if token else None


def _pdf_ref(value: bytes | None) -> int | None:
    if not value:
        return None
    match = re.fullmatch(rb"\s*(\d+)\s+\d+\s+R\s*", value)
    return int(match.group(1)) if match else None


# --- PDF Standard security handler (empty user password) ---------------------
#
# Parser-quality r2: a PDF protected only by an owner password (permissions)
# opens with the empty user password. Revisions 2-4 (RC4 40-128 bit, AESV2
# AES-128-CBC) are decrypted natively; revision 5/6 (AES-256, SHA-2 key
# derivation) and a non-empty user password stay ``encrypted``.

_PDF_PASSWORD_PADDING = bytes.fromhex(
    "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a"
)


def _rc4(key: bytes, data: bytes) -> bytes:
    state = list(range(256))
    j = 0
    key_length = len(key)
    for i in range(256):
        j = (j + state[i] + key[i % key_length]) & 0xFF
        state[i], state[j] = state[j], state[i]
    out = bytearray(len(data))
    i = j = 0
    for position, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out[position] = byte ^ state[(state[i] + state[j]) & 0xFF]
    return bytes(out)


def _aes_cbc_decrypt(key: bytes, data: bytes) -> bytes:
    """AES-CBC with the IV in the first block and PKCS#5 padding (PDF AESV2/V3)."""
    if len(data) < 32 or len(data) % 16:
        data = data[: len(data) - len(data) % 16]
        if len(data) < 32:
            return b""
    out = bytearray(aes_cbc_decrypt(key, data[:16], data[16:]))
    pad = out[-1] if out else 0
    if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
        del out[-pad:]
    return bytes(out)


def _pdf_string_at(dictionary: bytes, key: bytes) -> bytes | None:
    """Raw bytes of a literal ``(...)`` or hex ``<...>`` string value of ``key``."""
    match = re.search(rb"/" + re.escape(key) + rb"(?![A-Za-z0-9])\s*", dictionary)
    if not match:
        return None
    start = match.end()
    if dictionary[start : start + 1] == b"<" and dictionary[start : start + 2] != b"<<":
        end = dictionary.find(b">", start)
        return _pdf_string_bytes(dictionary[start : end + 1]) if end > start else None
    if dictionary[start : start + 1] != b"(":
        return None
    depth = 0
    index = start
    while index < len(dictionary):
        char = dictionary[index : index + 1]
        if char == b"\\":
            index += 2
            continue
        if char == b"(":
            depth += 1
        elif char == b")":
            depth -= 1
            if depth == 0:
                return _pdf_literal_bytes(dictionary[start : index + 1])
        index += 1
    return None


def _pdf_int(dictionary: bytes, key: bytes, default: int = 0) -> int:
    value = _pdf_dict_value(dictionary, key)
    try:
        return int((value or b"").strip()) if value else default
    except ValueError:
        return default


class _PdfSecurity:
    """Standard security handler for R2-R4 with the empty user password."""

    def __init__(self, key: bytes, *, aes: bool, revision: int) -> None:
        self.key = key
        self.aes = aes
        self.revision = revision

    def object_key(self, number: int, generation: int) -> bytes:
        seed = self.key + number.to_bytes(4, "little")[:3] + generation.to_bytes(4, "little")[:2]
        if self.aes:
            seed += b"sAlT"
        return hashlib.md5(seed).digest()[: min(len(self.key) + 5, 16)]

    def decrypt(self, number: int, generation: int, data: bytes) -> bytes:
        key = self.object_key(number, generation)
        return _aes_cbc_decrypt(key, data) if self.aes else _rc4(key, data)


def _pdf_file_id(data: bytes) -> bytes:
    for match in reversed(list(re.finditer(rb"/ID\s*\[\s*", data))):
        rest = data[match.end() : match.end() + 600]
        token = re.match(rb"<[0-9A-Fa-f\s]*>|\((?:\\.|[^\\()])*\)", rest, re.DOTALL)
        if token:
            return _pdf_string_bytes(token.group(0))
    return b""


def open_pdf_security(data: bytes, encrypt_dictionary: bytes) -> tuple[_PdfSecurity | None, str]:
    """``(handler, "")`` when the empty user password opens the file, else ``(None, reason)``."""
    if b"/Standard" not in (_pdf_dict_value(encrypt_dictionary, b"Filter") or b""):
        return None, "표준 보안 처리기 아님(공개키/사용자 정의 암호)"
    version = _pdf_int(encrypt_dictionary, b"V")
    revision = _pdf_int(encrypt_dictionary, b"R")
    if revision >= 5 or version >= 5:
        return None, f"AES-256 암호화(R{revision}): 본문 복호화 미지원"
    owner = _pdf_string_at(encrypt_dictionary, b"O")
    user = _pdf_string_at(encrypt_dictionary, b"U")
    if owner is None or user is None:
        return None, "암호 사전(O/U) 해석 실패"
    permissions = _pdf_int(encrypt_dictionary, b"P") & 0xFFFFFFFF
    length = _pdf_int(encrypt_dictionary, b"Length", 40) if revision >= 3 else 40
    aes = False
    if version == 4:
        filters = _pdf_dict_value(encrypt_dictionary, b"CF") or b""
        aes = b"AESV2" in filters
        if b"AESV3" in filters:
            return None, "AES-256 암호화(AESV3): 본문 복호화 미지원"
        if b"/Identity" in (_pdf_dict_value(encrypt_dictionary, b"StmF") or b""):
            return _PdfSecurity(b"", aes=False, revision=revision), ""
        length = 128
    key_length = max(5, min(16, length // 8))
    file_id = _pdf_file_id(data)
    seed = _PDF_PASSWORD_PADDING + owner[:32] + permissions.to_bytes(4, "little") + file_id
    if revision >= 4 and b"false" in (_pdf_dict_value(encrypt_dictionary, b"EncryptMetadata") or b""):
        seed += b"\xff\xff\xff\xff"
    digest = hashlib.md5(seed).digest()
    if revision >= 3:
        for _ in range(50):
            digest = hashlib.md5(digest[:key_length]).digest()
    key = digest[:key_length]
    if revision == 2:
        valid = _rc4(key, _PDF_PASSWORD_PADDING) == user[:32]
    else:
        check = _rc4(key, hashlib.md5(_PDF_PASSWORD_PADDING + file_id).digest())
        for round_index in range(1, 20):
            check = _rc4(bytes(byte ^ round_index for byte in key), check)
        valid = check == user[:16]
    if not valid:
        return None, "사용자 암호가 설정된 PDF: 본문 복호화 불가"
    return _PdfSecurity(key, aes=aes, revision=revision), ""


class _PdfDocument:
    def __init__(self, data: bytes, *, max_stream_bytes: int = MAX_DECOMPRESSED_STREAM_BYTES) -> None:
        self.data = data
        self.max_stream_bytes = max_stream_bytes
        self.objects: dict[int, _PdfObject] = {}
        self.warnings: list[str] = []
        self.losses: Counter[str] = Counter()
        """Why text of the document may be missing -> how many streams."""
        self.inflated = 0
        self.security: _PdfSecurity | None = None
        self.security_reason = ""
        self.fonts: dict[int, _PdfFont] = {}
        for item in _iter_pdf_objects(data):
            self.objects[item.number] = item
        if self.encrypted():
            encrypt = _pdf_dict_value(self._trailer_region(), b"Encrypt") or b""
            obj = self.get(_pdf_ref(encrypt))
            dictionary = obj.dictionary if obj is not None else (encrypt if encrypt.startswith(b"<<") else b"")
            if dictionary:
                self.security, self.security_reason = open_pdf_security(data, dictionary)
            else:
                self.security_reason = "암호 사전을 찾지 못함"
        self._expand_object_streams()

    def _trailer_region(self) -> bytes:
        match = list(re.finditer(rb"/Encrypt\s+(\d+\s+\d+\s+R|<<)", self.data))
        if not match:
            return b""
        start = match[-1].start()
        return self.data[start : start + 4096]

    def readable(self) -> bool:
        """Not encrypted, or opened with the empty user password."""
        return not self.encrypted() or self.security is not None

    def _expand_object_streams(self) -> None:
        streams = [obj for obj in self.objects.values() if obj.stream is not None and re.search(rb"/Type\s*/ObjStm", obj.dictionary)]
        for obj in sorted(streams, key=lambda item: item.offset):
            content = self.stream_bytes(obj)
            if content is None:
                continue
            count = int((_pdf_dict_value(obj.dictionary, b"N") or b"0").strip() or 0)
            first = int((_pdf_dict_value(obj.dictionary, b"First") or b"0").strip() or 0)
            header = content[:first].split()
            pairs = [(int(header[i]), int(header[i + 1])) for i in range(0, min(len(header) - 1, count * 2), 2)]
            copied = 0
            for position, (number, offset) in enumerate(pairs):
                end = pairs[position + 1][1] if position + 1 < len(pairs) else len(content) - first
                body = content[first + offset : first + end]
                copied += len(body)
                if copied > len(content):
                    self.losses["객체 스트림 오프셋 손상"] += 1
                    break
                # WHY: an incremental PDF save appends the changed objects at a later byte offset, often in a
                # new object stream; the latest revision of an object is the document's current text.
                known = self.objects.get(number)
                if known is None or known.offset < obj.offset:
                    self.objects[number] = _PdfObject(body, None, offset=obj.offset)

    def get(self, ref: int | None) -> _PdfObject | None:
        return self.objects.get(ref) if ref is not None else None

    def resolve_dict(self, value: bytes | None) -> bytes:
        ref = _pdf_ref(value)
        if ref is not None:
            obj = self.get(ref)
            return obj.dictionary if obj else b""
        return value or b""

    def stream_bytes(self, obj: _PdfObject) -> bytes | None:
        if obj.stream is None:
            return None
        filters = _pdf_dict_value(obj.dictionary, b"Filter") or b""
        names = re.findall(rb"/([A-Za-z0-9]+)", filters)
        unsupported = [name for name in names if name not in _PDF_TEXT_FILTERS]
        if unsupported:
            # WHY: LZW and RunLength PDF streams can hold page text; DCT/JPX/CCITT/JBIG2 ones are images.
            for name in unsupported:
                if name in (b"LZWDecode", b"LZW", b"RunLengthDecode", b"RL"):
                    self.losses[f"지원하지 않는 스트림 필터 {name.decode('ascii')}"] += 1
            return None
        if self.inflated > MAX_PDF_INFLATED_BYTES:
            self.losses[f"압축 해제 총량 상한 {MAX_PDF_INFLATED_BYTES:,}바이트 초과"] += 1
            return None
        data = obj.stream
        if self.security is not None and self.security.key and obj.number and not re.search(rb"/Type\s*/XRef", obj.dictionary):
            length = _pdf_int(obj.dictionary, b"Length", -1)
            if 0 < length <= len(data):
                data = data[:length]
            data = self.security.decrypt(obj.number, obj.generation, data)
        for name in names:
            try:
                data = self._decode_filter(name, data)
            except (zlib.error, ValueError) as exc:
                if isinstance(exc, TextTooLarge):
                    raise
                self.warnings.append(f"{name.decode('ascii')} 실패")
                self.losses[f"{name.decode('ascii')} 실패"] += 1
                return None
        self.inflated += len(data)
        return data

    def _decode_filter(self, name: bytes, data: bytes) -> bytes:
        if name in (b"ASCIIHexDecode", b"AHx"):
            return _pdf_string_bytes(b"<" + data.partition(b">")[0] + b">")
        if name in (b"ASCII85Decode", b"A85"):
            return base64.a85decode(data.strip().removeprefix(b"<~").partition(b"~")[0], ignorechars=b"\x00\t\n\x0b\x0c\r ")
        try:
            return _inflate(data, raw=False, limit=self.max_stream_bytes, label="pdf stream")
        except zlib.error:
            return _inflate(data.lstrip(b"\r\n"), raw=False, limit=self.max_stream_bytes, label="pdf stream")

    def encrypted(self) -> bool:
        return bool(re.search(rb"/Encrypt\s+(\d+\s+\d+\s+R|<<)", self.data))

    def pages(self) -> list[_PdfObject]:
        return [obj for obj in self.objects.values() if re.search(rb"/Type\s*/Page(?![A-Za-z])", obj.dictionary)]

    def page_resources(self, page: _PdfObject) -> bytes:
        current: _PdfObject | None = page
        depth = 0
        while current is not None and depth < 32:
            value = _pdf_dict_value(current.dictionary, b"Resources")
            if value:
                return self.resolve_dict(value)
            current = self.get(_pdf_ref(_pdf_dict_value(current.dictionary, b"Parent")))
            depth += 1
        return b""

    def page_content(self, page: _PdfObject) -> bytes:
        """The page's content streams as the one stream they form (PDF 32000-1 §7.8.2)."""
        value = _pdf_dict_value(page.dictionary, b"Contents") or b""
        target = self.get(_pdf_ref(value))
        if target is not None and target.stream is None:
            value = target.dictionary
        streams = (self.get(int(number)) for number, _gen in _PDF_REF_RE.findall(value))
        return b"\n".join(content for obj in streams if obj is not None and (content := self.stream_bytes(obj)))


_PDF_TEXT_FILTERS = frozenset({b"FlateDecode", b"Fl", b"ASCII85Decode", b"A85", b"ASCIIHexDecode", b"AHx"})


def _pdf_differences(encoding: bytes) -> dict[int, str]:
    """Code -> glyph name of a simple font's ``/Differences`` array."""
    names: dict[int, str] = {}
    code = 0
    for name, number in re.findall(rb"/([^\s/<>\[\]()]+)|(\d+)", _pdf_dict_value(encoding, b"Differences") or b""):
        if number:
            code = int(number)
        else:
            names[code] = name.decode("latin-1")
            code += 1
    return names


class _PdfFont:
    def __init__(self, doc: _PdfDocument, dictionary: bytes) -> None:
        self.code_bytes = 1
        self.cmap: dict[int, str] = {}
        # WHY: codes of a PDF font no mapping turns into text are counted, never guessed (glyph-only).
        self.glyph_only = 0
        self._doc = doc
        self._dictionary = dictionary
        self._layers: list[Mapping[int, str]] | None = None
        self._decoder: Callable[[bytes], tuple[str, int]] | None = None
        # WHY: a PDF code becomes a CID through Identity-H/V (the code itself) or an embedded CMap
        # stream's cidrange/cidchar; with neither, no CID-based source (collection, font program) applies.
        self._cid_is_code = False
        self._code_cids: dict[int, int] | None = None
        encoding = _pdf_dict_value(dictionary, b"Encoding") or b""
        subtype = _pdf_dict_value(dictionary, b"Subtype") or b""
        self.composite = subtype.strip() == b"/Type0"
        if self.composite and encoding.startswith(b"/") and b"Identity" not in encoding:
            # WHY: a predefined CJK CMap's code is text in the encoding it names (UniKS-UCS2-H, KSCms-UHC-H ...).
            self._decoder = pdf_cid.predefined_cmap_decoder(encoding[1:].strip().decode("latin-1"))
        self.identity = b"Identity" in encoding or (self.composite and self._decoder is None)
        if self.identity or self.composite:
            self.code_bytes = 2
        if self.composite:
            self._cid_is_code = encoding.strip() in (b"/Identity-H", b"/Identity-V")
            encoding_obj = doc.get(_pdf_ref(encoding))
            embedded = doc.stream_bytes(encoding_obj) if encoding_obj is not None else None
            parsed = pdf_cid.parse_cid_cmap(embedded) if embedded else None
            if parsed is not None:
                self.code_bytes, self._code_cids = parsed
        simple_encoding = b"" if self.composite else doc.resolve_dict(encoding)
        self.codec = "mac_roman" if b"MacRoman" in simple_encoding else "cp1252"
        self._base_encoding = b"MacRoman" in simple_encoding or b"WinAnsi" in simple_encoding
        self._differences = _pdf_differences(simple_encoding)
        to_unicode = doc.get(_pdf_ref(_pdf_dict_value(dictionary, b"ToUnicode")))
        if to_unicode is not None:
            content = doc.stream_bytes(to_unicode)
            if content:
                code_bytes, self.cmap = pdf_cid.parse_bf_cmap(content)
                self.code_bytes = code_bytes or self.code_bytes
        if not self.identity and not self.composite:
            # Simple fonts are single-byte by definition, whatever codespace
            # range the ToUnicode CMap declares (writers often say <0000>-<FFFF>).
            self.code_bytes = 1

    def _cid_layers(self) -> list[Mapping[int, str]]:
        """CID -> text sources of a CIDFont, in PDF 32000-1 §9.10.2 order.

        The Adobe character collection's UCS2 CMap first, then the embedded font program (its
        Unicode cmap / glyph names); built on first use."""
        if self._layers is None:
            self._layers = []
            descendant = _pdf_descendant_font(self._doc, self._dictionary)
            system_info = self._doc.resolve_dict(_pdf_dict_value(descendant, b"CIDSystemInfo"))
            if (_pdf_string_at(system_info, b"Registry") or b"") == b"Adobe":
                ordering = (_pdf_string_at(system_info, b"Ordering") or b"").decode("latin-1")
                collection = pdf_cid.collection_text(ordering)
                if collection:
                    self._layers.append(collection)
            program = _pdf_cid_program_text(self._doc, descendant)
            if program:
                self._layers.append(program)
        return self._layers

    def decode(self, raw: bytes) -> str:
        if self._decoder is not None and not self.cmap:
            text, missing = self._decoder(raw)
            self.glyph_only += missing
            return text
        if not self.identity and not self.composite and (self.cmap or self._differences):
            return "".join(self._simple_text(code) for code in raw)
        if self.cmap or self.identity:
            # WHY: a ToUnicode CMap may cover only some glyphs of a composite PDF font: fall back per
            # code; a code no source maps stays out of the text and is counted as glyph-only.
            cid_known = self._cid_is_code or self._code_cids is not None
            layers = self._cid_layers() if self.composite and cid_known else []
            out: list[str] = []
            step = self.code_bytes
            for index in range(0, len(raw) - step + 1, step):
                code = int.from_bytes(raw[index : index + step], "big")
                text = self.cmap.get(code)
                if text is None and layers:
                    cid = code if self._code_cids is None else self._code_cids.get(code)
                    for layer in layers if cid is not None else ():
                        text = layer.get(cid)
                        if text is not None:
                            break
                if text is None and self.composite:
                    self.glyph_only += 1
                out.append(text or "")
            return "".join(out)
        return raw.decode(self.codec, errors="replace")

    def _simple_text(self, code: int) -> str:
        text = self.cmap.get(code)
        if text is None and code in self._differences:
            text = pdf_cid.glyph_name_text(self._differences[code]) or None
        elif text is None and self._base_encoding and code >= 32:
            # WHY: PDF writers leave codes of the named encoding (often the space) out of a ToUnicode CMap.
            text = bytes([code]).decode(self.codec, errors="replace")
        if text is not None:
            return text
        if not self.cmap:
            return bytes([code]).decode(self.codec, errors="replace")
        self.glyph_only += 1
        return ""


def _pdf_descendant_font(doc: _PdfDocument, dictionary: bytes) -> bytes:
    """The CIDFont dictionary of a Type0 font (``/DescendantFonts [n 0 R]``, inline or indirect array)."""
    match = re.search(rb"/DescendantFonts\s*", dictionary)
    if not match:
        return b""
    rest = dictionary[match.end() :]
    ref = re.match(rb"(\d+)\s+\d+\s+R", rest)
    if ref:
        obj = doc.get(int(ref.group(1)))
        rest = obj.dictionary.lstrip() if obj is not None else b""
    if not rest.startswith(b"["):
        return b""
    item = rest[1:].lstrip()
    if item.startswith(b"<<"):
        return _pdf_dict_value(b"/D " + item, b"D") or b""
    ref = re.match(rb"(\d+)\s+\d+\s+R", item)
    obj = doc.get(int(ref.group(1))) if ref else None
    return obj.dictionary if obj is not None else b""


def _pdf_cid_program_text(doc: _PdfDocument, descendant: bytes) -> dict[int, str]:
    """CID -> text read from the CIDFont's embedded font program.

    CIDFontType2 (TrueType ``FontFile2`` or OpenType ``FontFile3``): CID -> glyph id through
    ``/CIDToGIDMap``, then the font's Unicode ``cmap`` and ``post`` names. CIDFontType0 (CFF
    ``FontFile3``): a name-keyed CFF uses the CID as glyph id and names glyphs in its charset; a
    CID-keyed CFF holds no characters unless wrapped in OpenType with a cmap."""
    descriptor = doc.resolve_dict(_pdf_dict_value(descendant, b"FontDescriptor"))
    program_obj = None
    for key in (b"FontFile2", b"FontFile3"):
        program_obj = doc.get(_pdf_ref(_pdf_dict_value(descriptor, key)))
        if program_obj is not None:
            break
    program = doc.stream_bytes(program_obj) if program_obj is not None else None
    if not program:
        return {}
    glyph_text = pdf_cid.sfnt_glyph_text(program)
    cff_table = pdf_cid.sfnt_table(program, b"CFF ")
    charset = pdf_cid.cff_charset(cff_table if cff_table is not None else program)
    if charset is not None:
        for gid in range(1, len(charset.glyph_ids)):
            name_text = pdf_cid.glyph_name_text(charset.glyph_name(gid))
            if name_text:
                glyph_text.setdefault(gid, name_text)
        if charset.cid_keyed:
            return {cid: glyph_text[gid] for cid, gid in charset.cid_to_gid().items() if gid in glyph_text}
        return glyph_text
    cid_to_gid = _pdf_dict_value(descendant, b"CIDToGIDMap") or b"/Identity"
    map_obj = doc.get(_pdf_ref(cid_to_gid))
    if map_obj is None:
        return glyph_text  # WHY: /Identity is the PDF default CIDToGIDMap (CID = glyph id).
    table = (doc.stream_bytes(map_obj) or b"")[: pdf_cid.MAX_GLYPHS * 2]
    out: dict[int, str] = {}
    for cid in range(len(table) // 2):
        gid = int.from_bytes(table[cid * 2 : cid * 2 + 2], "big")
        if gid and gid in glyph_text:
            out[cid] = glyph_text[gid]
    return out


class _UnknownFont:
    """Font resource not found: glyph codes cannot be mapped to text."""

    def decode(self, raw: bytes) -> str:
        return ""


_UNKNOWN_FONT = _UnknownFont()


_PDF_TOKEN_RE = re.compile(
    rb"\((?:\\.|[^\\()]|\((?:\\.|[^\\()])*\))*\)|<[0-9A-Fa-f\s]*>|\[|\]|/[^\s/<>\[\]()%]+|[-+]?\d*\.?\d+|[A-Za-z'\"*]+|%[^\r\n]*",
    re.DOTALL,
)
_PDF_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"(": b"(", b")": b")", b"\\": b"\\"}


def _pdf_literal_bytes(token: bytes) -> bytes:
    body = token[1:-1]
    out = bytearray()
    index = 0
    while index < len(body):
        char = body[index : index + 1]
        if char != b"\\":
            out += char
            index += 1
            continue
        nxt = body[index + 1 : index + 2]
        if nxt in _PDF_ESCAPES:
            out += _PDF_ESCAPES[nxt]
            index += 2
        elif nxt.isdigit():
            octal = re.match(rb"[0-7]{1,3}", body[index + 1 : index + 4])
            if octal:
                out.append(int(octal.group(0), 8) & 0xFF)
                index += 1 + len(octal.group(0))
            else:
                index += 2
        elif nxt in (b"\r", b"\n"):
            # WHY: PDF 32000-1 §7.3.4.2: a backslash before an end-of-line marker (CR, LF or the CR LF byte pair) drops both.
            index += 3 if body[index + 1 : index + 3] == b"\r\n" else 2
        else:
            out += nxt
            index += 2
    return bytes(out)


def _pdf_string_bytes(token: bytes) -> bytes:
    if token.startswith(b"("):
        return _pdf_literal_bytes(token)
    hex_text = re.sub(rb"\s+", b"", token[1:-1])
    if len(hex_text) % 2:
        hex_text += b"0"
    try:
        return bytes.fromhex(hex_text.decode("ascii"))
    except ValueError:
        return b""


class _TextLayout:
    """Places decoded strings using the text position (BT/Td/TD/Tm/T*).

    A line break is emitted when the baseline moves, a space when the next
    string starts clearly after the estimated end of the previous one --
    writers that position every glyph separately (BT ... Td <glyph> Tj ET)
    then still produce words instead of one glyph per line.
    """

    def __init__(self) -> None:
        self.out: list[str] = []
        self.line_x = 0.0
        # WHY: PDF 32000-1 §9.4.2: Td moves from the start of the line, not from where the last string ended.
        self.x = 0.0
        self.line_y = 0.0
        self.scale = 1.0
        self.font_size = 1.0
        self.last_y: float | None = None
        self.last_end_x: float | None = None

    @property
    def size(self) -> float:
        return max(0.1, abs(self.font_size * self.scale))

    def begin_text(self) -> None:
        self.x = self.line_x = self.line_y = 0.0
        self.scale = 1.0

    def move(self, tx: float, ty: float) -> None:
        self.line_x += tx * self.scale
        self.line_y += ty * self.scale
        self.x = self.line_x

    def set_matrix(self, a: float, e: float, f: float) -> None:
        self.scale = abs(a) or 1.0
        self.line_x, self.line_y = e, f
        self.x = e

    def newline(self) -> None:
        self.out.append("\n")
        self.last_y = None
        self.last_end_x = None
        self.x = self.line_x

    def show(self, text: str) -> None:
        if not text:
            return
        if self.last_y is not None:
            if abs(self.line_y - self.last_y) > max(1.0, self.size * 0.5):
                self.out.append("\n")
            elif self.last_end_x is not None and self.x - self.last_end_x > self.size * 0.6:
                self.out.append(" ")
        self.out.append(text)
        self.last_y = self.line_y
        self.last_end_x = self.x = self.x + len(text) * self.size * 0.5


def _pdf_number(token: bytes) -> float | None:
    try:
        return float(token)
    except ValueError:
        return None


def _pdf_content_text(content: bytes, fonts: Mapping[bytes, _PdfFont], default_font: _PdfFont) -> str:
    layout = _TextLayout()
    font: object = default_font
    operands: list[bytes] = []
    for match in _PDF_TOKEN_RE.finditer(content):
        token = match.group(0)
        first = token[:1]
        if first == b"%":
            continue
        if first in (b"(", b"<", b"[", b"]", b"/") or first.isdigit() or first in (b"-", b"+", b"."):
            operands.append(token)
            continue
        operator = token
        numbers = [_pdf_number(item) for item in operands]
        if operator == b"BT":
            layout.begin_text()
        elif operator == b"Tf" and len(operands) >= 2:
            # A resource-less page (minimal writers) uses a simple font; an
            # unknown name among known fonts is undecodable (likely CID).
            font = fonts.get(operands[-2].lstrip(b"/")) or (_UNKNOWN_FONT if fonts else default_font)
            layout.font_size = numbers[-1] or 1.0
        elif operator in (b"Td", b"TD") and len(numbers) >= 2 and None not in numbers[-2:]:
            layout.move(float(numbers[-2]), float(numbers[-1]))  # type: ignore[arg-type]
        elif operator == b"Tm" and len(numbers) >= 6 and None not in numbers[-6:]:
            layout.set_matrix(float(numbers[-6]), float(numbers[-2]), float(numbers[-1]))  # type: ignore[arg-type]
        elif operator == b"T*":
            layout.newline()
        elif operator in (b"Tj", b"'", b'"'):
            if operator != b"Tj":
                layout.newline()
            strings = [item for item in operands if item[:1] in (b"(", b"<")]
            if strings:
                layout.show(font.decode(_pdf_string_bytes(strings[-1])))  # type: ignore[attr-defined]
        elif operator == b"TJ":
            parts: list[str] = []
            for item in operands:
                if item[:1] in (b"(", b"<"):
                    parts.append(font.decode(_pdf_string_bytes(item)))  # type: ignore[attr-defined]
                else:
                    value = _pdf_number(item)
                    if value is not None and value < -200:
                        parts.append(" ")
            layout.show("".join(parts))
        operands = []
    return "".join(layout.out)


def _pdf_font_map(doc: _PdfDocument, resources: bytes) -> dict[bytes, _PdfFont]:
    fonts: dict[bytes, _PdfFont] = {}
    font_dict = doc.resolve_dict(_pdf_dict_value(resources, b"Font"))
    for name, number in re.findall(rb"/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R", font_dict):
        font = doc.fonts.get(int(number))
        if font is None:
            obj = doc.get(int(number))
            if obj is None:
                continue
            # WHY: one _PdfFont per PDF font object: its embedded program is parsed once and its
            # glyph-only count covers every page that uses it.
            font = doc.fonts[int(number)] = _PdfFont(doc, obj.dictionary)
        fonts[name] = font
    return fonts


def _pdf_global_font_map(doc: _PdfDocument) -> dict[bytes, _PdfFont]:
    """Fonts of every resource dictionary (fallback for inherited/Form resources)."""
    fonts: dict[bytes, _PdfFont] = {}
    for obj in doc.objects.values():
        if b"/Font" not in obj.dictionary:
            continue
        value = _pdf_dict_value(obj.dictionary, b"Font")
        if not value or not (value.startswith(b"<<") or _pdf_ref(value) is not None):
            continue
        for name, font in _pdf_font_map(doc, obj.dictionary).items():
            fonts.setdefault(name, font)
    return fonts


_PDF_NAMED_REF_RE = re.compile(rb"/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R")
_PDF_DRAW_RE = re.compile(rb"/([^\s/<>\[\]()%]+)\s+Do\b")


def _pdf_form_texts(
    doc: _PdfDocument,
    content: bytes,
    resources: bytes,
    fonts: Mapping[bytes, _PdfFont],
    default_font: _PdfFont,
    *,
    seen: set[int],
    depth: int = 0,
) -> list[str]:
    """Text of the Form XObjects ``content`` draws (``/Name Do``), each once per page, with their own font resources."""
    if depth > 32:
        doc.losses["Form XObject 중첩 상한(32단계) 초과"] += 1
        return []
    texts: list[str] = []
    # WHY: PDF writers share one resource dictionary between pages and forms; its XObject list names
    # forms this content never draws, so only drawn names are evidence of the page's text.
    xobjects = dict(_PDF_NAMED_REF_RE.findall(doc.resolve_dict(_pdf_dict_value(resources, b"XObject"))))
    for name in dict.fromkeys(_PDF_DRAW_RE.findall(content)):
        number = int(xobjects.get(name, b"-1"))
        obj = doc.get(number)
        if number in seen or obj is None or not re.search(rb"/Subtype\s*/Form", obj.dictionary):
            continue
        seen.add(number)
        form_resources = doc.resolve_dict(_pdf_dict_value(obj.dictionary, b"Resources"))
        form_fonts = {**fonts, **_pdf_font_map(doc, form_resources)}
        form_content = doc.stream_bytes(obj) or b""
        if b"BT" in form_content:
            texts.append(_pdf_content_text(form_content, form_fonts, default_font))
        texts.extend(
            _pdf_form_texts(doc, form_content, form_resources or resources, form_fonts, default_font, seen=seen, depth=depth + 1)
        )
    return texts


def extract_pdf_document_text(path: Path, *, max_stream_bytes: int = MAX_DECOMPRESSED_STREAM_BYTES) -> DocumentText:
    data = read_document_bytes(path)
    if not data.lstrip()[:5].startswith(b"%PDF"):
        return DocumentText("", status="unsupported", method="pdf-native", reason="PDF 헤더 없음")
    doc = _PdfDocument(data, max_stream_bytes=max_stream_bytes)
    if not doc.readable():
        return finalize(
            "",
            method="pdf-native",
            encrypted=True,
            empty_reason=f"암호화된 PDF(/Encrypt): {doc.security_reason or '본문 복호화 미지원'}",
        )
    if doc.encrypted():
        # Owner-password-only (permissions) PDF: opened with the empty user password.
        doc.warnings.insert(0, "소유자 암호만 설정된 PDF: 빈 사용자 암호로 복호화해 본문을 추출함")
    default_font = _PdfFont(doc, b"")
    global_fonts = _pdf_global_font_map(doc)
    texts: list[str] = []
    pages = doc.pages()
    image_only_pages = 0
    for page in pages:
        resources = doc.page_resources(page)
        fonts = {**global_fonts, **_pdf_font_map(doc, resources)}
        content = doc.page_content(page)
        page_text = [_pdf_content_text(content, fonts, default_font)] if b"BT" in content else []
        page_text.extend(_pdf_form_texts(doc, content, resources, fonts, default_font, seen=set()))
        text = "".join(page_text)
        if not text.strip() and b"/XObject" in resources:
            image_only_pages += 1
        texts.append(text)
    if not pages:
        # Malformed/linearized-only PDFs: scan every non-image stream with text objects.
        for obj in doc.objects.values():
            if obj.stream is None or re.search(rb"/Subtype\s*/Image|/Length1|/FontFile|/Type\s*/(XRef|ObjStm|Metadata)", obj.dictionary):
                continue
            content = doc.stream_bytes(obj)
            if content and b"BT" in content:
                texts.append(_pdf_content_text(content, _pdf_font_map(doc, b""), default_font))
    body = "\n".join(item for item in texts if item)
    glyph_only = sum(font.glyph_only for font in doc.fonts.values())
    glyph_note = (
        f"glyph-only: 유니코드 대응(ToUnicode·Adobe 문자 모음·내장 글꼴 cmap/글리프 이름)이 없는 글꼴 글리프 "
        f"{glyph_only:,}개는 텍스트로 복원하지 않음(검색되지 않음)"
        if glyph_only
        else ""
    )
    reason = ""
    if not clean_extracted_text(body):
        reason = glyph_note or (
            f"텍스트 레이어 없음(이미지 전용 페이지 {image_only_pages}/{len(pages)}): OCR 필요"
            if image_only_pages
            else "텍스트 객체 없음 또는 ToUnicode 없는 CID 글꼴"
        )
    warnings = doc.warnings[:5] + ([glyph_note] if glyph_note else [])
    result = finalize(body, method="pdf-native", empty_reason=reason, warnings=warnings)
    if glyph_note and result.status == "ok":
        # WHY: the glyph-only reason travels with the PDF document row (docs collection, search
        # index) so a search miss is not read as the text's absence.
        result = replace(result, reason=glyph_note)
    return _with_losses(result, [f"{loss} {count:,}개" for loss, count in doc.losses.items()])
