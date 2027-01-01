"""Decoding, cleaning and judging of extracted document text."""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass, field

MAX_BINARY_RATIO = 0.20
CUT_SHORT_NOTE = "잘렸을 수 있어 본문이 일부만 있을 수 있음"
DAMAGED_START_NOTE = "파일의 앞부분이나 목록이 손상되어 본문을 읽지 못함"
UNREAD_PART_NOTE = "그 텍스트는 검색되지 않음"


@dataclass
class DocumentText:
    text: str
    status: str = "ok"
    method: str = ""
    encrypted: bool = False
    reason: str = ""
    warnings: list[str] = field(default_factory=list)
    attachments: list[dict[str, object]] = field(default_factory=list)
    """Mail only: ``{name, kind, size, status, reason}`` of every attachment; ``ok`` ones are part of ``text``."""
    title: str = ""
    """Mail and Outlook items only: the subject, else the name the item was stored under."""
    item_kind: str = ""
    """Mail and Outlook items only: ``message``, ``mailbox`` (an mbox file) or a kind of ``pst.mailbox.item_kind``."""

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

    @property
    def not_indexed(self) -> str:
        """``"status: reason"`` of a document whose text was not extracted although nothing failed, else empty."""
        return f"{self.status}: {self.reason}" if self.status in {"encrypted", "binary-rejected", "unsupported"} else ""


# --- text hygiene -----------------------------------------------------------

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f￾￿﻿]")
_SPACE_RUN_RE = re.compile(r"[ \t]{2,}")
_BLANK_LINES_RE = re.compile(r"\n{3,}")


_REPLACEMENT_CHAR = "�"
_NONCHARACTERS = "￾￿"


_BINARY_RUN_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ue000-\uf8ff\ufffe\uffff]+")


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
    bad = len(text) - len(_BINARY_RUN_RE.sub("", text))
    return 1.0 - bad / total


def decode_text_bytes(data: bytes) -> str:
    """Decode a plain-text file: BOM (UTF-8/16/32), BOM-less UTF-16 (NUL in
    every other byte: WER/setup logs), strict UTF-8, strict CP949 (Korean
    ANSI), else line by line in the one of both that fits, with U+FFFD for the rest (not counted as binary)."""
    text, codec = detect_and_decode_text(data)
    if _REPLACEMENT_CHAR not in text or codec not in ("utf-8", "cp949"):
        return text
    # WHY: evidence: logs go on in another encoding, and recovered text holds foreign bytes; a line is read as what it is.
    return "\n".join(_korean_line(line) for line in data.split(b"\n"))


_HANGUL = re.compile("[가-힣]")


def _korean_line(line: bytes) -> str:
    for codec in ("utf-8", "cp949"):
        try:
            return line.decode(codec)
        except UnicodeDecodeError:
            continue
    return _less_damaged(line)[0]


def _less_damaged(data: bytes, *, final: bool = True) -> tuple[str, str]:
    """``data``, which neither UTF-8 nor CP949 reads whole, in the one it was written in."""
    text = decode_text_with(data, "utf-8", final=final)
    # WHY: format: three bytes that follow the rule of UTF-8 and give a Korean syllable are no accident in CP949 or random bytes.
    if _HANGUL.search(text):
        return text, "utf-8"
    korean = decode_text_with(data, "cp949", final=final)
    return (korean, "cp949") if korean.count(_REPLACEMENT_CHAR) < text.count(_REPLACEMENT_CHAR) else (text, "utf-8")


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
    if 4 <= len(sample) < 16 and len(sample) % 2 == 0:
        for lane, codec in ((1, "utf-16-le"), (0, "utf-16-be")):
            if sample[lane::2].count(0) >= max(2, len(sample) // 4) and 0 not in sample[1-lane::2]:
                text = decode_text_with(data, codec, final=final)
                if "\ufffd" not in text and printable_ratio(text) == 1:
                    return text, codec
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
    return _less_damaged(data, final=final)


def decode_text_with(data: bytes, codec: str, *, final: bool = True) -> str:
    """``data`` in ``codec`` (as :func:`detect_and_decode_text` chose it), U+FFFD for bad bytes.

    ``final`` as in :func:`detect_and_decode_text`. Decoding a longer read of the same file with the
    codec chosen for its prefix keeps the prefix's text as the start of the result.
    """
    if codec in {"utf-16-le", "utf-16-be"} and final:
        # BOM-less UTF-16: an odd last byte is dropped, not replaced.
        data = data[: len(data) - len(data) % 2]
    return codecs.getincrementaldecoder(codec)(errors="replace").decode(data, final)


_CODE_PAGE_CODECS = {936: "gbk", 1361: "johab", 10000: "mac_roman", 32768: "mac_roman", 32769: "cp1252"}


def code_page_codec(number: int) -> str:
    """Python codec of a Windows code page identifier; ASCII for one Python lacks, whose other bytes become U+FFFD."""
    name = _CODE_PAGE_CODECS.get(number, f"cp{number}")
    try:
        codecs.lookup(name)
    except LookupError:
        return "ascii"
    return name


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
