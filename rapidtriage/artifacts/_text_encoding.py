"""Text encoding of exported CSV/JSON files: UTF-16, UTF-8, then the Korean Windows code page."""

from __future__ import annotations

import codecs
import contextlib
import io
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import BinaryIO

_CHUNK_BYTES = 1024 * 1024
_UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
_REPLACED = "-replace"
REPLACED_UTF8 = f"utf-8{_REPLACED}"
UNCERTAIN_UTF8 = "utf-8-or-cp949"
UNCERTAIN_NOTE_KO = "인코딩 불확실: UTF-8로 읽었지만 CP949(한글 Windows)로도 오류 없이 읽히는 파일입니다. 글자가 이상하면 원본을 CP949로 열어 확인하세요."


def detect_text_encoding(
    open_stream: Callable[[], AbstractContextManager[BinaryIO]], *, head_bytes: int | None = None
) -> str:
    """The encoding the stream decodes in, read in chunks; only its first ``head_bytes`` when given.

    A name that :func:`is_damaged` accepts means that the end is cut inside a character, or that no candidate fits:
    the damaged bytes are shown as U+FFFD. :data:`UNCERTAIN_UTF8` is text that cp949 decodes as well.
    """
    with open_stream() as handle:
        head = handle.read(3)
    if head[:2] in _UTF16_BOMS:
        candidates: tuple[str, ...] = ("utf-16",)
    else:
        candidates = ("utf-8-sig", "cp949")
        # WHY: format detection: UTF-16 text without a mark is valid UTF-8 with NUL characters; exports start with ASCII.
        if len(head) >= 2 and head[:2].count(0) == 1:
            candidates = ("utf-16-le" if head[1] == 0 else "utf-16-be", *candidates)
    for encoding in candidates:
        decoder = codecs.getincrementaldecoder(encoding)()
        try:
            with open_stream() as handle:
                if head_bytes is not None:
                    decoder.decode(handle.read(head_bytes))
                    return encoding
                for chunk in iter(lambda handle=handle: handle.read(_CHUNK_BYTES), b""):
                    decoder.decode(chunk)
        except UnicodeDecodeError:
            continue
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            # WHY: damage: only the last character is cut; the same bytes can also read as Korean text in the next code page.
            return _replaced(encoding)
        if encoding == "utf-8-sig" and head != codecs.BOM_UTF8 and _is_korean_code_page(open_stream):
            return UNCERTAIN_UTF8
        return encoding
    return _replaced("utf-16" if candidates == ("utf-16",) else "utf-8-sig")


def _replaced(encoding: str) -> str:
    return REPLACED_UTF8 if encoding == "utf-8-sig" else f"{encoding}{_REPLACED}"


def _is_korean_code_page(open_stream: Callable[[], AbstractContextManager[BinaryIO]]) -> bool:
    """Whether the stream holds other characters than ASCII and decodes in cp949."""
    decoder = None
    try:
        with open_stream() as handle:
            for chunk in iter(lambda: handle.read(_CHUNK_BYTES), b""):
                if decoder is None and not chunk.isascii():
                    decoder = codecs.getincrementaldecoder("cp949")()
                if decoder is not None:
                    decoder.decode(chunk)
        if decoder is not None:
            decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return False
    return decoder is not None


def detect_stream_encoding(stream: BinaryIO) -> str:
    """:func:`detect_text_encoding` of an open, seekable stream; its position is left anywhere."""

    def rewound() -> AbstractContextManager[BinaryIO]:
        stream.seek(0)
        return contextlib.nullcontext(stream)

    return detect_text_encoding(rewound)


def is_damaged(encoding: str) -> bool:
    return encoding.endswith(_REPLACED)


def codec_and_errors(encoding: str) -> tuple[str, str]:
    """``(codec, errors)`` arguments that read a file recorded with ``encoding``."""
    if encoding in (REPLACED_UTF8, UNCERTAIN_UTF8):
        return "utf-8-sig", "replace" if encoding == REPLACED_UTF8 else "strict"
    return encoding.removesuffix(_REPLACED), "replace" if is_damaged(encoding) else "strict"


def encoding_fields(encoding: str) -> dict[str, str]:
    """Row details that state how the text of the source was read."""
    note = {"source_encoding_note_ko": UNCERTAIN_NOTE_KO} if encoding == UNCERTAIN_UTF8 else {}
    return {"source_encoding": encoding, **note}


def decode_export_text(data: bytes) -> tuple[str, str]:
    """``(text, encoding)`` of ``data``; see :func:`detect_text_encoding`."""
    encoding = detect_text_encoding(lambda: io.BytesIO(data))
    return data.decode(*codec_and_errors(encoding)), encoding


def decode_ansi_text(raw: bytes) -> tuple[str, str]:
    """``(text, encoding)`` in the code page of the computer, which an old format does not name: Korean when it fits, else Western."""
    if raw.isascii():
        return raw.decode("ascii"), "ascii"
    try:
        return raw.decode("cp949"), "cp949"
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace"), "cp1252"
