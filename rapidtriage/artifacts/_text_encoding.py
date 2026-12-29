"""Text encoding of exported CSV/JSON files: UTF-16 by BOM, UTF-8, then the Korean Windows code page."""

from __future__ import annotations

import codecs
import io
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import BinaryIO

_CHUNK_BYTES = 1024 * 1024
_UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
REPLACED_UTF8 = "utf-8-replace"


def unmarked_utf16(head: bytes) -> str:
    if len(head) >= 2 and head[0] in b"[{<" and head[1] == 0:
        return "utf-16-le"
    if len(head) >= 2 and head[0] == 0 and head[1] in b"[{<":
        return "utf-16-be"
    if b"\x00" in head:
        # WHY: the first ASCII bytes in a Korean export may be the delimiter and the row boundary, which reveal the encoding.
        for encoding in ("utf-16-le", "utf-16-be"):
            sample = head.decode(encoding, "ignore")
            if any(c in sample for c in "\r\n") and any(c in sample for c in ",<{["):
                return encoding
    return ""


def detect_text_encoding(
    open_stream: Callable[[], AbstractContextManager[BinaryIO]], *, head_bytes: int | None = None
) -> str:
    """The encoding the stream decodes in, read in chunks; only its first ``head_bytes`` when given.

    :data:`REPLACED_UTF8` means that no candidate fits, so damaged bytes are shown as U+FFFD.
    """
    with open_stream() as handle:
        head = handle.read(min(head_bytes or 4096, 4096))
        marked = "utf-16" if head.startswith(_UTF16_BOMS) else unmarked_utf16(head)
        candidates = (marked,) if marked else ("utf-8-sig", "cp949")
    for encoding in candidates:
        decoder = codecs.getincrementaldecoder(encoding)()
        try:
            with open_stream() as handle:
                if head_bytes is not None:
                    decoder.decode(handle.read(head_bytes))
                    return encoding
                for chunk in iter(lambda handle=handle: handle.read(_CHUNK_BYTES), b""):
                    decoder.decode(chunk)
                decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            continue
        return encoding
    return REPLACED_UTF8


def codec_and_errors(encoding: str) -> tuple[str, str]:
    """``(codec, errors)`` arguments that read a file recorded with ``encoding``."""
    return ("utf-8-sig", "replace") if encoding == REPLACED_UTF8 else (encoding, "strict")


def decode_export_text(data: bytes) -> tuple[str, str]:
    """``(text, encoding)`` of ``data``; see :func:`detect_text_encoding`."""
    encoding = detect_text_encoding(lambda: io.BytesIO(data))
    return data.decode(*codec_and_errors(encoding)), encoding
