"""Text encoding of exported CSV/JSON files: UTF-16 by BOM, UTF-8, then the Korean Windows code page."""

from __future__ import annotations

import codecs
import io
import urllib.parse
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import BinaryIO

_CHUNK_BYTES = 1024 * 1024
_UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
REPLACED_UTF8 = "utf-8-replace"


def detect_text_encoding(
    open_stream: Callable[[], AbstractContextManager[BinaryIO]], *, head_bytes: int | None = None
) -> str:
    """The encoding the stream decodes in, read in chunks; only its first ``head_bytes`` when given.

    :data:`REPLACED_UTF8` means that no candidate fits, so damaged bytes are shown as U+FFFD.
    """
    with open_stream() as handle:
        candidates = ("utf-16",) if handle.read(2) in _UTF16_BOMS else ("utf-8-sig", "cp949")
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


def query_pairs(query: str) -> list[tuple[str, str]]:
    """``key=value`` pairs of a URL query, each decoded once; blank values are left out."""
    pairs: list[tuple[str, str]] = []
    for part in query.split("&"):
        key, _separator, value = part.partition("=")
        # WHY: older Korean sites percent-encode search terms in the CP949 encoding, which UTF-8 turns into U+FFFD.
        name, text = (
            decode_export_text(urllib.parse.unquote_to_bytes(item.replace("+", " ")))[0] for item in (key, value)
        )
        if text:
            pairs.append((name, text))
    return pairs
