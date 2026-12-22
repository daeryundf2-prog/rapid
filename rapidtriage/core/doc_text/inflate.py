"""Bounded raw and zlib inflation of document streams."""

from __future__ import annotations

import zlib

MAX_DECOMPRESSED_STREAM_BYTES = 64 * 1024 * 1024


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
