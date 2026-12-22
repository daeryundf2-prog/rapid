"""Bounded raw and zlib inflation of document streams."""

from __future__ import annotations

import zipfile
import zlib

MAX_DECOMPRESSED_STREAM_BYTES = 64 * 1024 * 1024


class TextTooLarge(ValueError):
    """A stream inflates past the extraction limit (docs.TextExtractionTooLarge)."""


def read_zip_member(archive: zipfile.ZipFile, name: str, limit: int = MAX_DECOMPRESSED_STREAM_BYTES) -> bytes:
    """One whole member; ``TextTooLarge`` when it holds more than ``limit`` bytes."""
    info = archive.getinfo(name)
    # WHY: zipfile returns no more than the size in the ZIP directory format, so that size bounds the read.
    if info.file_size > limit:
        raise TextTooLarge(f"{name} expands to {info.file_size:,} bytes, over the {limit:,}-byte limit")
    return archive.read(info)


def _inflate(data: bytes, *, raw: bool, limit: int = MAX_DECOMPRESSED_STREAM_BYTES, label: str = "") -> bytes:
    decompressor = zlib.decompressobj(-15 if raw else 15)
    out = decompressor.decompress(data, limit + 1 if limit > 0 else 0)
    if limit > 0 and (len(out) > limit or decompressor.unconsumed_tail):
        if label:
            raise TextTooLarge(f"{label} expands beyond text extraction size limit")
        return out[:limit]
    return out
