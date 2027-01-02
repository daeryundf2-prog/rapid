"""Bounded raw and zlib inflation of document streams."""

from __future__ import annotations

import lzma
import struct
import zipfile
import zlib

MAX_DECOMPRESSED_STREAM_BYTES = 64 * 1024 * 1024
# WHY: reading one ZIP member raises its codec's own error for damaged data, RuntimeError for an encrypted member or an
# unsupported compression method, and struct.error for a cut local header; only a bad CRC is BadZipFile.
ZIP_MEMBER_ERRORS = (KeyError, OSError, EOFError, RuntimeError, ValueError, struct.error, zipfile.BadZipFile, zlib.error, lzma.LZMAError)


class TextTooLarge(ValueError):
    """A stream inflates past the extraction limit (docs.TextExtractionTooLarge)."""


def read_zip_member(archive: zipfile.ZipFile, name: str | zipfile.ZipInfo, limit: int = MAX_DECOMPRESSED_STREAM_BYTES) -> bytes:
    """One whole member; ``TextTooLarge`` (one of ``ZIP_MEMBER_ERRORS``) when it holds more than ``limit`` bytes."""
    info = archive.getinfo(name) if isinstance(name, str) else name
    # WHY: zipfile returns no more than the size in the ZIP directory format, so that size bounds the read.
    if info.file_size > limit:
        raise TextTooLarge(f"{info.filename} expands to {info.file_size:,} bytes, over the {limit:,}-byte limit")
    return archive.read(info)


def _inflate(data: bytes, *, raw: bool, limit: int = MAX_DECOMPRESSED_STREAM_BYTES, label: str = "") -> bytes:
    decompressor = zlib.decompressobj(-15 if raw else 15)
    out = decompressor.decompress(data, limit + 1 if limit > 0 else 0)
    if limit > 0 and (len(out) > limit or decompressor.unconsumed_tail):
        if label:
            raise TextTooLarge(f"{label} expands beyond text extraction size limit")
        return out[:limit]
    return out
