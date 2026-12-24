"""Structural evidence for ALZ/CAB signatures in extension-mismatch rows."""

from __future__ import annotations

import struct
from pathlib import Path

from ....core import collection_index
from ....core.egg_archive import (
    ALZ_CENTRAL,
    ALZ_END,
    ALZ_LOCAL,
    ALZ_SIGNATURE,
    ArchiveFormatError,
    list_alz,
)


def _alz_issue(path: Path, header: bytes, size: int) -> str | None:
    if min(size, len(header)) < 12 or header[4] != 10 or header[8:12] not in (ALZ_LOCAL, ALZ_CENTRAL, ALZ_END):
        return "missing or invalid first ALZ record"
    with collection_index.open_content(path) as source:
        source.seek(-4, 2)
        if source.read(4) != ALZ_END:
            return "missing ALZ end record"
    profile = list_alz(path)
    collection_index.validate_content(path)
    if profile["analysis_status"] != "alz-parsed":
        return "incomplete ALZ entry listing"
    return None


def _cab_issue(path: Path, prefix: bytes, size: int) -> str | None:
    if len(prefix) < 36:
        return "truncated CFHEADER"
    reserved1, cabinet_size, reserved2, files_at, reserved3 = struct.unpack_from("<5I", prefix, 4)
    folders, files, flags = struct.unpack_from("<3H", prefix, 26)
    if any((reserved1, reserved2, reserved3)) or prefix[24:26] != b"\x03\x01":
        return "invalid CFHEADER"
    if cabinet_size > size or not (36 <= files_at < cabinet_size):
        return "cabinet size or file table outside cabinet"
    if flags:
        return "multipart or reserved CAB header requires further validation"
    if not folders or not files or 36 + folders * 8 > files_at:
        return "missing or overlapping CAB folder and file tables"
    if files_at + 18 * files > cabinet_size:
        return "truncated CAB file table"
    if files_at >= len(prefix):
        return "CAB tables exceed inspection prefix"

    folder_rows = list(struct.iter_unpack("<IHH", prefix[36:36 + 8 * folders]))
    data_start = min(offset for offset, _, _ in folder_rows)
    cursor = files_at
    for _ in range(files):
        if cursor + 16 >= min(len(prefix), data_start):
            return "incomplete CAB file record in inspection prefix"
        folder_index = int.from_bytes(prefix[cursor + 8:cursor + 10], "little")
        end_name = prefix.find(b"\0", cursor + 16, data_start)
        if folder_index >= folders or end_name <= cursor + 16:
            return "invalid CAB file name or folder reference"
        cursor = end_name + 1

    if sum(count for _, count, _ in folder_rows) > 4096:
        return "CAB data block count exceeds inspection limit"
    with collection_index.open_content(path) as source:
        for offset, count, method in folder_rows:
            if not count or (method & 15) > 3 or offset < cursor:
                return "invalid CAB folder record"
            for _ in range(count):
                if offset + 8 > cabinet_size:
                    return "truncated CFDATA header"
                source.seek(offset + 4)
                lengths = source.read(4)
                if len(lengths) < 4:
                    return "truncated CFDATA lengths"
                compressed, _uncompressed = struct.unpack("<HH", lengths)
                offset += 8 + compressed
                if offset > cabinet_size:
                    return "truncated CFDATA payload"
            cursor = offset
    return None


def archive_structure(path: Path, prefix: bytes, size: int) -> dict[str, object]:
    if prefix.startswith(ALZ_SIGNATURE):
        kind, inspect = "alz", _alz_issue
    elif prefix.startswith(b"MSCF"):
        kind, inspect = "cab", _cab_issue
    else:
        return {}
    try:
        issue = inspect(path, prefix, size)
    except (OSError, ArchiveFormatError) as exc:
        issue = f"archive header read failed ({type(exc).__name__})"
    if issue:
        return {"archive_structure": {"format": kind, "status": "candidate", "reason": issue}}
    return {"archive_structure": {"format": kind, "status": "confirmed"}}
