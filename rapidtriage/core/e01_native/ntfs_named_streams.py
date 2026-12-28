"""Alternate data streams (``Zone.Identifier`` and others) of an NTFS volume, read without external tools.

Writes the ``ads-map.json`` and the content files the Sleuth Kit gap stage writes, so the same
collectors read both. Copied trees hold only the unnamed stream of each file.
"""

from __future__ import annotations

import datetime as dt
import struct
from collections.abc import Iterator
from pathlib import Path

from ..extraction_failures import NATIVE_ADS_SOURCE_ID
from ..extraction_failures.recovery import ADS_MAX_STREAMS, ADS_STREAM_MAX_BYTES
from ..extraction_failures.stage_files import (
    ADS_DIR_NAME,
    ADS_MAP_NAME,
    GAP_RECOVERY_PROFILE_VERSION,
    SIZE_MISMATCH_STATUS,
    _write_json,
)
from ..ntfs_unalloc import NtfsUnallocError
from .media import NativeImageError
from .ntfs_streams import FIRST_USER_RECORD, NtfsMetadataStreams
from .ntfs_volume_facts import (
    _ATTR_DATA,
    _ATTR_STANDARD_INFORMATION,
    _FILETIME_UNIX_EPOCH_TICKS,
    _Attribute,
    record_attributes,
)

ZONE_IDENTIFIER = "zone.identifier"
EXTEND_FOLDER = "$Extend/"


def _named_streams(volume: NtfsMetadataStreams) -> Iterator[tuple[int, str, int]]:
    """``(record of the file, stream name, attribute id)`` of every named ``$DATA`` stream of user files."""
    for number, record in volume.iter_records():
        base = int.from_bytes(record[0x20:0x26], "little") or number
        if base < FIRST_USER_RECORD:
            continue
        for attribute in record_attributes(record):
            first_part = attribute.resident or attribute.first_cluster() == 0
            if attribute.type_code == _ATTR_DATA and attribute.named and first_part:
                yield base, attribute.name(), int.from_bytes(attribute.raw[14:16], "little")


def _timestamps(attributes: list[_Attribute]) -> dict[str, str | None]:
    value = next((a.value() for a in attributes if a.type_code == _ATTR_STANDARD_INFORMATION and a.resident), b"")
    if len(value) < 32:
        return {}
    created, modified, changed, accessed = struct.unpack_from("<4Q", value)
    return {"mtime": _iso(modified), "atime": _iso(accessed), "ctime": _iso(changed), "crtime": _iso(created)}


def _iso(ticks: int) -> str | None:
    try:
        moment = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(
            microseconds=(ticks - _FILETIME_UNIX_EPOCH_TICKS) // 10
        )
    except OverflowError:
        return None
    return moment.isoformat() if ticks else None


def recover_named_streams(
    volume: NtfsMetadataStreams,
    stage: Path,
    *,
    max_stream_bytes: int = ADS_STREAM_MAX_BYTES,
    max_streams: int = ADS_MAX_STREAMS,
) -> dict[str, object]:
    """Copy the named streams next to the extracted tree; ``Zone.Identifier`` first when there are too many."""
    found: set[tuple[int, str, int]] = set()
    warnings = []
    try:
        found.update(_named_streams(volume))
    except (NativeImageError, OSError) as exc:
        warnings.append(f"$MFT를 끝까지 읽지 못해 대체 스트림이 빠졌을 수 있습니다({exc}).")
    streams = sorted(found, key=lambda item: (item[1].casefold() != ZONE_IDENTIFIER, item))
    rows = []
    addresses: set[tuple[int, int]] = set()
    for index, item in enumerate(streams[:max_streams]):
        address = item[0], item[2]
        suffix = f"-{index}" if address in addresses else ""
        addresses.add(address)
        if (row := _recover(volume, stage, item, max_stream_bytes, suffix)) is not None:
            rows.append(row)
    unread = sum(1 for row in rows if row["status"] == "read-failed")
    cut = sum(1 for row in rows if row["status"] == SIZE_MISMATCH_STATUS)
    oversized = sum(1 for row in rows if row["status"] == "skipped-size-cap")
    if oversized:
        warnings.append(f"크기 제한을 넘은 대체 스트림 {oversized:,}개는 복구하지 않았습니다. 목록은 {ADS_MAP_NAME}에 있습니다.")
    if len(streams) > max_streams:
        warnings.append(f"대체 스트림이 {len(streams):,}개여서 {max_streams:,}개만 복구했습니다.")
    if unread:
        warnings.append(f"대체 스트림 {unread:,}개를 읽지 못했습니다. 이유는 {ADS_MAP_NAME}에 있습니다.")
    if cut:
        warnings.append(f"대체 스트림 {cut:,}개는 앞부분만 읽었습니다. 사본의 해시는 원본의 해시가 아닙니다.")
    payload: dict[str, object] = {
        "profile_version": GAP_RECOVERY_PROFILE_VERSION,
        "source_id": NATIVE_ADS_SOURCE_ID,
        "stream_count": len(rows) + max(len(streams) - max_streams, 0),
        "recovered_count": sum(1 for row in rows if row["status"] == "recovered"),
        "zone_identifier_count": sum(1 for _record, name, _id in streams if name.casefold() == ZONE_IDENTIFIER),
        "size_mismatch_count": cut,
        "skipped_size_cap_count": oversized,
        "read_failed_count": unread,
        "caps": {"max_stream_bytes": max_stream_bytes, "max_streams": max_streams},
        "warnings": warnings,
        "streams": rows,
    }
    _write_json(stage / ADS_MAP_NAME, payload)
    return payload


def _recover(
    volume: NtfsMetadataStreams, stage: Path, item: tuple[int, str, int], max_stream_bytes: int, suffix: str = ""
) -> dict[str, object] | None:
    """The map row of one stream; ``None`` for the volume's own files below ``$Extend``."""
    number, name, attribute_id = item
    row: dict[str, object] = {
        "inode": number,
        "attr_type": _ATTR_DATA,
        "attr_id": attribute_id,
        "address": f"{number}-{_ATTR_DATA}-{attribute_id}",
        "host_relative_path": "",
        "stream_name": name,
        "name_lossy": "\ufffd" in name,
        "listing_size": None,
        "timestamps": {},
        "recovered_path": None,
    }
    target = stage / ADS_DIR_NAME / f"{number}-{_ATTR_DATA}-{attribute_id}{suffix}.bin"
    try:
        attributes = volume.record(number)
        path = volume.path_of(attributes)
        if path.startswith(EXTEND_FOLDER):
            return None
        row.update(host_relative_path=path, timestamps=_timestamps(attributes))
        stream = volume.open_stream(number, name)
        if stream is None:
            raise NativeImageError("스트림 정보를 찾지 못했습니다")
        row["listing_size"] = stream.size
        if stream.size > max_stream_bytes:
            return {**row, "status": "skipped-size-cap"}
        copied = volume.copy_stream(stream, target)
    except (NativeImageError, NtfsUnallocError, OSError) as exc:
        return {**row, "status": "read-failed", "error": str(exc)}
    row.update(recovered_path=str(target), size=copied["size_bytes"], sha256=copied["sha256"])
    if copied.get("incomplete_reason"):
        return {**row, "status": SIZE_MISMATCH_STATUS if copied["size_bytes"] else "read-failed", "error": copied["incomplete_reason"]}
    return {**row, "status": "recovered"}
