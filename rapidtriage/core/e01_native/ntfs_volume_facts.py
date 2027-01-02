"""What an extraction needs to know about an NTFS volume before and besides its file walk.

The serial number, the volume label, the ``$MFT`` record count and the ``$MFT`` stream itself are
read here from the boot sector and MFT records 0 and 3, whichever engine walks the files, so the
Rust engine needs no second NTFS implementation next to it. Read-only; stdlib only.
"""

from __future__ import annotations

import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..ntfs_unalloc import NtfsUnallocError, decode_runlist
from ..ntfs_volume import (
    BOOT_SECTOR_BYTES,
    VOLUME_RECORD_NUMBER,
    apply_fixups,
    ntfs_name,
    parse_ntfs_vbr,
    parse_volume_record,
)
from .media import NativeImageError
from .ntfs_walk import _RESTORABLE_NS_MAX

_ATTR_STANDARD_INFORMATION = 0x10
_ATTR_ATTRIBUTE_LIST = 0x20
_ATTR_FILE_NAME = 0x30
_ATTR_DATA = 0x80
_ATTR_END = 0xFFFFFFFF
_COPY_BYTES = 8 << 20
_MAX_RECORD_BYTES = 1 << 20
_MAX_ATTRIBUTE_LIST_BYTES = 1 << 20
_FILETIME_UNIX_EPOCH_TICKS = 116_444_736_000_000_000

_Runs = list[tuple[int | None, int]]


@dataclass(frozen=True)
class _Attribute:
    type_code: int
    named: bool
    resident: bool
    raw: bytes

    def value(self) -> bytes:
        length, offset = struct.unpack_from("<IH", self.raw, 0x10)
        return self.raw[offset : offset + length]

    def runs(self) -> _Runs:
        return decode_runlist(self.raw[int.from_bytes(self.raw[0x20:0x22], "little") :])

    def data_size(self) -> int:
        if self.resident:
            return int.from_bytes(self.raw[0x10:0x14], "little")
        return int.from_bytes(self.raw[0x30:0x38], "little")

    def first_cluster(self) -> int:
        return int.from_bytes(self.raw[0x10:0x18], "little")

    def name(self) -> str:
        length, offset = struct.unpack_from("<BH", self.raw, 9)
        return ntfs_name(self.raw[offset : offset + 2 * length])

    def valid_data_length(self) -> int:
        return int.from_bytes(self.raw[0x38:0x40], "little")


def record_attributes(record: bytes) -> Iterator[_Attribute]:
    """The record's attributes up to its end marker or the first one that does not fit in it."""
    offset = int.from_bytes(record[0x14:0x16], "little")
    while 0 < offset <= len(record) - 24:
        type_code, length = struct.unpack_from("<II", record, offset)
        if type_code == _ATTR_END:
            return
        resident = record[offset + 8] == 0
        if length < (24 if resident else 64) or offset + length > len(record):
            return
        yield _Attribute(type_code, record[offset + 9] != 0, resident, record[offset : offset + length])
        offset += length


def _attribute_list_data_records(listing: bytes) -> list[int]:
    """MFT records that hold further unnamed ``$DATA`` runs, in cluster order."""
    found: list[tuple[int, int]] = []
    offset = 0
    while offset + 26 <= len(listing):
        type_code, length, name_length = struct.unpack_from("<IHB", listing, offset)
        if length < 26:
            break
        first_vcn, reference = struct.unpack_from("<QQ", listing, offset + 8)
        record = reference & 0xFFFF_FFFF_FFFF
        if type_code == _ATTR_DATA and name_length == 0 and record != 0:
            found.append((first_vcn, record))
        offset += length
    return list(dict.fromkeys(record for _vcn, record in sorted(found)))


def _restorable_times(attributes: list[_Attribute]) -> tuple[int, int] | None:
    """``(atime_ns, mtime_ns)`` as ``ntfs_walk._record_times_ns`` picks them: the first
    ``$STANDARD_INFORMATION``, else ``$FILE_NAME``, whose pair a file can carry."""
    for type_code, first_time in ((_ATTR_STANDARD_INFORMATION, 0), (_ATTR_FILE_NAME, 8)):
        for attribute in attributes:
            if attribute.type_code != type_code or not attribute.resident:
                continue
            value = attribute.value()[first_time:].ljust(32, b"\x00")
            _created, modified, _changed, accessed = struct.unpack_from("<4Q", value)
            times = tuple((ticks - _FILETIME_UNIX_EPOCH_TICKS) * 100 for ticks in (accessed, modified))
            if all(0 <= ns <= _RESTORABLE_NS_MAX for ns in times):
                return times[0], times[1]
    return None


class NtfsVolumeFacts:
    """Volume identity and ``$MFT`` stream of the NTFS volume that starts at byte 0 of ``reader``.

    Raises ``NativeImageError`` when the boot sector or MFT record 0 cannot be used: no engine can
    walk such a volume."""

    def __init__(self, reader: Any) -> None:
        self._reader = reader
        boot = self._read_volume(0, BOOT_SECTOR_BYTES)
        vbr = parse_ntfs_vbr(boot)
        cluster_size, record_size = vbr.get("cluster_size"), vbr.get("mft_record_size")
        if (
            not isinstance(cluster_size, int)
            or not isinstance(record_size, int)
            or cluster_size <= 0
            or not BOOT_SECTOR_BYTES <= record_size <= _MAX_RECORD_BYTES
        ):
            raise NativeImageError("NTFS 부트 섹터에서 클러스터 크기와 MFT 레코드 크기를 읽지 못했습니다(손상된 부트 섹터)")
        self.serial = int.from_bytes(boot[0x48:0x50], "little")
        self.cluster_size = cluster_size
        self.record_size = record_size
        self._volume_bytes = int(vbr.get("volume_size_bytes") or 0)
        try:
            self._open_mft(int.from_bytes(boot[0x30:0x38], "little") * cluster_size)
        except NtfsUnallocError as exc:
            raise NativeImageError("$MFT의 데이터 런 목록이 손상되어 파일 목록을 읽을 수 없습니다") from exc
        stated = self.mft_record_count
        self.mft_size = min(self.mft_size, self._stored_mft_bytes())
        self._mft_valid = min(self._mft_valid, self.mft_size)
        self.mft_records_not_there = stated - self.mft_record_count
        label = parse_volume_record(self.read_mft(VOLUME_RECORD_NUMBER * record_size, record_size)).get("volume_label")
        self.volume_name = str(label or "")

    def _stored_mft_bytes(self) -> int:
        """Where the clusters of ``$MFT`` end in it, never behind the size of what the image has of the volume.

        WHY: format: damaged records can state any size of the table, of a run and of the volume, and nothing is stored behind the clusters."""
        held = self._reader.seek(0, os.SEEK_END)
        volume = max(self._volume_bytes, held) // self.cluster_size
        # WHY: evidence: an image that ends early can lack a piece of the table and have the ones behind it, so its size does not end a table
        # whose allocated size, run lengths and size agree.
        agree = self._mft_allocated == sum(count for _lcn, count in self._runs) * self.cluster_size >= self.mft_size
        most = volume if agree else -(-held // self.cluster_size)
        end = start = 0
        for lcn, count in self._runs:
            if (lcn or 0) in range(volume):
                end = start + min(count, volume - (lcn or 0))
            start += count
        return min(end, most) * self.cluster_size

    def _open_mft(self, mft_offset: int) -> None:
        record = apply_fixups(self._read_volume(mft_offset, self.record_size))
        if record is None:
            raise NativeImageError("$MFT의 첫 레코드가 올바른 FILE 레코드가 아니어서 파일 목록을 읽을 수 없습니다")
        attributes = list(record_attributes(record))
        data = next((a for a in attributes if a.type_code == _ATTR_DATA and not a.named and not a.resident), None)
        if data is None:
            raise NativeImageError("$MFT의 첫 레코드에 $DATA가 없어 파일 목록을 읽을 수 없습니다")
        self.mft_record = record
        self.mft_size = data.data_size()
        self._mft_allocated = int.from_bytes(data.raw[0x28:0x30], "little")
        # WHY: a $MFT whose own record states no valid data at all is damaged evidence, not an empty table.
        self._mft_valid = min(data.valid_data_length() or self.mft_size, self.mft_size)
        self.mft_times = _restorable_times(attributes)
        self._runs = data.runs()
        listing = next((a for a in attributes if a.type_code == _ATTR_ATTRIBUTE_LIST), None)
        if listing is None:
            return
        content = (
            listing.value()
            if listing.resident
            else self._read_runs(listing.runs(), 0, min(listing.data_size(), _MAX_ATTRIBUTE_LIST_BYTES))
        )
        for number in _attribute_list_data_records(content):
            extension = apply_fixups(self.read_mft(number * self.record_size, self.record_size))
            if extension is None:
                raise NativeImageError(f"$MFT의 나머지 위치를 적은 확장 레코드(#{number})를 읽지 못했습니다(손상된 NTFS 볼륨)")
            for attribute in record_attributes(extension):
                if attribute.type_code == _ATTR_DATA and not attribute.named and not attribute.resident:
                    self._runs = [*self._runs, *attribute.runs()]

    def mft_places(self, first: int) -> Iterator[tuple[int, int]]:
        """Number and volume offset of one record, not below ``first``, in every run of ``$MFT``."""
        start = 0
        for lcn, count in self._runs:
            number = max(first, -(-start // self.record_size))
            inside = number * self.record_size - start
            if lcn is not None and inside + self.record_size <= count * self.cluster_size and number < self.mft_record_count:
                yield number, lcn * self.cluster_size + inside
            start += count * self.cluster_size

    @property
    def mft_record_count(self) -> int:
        return self.mft_size // self.record_size

    def _read_volume(self, offset: int, size: int) -> bytes:
        self._reader.seek(offset)
        out = bytearray()
        while len(out) < size:
            piece = self._reader.read(size - len(out))
            if not piece:
                break
            out += piece
        return bytes(out)

    def _read_runs(self, runs: _Runs, offset: int, size: int) -> bytes:
        """``size`` bytes at ``offset`` of the stream; shorter where the image or the runs end."""
        out = bytearray()
        start = 0
        for lcn, count in runs:
            run_bytes = count * self.cluster_size
            skip = offset + len(out) - start
            if skip < run_bytes:
                want = min(run_bytes - skip, size - len(out))
                if lcn is None:
                    out += bytes(want)
                elif lcn < 0:
                    raise NativeImageError("$MFT의 데이터 런이 볼륨 밖을 가리킵니다(손상된 NTFS 볼륨)")
                else:
                    piece = self._read_volume(lcn * self.cluster_size + skip, want)
                    out += piece
                    if len(piece) < want:
                        break
                if len(out) >= size:
                    break
            start += run_bytes
        return bytes(out)

    def read_mft(self, offset: int, size: int) -> bytes:
        """``size`` bytes at ``offset`` of the ``$MFT``, zeros behind its valid data length."""
        size = max(min(size, self.mft_size - offset), 0)
        stored = max(min(size, self._mft_valid - offset), 0)
        data = self._read_runs(self._runs, offset, stored) if stored else b""
        return data if len(data) < stored else data + bytes(size - stored)

    def dump_mft(self, out_path: Path) -> bool:
        """Write the ``$MFT`` stream to ``out_path``; False when it is incomplete because the image ends first."""
        out_path.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with out_path.open("wb") as dst:
            while written < self.mft_size:
                chunk = self.read_mft(written, _COPY_BYTES)
                if not chunk:
                    break
                dst.write(chunk)
                written += len(chunk)
        return written == self.mft_size

    def restore_mft_times(self, path: Path) -> bool:
        """Give the dumped ``path`` the ``$MFT`` record's own times; False when it keeps the extraction time."""
        if self.mft_times is None:
            return False
        try:
            os.utime(path, ns=self.mft_times)
        except (OSError, OverflowError):
            return False
        return True
