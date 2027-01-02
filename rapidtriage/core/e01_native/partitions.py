"""MBR/GPT partition tables, the filesystem each partition holds, and partition selection."""

from __future__ import annotations

import io
import struct
import uuid
import zlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .fat_extraction import WALKED_FILESYSTEMS, fat_family_filesystem
from .iso_volume import is_iso
from .media import (
    EwfSectorReader,
    NativeImageError,
    RawMediaHandle,
    check_image_outputs,
    ewf_sector_size,
    open_image_media,
)
from .udf_volume import UDF_RECOGNITION_BYTES, UDF_RECOGNITION_OFFSET, is_udf

GPT_HEADER_SIGNATURE = b"EFI PART"
MBR_BOOT_SIGNATURE = 0xAA55  # bytes 55 AA read as little-endian u16
MBR_GPT_PROTECTIVE = 0xEE
MBR_EXTENDED_TYPES = frozenset({0x05, 0x0F, 0x85})
MAX_LOGICAL_PARTITIONS = 1024

# GPT partition-type GUIDs → mmls-style description strings (the strings are
# matched by guess_partition_filesystem / is_supported_mmls_description).
GPT_TYPE_DESCRIPTIONS = {
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Basic data partition",
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI system partition",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved partition",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows recovery environment",
    "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3": "Logical Disk Manager metadata partition",
    "af9b60a0-1431-4f62-bc68-3311714a69ad": "Logical Disk Manager data partition",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "e75caf8f-f680-4cee-afa3-b001e56efc2d": "Microsoft Storage Spaces",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
    "48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
    "55465300-0000-11aa-aa11-00306543ecac": "Apple UFS",
    "426f6f74-0000-11aa-aa11-00306543ecac": "Apple boot",
    "7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
}

MBR_TYPE_DESCRIPTIONS = {
    0x07: "NTFS / exFAT",
    0x0B: "Win95 FAT32",
    0x0C: "Win95 FAT32 (LBA)",
    0x0E: "Win95 FAT16 (LBA)",
    0x06: "FAT16",
    0x01: "FAT12",
    0x04: "FAT16",
    0x0F: "Extended partition (LBA)",
    0x05: "Extended partition",
    0x82: "Linux swap",
    0x83: "Linux filesystem",
    0x8E: "Linux LVM",
    0x27: "Windows recovery environment",
    0xEF: "EFI system partition",
    0xEE: "GPT protective",
    0xAF: "Apple HFS+",
    0xA5: "FreeBSD",
    0xA6: "OpenBSD",
    0xA9: "NetBSD",
}

SWAP_DESCRIPTIONS = ("swap",)
NTFS_OEM_ID = b"NTFS    "
DATA_PARTITION_BYTES = 2 << 30
"""WHY: evidence: the boot and reserved partitions of a system are smaller, so what a user keeps is in a larger one."""
RECOGNIZED_KEY = "filesystem_recognized"
"""In a row of the partition table whose first sectors were looked at: whether they show a file system or an encrypted volume."""
_OF_THE_SYSTEM = frozenset({
    "EFI system partition", "Microsoft reserved partition", "Windows recovery environment", "Logical Disk Manager metadata partition",
    "Linux swap", "Apple boot",
})
"""Descriptions of the partition types whose content is not what a user keeps."""
_SIGNATURES = (
    ("bitlocker", 3, b"-FVE-FS-"),
    ("luks", 0, b"LUKS\xba\xbe"),
    ("refs", 3, b"ReFS\0\0\0\0"),
    ("ext", 1080, b"\x53\xef"),
    ("hfs+", 1024, b"H+"),
    ("hfs+", 1024, b"HX"),
    ("apfs", 32, b"NXSB"),
    ("xfs", 0, b"XFSB"),
    ("btrfs", 65_600, b"_BHRfS_M"),
    ("lvm", 512, b"LABELONE"),
)
"""Name, place and bytes of the volumes that no built-in reader reads."""
READABLE_FILESYSTEMS = WALKED_FILESYSTEMS | {"ntfs"}
ENCRYPTED_GUESSES = {"bitlocker": "BitLocker", "luks": "LUKS"}


def encrypted_volume(boot: bytes) -> str:
    """``BitLocker`` or ``LUKS`` by the first sector of a volume whose contents are encrypted; empty for anything else."""
    return "BitLocker" if boot[3:11] == b"-FVE-FS-" else "LUKS" if boot[:6] == b"LUKS\xba\xbe" else ""


def encryption_note(start_sector: object, name: str) -> str:
    return f"시작 섹터 {start_sector}의 파티션은 {name}로 암호화되어 있어 파일을 읽지 못했습니다. 잠금을 풀어 마운트하거나 내보낸 폴더를 처리하세요."


def _boot_sector_filesystem(boot: bytes) -> str:
    """``ntfs``, ``fat12``, ``fat16``, ``fat32`` or ``exfat`` by the boot sector; empty for anything else."""
    return "ntfs" if boot[3:11] == NTFS_OEM_ID else fat_family_filesystem(boot)


def _partition_filesystem(reader: EwfSectorReader, row: Mapping[str, Any]) -> str:
    try:
        start = int(row["byte_offset"])
        reader.seek(start)
        filesystem = _boot_sector_filesystem(reader.read(512))
        if not filesystem:
            reader.seek(start + UDF_RECOGNITION_OFFSET)
            head = reader.read(UDF_RECOGNITION_BYTES)
            filesystem = "udf" if is_udf(head) else "iso9660" if is_iso(head) else ""
        return filesystem
    except OSError:
        return ""


def _unread_volume(reader: EwfSectorReader, row: Mapping[str, Any]) -> str:
    """The name of a file system or encryption that is there but cannot be read, else ``""``."""
    try:
        for name, place, signature in _SIGNATURES:
            reader.seek(int(row["byte_offset"]) + place)
            if reader.read(len(signature)) == signature:
                return name
    except OSError:
        pass
    return ""


def is_large(row: Mapping[str, Any]) -> bool:
    return int(row.get("size_bytes") or 0) >= DATA_PARTITION_BYTES


def holds_data(row: Mapping[str, Any]) -> bool:
    """Whether a partition that was left out can lack evidence: a large one with a file system, not one of the system itself."""
    kind = row.get("partition_type", row.get("description"))
    return is_large(row) and kind not in _OF_THE_SYSTEM and bool(row.get(RECOGNIZED_KEY))


def identify_reported_partitions(handle: Any, partitions: Sequence[dict[str, object]]) -> None:
    """Keep the name printed by mmls, but check type and filesystem at the same byte offset, including on 4Kn disks."""
    types = {row["byte_offset"]: row["description"] for row in native_partition_table(handle)[0]}
    identify_partition_filesystems(handle, partitions)
    for row in partitions:
        if row["byte_offset"] in types:
            row["partition_type"] = types[row["byte_offset"]]


def identify_partition_filesystems(handle: Any, partitions: Iterable[dict[str, object]]) -> None:
    """Record in each row the filesystem its boot sector shows, which the partition type often misstates."""
    reader = EwfSectorReader(handle)
    for row in partitions:
        filesystem = _partition_filesystem(reader, row)
        if filesystem:
            row.update(filesystem_guess=filesystem, filesystem_verified=True)
        elif unread := _unread_volume(reader, row):
            # WHY: evidence: the partition type calls an encrypted volume NTFS, and the report names what is there.
            row["filesystem_guess"] = unread
            filesystem = unread
        row[RECOGNIZED_KEY] = bool(filesystem)
        if filesystem in WALKED_FILESYSTEMS:
            row["supported_filesystem_hint"] = True


def locate_ntfs_partition(handle: Any, partition_start_sector: int | None = None) -> dict[str, object]:
    """The NTFS partition of an opened image: ``start_sector``, ``byte_offset``, ``sector_size_bytes``,
    ``description``, ``selection_method``. A volume image (VBR at offset 0) is its own partition.

    Raises ``NativeImageError`` (Korean) when the requested sector holds no NTFS boot sector or
    no partition does."""
    reader = EwfSectorReader(handle)
    sector_size = ewf_sector_size(handle)

    def oem_at(byte_offset: int) -> bytes:
        reader.seek(byte_offset + 3)
        return reader.read(8)

    if partition_start_sector is not None:
        offset = partition_start_sector * sector_size
        if oem_at(offset) != NTFS_OEM_ID and sector_size == 512 and oem_at(partition_start_sector * 4096) == NTFS_OEM_ID:
            # 4Kn media whose sector size the container does not record: sectors are 4096 bytes.
            sector_size, offset = 4096, partition_start_sector * 4096
        if oem_at(offset) != NTFS_OEM_ID:
            raise NativeImageError(
                f"지정한 파티션 시작 섹터 {partition_start_sector}에 NTFS 부트 섹터가 없습니다(파티션이 아니거나 NTFS가 아님)"
            )
        return {
            "start_sector": partition_start_sector,
            "byte_offset": offset,
            "sector_size_bytes": sector_size,
            "description": "",
            "selection_method": "operator-specified",
        }
    if oem_at(0) == NTFS_OEM_ID:
        return {
            "start_sector": 0,
            "byte_offset": 0,
            "sector_size_bytes": sector_size,
            "description": "NTFS volume image",
            "selection_method": "volume-image",
        }
    partitions, sector_size = native_partition_table(handle)
    for row in sorted(partitions, key=lambda item: -int(item.get("sector_count") or 0)):
        offset = int(row.get("byte_offset") or 0)
        row_sector_size = sector_size
        if oem_at(offset) != NTFS_OEM_ID and sector_size == 512:
            # 4Kn MBR disk read as 512-byte sectors: the table's LBAs count 4096-byte sectors.
            offset_4k = int(row.get("start_sector") or 0) * 4096
            if offset_4k and oem_at(offset_4k) == NTFS_OEM_ID:
                offset, row_sector_size = offset_4k, 4096
        if oem_at(offset) == NTFS_OEM_ID:
            return {
                "start_sector": int(row.get("start_sector") or 0),
                "byte_offset": offset,
                "sector_size_bytes": row_sector_size,
                "description": str(row.get("description") or ""),
                "selection_method": "ntfs-oem-id-probe",
            }
    raise NativeImageError("이미지에서 NTFS 파티션을 찾지 못했습니다(디스크 이미지가 아니거나 NTFS 파티션이 없음)")


def dump_boot_sector(image: Path, out_path: Path, *, partition_start_sector: int | None = None) -> dict[str, object]:
    """Copy the first sector (512 bytes) of the image's NTFS partition to ``out_path``.

    The native fallback of ``ntfs-meta`` when Sleuth Kit is absent: raw images need nothing,
    E01/Ex01 images pyewf (``EwfSectorReader``). Returns the ``outputs.boot`` manifest entry
    plus ``partition``; raises ``NativeImageError`` (Korean)."""
    import hashlib

    with open_image_media(image) as (handle, media_kind):
        partition = locate_ntfs_partition(handle, partition_start_sector)
        reader = EwfSectorReader(handle)
        reader.seek(int(partition["byte_offset"]))  # type: ignore[call-overload]
        boot = reader.read(512)
    if len(boot) < 512:
        raise NativeImageError("NTFS 부트 섹터를 끝까지 읽지 못했습니다(이미지가 잘림)")
    check_image_outputs(image, [out_path])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(boot)
    return {
        "path": str(out_path),
        "size_bytes": len(boot),
        "sha256": hashlib.sha256(boot).hexdigest(),
        "extraction_mode": f"native-boot-sector-{media_kind}",
        "partition": {**partition, "filesystem_guess": "ntfs", "filesystem_verified": True},
    }


def _guid_le(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


def _mbr_entries(sector: bytes) -> list[tuple[int, int, int, int, bool]]:
    """``(slot, type, start, sector count, active)`` of the used entries of an MBR or extended boot record."""
    entries = []
    for index in range(4):
        entry = sector[0x1BE + index * 16 : 0x1BE + (index + 1) * 16]
        start, count = struct.unpack_from("<II", entry, 8)
        if entry[4] and count:
            entries.append((index, entry[4], start, count, entry[0] == 0x80))
    return entries


def extended_boot_records(reader: EwfSectorReader, sector0: bytes, sector_size: int) -> list[tuple[int, bytes]]:
    """``(sector, bytes)`` of every extended boot record, in chain order; a damaged link ends the chain.

    The link of a record counts from the start of the extended partition, its logical drive from the record itself.
    """
    records: list[tuple[int, bytes]] = []
    for _slot, ptype, base, _count, _active in _mbr_entries(sector0):
        seen: set[int] = set()
        current: int | None = base if ptype in MBR_EXTENDED_TYPES else None
        while current is not None and current not in seen and len(seen) < MAX_LOGICAL_PARTITIONS:
            seen.add(current)
            reader.seek(current * sector_size)
            sector = reader.read(sector_size)
            if len(sector) < sector_size or struct.unpack_from("<H", sector, 510)[0] != MBR_BOOT_SIGNATURE:
                break
            records.append((current, sector))
            links = [start for _index, kind, start, _size, _flag in _mbr_entries(sector) if kind in MBR_EXTENDED_TYPES]
            current = base + links[0] if links else None
    return records


def _mbr_partitions(reader: EwfSectorReader, sector0: bytes, sector_size: int) -> list[dict[str, object]]:
    # WHY: rows of the artifact are numbered as Linux and mmls do: four primary slots, then the logical drives in chain order.
    found = [
        (slot, ptype, start, count, active)
        for slot, ptype, start, count, active in _mbr_entries(sector0)
        if ptype not in MBR_EXTENDED_TYPES and ptype != MBR_GPT_PROTECTIVE  # real layout lives in the GPT
    ]
    number = 4
    for ebr, sector in extended_boot_records(reader, sector0, sector_size):
        for _slot, ptype, start, count, active in _mbr_entries(sector):
            if ptype not in MBR_EXTENDED_TYPES:
                found.append((number, ptype, ebr + start, count, active))
                number += 1
    return [
        {
            "slot": slot,
            "partition_number": slot,
            "start_sector": start,
            "sector_count": count,
            "sector_size_bytes": sector_size,
            "byte_offset": start * sector_size,
            "size_bytes": count * sector_size,
            "description": MBR_TYPE_DESCRIPTIONS.get(ptype, f"0x{ptype:02x}"),
            "boot_flag": active,
        }
        for slot, ptype, start, count, active in found
    ]


@dataclass(frozen=True, slots=True)
class GptTable:
    """One of the two copies of a GPT: its header fields and partition entry array."""

    source: str
    alternate_lba: int
    first_usable_lba: int
    last_usable_lba: int
    entry_count: int
    entry_size: int
    entries: bytes
    checksums_valid: bool


def _read_gpt_copy(reader: EwfSectorReader, sector_size: int, lba: int, source: str) -> GptTable | None:
    reader.seek(lba * sector_size)
    header = reader.read(sector_size)
    if len(header) < 92 or header[:8] != GPT_HEADER_SIGNATURE:
        return None
    header_size, header_crc = struct.unpack_from("<II", header, 12)
    alternate, first_usable, last_usable = struct.unpack_from("<QQQ", header, 32)
    entry_lba, entry_count, entry_size, entries_crc = struct.unpack_from("<QIII", header, 72)
    if entry_size < 128 or entry_size > 4096 or entry_count > 4096:
        return None
    reader.seek(entry_lba * sector_size)
    entries = reader.read(entry_count * entry_size)
    checked = header[:16] + bytes(4) + header[20:header_size] if 92 <= header_size <= len(header) else b""
    valid = (
        bool(checked) and entry_count > 0 and len(entries) == entry_count * entry_size
        and zlib.crc32(checked) == header_crc and zlib.crc32(entries) == entries_crc
    )
    return GptTable(source, alternate, first_usable, last_usable, entry_count, entry_size, entries, valid)


def _protective_mbr(sector0: bytes) -> bool:
    return any(ptype == MBR_GPT_PROTECTIVE for _slot, ptype, *_rest in _mbr_entries(sector0))


def read_gpt(reader: EwfSectorReader, sector0: bytes, sector_size: int) -> GptTable | None:
    """The GPT of a disk: the primary copy, or the backup in the last sector when the primary is damaged (UEFI 5.3.2).

    A backup counts only on a disk that says it is GPT (primary signature or protective MBR entry): a disk
    partitioned again as MBR can still hold an old one. A primary whose checksums fail is used when the backup
    is no better.
    """
    read_error = None
    try:
        primary = _read_gpt_copy(reader, sector_size, 1, "gpt-primary")
    except OSError as exc:
        if not _protective_mbr(sector0):
            if sector0[510:512] == b"\x55\xaa":
                raise
            return None
        primary, read_error = None, exc
    if primary is not None and primary.checksums_valid:
        return primary
    if primary is None and not _protective_mbr(sector0):
        return None
    last_lba = reader.seek(0, io.SEEK_END) // sector_size - 1
    backup = _read_gpt_copy(reader, sector_size, last_lba, "gpt-backup") if last_lba > 1 else None
    if backup is not None and backup.checksums_valid:
        return backup
    if read_error is not None:
        raise read_error
    return primary


def _gpt_partitions(table: GptTable, sector_size: int) -> list[dict[str, object]]:
    parts: list[dict[str, object]] = []
    for index in range(table.entry_count):
        entry = table.entries[index * table.entry_size : (index + 1) * table.entry_size]
        if len(entry) < 128:
            break
        type_guid = _guid_le(entry[:16])
        if type_guid == "00000000-0000-0000-0000-000000000000":
            continue
        first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
        name = entry[56:128].decode("utf-16-le", errors="replace").rstrip("\x00")
        description = GPT_TYPE_DESCRIPTIONS.get(type_guid, name or f"gpt-{type_guid}")
        count = last_lba - first_lba + 1
        parts.append(
            {
                "slot": index,
                "partition_number": index,
                "start_sector": first_lba,
                "sector_count": count,
                "sector_size_bytes": sector_size,
                "byte_offset": first_lba * sector_size,
                "size_bytes": count * sector_size,
                "description": description,
                "gpt_type_guid": type_guid,
                "gpt_name": name,
                "boot_flag": False,
                **({"partition_table_source": table.source} if table.source != "gpt-primary" else {}),
            }
        )
    return parts


def _volume_filesystem(sector0: bytes) -> str:
    """The filesystem whose boot sector ``sector0`` is, else ``""``; such a sector ends in 55 AA like an MBR."""
    if sector0[3:11] == NTFS_OEM_ID:
        return "NTFS"
    if sector0[3:11] == b"EXFAT   ":
        return "exFAT"
    if sector0[0x52:0x5A] == b"FAT32   " or sector0[0x36:0x3E] in (b"FAT12   ", b"FAT16   ", b"FAT     "):
        return "FAT"
    return fat_family_filesystem(sector0).upper() or encrypted_volume(sector0)


def native_partition_table(handle: Any) -> tuple[list[dict[str, object]], int]:
    """Parse MBR or GPT from a pyewf handle → mmls-shaped partition rows.

    Media without a table (a volume image, or a USB stick formatted as one volume) is one row flagged
    ``whole_media``. A volume's boot sector ends in the MBR signature too, with boot code where the
    table would be; it is the volume unless an entry of that table leads to another boot sector."""
    sector_size = ewf_sector_size(handle)
    reader = EwfSectorReader(handle)
    reader.seek(0)
    sector0 = reader.read(sector_size)
    parts: list[dict[str, object]] = []
    whole_media, filesystem = True, _volume_filesystem(sector0)
    has_mbr = len(sector0) >= 512 and struct.unpack_from("<H", sector0, 510)[0] == MBR_BOOT_SIGNATURE
    gpt = read_gpt(reader, sector0, sector_size) if len(sector0) >= 512 else None
    if gpt is None and has_mbr and isinstance(handle, RawMediaHandle) and sector_size == 512 and _protective_mbr(sector0):
        # WHY: a RAW disk can lose the only hint of its 4096-byte sectors with its primary GPT. The backup can still prove the layout.
        backup = read_gpt(reader, sector0, 4096)
        if backup is not None and backup.checksums_valid:
            gpt, sector_size = backup, 4096
    if has_mbr or (gpt is not None and gpt.checksums_valid):
        parts = _gpt_partitions(gpt, sector_size) if gpt is not None else []
        if not parts and has_mbr:
            parts = _mbr_partitions(reader, sector0, sector_size)
        whole_media = bool(filesystem) and not any(
            int(row["byte_offset"]) and _partition_filesystem(reader, row) for row in parts
        )
    elif not filesystem:
        filesystem = _partition_filesystem(reader, {"byte_offset": 0}).upper()
    if whole_media:
        media_sectors = int(handle.get_media_size()) // sector_size
        return [
            {
                "slot": 0,
                "partition_number": 0,
                "start_sector": 0,
                "sector_count": media_sectors,
                "sector_size_bytes": sector_size,
                "byte_offset": 0,
                "size_bytes": media_sectors * sector_size,
                "description": f"{filesystem} volume image" if filesystem else "Basic data partition",
                "boot_flag": False,
                "whole_media": True,
            }
        ], sector_size
    return parts, sector_size


def stated_media_end(handle: Any) -> tuple[int, str]:
    """Where the partition table, the boot sector or the superblock of ext2 to ext4 says that the image ends (0: none does), and its Korean name."""
    rows, sector_size = native_partition_table(handle)
    reader = EwfSectorReader(handle)
    if not rows or rows[0].get("whole_media"):
        handle.seek(0)
        if stated := volume_bytes(handle.read(512)):
            return stated, "부트 섹터"
        return (_ext_volume_bytes(handle), "ext 파일 시스템의 정보(슈퍼블록)") if _unread_volume(reader, {"byte_offset": 0}) == "ext" else (0, "")
    reader.seek(0)
    gpt = read_gpt(reader, reader.read(sector_size), sector_size)
    ends = [int(row["byte_offset"]) + int(row["size_bytes"]) for row in rows]  # type: ignore[call-overload]
    if gpt is not None and gpt.source == "gpt-primary":
        ends.append((gpt.alternate_lba + 1) * sector_size)
    return max(ends, default=0), "파티션 표"


def cut_media_note(handle: Any) -> str:
    """Korean note when a raw image itself says (:func:`stated_media_end`) that it had more than is there, else ``""``.

    A raw image states no size of its own, so nothing else tells that its last part is missing."""
    media = int(handle.get_media_size())
    stated, source = stated_media_end(handle)
    if stated <= media:
        return ""
    return (
        f"{source}에는 {stated:,}바이트까지 있다고 적혀 있는데 이미지는 {media:,}바이트에서 끝납니다. "
        "마지막 조각이 빠졌거나 이미지가 중간에 잘렸다면, 그 뒤에 있던 파일과 기록은 결과에 없거나 일부만 있습니다. "
        "이미지를 취득 기록의 크기나 해시와 비교하세요."
    )


def volume_bytes(boot: bytes) -> int:
    """Size of the volume that an NTFS, exFAT or FAT boot sector states; 0 for another sector."""
    if len(boot) < 512 or encrypted_volume(boot) or not _volume_filesystem(boot):
        return 0
    if boot[3:11] == b"EXFAT   ":
        return struct.unpack_from("<Q", boot, 72)[0] << boot[108] if boot[108] <= 12 else 0
    sector_size = struct.unpack_from("<H", boot, 11)[0]
    if boot[3:11] == NTFS_OEM_ID:
        return struct.unpack_from("<Q", boot, 40)[0] * sector_size
    return (struct.unpack_from("<H", boot, 19)[0] or struct.unpack_from("<I", boot, 32)[0]) * sector_size


def _ext_volume_bytes(handle: Any) -> int:
    """Size of the ext2, ext3 or ext4 volume that an image begins with, by its superblock; 0 when that cannot be right."""
    handle.seek(1024)
    block = handle.read(1024)
    if len(block) < 1024:
        return 0
    blocks, shift, incompatible = (struct.unpack_from("<I", block, place)[0] for place in (4, 24, 96))
    # WHY: File format: a block has 1024 << shift bytes, 64 KiB at most; the count has an upper half only with the feature 64bit.
    if incompatible & 0x80:
        blocks |= struct.unpack_from("<I", block, 336)[0] << 32
    return blocks << 10 + shift if shift <= 6 else 0


def _is_supported_partition(row: Mapping[str, Any]) -> bool:
    if row.get("filesystem_guess") in ENCRYPTED_GUESSES:
        # WHY: evidence: taken only to say that it is encrypted, when it is the largest one or the examiner names it.
        return True
    return _has_supported_type(row)


def _has_supported_type(row: Mapping[str, Any]) -> bool:
    if row.get("filesystem_verified") and row.get("filesystem_guess") in WALKED_FILESYSTEMS:
        return True
    description = str(row.get("description") or "").lower()
    if any(token in description for token in SWAP_DESCRIPTIONS):
        return False
    if "reserved" in description or "metadata" in description:
        return False
    return any(
        token in description
        for token in ("fat", "exfat", "ntfs", "basic data", "efi system", "msdos", "ext", "linux", "xfs", "hfs", "apfs", "ufs")
    )


def partition_at(partitions: Iterable[Mapping[str, Any]], start_sector: int) -> Mapping[str, Any] | None:
    """The row that starts at ``start_sector`` (0 is a real start: media without a partition table)."""
    return next((row for row in partitions if row.get("start_sector") == start_sector), None)


def default_native_partition(partitions: Sequence[Mapping[str, Any]]) -> int | None:
    """Start sector extracted when the examiner names none: the largest supported partition, but an
    NTFS one before any FAT, exFAT or UDF one (``identify_partition_filesystems``)."""
    supported = [row for row in partitions if _is_supported_partition(row)]
    if not supported:
        return None

    # WHY: evidence: a partition of a type that only encryption uses is chosen to say so when there is no other. One of a Windows type
    # is the Windows volume of the disk, and the small partitions beside it are no answer to its place.
    supported = [row for row in supported if _has_supported_type(row)] or supported

    def size(row: Mapping[str, Any]) -> int:
        return int(row.get("sector_count") or 0)

    largest = max(supported, key=size)
    if largest.get("filesystem_guess") in WALKED_FILESYSTEMS:
        largest = max((row for row in supported if row.get("filesystem_guess") == "ntfs"), key=size, default=largest)
    return int(largest.get("start_sector") or 0)


def select_native_partition(
    partitions: list[dict[str, object]],
    *,
    preferred_start_sector: int | None = None,
) -> int | None:
    """Pick a filesystem partition, honoring an explicit start sector."""
    if preferred_start_sector is not None:
        row = partition_at(partitions, preferred_start_sector)
        if row is None:
            raise ValueError(f"requested partition start sector {preferred_start_sector} was not found in the partition table")
        if not _is_supported_partition(row):
            raise ValueError(
                f"requested partition start sector {preferred_start_sector} does not look like a supported filesystem"
            )
        return preferred_start_sector
    return default_native_partition(partitions)
