"""MBR/GPT partition tables, the filesystem each partition holds, and partition selection."""

from __future__ import annotations

import struct
import uuid
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .fat_extraction import WALKED_FILESYSTEMS, fat_family_filesystem
from .iso_volume import is_iso
from .media import EwfSectorReader, NativeImageError, ewf_sector_size, open_image_media
from .udf_volume import UDF_RECOGNITION_BYTES, UDF_RECOGNITION_OFFSET, is_udf

GPT_HEADER_SIGNATURE = b"EFI PART"
MBR_BOOT_SIGNATURE = 0xAA55  # bytes 55 AA read as little-endian u16
MBR_GPT_PROTECTIVE = 0xEE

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
    "e75caf8f-f680-4cee-afa3-b001e56efc2d": "Linux LVM",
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

_MBR_EXTENDED_TYPES = frozenset({0x05, 0x0F, 0x85})
_MAX_EXTENDED_TABLES = 128
SWAP_DESCRIPTIONS = ("swap",)
NTFS_OEM_ID = b"NTFS    "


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


def identify_partition_filesystems(handle: Any, partitions: Iterable[dict[str, object]]) -> None:
    """Record in each row the filesystem its boot sector shows, which the partition type often misstates."""
    reader = EwfSectorReader(handle)
    for row in partitions:
        filesystem = _partition_filesystem(reader, row)
        if filesystem:
            row.update(filesystem_guess=filesystem, filesystem_verified=True)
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


def _mbr_partitions(reader: EwfSectorReader, sector0: bytes, sector_size: int) -> list[dict[str, object]]:
    """The partitions of an MBR, and the logical drives of its extended one.

    Each table of the extended partition gives drives that start relative to itself and the next table,
    relative to the start of the extended partition."""
    parts: list[dict[str, object]] = []
    tables = [(0, sector0)]
    seen = {0}
    extended_start = 0
    for table_start, table in tables:
        for index in range(4):
            entry = table[0x1BE + index * 16 : 0x1BE + (index + 1) * 16]
            ptype = entry[4]
            start_lba, count = struct.unpack_from("<II", entry, 8)
            if ptype == 0 or count == 0:
                continue
            if ptype == MBR_GPT_PROTECTIVE:
                continue  # real layout lives in the GPT
            if ptype in _MBR_EXTENDED_TYPES:
                next_start = extended_start + start_lba
                extended_start = extended_start or start_lba
                if next_start not in seen and len(tables) < _MAX_EXTENDED_TABLES:
                    seen.add(next_start)
                    reader.seek(next_start * sector_size)
                    following = reader.read(sector_size)
                    if len(following) == sector_size and following[510:512] == b"\x55\xaa":
                        tables.append((next_start, following))
                continue
            slot = index if not table_start else len(parts) + 4
            start = table_start + start_lba
            parts.append(
                {
                    "slot": slot,
                    "partition_number": slot,
                    "start_sector": start,
                    "sector_count": count,
                    "sector_size_bytes": sector_size,
                    "byte_offset": start * sector_size,
                    "size_bytes": count * sector_size,
                    "description": MBR_TYPE_DESCRIPTIONS.get(ptype, f"0x{ptype:02x}"),
                    "boot_flag": entry[0] == 0x80,
                }
            )
    return parts


def _gpt_partitions(reader: EwfSectorReader, sector_size: int) -> list[dict[str, object]]:
    reader.seek(sector_size)
    header = reader.read(sector_size)
    if len(header) < 92 or header[:8] != GPT_HEADER_SIGNATURE:
        return []
    entry_lba, entry_count, entry_size = struct.unpack_from("<QII", header, 72)
    if entry_size < 128 or entry_count > 4096:
        return []
    parts: list[dict[str, object]] = []
    reader.seek(entry_lba * sector_size)
    entries = reader.read(entry_count * entry_size)
    for index in range(entry_count):
        entry = entries[index * entry_size : (index + 1) * entry_size]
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
            }
        )
    return parts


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
    filesystem = ""
    if len(sector0) == sector_size and struct.unpack_from("<H", sector0, 510)[0] == MBR_BOOT_SIGNATURE:
        parts = _gpt_partitions(reader, sector_size) or _mbr_partitions(reader, sector0, sector_size)
        filesystem = _boot_sector_filesystem(sector0)
        if filesystem and any(int(row["byte_offset"]) and _partition_filesystem(reader, row) for row in parts):
            filesystem = ""
        whole_media = bool(filesystem)
    else:
        filesystem = _partition_filesystem(reader, {"byte_offset": 0})
        whole_media = True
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
                "description": f"{filesystem.upper()} volume image" if filesystem else "Basic data partition",
                "boot_flag": False,
                "whole_media": True,
            }
        ], sector_size
    return parts, sector_size


def _is_supported_partition(row: Mapping[str, Any]) -> bool:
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
