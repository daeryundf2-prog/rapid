"""Times of the files in an fls listing of a FAT or exFAT volume, read from the directory entries of the image.

Sleuth Kit reports them without the offset exFAT records and the exFAT time of the last access.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from pathlib import Path

from ..e01_native import NativeImageError
from ..e01_native.exfat_volume import ExfatVolume
from ..e01_native.fat_volume import (
    ENTRY_BYTES,
    FatEntryError,
    FatFamilyVolume,
    FatVolume,
)
from ..e01_native.media import open_image_media
from ..extraction_failures import fat_entry_times, iter_fls_listing, write_fat_times
from ..extraction_failures.fls_listing import FAT_CLOCK, FlsEntry, listing_clock
from ..extraction_failures.stage_files import FLS_LISTING_NAME
from ..extraction_failures.stored_times import FAT_TIMES_NAME
from .workflow_records import table_sector_size

# WHY: tsk/fs/tsk_fatfs.h: the first directory entry of the volume format has inode 3 (FATFS_FIRST_NORMINO).
_FIRST_ENTRY_INODE = 3


def _recorded_times(volume: FatFamilyVolume, entry: FlsEntry) -> Mapping[str, str] | None:
    """Times of the directory entry behind ``entry``; ``None`` when what lies there is not what the listing shows."""
    offset = volume.entries_offset + (entry.inode - _FIRST_ENTRY_INODE) * ENTRY_BYTES
    try:
        modified, accessed, created = volume.entry_times(offset)
    except FatEntryError:
        return None
    wall = modified and modified.local.replace(microsecond=0).isoformat()
    day = accessed and accessed.local.date().isoformat()
    if entry.inode < _FIRST_ENTRY_INODE or (wall, day) != (entry.mtime, entry.atime):
        return None
    texts = {"modified": modified, "accessed": accessed, "created": created}
    return fat_entry_times({name: time.text() for name, time in texts.items() if time is not None})


def complete_fat_times(stage: Path, image: Path, checkpoint: Mapping[str, object], start_sector: object) -> None:
    """Record the times of an extraction by an earlier version, which called the wall clock of the listing UTC."""
    if not (stage / FAT_TIMES_NAME).is_file():
        table = checkpoint.get("partition_table")
        record_fat_times(stage, image, int(str(start_sector or 0)) * table_sector_size(table if isinstance(table, list) else ()))


def record_fat_times(stage: Path, image: Path, byte_offset: int) -> list[str]:
    """Keep the recorded times of the volume at ``byte_offset`` of ``image`` next to its listing.

    Nothing is done for other file systems. Without them the listing times are used as wall clocks of an unknown
    zone; the Korean note says so where the volume records one."""
    listing = stage / FLS_LISTING_NAME
    (stage / FAT_TIMES_NAME).unlink(missing_ok=True)
    if not listing.is_file() or listing_clock(listing) != FAT_CLOCK:
        return []
    left_out = 0

    def rows(volume: FatFamilyVolume) -> Iterator[tuple[int, Mapping[str, str]]]:
        nonlocal left_out
        for entry in iter_fls_listing(listing):
            if entry.is_regular and any(entry.timestamps().values()):
                times = _recorded_times(volume, entry)
                if times is None:
                    left_out += 1
                else:
                    yield entry.inode, times

    try:
        with open_image_media(image) as (handle, _kind):
            handle.seek(byte_offset)
            exfat = handle.read(11)[3:] == b"EXFAT   "
            size = int(handle.get_media_size()) - byte_offset
            write_fat_times(stage, rows((ExfatVolume if exfat else FatVolume)(handle, byte_offset, size)))
    except (NativeImageError, OSError, ValueError) as exc:
        return [f"파일 시각의 시간대 기록을 이미지에서 읽지 못해 시간대를 모르는 시각으로 표시했습니다(이유: {exc})."]
    if left_out and exfat:
        return [f"파일 {left_out:,}개는 시각의 시간대 기록을 읽지 못해 시간대를 모르는 시각으로 표시했습니다."]
    return []
