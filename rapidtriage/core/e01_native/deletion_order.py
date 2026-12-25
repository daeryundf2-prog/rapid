"""What later deleted files did to the clusters of each deleted file of an NTFS volume, read from the ``$MFT``."""

from __future__ import annotations

import struct

from ..ntfs_logfile import last_log_sequence_number
from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups
from .cluster_owners import DeletedFile, Overlap, later_owners
from .media import NativeImageError
from .ntfs_streams import LOGFILE_RECORD, NtfsMetadataStreams, written_runs
from .ntfs_volume_facts import record_attributes

_RESTART_PAGES_BYTES = 128 << 10
_MAX_LOG_BYTES = 256 << 20


def later_deleted_owners(volume: NtfsMetadataStreams, clusters: int) -> dict[int, Overlap]:
    """By MFT record, the deleted files of a volume of ``clusters`` clusters that share some with another deleted file."""
    files = _deleted_files(volume, clusters)
    return later_owners(files, {file.key for file in files})


def _record_moments(record: bytes) -> tuple[int, int]:
    """``(created, latest)`` FILETIME of a record: when the file was made, and the last moment it is known to have existed.

    WHY: a copied-back creation time in ``$STANDARD_INFORMATION`` is earlier than the one in ``$FILE_NAME``."""
    created = latest = 0
    for attribute in record_attributes(record):
        if attribute.type_code not in (0x10, 0x30) or not attribute.resident:
            continue
        value = attribute.value()[8 if attribute.type_code == 0x30 else 0 :]
        if len(value) >= 32:
            times = struct.unpack_from("<4Q", value)
            created, latest = max(created, times[0]), max(latest, *times)
    return created, latest


def _base_record(volume: NtfsMetadataStreams, number: int, record: bytes) -> tuple[int, bytes]:
    """The base record of the deleted file that ``record`` belongs to; ``record`` itself when that is not known."""
    base = int.from_bytes(record[0x20:0x26], "little")
    if base:
        owner = apply_fixups(volume.read_mft(base * volume.record_size, volume.record_size))
        # WHY: evidence identity: deleting a file raises the sequence number of its base record by one; any other number is another file.
        if owner is not None and not owner[0x16] & 1 and (
            int.from_bytes(owner[0x10:0x12], "little") - int.from_bytes(record[0x26:0x28], "little") in (0, 1)
        ):
            return base, owner
    return number, record


def _deleted_files(volume: NtfsMetadataStreams, clusters: int) -> list[DeletedFile]:
    """Every deleted file of the ``$MFT`` that had written clusters below ``clusters``."""
    files: dict[int, DeletedFile] = {}
    for number, record in volume.iter_records(deleted=True):
        # WHY: evidence identity: a damaged run can lie outside the volume or state more clusters than it has.
        runs = [
            (lcn, min(count, clusters - lcn))
            for attribute in record_attributes(record)
            if not attribute.resident
            for lcn, count in written_runs(attribute, volume.cluster_size)
            if 0 <= lcn < clusters
        ]
        if not runs:
            continue
        key, owner = _base_record(volume, number, record)
        if key not in files:
            created, latest = _record_moments(owner) if key != number or not int.from_bytes(record[0x20:0x26], "little") else (0, 0)
            # WHY: format: bytes 8-15 are the $LogFile sequence number of the last change, for a deleted record its deletion.
            files[key] = DeletedFile(key, [], created, latest, int.from_bytes(owner[8:16], "little"))
        files[key].runs += runs
    if not _log_order_holds(volume):
        for file in files.values():
            file.deleted = 0
    return list(files.values())


def _log_order_holds(volume: NtfsMetadataStreams) -> bool:
    """Whether every record's ``$LogFile`` sequence number can have come from the log as it is now.

    WHY: some repair tools and drivers reset the log. Its numbers then start again below those the ``$MFT`` still has, and
    no longer tell which of two changes was the later one."""
    highest = max(
        (int.from_bytes(record[8:16], "little") for deleted in (False, True) for _number, record in volume.iter_records(deleted=deleted)),
        default=0,
    )
    try:
        stream = volume.open_stream(LOGFILE_RECORD)
        if stream is None:
            return False
        for tail, size in ((False, _RESTART_PAGES_BYTES), (True, _MAX_LOG_BYTES)):
            newest = last_log_sequence_number(volume.cluster_bytes(stream, size), tail=tail)
            if newest is None:
                return False
            if highest <= newest:
                return True
    except (NativeImageError, NtfsUnallocError, OSError):
        pass
    return False
