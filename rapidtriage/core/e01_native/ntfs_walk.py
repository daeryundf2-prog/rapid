"""NTFS tree walk, priority recovery, and deleted-record sweep."""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .limits import ExtractSpaceGuard, native_extract_file_limit
from .ntfs_compressed import CompressedStream
from .output_names import _OutputEntry, _safe_component

# Recovered files carry their record's last access / modification times, so a parser that reads a
# copy's filesystem time reports evidence time, not extraction time (and two runs of one image
# agree). $STANDARD_INFORMATION is the source, the first $FILE_NAME with a usable pair the fallback.
# Usable: 1970-01-01 .. 9999-12-31 UTC. A zero (unset) FILETIME and pre-1970 times are not
# restored (datetime.fromtimestamp rejects negative times on Windows), nor are times past
# datetime's range. A file whose times cannot be restored keeps its extraction time and is
# counted in ``time_restore_skips``.
_TIME_SOURCE_TYPES = (0x10, 0x30)  # $STANDARD_INFORMATION, $FILE_NAME
_RESTORABLE_NS_MAX = 253_402_300_799_999_999_000  # 9999-12-31T23:59:59.999999Z


def _record_times_ns(rec: Any) -> tuple[int, int] | None:
    """``(atime_ns, mtime_ns)`` of ``rec`` from the first time attribute (see ``_TIME_SOURCE_TYPES``)
    whose pair is in the restorable range; None when no attribute gives one."""
    try:
        attributes = rec.attributes
        for type_code in _TIME_SOURCE_TYPES:
            for attribute in attributes[type_code]:
                parsed = attribute.attribute
                if parsed is None:
                    continue  # non-resident without a volume: dissect parsed no value
                times = (int(parsed.last_access_time_ns), int(parsed.last_modification_time_ns))
                if all(0 <= ns <= _RESTORABLE_NS_MAX for ns in times):
                    return times
    except Exception:  # a broken record: its times are unreadable
        return None
    return None


def _restore_record_times(rec: Any, path: Path, stats: dict[str, int]) -> None:
    """Give the written ``path`` the record's times (``_record_times_ns``), else count the skip."""
    times = _record_times_ns(rec)
    if times is not None:
        try:
            os.utime(path, ns=times)
            return
        except (OSError, OverflowError):
            pass  # the output drive cannot hold the time (FAT/exFAT before 1980, say): counted below
    stats["time_restore_skips"] = stats.get("time_restore_skips", 0) + 1


_COMPRESSION_FLAGS = 0x00FF  # WHY: format: attribute flags that name a compression method


class _ValidDataStream:
    """An NTFS stream whose bytes behind the valid data length ("initialized size") read as zeros, as
    Windows and The Sleuth Kit return them; dissect returns what the clusters held before the file."""

    def __init__(self, stream: Any, size: int, valid: int) -> None:
        self._stream, self.size, self.valid, self._position = stream, size, valid, 0

    def seek(self, offset: int) -> int:
        self._position = offset
        return offset

    def read(self, length: int) -> bytes:
        length = max(min(length, self.size - self._position), 0)
        stored = max(min(length, self.valid - self._position), 0)
        data = b""
        if stored:
            self._stream.seek(self._position)
            data = self._stream.read(stored)
        self._position += length
        return data if len(data) < stored else data + bytes(length - stored)


def _lead_header(data: Any) -> Any:
    """The attribute header that states the sizes of the stream ``data``; None for resident data."""
    if data[0].header.resident:
        return None
    return min((attr.header for attr in data if not attr.header.resident), key=lambda header: header.lowest_vcn)


def _valid_data_length(rec: Any, size: int) -> int:
    """The valid data length of ``rec``'s unnamed $DATA; ``size`` for resident data and a length outside the stream."""
    lead = _lead_header(rec.attributes.find("", 0x80))
    if lead is None:
        return size
    valid = int(lead.header.Form.Nonresident.ValidDataLength)
    # WHY: a $MFT whose own record states no valid data at all is damaged evidence, not an empty table.
    lowest = 1 if rec.segment == 0 else 0
    return valid if lowest <= valid < size else size


def _open_valid_data(rec: Any, size: int) -> tuple[Any, int]:
    """``rec``'s unnamed $DATA with zeros behind its valid data length, and that length."""
    valid = _valid_data_length(rec, size)
    data = rec.attributes.find("", 0x80)
    lead = _lead_header(data)
    if lead is not None and lead.flags & _COMPRESSION_FLAGS:
        stream = CompressedStream(
            rec.ntfs.fh, data.dataruns(), size=size, valid=valid,
            cluster_size=int(rec.ntfs.cluster_size), unit_clusters=1 << int(lead.compression_unit),
        )
        return stream, valid
    stream = rec.open()
    return (stream if valid >= size else _ValidDataStream(stream, size, valid)), valid


def _limit_mft_to_valid_data(fs: Any) -> None:
    """Keep records of an earlier volume, left behind the $MFT's valid data length, out of this one."""
    size = int(fs.mft.fh.size)
    valid = _valid_data_length(fs.mft.get(0), size)
    if valid < size:
        fs.mft.fh = _ValidDataStream(fs.mft.fh, size, valid)


def _dump_ntfs_record(rec: Any, entry: _OutputEntry, stats: dict[str, int], guard: ExtractSpaceGuard | None = None) -> None:
    try:
        size = int(rec.size())
    except Exception:
        stats["errors"] += 1
        return
    if guard is not None and not guard.allows(size):
        stats["disk_space_skips"] += 1
        return
    assert entry.parent is not None
    names = entry.names
    parent = names.directory(entry.parent)
    if parent is None:
        names.unresolved(entry)
        stats["errors"] += 1
        return
    try:
        src, valid = _open_valid_data(rec, size)
    except Exception:
        stats["errors"] += 1
        return
    remaining = size
    try:
        fd = names.create_file(entry, parent)
        if fd is None:
            names.unresolved(entry)
            stats["errors"] += 1
            return
        with os.fdopen(fd, "wb") as dst:
            while remaining > 0:
                chunk = src.read(min(8 << 20, remaining))
                if not chunk:
                    break
                dst.write(chunk)
                remaining -= len(chunk)
    except Exception:
        stats["errors"] += 1
        names.discard(entry)
        return
    assert entry.path is not None
    _restore_record_times(rec, entry.path, stats)
    stats["files"] += 1
    stats["bytes"] += size - max(remaining, 0)
    if remaining > 0:
        # WHY: a run past the end of the partition gives no bytes, so the copy lacks the end of the evidence file.
        stats["short_files"] = stats.get("short_files", 0) + 1
    if valid < size:
        stats["uninitialized_tail_files"] = stats.get("uninitialized_tail_files", 0) + 1
        names.uninitialized_tail(entry, size, valid)
    if isinstance(src, CompressedStream) and src.undecoded_bytes:
        stats["undecoded_compressed_files"] = stats.get("undecoded_compressed_files", 0) + 1
        names.undecoded_compressed(entry, size, src.undecoded_bytes, src.first_undecoded_offset)


ExtractProgress = Callable[[Mapping[str, int]], None]
"""Called after each recovered file with the running stats (files, bytes, errors, …)."""


def _notify_progress(on_progress: ExtractProgress | None, stats: dict[str, int]) -> None:
    """Hand the observer a read-only view; progress is advisory, so an observer that
    raises must neither abort recovery nor be counted as an unreadable file."""
    if on_progress is None:
        return
    with contextlib.suppress(Exception):
        on_progress(MappingProxyType(stats))


# $FILE_NAME namespace of a DOS 8.3 name (dissect.ntfs.c_ntfs.FILE_NAME_DOS).
_FILE_NAME_DOS = 0x02
_IndexEntries = list[tuple[str, Any]]


def _directory_entries(node: Any) -> tuple[_IndexEntries, _IndexEntries]:
    """``node``'s $I30 entries as (name, index entry), in index order: Win32 and POSIX names, then
    DOS 8.3 names.

    Callers follow each entry's own MFT reference (``IndexEntry.dereference``), never a lookup by
    name: NTFS looks names up case-insensitively, so of two entries whose names differ only in case
    (POSIX namespace, case-sensitive directories), each a record of its own, a lookup reaches one.
    """
    preferred: _IndexEntries = []
    dos: _IndexEntries = []
    for entry in node.iterdir():
        name = entry.attribute
        (dos if name.flags == _FILE_NAME_DOS else preferred).append((name.file_name, entry))
    return preferred, dos


def _walk_ntfs_dir(
    node: Any,
    out_dir: _OutputEntry,
    stats: dict[str, int],
    depth: int = 0,
    limit: int | None = None,
    on_progress: ExtractProgress | None = None,
    done: set[int] | None = None,
    guard: ExtractSpaceGuard | None = None,
    record_done: bool = False,
) -> None:
    # ``done``: MFT segments the priority pass recovered; the full walk skips them. Only the
    # priority pass records into it (``record_done``): recording every file of the full walk
    # would hold one entry per file of the volume and silently drop the other paths of a
    # hard-linked file (WinSxS / System32), which the walk has always recovered at each path.
    if depth > 64:
        stats["depth_skips"] += 1
        return
    if limit is None:
        limit = native_extract_file_limit()
    try:
        # NTFS indexes carry both the Win32 long name and any DOS 8.3 alias for the same record.
        # Walk non-DOS entries first and dedupe on the record segment, so each record is
        # extracted once under its long name (the alias counted in alias_skips), while records
        # that only have a DOS name are still recovered.
        preferred, dos = _directory_entries(node)
    except Exception:
        stats["errors"] += 1
        return
    seen_segments: set[int] = set()
    for name, entry in (*preferred, *dos):
        if name in (".", ".."):
            continue
        try:
            rec = entry.dereference()
        except Exception:
            stats["errors"] += 1
            continue
        segment = getattr(rec, "segment", None)
        if segment is not None:
            if segment in seen_segments:
                stats["alias_skips"] += 1
                continue
            seen_segments.add(segment)
        target = out_dir.child(_safe_component(name), rec, name)
        try:
            if rec.is_dir():
                _walk_ntfs_dir(rec, target, stats, depth + 1, limit, on_progress, done, guard, record_done)
            elif rec.is_file():
                if done is not None and segment is not None and segment in done:
                    continue  # already recovered by the priority pass
                if stats["files"] >= limit:
                    stats["truncated"] += 1
                    _notify_progress(on_progress, stats)  # the walk past the cap still takes minutes on a full volume
                    continue
                _dump_ntfs_record(rec, target, stats, guard)
                if record_done and done is not None and segment is not None:
                    done.add(segment)
                _notify_progress(on_progress, stats)
        except Exception:
            stats["errors"] += 1
            continue


# Forensic sources recovered before the full tree walk, so the file cap is never spent on
# Program Files / ProgramData first: the walk follows directory order, and on a full Windows
# volume the cap ran out in Users\ before Windows\ (no hives, event logs or Prefetch at all).
# "*" expands to every child directory (one per user profile).
PRIORITY_RECOVERY_PATHS: tuple[str, ...] = (
    "Windows/System32/config",
    "Windows/System32/winevt/Logs",
    "Windows/Prefetch",
    "Windows/appcompat/Programs",
    "Windows/System32/sru",
    "Windows/System32/Tasks",
    "Windows/inf/setupapi.dev.log",
    "Users/*/NTUSER.DAT",
    "Users/*/NTUSER.DAT.LOG1",
    "Users/*/NTUSER.DAT.LOG2",
    "Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent",
    "Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine",
    "$Recycle.Bin",
    # WHY: format: Windows XP and older. Later versions have a junction without entries at "Documents and Settings".
    "RECYCLER",
    "Documents and Settings/*/NTUSER.DAT",
    "Documents and Settings/*/NTUSER.DAT.LOG",
    "Documents and Settings/*/Local Settings/Application Data/Microsoft/Windows/UsrClass.dat",
    "Documents and Settings/*/Recent",
    "Documents and Settings/*/Cookies",
    "Documents and Settings/*/Local Settings/History",
    "Documents and Settings/*/Local Settings/Temporary Internet Files/Content.IE5/index.dat",
    "Documents and Settings/*/Local Settings/Application Data/Identities",
)


def _priority_targets(root: Any, pattern: str) -> list[tuple[tuple[str, Any], ...]]:
    """The (name, record) chains below ``root`` for one PRIORITY_RECOVERY_PATHS entry; missing
    parts yield none. A named part is looked up case-insensitively, as Windows resolves it; "*"
    follows every Win32/POSIX entry by its MFT reference (see ``_directory_entries``)."""
    found: list[tuple[tuple[str, Any], ...]] = [()]
    for part in pattern.split("/"):
        nxt: list[tuple[tuple[str, Any], ...]] = []
        for chain in found:
            node = chain[-1][1] if chain else root
            try:
                if part == "*":
                    children = [(name, entry) for name, entry in _directory_entries(node)[0] if name not in (".", "..")]
                else:
                    children = [(part, None)]
            except Exception:
                continue
            for name, entry in children:
                try:
                    child = node.get(name) if entry is None else entry.dereference()
                except Exception:
                    continue
                if child is None or (part == "*" and not child.is_dir()):
                    continue
                nxt.append((*chain, (name, child)))
        found = nxt
    return found


def _recover_priority_paths(
    root: Any,
    extract_dir: _OutputEntry,
    stats: dict[str, int],
    *,
    done: set[int],
    on_progress: ExtractProgress | None = None,
    guard: ExtractSpaceGuard | None = None,
) -> None:
    """Recover PRIORITY_RECOVERY_PATHS first, at the same relative paths the full walk uses.

    These forensic sources are exempt from the file cap (they count toward it, so the
    tree walk that follows gets what is left); only the disk-space guard stops them.
    """
    for pattern in PRIORITY_RECOVERY_PATHS:
        for chain in _priority_targets(root, pattern):
            target = extract_dir
            for name, node in chain:
                target = target.child(_safe_component(name), node, name)
            rec = chain[-1][1]
            try:
                if rec.is_dir():
                    _walk_ntfs_dir(
                        rec, target, stats, limit=sys.maxsize, on_progress=on_progress, done=done, guard=guard, record_done=True
                    )
                elif rec.is_file():
                    segment = getattr(rec, "segment", None)
                    if segment is not None and segment in done:
                        continue
                    _dump_ntfs_record(rec, target, stats, guard)
                    if segment is not None:
                        done.add(segment)
                    _notify_progress(on_progress, stats)
            except Exception:
                stats["errors"] += 1


def _mft_record_count(fs: Any) -> int:
    try:
        stream_size = int(fs.mft.fh.size)
    except Exception:
        return 0
    record_size = 1024
    try:
        clusters_per_record = int(fs.boot_sector.clusters_per_file_record)
        if clusters_per_record < 0:
            record_size = 1 << (-clusters_per_record)
        elif clusters_per_record > 0:
            record_size = clusters_per_record * int(fs.cluster_size)
    except (AttributeError, TypeError, ValueError):
        record_size = 1024
    return stream_size // max(record_size, 256)


def _sweep_deleted_mft_records(
    fs: Any,
    deleted_dir: _OutputEntry,
    stats: dict[str, int],
    limit: int | None = None,
    on_progress: ExtractProgress | None = None,
    guard: ExtractSpaceGuard | None = None,
) -> None:
    """Best-effort recovery of MFT records whose in-use flag is cleared, into ``deleted_dir``
    (``_OutputNames.deleted_dir``) as ``<record>-<name>``."""
    if limit is None:
        limit = native_extract_file_limit()
    total = _mft_record_count(fs)
    consecutive_missing = 0
    for index in range(total):
        try:
            rec = fs.mft.get(index)
        except Exception:
            consecutive_missing += 1
            if consecutive_missing > 100_000 and index > 16:
                break
            continue
        consecutive_missing = 0
        try:
            if not rec.is_file() or (int(rec.header.Flags) & 0x01):
                continue
            filename = rec.filename or f"record-{index}"
        except Exception:
            continue
        # Deleted records get their own budget: the sweep runs after the allocated walk, so a
        # shared cap (reached by the live tree on any full Windows volume) recovered none of them.
        if stats["deleted_files"] + stats["deleted_read_errors"] >= limit:
            stats["truncated"] += 1
            _notify_progress(on_progress, stats)
            continue
        target = deleted_dir.child(f"{index}-{_safe_component(filename)}", rec, filename)
        before_files, before_errors = stats["files"], stats["errors"]
        _dump_ntfs_record(rec, target, stats, guard)
        if stats["files"] != before_files:
            stats["deleted_files"] += 1
        elif stats["errors"] != before_errors:
            stats["deleted_read_errors"] += 1
        _notify_progress(on_progress, stats)
