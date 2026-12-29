"""Whether anything was written to the evidence between two runs, for the verdicts of the earlier one.

A state is a digest over every file of the evidence: name, size, and what the file system itself keeps about the last
change. Two runs with the same state read the same bytes. A volume without such a record gives the SHA-256 of the files.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from .disk_image import discover_split_image_parts, is_raw_image_path
from .e01 import discover_e01_segments, is_e01_path
from .extraction_failures.stage_files import extended_length_path
from .files.evidence_paths import evidence_file_link_filter
from .files.output_dirs import is_tool_output_dir
from .link_safe_walk import WalkStats, iter_files_no_links
from .provider_progress import StageCancelled, raise_if_stage_cancelled, stage_tick
from .stream_digest import update_digests
from .virtual_disk import is_virtual_disk_path
from .virtual_disk_references import disk_references

FILES_MAX = 200_000
HASHED_BYTES_MAX = 32 << 30
"""Read once more when a volume keeps no change time: about five minutes from a USB disk."""
# WHY: timestamp: these file systems set the change time of a file at every write, and no program sets it back by the usual means.
_CHANGE_TIME_SYSTEMS = frozenset({"NTFS", "REFS", "EXT2", "EXT3", "EXT4", "XFS", "BTRFS", "ZFS", "F2FS", "TMPFS", "OVERLAY", "APFS"})
LIVE = "켜져 있는 시스템은 처리하는 동안에도 바뀝니다"
OUTPUT_INSIDE = "출력 폴더가 증거 폴더 안에 있어 증거가 처리할 때마다 달라집니다"
CHANGED_DURING_RUN = "처리하는 동안 증거 파일이 바뀌어 결과에 바뀌기 전과 뒤의 내용이 섞였을 수 있습니다"
_TOO_MANY = f"증거 파일이 {FILES_MAX:,}개를 넘어 모두 견주지 않았습니다"
_UNREADABLE = "증거의 폴더나 파일 가운데 상태를 읽지 못한 것이 있습니다"
_TOO_LARGE = f"증거가 있는 드라이브는 파일의 변경 기록을 남기지 않고, 증거가 {HASHED_BYTES_MAX >> 30} GB를 넘어 해시를 계산하지 않았습니다"


_CANCELLED = "증거의 상태를 확인하다가 취소되었습니다"


class EvidenceState(NamedTuple):
    digest: str
    """Empty when the evidence cannot be told apart from a changed one; ``reason`` (Korean) says why."""
    reason: str = ""
    hashed: str = ""
    """On a Mac, the digest that versions up to 0.2.1 made there of the same files, from their SHA-256."""

    @classmethod
    def recorded(cls, value: object) -> EvidenceState:
        """The state a run summary or an import receipt holds; versions before 2026-12-27 recorded none."""
        if isinstance(value, Mapping) and (value.get("digest") or value.get("reason")):
            return cls(str(value.get("digest") or ""), str(value.get("reason") or ""), str(value.get("hashed") or ""))
        return NO_STATE

    def of_part(self, kind: str, source: str, partition: int | None) -> EvidenceState:
        """The state of the evidence and of what a run read of it: two partitions of an image can hold files of the same names."""
        place = [kind, os.path.normcase(os.path.realpath(source)), partition]

        def part(digest: str) -> str:
            return hashlib.sha256(json.dumps([digest, *place]).encode("utf-8", "surrogatepass")).hexdigest() if digest else ""

        return EvidenceState(part(self.digest), hashed=part(self.hashed)) if self.digest else self

    def record(self) -> dict[str, str]:
        return {"digest": self.digest, "reason": self.reason, **({"hashed": self.hashed} if sys.platform == "darwin" else {})}


NO_STATE = EvidenceState("", "이전 버전으로 처리해 증거의 상태가 기록되어 있지 않습니다")


def mixed_evidence(summary: Mapping[str, object]) -> str:
    """The reason (Korean) when the results of a run can hold content from before and after a change of the evidence."""
    reason = EvidenceState.recorded(summary.get("evidence_state")).reason
    return reason if reason == CHANGED_DURING_RUN else ""


class _Unknown(Exception):
    """The state cannot be told; the message says why."""


def changed_since(summary: Mapping[str, object]) -> bool:
    """Whether the evidence of a run was written to after it; ``False`` too when it is not there or keeps no change times."""
    recorded, source = summary.get("evidence_state"), summary.get("source")
    before = recorded.get("files") if isinstance(recorded, Mapping) else ""
    path = Path(str(source.get("source_path") or "")) if isinstance(source, Mapping) else Path()
    if not before or not path.exists() or _hashed_on_a_mac(recorded):
        return False
    now = evidence_state(path, hashed_bytes_max=0)
    return bool(now.digest) and now.digest != before


def _hashed_on_a_mac(recorded: object) -> bool:
    """Whether a version up to 0.2.1 recorded this state on a Mac, where it read the SHA-256 of every file instead of change times."""
    return sys.platform == "darwin" and isinstance(recorded, Mapping) and bool(recorded.get("digest")) and "hashed" not in recorded


def comparable_state(state: EvidenceState, source: Path, earlier: Mapping[str, object]) -> EvidenceState:
    """``state`` with the digest that the run ``earlier`` (its summary) would have made of these files, when it made another kind.

    WHY: provenance: equal SHA-256 of all files prove the evidence of that run the same, so its decisions stay with their rows."""
    recorded = earlier.get("evidence_state")
    if not state.digest or not _hashed_on_a_mac(recorded) or recorded.get("files") == state.digest:  # type: ignore[union-attr]
        return state
    return state._replace(hashed=evidence_state(source, by_content=True).digest)


def evidence_state(source: Path, *, hashed_bytes_max: int | None = None, by_content: bool = False) -> EvidenceState:
    """The state of the evidence ``source``, a folder or an image, now; ``by_content`` leaves its change times out."""
    limit = HASHED_BYTES_MAX if hashed_bytes_max is None else hashed_bytes_max
    root = source.resolve()
    try:
        hasher = hashlib.sha256()
        hashed = 0
        for count, (name, path) in enumerate(_evidence_files(root), start=1):
            if count > FILES_MAX:
                raise _Unknown(_TOO_MANY)
            stage_tick("증거 파일의 상태 확인 중 · 파일", count)
            raise_if_stage_cancelled()
            size, change = _file_change(path)
            if by_content or not change:
                hashed += size
                if hashed > limit:
                    raise _Unknown(_TOO_LARGE)
                change = _content(path)
            hasher.update(json.dumps([name, size, *change]).encode("utf-8", "surrogatepass"))
        return EvidenceState(hasher.hexdigest())
    except _Unknown as exc:
        return EvidenceState("", str(exc))
    except StageCancelled:
        return EvidenceState("", _CANCELLED)
    except OSError:
        return EvidenceState("", _UNREADABLE)


def evidence_content(fingerprint: Mapping[str, object], source: object) -> str:
    """A digest over the names, sizes, times and SHA-256 of every evidence file; empty when a run did not hash them all."""
    source = source if isinstance(source, Mapping) else {}
    hashed: list[list[object]] = []
    if source.get("type") == "folder":
        coverage = fingerprint.get("summary")
        files = fingerprint.get("files")
        if not isinstance(coverage, Mapping) or coverage.get("truncated") is not False or not isinstance(files, list):
            return ""
        hashed = [[row.get(key) for key in ("relative_path_exact", "size_bytes", "mtime_ns", "link_target", "sha256")] for row in files]
    else:
        parts = source.get("source_integrity")
        parts = parts if isinstance(parts, list) else [parts]
        hashed = [[source.get("partition_start_sector"), row.get("size"), row.get("sha256")] for row in parts if isinstance(row, Mapping)]
        # WHY: EWF: a run hashes only the first file of an E01 set.
        if len(hashed) != len(image_files(Path(str(source.get("source_path") or "")))):
            return ""
    return hashlib.sha256(json.dumps(hashed).encode()).hexdigest() if hashed and all(row[-1] for row in hashed) else ""


def image_files(source: Path) -> list[Path]:
    """Every file of the image ``source``: its parts, and the disks and extents a virtual disk is made of."""
    if is_e01_path(source):
        return discover_e01_segments(source)
    if is_raw_image_path(source):
        return discover_split_image_parts(source)
    if source.suffix.lower() == ".swm":
        return sorted(path for path in source.parent.iterdir() if path.suffix.lower() == ".swm")
    return [source, *sorted(disk_references(source).inside)] if is_virtual_disk_path(source) else [source]


def _evidence_files(root: Path) -> Iterator[tuple[str, Path]]:
    if not root.is_dir():
        yield from ((path.name, path) for path in image_files(root))
        return
    stats = WalkStats()
    for path in iter_files_no_links(root, stats=stats, prune_dir=is_tool_output_dir, keep_file_link=evidence_file_link_filter(root)):
        yield str(path.relative_to(root)), path
    if stats.unreadable_dirs:
        raise _Unknown(_UNREADABLE)


def _content(path: Path) -> tuple[str, str]:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        update_digests(handle, digest, before_update=raise_if_stage_cancelled)
    return "sha256", digest.hexdigest()


def _file_change(path: Path) -> tuple[int, tuple[object, ...]]:
    """Size, and what identifies the last change of the file; nothing where the volume keeps no change time."""
    if sys.platform == "win32":
        size, serial, index, changed = _windows_change(path)
        trusted = _windows_file_system(Path(os.path.realpath(path)).anchor) in _CHANGE_TIME_SYSTEMS
        return size, (serial, index, changed) if trusted and changed else ()
    info = os.stat(path)
    return info.st_size, (info.st_ino, info.st_ctime_ns) if _posix_file_system(info.st_dev) in _CHANGE_TIME_SYSTEMS else ()


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.CreateFileW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
    )
    _kernel.CreateFileW.restype = wintypes.HANDLE
    _kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel.GetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.c_void_p)
    _kernel.GetFileInformationByHandleEx.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    _READ_ATTRIBUTES, _SHARE_ALL, _OPEN_EXISTING = 0x80, 0x7, 3

    def _windows_change(path: Path) -> tuple[int, int, int, int]:
        """Size, volume serial number, file number and change time, read without opening the content of the file."""
        handle = _kernel.CreateFileW(extended_length_path(path), _READ_ATTRIBUTES, _SHARE_ALL, None, _OPEN_EXISTING, 0, None)
        if handle in (None, wintypes.HANDLE(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            by_handle, basic = ctypes.create_string_buffer(52), ctypes.create_string_buffer(40)
            if not _kernel.GetFileInformationByHandle(handle, by_handle):
                raise ctypes.WinError(ctypes.get_last_error())
            changed = _kernel.GetFileInformationByHandleEx(handle, 0, basic, len(basic))
        finally:
            _kernel.CloseHandle(handle)
        # WHY: format: BY_HANDLE_FILE_INFORMATION and FILE_BASIC_INFO of the Windows SDK (minwinbase.h).
        serial, size_high, size_low, _links, index_high, index_low = struct.unpack_from("<6I", by_handle.raw, 28)
        return size_high << 32 | size_low, serial, index_high << 32 | index_low, struct.unpack_from("<q", basic.raw, 24)[0] if changed else 0

    @lru_cache(maxsize=64)
    def _windows_file_system(anchor: str) -> str:
        name = ctypes.create_unicode_buffer(64)
        root = anchor if anchor.endswith("\\") else anchor + "\\"
        found = _kernel.GetVolumeInformationW(ctypes.c_wchar_p(root), None, 0, None, None, None, name, len(name))
        return name.value.upper() if found else ""


def _mac_file_system(device: int) -> str:
    # WHY: a byte-for-byte rewrite can restore mtime. Use the change timestamp only for a verified APFS device.
    with suppress(OSError, subprocess.SubprocessError):
        mounts = subprocess.check_output(["/sbin/mount", "-t", "apfs"], timeout=2, stderr=subprocess.DEVNULL)
        for line in mounts.splitlines():
            disk, sep, _ = line.partition(b" on ")
            if sep and re.fullmatch(rb"/dev/disk[0-9]+(?:s[0-9]+)*", disk):
                with suppress(OSError):
                    if os.stat(disk).st_rdev == device:
                        return "APFS"
    return ""


@lru_cache(maxsize=64)
def _posix_file_system(device: int) -> str:
    """The type of the mounted file system with this device number; empty if unknown."""
    if sys.platform == "darwin":
        return _mac_file_system(device)
    with suppress(OSError), open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as handle:
        wanted = f"{os.major(device)}:{os.minor(device)}"  # type: ignore[attr-defined]
        for line in handle:
            mount, _, system = line.partition(" - ")
            if mount.split()[2] == wanted:
                return system.split()[0].upper()
    return ""


def stable_state(before: EvidenceState, source: Path, now: Callable[[Path], EvidenceState] = evidence_state) -> EvidenceState:
    """``before`` when the evidence still has that state, so that everything read in between belongs to it."""
    if not before.digest:
        return before
    after = now(source)
    if not after.digest:
        return after
    return before if after.digest == before.digest else EvidenceState("", CHANGED_DURING_RUN)
