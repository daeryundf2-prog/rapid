"""Whether anything was written to the evidence between two runs, for the verdicts of the earlier one.

A state is a digest over every file of the evidence: name, size, and what the file system itself keeps about the last
change. Two runs with the same state read the same bytes. A volume without such a record gives the SHA-256 of the files.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from functools import lru_cache
from itertools import islice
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

FILES_METHOD = "darwin-v2" if sys.platform == "darwin" else ""
FILES_MAX = 200_000
HASHED_BYTES_MAX = 32 << 30
"""Read once more when a volume keeps no change time: about five minutes from a USB disk."""
# WHY: timestamp: these file systems set the change time of a file at every write, and no program sets it back by the usual means.
_CHANGE_TIME_SYSTEMS = frozenset({"APFS", "NTFS", "REFS", "EXT2", "EXT3", "EXT4", "XFS", "BTRFS", "ZFS", "F2FS", "TMPFS", "OVERLAY"})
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
    listing: str = ""
    """Without a digest for too much evidence: what :func:`_listing` made of it, for :func:`stable_state` only."""

    files_method: str = ""
    """Comparison method stored with the digest, including on case DB import receipts."""

    legacy_digest: str = ""
    """What the comparison before ``files_method`` gives for the same evidence, on import receipts only: it tells whether the evidence of an older import changed."""

    @classmethod
    def recorded(cls, value: object) -> EvidenceState:
        """The state a run summary or an import receipt holds; versions before 2026-12-27 recorded none."""
        if isinstance(value, Mapping) and (value.get("digest") or value.get("reason")):
            return cls(
                str(value.get("digest") or ""), str(value.get("reason") or ""),
                files_method=str(value.get("files_method") or ""), legacy_digest=str(value.get("legacy_digest") or ""),
            )
        return NO_STATE

    def of_part(self, kind: str, source: str, partition: int | None) -> EvidenceState:
        """The state of the evidence and of what a run read of it: two partitions of an image can hold files of the same names."""
        part = json.dumps([self.digest, kind, os.path.normcase(os.path.realpath(source)), partition])
        return self._replace(digest=hashlib.sha256(part.encode("utf-8", "surrogatepass")).hexdigest()) if self.digest else self

    def record(self) -> dict[str, str]:
        optional = {"files_method": self.files_method, "legacy_digest": self.legacy_digest}
        return {"digest": self.digest, "reason": self.reason, **{key: value for key, value in optional.items() if value}}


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
    if not isinstance(recorded, Mapping) or not isinstance(source, Mapping) or not source.get("source_path"):
        return False
    before = recorded.get("files")
    path = Path(str(source["source_path"]))
    if not before or not path.exists():
        return False
    now = evidence_state(path, hashed_bytes_max=0)
    if sys.platform == "darwin" and now.digest and now.digest != before and not recorded.get("files_method"):
        # WHY: Earlier macOS runs recorded a content digest even on APFS.
        now = evidence_state(path, content_only=True)
    return bool(now.digest) and now.digest != before


def evidence_state(source: Path, *, hashed_bytes_max: int | None = None, content_only: bool = False) -> EvidenceState:
    """The state of the evidence ``source``, a folder or an image, now."""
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
            size, change = (path.stat().st_size, ()) if content_only else _file_change(path)
            if not change:
                hashed += size
                if hashed > limit:
                    raise _Unknown(_TOO_LARGE)
                change = _content(path)
            hasher.update(json.dumps([name, size, *change]).encode("utf-8", "surrogatepass"))
        return EvidenceState(hasher.hexdigest(), files_method="" if content_only else FILES_METHOD)
    except _Unknown as exc:
        reason = str(exc)
        return EvidenceState("", reason, _listing(root) if limit and reason in (_TOO_MANY, _TOO_LARGE) else "")
    except StageCancelled:
        return EvidenceState("", _CANCELLED)
    except OSError:
        return EvidenceState("", _UNREADABLE)


def _listing(root: Path) -> str:
    """A digest over name, size and modification time of the first ``FILES_MAX`` evidence files; empty when one cannot be read."""
    hasher = hashlib.sha256()
    try:
        for count, (name, path) in enumerate(islice(_evidence_files(root), FILES_MAX), start=1):
            stage_tick("증거 파일의 크기와 시각 확인 중 · 파일", count)
            raise_if_stage_cancelled()
            info = os.stat(extended_length_path(path))
            hasher.update(json.dumps([name, info.st_size, info.st_mtime_ns]).encode("utf-8", "surrogatepass"))
    except (_Unknown, StageCancelled, OSError):
        return ""
    return hasher.hexdigest()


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
    return info.st_size, (info.st_ino, info.st_ctime_ns) if _volume_type(path, info.st_dev) in _CHANGE_TIME_SYSTEMS else ()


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


def drive_file_system(path: Path) -> str:
    """The type of the file system that ``path`` lies on (``NTFS``, ``FAT32``); empty where it is not known."""
    if os.name == "nt":
        return _windows_file_system(Path(os.path.realpath(path)).anchor)
    return _volume_type(path, os.stat(path).st_dev)


if sys.platform == "darwin":
    import ctypes

    _getattrlist = ctypes.CDLL(None).getattrlist
    _getattrlist.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong)
    # WHY: Darwin sys/attr.h specifies ATTR_VOL_INFO | ATTR_VOL_FSTYPENAME in the volume attribute bitmap format.
    _VOLUME_TYPE = struct.pack("=HH5I", 5, 0, 0, 0x80100000, 0, 0, 0)


def _volume_type(path: Path, device: int) -> str:
    if sys.platform != "darwin":
        return _posix_file_system(device)
    data = ctypes.create_string_buffer(64)
    if _getattrlist(os.fsencode(path), _VOLUME_TYPE, data, len(data), 0):
        return ""
    # WHY: Darwin attrreference offsets start at the reference, after the length word.
    _, offset, size = struct.unpack_from("=IiI", data)
    return data.raw[4 + offset : 4 + offset + size].rstrip(b"\0").decode("ascii", "replace").upper()


@lru_cache(maxsize=64)
def _posix_file_system(device: int) -> str:
    """The type of the mounted file system with this device number; empty where the system does not say."""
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
        # WHY: provenance: an equal listing does not prove the same evidence, but another one proves a change.
        after_listing = _listing(source.resolve()) if before.listing else ""
        return EvidenceState("", CHANGED_DURING_RUN) if after_listing and after_listing != before.listing else before
    after = now(source)
    if after.digest == before.digest:
        return before
    return EvidenceState("", CHANGED_DURING_RUN) if after.digest or after.reason in (_TOO_MANY, _TOO_LARGE) else after
