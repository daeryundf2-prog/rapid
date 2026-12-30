"""The volume a folder is on: whether it is a connected one, and how this computer changed the times of a FAT volume.

A path cannot tell a connected image from a folder that is only named ``media`` or ``mnt``. The system can.
"""

from __future__ import annotations

import datetime as dt
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import suppress
from functools import lru_cache
from pathlib import Path

from .filetime import UNDECLARED_WALL_CLOCK_TIMEZONE, parse_iso_utc

FAT_ZONE = UNDECLARED_WALL_CLOCK_TIMEZONE
_FAT_SYSTEMS = frozenset({"FAT", "FAT12", "FAT16", "FAT32", "VFAT", "MSDOS"})
_FIRST_FAT_YEAR = 1980
_IMAGE_DEVICES = ("/dev/loop", "/dev/nbd")
_KEPT_SECONDS = 10


def is_connected_volume(folder: Path) -> bool:
    """Whether ``folder`` is the top of a volume connected in a folder, or lies in a volume that only an image or a locked drive is.

    A folder below the top of a writable volume can as well be a copy, whose times are not those of the evidence."""
    top = next((path for path in (folder, *folder.parents) if _is_top(path)), None)
    if top is None or sys.platform != "win32" and top == Path(top.anchor):
        return False
    return folder == top or _is_read_only(top) or _device(top).startswith(_IMAGE_DEVICES)


def _is_top(path: Path) -> bool:
    # WHY: Windows raises for a drive that is not there; the run then says that the evidence cannot be reached.
    with suppress(OSError):
        return os.path.ismount(path)
    return False


def fat_clock_shift(folder: Path, device: int = 0) -> dt.timedelta | None:
    """What brings the times this computer gives for files in ``folder`` back to the stored ones; ``None`` when it is not on FAT.

    FAT stores the wall clock of the computer that wrote the file and no zone. ``device`` is ``st_dev`` of the file, where known."""
    # WHY: provenance: another drive can get the same letter or number while the console runs, so an answer is kept for seconds only.
    now = int(time.monotonic() // _KEPT_SECONDS)
    if sys.platform == "win32":
        return _windows_shift(str(folder), now)
    if not device:
        with suppress(OSError):
            device = os.stat(folder).st_dev
    return _posix_shift(device, now)


def fat_time(text: str | None, shift: dt.timedelta) -> str:
    """The stored wall clock behind the time ``text`` that this computer gives; empty when the volume holds none."""
    moment = parse_iso_utc(text)
    if moment is None or moment.year < _FIRST_FAT_YEAR - 1:
        return ""
    wall = (moment + shift).replace(tzinfo=None)
    return wall.isoformat() if wall.year >= _FIRST_FAT_YEAR else ""


def stored_time(text: str, folder: Path, device: int = 0) -> str:
    """``text`` as it is, or without a zone when ``folder`` is on FAT."""
    shift = fat_clock_shift(folder, device)
    return text if shift is None else fat_time(text, shift)


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.GetVolumePathNameW.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    _READ_ONLY_VOLUME = 0x00080000

    def _volume(folder: str) -> tuple[str, bool]:
        """File system name and whether the volume cannot be written to; an empty name where Windows does not say."""
        top, name = ctypes.create_unicode_buffer(32768), ctypes.create_unicode_buffer(64)
        flags = wintypes.DWORD()
        if not _kernel.GetVolumePathNameW(folder, top, len(top)):
            return "", False
        found = _kernel.GetVolumeInformationW(top, None, 0, None, None, ctypes.byref(flags), name, len(name))
        return (name.value.upper(), bool(flags.value & _READ_ONLY_VOLUME)) if found else ("", False)

    @lru_cache(maxsize=4096)
    def _windows_shift(folder: str, _now: int) -> dt.timedelta | None:
        if _volume(folder)[0] not in _FAT_SYSTEMS:
            return None
        # WHY: File format: Windows changes a FAT time to UTC with the bias in force today, not that of its date, and
        # FileTimeToLocalFileTime undoes just that ("File Times", Windows app development documentation).
        given, local = ctypes.c_int64(time.time_ns() // 100 + 116444736000000000), ctypes.c_int64()
        _kernel.FileTimeToLocalFileTime(ctypes.byref(given), ctypes.byref(local))
        return dt.timedelta(microseconds=(local.value - given.value) // 10)

    def _is_read_only(top: Path) -> bool:
        return _volume(str(top))[1]

    def _device(_top: Path) -> str:
        return ""
else:
    def _is_read_only(top: Path) -> bool:
        with suppress(OSError):
            return bool(os.statvfs(top).f_flag & os.ST_RDONLY)
        return False

    def _device(top: Path) -> str:
        with suppress(OSError):
            device = os.stat(top).st_dev
            return next((source for number, _system, source, _options in _linux_mounts() if number == device), "")
        return ""

    @lru_cache(maxsize=64)
    def _posix_shift(device: int, _now: int) -> dt.timedelta | None:
        if sys.platform == "darwin":
            # WHY: File format: mount_msdos gives the kernel the offset of this Mac at the time of mounting (Apple msdosfs source).
            return dt.timedelta(seconds=time.localtime().tm_gmtoff) if _is_mac_fat(device) else None
        for number, system, _source, options in _linux_mounts():
            if number == device and system in _FAT_SYSTEMS:
                # WHY: File format: the Linux driver takes the option time_offset, else tz=UTC, else the zone of the kernel (fs/fat/misc.c).
                given = next((option.partition("=")[2] for option in options if option.startswith("time_offset=")), "")
                return dt.timedelta(minutes=int(given) if given else 0 if "tz=UTC" in options else -_kernel_minutes_west())
        return None


def _linux_mounts() -> Iterator[tuple[int, str, str, list[str]]]:
    """Device number, file system, source and options of every mounted volume (proc(5), /proc/self/mountinfo)."""
    with suppress(OSError), open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            mount, _, system = line.rstrip("\n").partition(" - ")
            major, _, minor = mount.split()[2].partition(":")
            # WHY: File format: a volume mounted without a source name has an empty field, so the fields are cut at single spaces.
            name, source, options = system.split(" ")[:3]
            yield os.makedev(int(major), int(minor)), name.upper(), source, options.split(",")


def _kernel_minutes_west() -> int:
    """The zone of the Linux kernel; 0 on nearly every system. ``gettimeofday`` of glibc no longer gives it, the system call does."""
    import ctypes

    number = {"x86_64": 96, "aarch64": 169}.get(os.uname().machine)
    zone = (ctypes.c_int * 2)()
    if number is not None:
        ctypes.CDLL(None).syscall(number, None, zone)
    return zone[0]


def _is_mac_fat(device: int) -> bool:
    with suppress(OSError, subprocess.SubprocessError):
        listed = subprocess.check_output(["/sbin/mount", "-t", "msdos"], timeout=2, stderr=subprocess.DEVNULL)
        for line in listed.splitlines():
            with suppress(OSError):
                if os.stat(line.partition(b" on ")[0]).st_rdev == device:
                    return True
    return False
