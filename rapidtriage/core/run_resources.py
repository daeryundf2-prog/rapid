"""Run-environment facts for the once-per-run ``run_resources`` telemetry event.

Pure decision at the core (bucketing), best-effort I/O at the edge (disk type, RAM, Defender
state): every probe is read-only, needs no admin rights and never spawns a process, and a probe
that fails or is unsupported on this OS reports ``unknown`` instead of failing the run.
"""

from __future__ import annotations

import ctypes
import os
import sys
from collections.abc import Callable
from pathlib import Path

UNKNOWN = "unknown"

CPU_BUCKETS = ("1-4", "5-8", "9-16", "17+")
RAM_BUCKETS = ("<16G", "16-32G", "32-64G", "64G+")


def cpu_bucket(count: int | None) -> str:
    n = count if count and count > 0 else 1
    if n <= 4:
        return "1-4"
    if n <= 8:
        return "5-8"
    if n <= 16:
        return "9-16"
    return "17+"


def ram_bucket(total_bytes: int | None) -> str:
    if not total_bytes or total_bytes <= 0:
        return UNKNOWN
    gigabytes = total_bytes / (1 << 30)
    if gigabytes < 16:
        return "<16G"
    if gigabytes < 32:
        return "16-32G"
    if gigabytes < 64:
        return "32-64G"
    return "64G+"


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _total_ram_bytes() -> int | None:
    """Installed physical RAM (Windows: ``GlobalMemoryStatusEx``; POSIX: ``os.sysconf``)."""
    if sys.platform.startswith("win"):
        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        try:
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):  # type: ignore[attr-defined]
                return int(status.ullTotalPhys)
        except (OSError, AttributeError):
            return None
        return None
    try:
        return int(os.sysconf("SC_PAGE_SIZE")) * int(os.sysconf("SC_PHYS_PAGES"))
    except (ValueError, OSError, AttributeError):
        return None


# WHY: this run_resources prop's schema only takes ssd/hdd/network/unknown, decided here from the
# IOCTL_STORAGE_QUERY_PROPERTY / StorageDeviceSeekPenaltyProperty Windows specification
# (winioctl.h): a rotational disk reports a seek penalty, an SSD does not; read-only, no admin
# token needed.
_IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
_STORAGE_DEVICE_SEEK_PENALTY_PROPERTY = 7
_PROPERTY_STANDARD_QUERY = 0
_DRIVE_REMOTE = 4
_GENERIC_READ = 0x80000000
_FILE_SHARE_READ_WRITE = 0x1 | 0x2
_OPEN_EXISTING = 3


class _StoragePropertyQuery(ctypes.Structure):
    _fields_ = [
        ("PropertyId", ctypes.c_int),
        ("QueryType", ctypes.c_int),
        ("AdditionalParameters", ctypes.c_byte * 1),
    ]


class _DeviceSeekPenaltyDescriptor(ctypes.Structure):
    _fields_ = [("Version", ctypes.c_ulong), ("Size", ctypes.c_ulong), ("IncursSeekPenalty", ctypes.c_byte)]


def _windows_disk_kind(path: Path) -> str:
    """``ssd``/``hdd``/``network``/``unknown`` for the drive holding ``path``.

    ``GetDriveTypeW`` answers network drives outright; a local drive is probed with
    ``DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY)`` for its seek-penalty flag, the same signal
    Windows itself uses to tell a rotational disk from an SSD, without an elevated token and
    without running an external tool (the item's own "no slow process" requirement).
    """
    try:
        drive, _tail = os.path.splitdrive(str(Path(path).resolve()))
        if not drive:
            return UNKNOWN
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        if kernel32.GetDriveTypeW(ctypes.c_wchar_p(drive + "\\")) == _DRIVE_REMOTE:
            return "network"
        handle = kernel32.CreateFileW(
            ctypes.c_wchar_p(f"\\\\.\\{drive}"),
            _GENERIC_READ,
            _FILE_SHARE_READ_WRITE,
            None,
            _OPEN_EXISTING,
            0,
            None,
        )
        if handle in (0, -1):
            return UNKNOWN
        try:
            query = _StoragePropertyQuery(_STORAGE_DEVICE_SEEK_PENALTY_PROPERTY, _PROPERTY_STANDARD_QUERY, (ctypes.c_byte * 1)(0))
            descriptor = _DeviceSeekPenaltyDescriptor()
            returned = ctypes.c_ulong(0)
            ok = kernel32.DeviceIoControl(
                handle,
                _IOCTL_STORAGE_QUERY_PROPERTY,
                ctypes.byref(query),
                ctypes.sizeof(query),
                ctypes.byref(descriptor),
                ctypes.sizeof(descriptor),
                ctypes.byref(returned),
                None,
            )
            if not ok:
                return UNKNOWN
            return "hdd" if descriptor.IncursSeekPenalty else "ssd"
        finally:
            kernel32.CloseHandle(handle)
    except OSError:
        return UNKNOWN


def disk_kind(path: Path) -> str:
    """``ssd``/``hdd``/``network``/``unknown`` for the drive holding ``path`` (Windows only so far)."""
    if sys.platform.startswith("win"):
        return _windows_disk_kind(path)
    return UNKNOWN


def av_realtime_on_output(output_dir: Path) -> str:
    """Windows Defender real-time protection state for ``output_dir``: ``on``/``off``/``excluded``/
    ``unknown``. Reads two registry values a standard (non-admin) user can read; never runs a
    process, and any registry error (Defender absent, another AV product, access denied) is
    ``unknown`` rather than a run failure."""
    if not sys.platform.startswith("win"):
        return UNKNOWN
    try:
        import winreg
    except ImportError:  # pragma: no cover - only missing off Windows
        return UNKNOWN
    try:
        base = r"SOFTWARE\Microsoft\Windows Defender"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + r"\Real-Time Protection") as key:
            disabled, _kind = winreg.QueryValueEx(key, "DisableRealtimeMonitoring")
        if disabled:
            return "off"
        resolved = str(Path(output_dir).resolve()).lower()
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + r"\Exclusions\Paths") as excl_key:
                index = 0
                while True:
                    try:
                        excluded_path, _value, _kind = winreg.EnumValue(excl_key, index)
                    except OSError:
                        break
                    if resolved.startswith(excluded_path.strip().lower().rstrip("\\")):
                        return "excluded"
                    index += 1
        except OSError:
            pass
        return "on"
    except OSError:
        return UNKNOWN


def collect_run_resources(
    source_root: Path,
    output_dir: Path,
    *,
    disk_kind_of: Callable[[Path], str] = disk_kind,
    cpu_count: Callable[[], int | None] = os.cpu_count,
    total_ram_bytes: Callable[[], int | None] = _total_ram_bytes,
    av_state_of: Callable[[Path], str] = av_realtime_on_output,
) -> dict[str, str]:
    """``run_resources`` props for a run's ``run_started``: every probe is best-effort and this
    function itself never raises, so a probe failure never fails the run (callers inject the
    probes in tests instead of stubbing the OS)."""

    def safe(probe: Callable[[], str]) -> str:
        try:
            return probe()
        except Exception:
            # WHY: this run_resources schema's probes must never fail the run they report on, so
            # any probe exception here is swallowed to the "unknown" bucket instead of raised.
            return UNKNOWN

    return {
        "cpu_bucket": safe(lambda: cpu_bucket(cpu_count())),
        "ram_bucket": safe(lambda: ram_bucket(total_ram_bytes())),
        "source_disk": safe(lambda: disk_kind_of(source_root)),
        "output_disk": safe(lambda: disk_kind_of(output_dir)),
        "av_realtime_on_output": safe(lambda: av_state_of(output_dir)),
    }
