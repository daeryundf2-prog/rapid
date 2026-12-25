"""Run memory-cap resolution and enforcement."""

from __future__ import annotations

import os
import sys
from collections.abc import (
    Mapping,
    Sequence,
)
from typing import Any

from .constants import MEMORY_CAP_ENV
from .profiles import RunModeError

__all__ = [
    "DEFAULT_MEMORY_CAP_FALLBACK_BYTES",
    "DEFAULT_MEMORY_CAP_RAM_FRACTION",
    "MemoryCapExceeded",
    "available_memory_bytes",
    "current_memory_rss_bytes",
    "enforce_memory_cap",
    "memory_cap_ledger",
    "memory_cap_source",
    "memory_cap_stage_check_row",
    "physical_memory_bytes",
    "resolve_memory_cap_bytes",
]


# Default run memory cap when neither --memory-cap-bytes nor the environment
# variable sets one: half of physical RAM (run-pipeline-mitigations I13),
# or 16 GiB when physical RAM cannot be read.
DEFAULT_MEMORY_CAP_RAM_FRACTION = 0.5
DEFAULT_MEMORY_CAP_FALLBACK_BYTES = 16 * 1024**3


class MemoryCapExceeded(RunModeError):
    """Run RSS crossed the memory cap at a stage/provider boundary (fail fast)."""

    code = "memory-cap"

    def __init__(self, message: str, *, stage: str, row: Mapping[str, object]) -> None:
        super().__init__(message)
        self.stage = stage
        self.row = dict(row)


def _windows_memory_status() -> Any:
    """``MEMORYSTATUSEX`` of this PC, ``None`` when Windows does not answer."""
    import ctypes
    from ctypes import wintypes

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", wintypes.DWORD),
            ("dwMemoryLoad", wintypes.DWORD),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    status = MEMORYSTATUSEX()
    status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    try:
        return status if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)) else None
    except Exception:
        return None


def physical_memory_bytes() -> int:
    """Installed physical RAM in bytes (0 when it cannot be determined)."""
    if sys.platform == "win32":
        status = _windows_memory_status()
        return int(status.ullTotalPhys) if status is not None else 0
    try:
        return int(os.sysconf("SC_PAGE_SIZE")) * int(os.sysconf("SC_PHYS_PAGES"))
    except (AttributeError, OSError, ValueError):
        return 0


def default_memory_cap_bytes() -> int:
    physical = physical_memory_bytes()
    if physical <= 0:
        return DEFAULT_MEMORY_CAP_FALLBACK_BYTES
    return int(physical * DEFAULT_MEMORY_CAP_RAM_FRACTION)


def memory_cap_source(argument_value: int) -> str:
    """Where ``resolve_memory_cap_bytes`` took the cap from."""
    if argument_value > 0:
        return "argument"
    raw_value = os.environ.get(MEMORY_CAP_ENV, "").strip()
    if raw_value:
        try:
            int(raw_value)
            return "environment"
        except ValueError:
            pass
    return "default-physical-ram-fraction"


def available_memory_bytes() -> int:
    """Memory this PC can still hand out: free RAM, on Windows also below the commit limit (0 when unknown)."""
    if sys.platform == "win32":
        status = _windows_memory_status()
        return min(int(status.ullAvailPhys), int(status.ullAvailPageFile)) if status is not None else 0
    try:
        return int(os.sysconf("SC_PAGE_SIZE")) * int(os.sysconf("SC_AVPHYS_PAGES"))
    except (AttributeError, OSError, ValueError):
        return 0


def resolve_memory_cap_bytes(argument_value: int) -> int:
    """Effective run memory cap.

    ``--memory-cap-bytes`` wins, then ``RAPIDTRIAGE_MEMORY_CAP_BYTES``
    (``0`` there disables the cap explicitly); otherwise half of physical
    RAM (16 GiB fallback when RAM cannot be read).
    """
    if argument_value > 0:
        return argument_value
    raw_value = os.environ.get(MEMORY_CAP_ENV, "").strip()
    if raw_value:
        try:
            return max(0, int(raw_value))
        except ValueError:
            pass
    return default_memory_cap_bytes()


def _windows_process_memory() -> tuple[int, int]:
    """(working set, peak working set) of this process on Windows."""
    import ctypes
    from ctypes import wintypes

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    counters = PROCESS_MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
    get_info = ctypes.windll.psapi.GetProcessMemoryInfo
    get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
    get_info.restype = wintypes.BOOL
    handle = ctypes.windll.kernel32.GetCurrentProcess()
    if not get_info(handle, ctypes.byref(counters), counters.cb):
        return 0, 0
    return int(counters.WorkingSetSize), int(counters.PeakWorkingSetSize)


def current_memory_rss_bytes() -> int:
    """Resident set size of this process now (macOS: ``ru_maxrss``, i.e. the high-water mark)."""
    if sys.platform == "win32":
        try:
            return _windows_process_memory()[0]
        except Exception:
            return 0
    try:
        # WHY: ru_maxrss of a new Linux process starts at the peak of the process that started it (getrusage(2)), so each
        # collector process counted the whole parent again and a run over small evidence stopped at the memory cap.
        with open("/proc/self/statm", encoding="ascii") as handle:
            return int(handle.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        pass
    try:
        import resource

        rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except Exception:
        return 0
    if sys.platform == "darwin":
        return rss
    return rss * 1024


def enforce_memory_cap(
    stage: str, memory_cap_bytes: int, *, sequence: int = 0, worker_rss_bytes: int = 0
) -> dict[str, object]:
    """Fail the run when this process and its workers (``worker_rss_bytes``) hold more than the cap."""
    row = memory_cap_stage_check_row(
        stage, memory_cap_bytes, sequence=sequence, current_rss_bytes=current_memory_rss_bytes() + worker_rss_bytes
    )
    if row["over_cap"]:
        raise MemoryCapExceeded(
            f"memory cap exceeded at stage {stage}: current_rss_bytes={row['current_rss_bytes']} "
            f"cap_bytes={memory_cap_bytes} utilization_percent={row['utilization_percent']}",
            stage=stage,
            row=row,
        )
    return row


def memory_cap_stage_check_row(
    stage: str,
    memory_cap_bytes: int,
    *,
    sequence: int = 0,
    current_rss_bytes: int | None = None,
) -> dict[str, object]:
    current = current_memory_rss_bytes() if current_rss_bytes is None else current_rss_bytes
    cap_configured = memory_cap_bytes > 0
    return {
        "sequence": sequence,
        "stage": stage,
        "platform": sys.platform,
        "memory_cap_bytes": memory_cap_bytes,
        "current_rss_bytes": current,
        "utilization_percent": round((current / memory_cap_bytes) * 100, 2) if cap_configured else None,
        "cap_configured": cap_configured,
        "over_cap": cap_configured and current > memory_cap_bytes,
    }


def memory_cap_ledger(*, memory_cap_bytes: int, stage_checks: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """The memory readings of the run at its stage boundaries."""
    return {
        "platform": sys.platform,
        "memory_cap_bytes": memory_cap_bytes,
        "cap_configured": memory_cap_bytes > 0,
        "stage_check_count": len(stage_checks),
        "over_cap_stage_count": sum(1 for row in stage_checks if row.get("over_cap")),
        "stage_rows": [dict(row) for row in stage_checks],
    }
