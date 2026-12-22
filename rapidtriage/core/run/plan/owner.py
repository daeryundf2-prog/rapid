"""Identity and liveness of the process that owns a run."""

from __future__ import annotations

import os
import time
from collections.abc import Mapping

from .catalog import BOOT_ID_TOLERANCE_SECONDS, HEARTBEAT_STALE_SECONDS

# --- process ownership (same shape as api/app/analyses.py ``_owner``) ----------


def boot_id() -> int:
    """Approximate boot time (epoch seconds); changes across reboots."""
    return int(time.time() - time.monotonic())


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return kernel32.GetLastError() == 5  # access denied: the process exists
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def owner_record() -> dict[str, object]:
    return {"pid": os.getpid(), "boot_id": boot_id(), "heartbeat_at": time.time()}


def orphan_reason(owner: object, *, now: float | None = None, active_here: bool = False) -> str | None:
    """Why a running progress file's owner can no longer finish it (``None``: still owned)."""
    if active_here:
        return None
    if not isinstance(owner, Mapping):
        return "owner-missing"
    now = time.time() if now is None else now
    try:
        pid = int(owner.get("pid") or 0)
        owner_boot = int(owner.get("boot_id") or 0)
        heartbeat = float(owner.get("heartbeat_at") or 0.0)
    except (TypeError, ValueError):
        return "owner-invalid"
    if abs(owner_boot - boot_id()) > BOOT_ID_TOLERANCE_SECONDS:
        return "rebooted"
    if pid == os.getpid():
        return "not-active-in-owner"
    if not pid_alive(pid):
        return "owner-dead"
    if now - heartbeat > HEARTBEAT_STALE_SECONDS * 4:
        # Alive pid but silent for 6 minutes: the pid was reused or the run hung.
        return "heartbeat-stale"
    return None
