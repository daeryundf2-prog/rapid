"""Keep the access times of evidence files when this tool reads them."""

from __future__ import annotations

import sys


def keep_access_times() -> None:
    """Ask macOS not to note a read by this process or by a program it starts; does nothing on other systems.

    A memory map is noted all the same: see ``read_or_map_source`` in ``artifacts/_shared.py``."""
    if sys.platform != "darwin":
        return
    import ctypes

    # WHY: format: IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_PROCESS and IOPOL_ATIME_UPDATES_OFF of sys/resource.h.
    ctypes.CDLL(None).setiopolicy_np(2, 0, 1)
