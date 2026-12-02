"""Select the JSONL viewer scanner shared by sorts and filters."""

from __future__ import annotations

import os
from types import ModuleType

from ...core.native_engines import (
    requested_engine,
    stale_build_problem,
    warn_auto_fallback,
)


def native_scanner() -> ModuleType | None:
    engine = requested_engine(os.environ.get("RAPIDTRIAGE_VIEWER_SCAN_ENGINE"))
    if engine == "python":
        return None

    from ...core.native_accel import extension

    module = extension()
    if engine not in {"auto", "rust"}:
        reason = f"unknown RAPIDTRIAGE_VIEWER_SCAN_ENGINE={engine!r}"
    elif module is None or not hasattr(module, "SortKeyScan"):
        reason = "rapidcore_native viewer scanner unavailable"
    else:
        reason = stale_build_problem("rapidcore", module)
        if not reason:
            return module
    warn_auto_fallback("viewer scan", reason)
    return None
