"""Select the JSONL viewer scanner shared by sorts and filters."""

from __future__ import annotations

import os
from types import ModuleType

from ...core.native_engines import (
    requested_engine,
    stale_build_problem,
    warn_fallback_notice,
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
    warn_fallback_notice(
        f"뷰어 스캔은 Python 엔진으로 처리합니다({reason}). "
        "RAPIDTRIAGE_VIEWER_SCAN_ENGINE 설정값은 auto, python, rust입니다. "
        "완료된 정렬 페이지의 sort.engine에서 인덱스를 만든 엔진을 확인할 수 있습니다."
    )
    return None
