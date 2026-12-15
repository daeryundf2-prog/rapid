"""Select the JSONL viewer scanner shared by sorts and filters."""

from __future__ import annotations

from types import ModuleType

from ...core.native_engines import PYTHON, viewer_scan_selection, warn_fallback_notice


def native_scanner(*, for_filter: bool = False) -> ModuleType | None:
    requested, module, reason = viewer_scan_selection(for_filter=for_filter)
    if module is not None or requested == PYTHON:
        return module
    detail = (
        "실행 감사의 tool_build.native_engines에서 viewer_filter 선택 사유를 확인할 수 있습니다."
        if for_filter else "완료된 정렬 페이지의 sort.engine에서 인덱스를 만든 엔진을 확인할 수 있습니다."
    )
    warn_fallback_notice(
        f"뷰어 스캔은 Python 엔진으로 처리합니다({reason}). "
        "RAPIDTRIAGE_VIEWER_SCAN_ENGINE 설정값은 auto, python, rust입니다. "
        f"{detail}"
    )
    return None
