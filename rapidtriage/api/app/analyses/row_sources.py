"""Read-only viewer access to the file an analysis result row names."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import TypedDict

from fastapi import HTTPException, Query

from ....core.jobs import RunJobStore
from .path_policy import _root_forms, confine_path, lexical_absolute_path
from .runner import read_analysis_row
from .scope import run_scope

# --- viewer access to analysis-row sources -------------------------------------------

# Path options a runner validated with ``RunScope.resolve_input_path`` at submit
# time whose files the result rows point into (vsc-compare/extract rows for
# deleted/modified files live inside the snapshot, outside the run roots).
ANALYSIS_SOURCE_ROOT_OPTIONS = ("snapshot_root", "volatility_output_dir")
ANALYSIS_SOURCE_SCOPE = "이 분석의 입력 루트"
ROW_LOCATOR_PATTERN = re.compile(r"^/rows/(\d{1,12})$")


class AnalysisRowRef(TypedDict):
    analysis_id: str | None
    locator: str | None


def analysis_row_ref(
    analysis_id: str | None = Query(
        default=None,
        max_length=64,
        description="분석 결과 행의 원본을 열 때: 분석 id (locator와 함께). 행 자신의 경로만 그 분석의 입력 루트 안에서 열린다.",
    ),
    locator: str | None = Query(default=None, max_length=32, description="분석 결과 행 로케이터 /rows/<record_index>"),
) -> AnalysisRowRef:
    """Optional ``analysis_id`` + ``locator`` query of the source viewer routes."""
    return {"analysis_id": analysis_id.strip() if analysis_id and analysis_id.strip() else None, "locator": locator}


def _row_path_forms(row: Mapping[str, object]) -> set[str]:
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    forms: set[str] = set()
    for value in (row.get("path"), details.get("source_path"), details.get("destination")):
        if isinstance(value, str) and value.strip() and os.path.isabs(value.strip()):
            forms.add(os.path.normcase(os.path.abspath(value.strip())))
    return forms


def resolve_analysis_row_source(
    store: RunJobStore,
    run_id: str,
    raw_path: str,
    *,
    analysis_id: str,
    locator: str,
    allow_directory: bool = False,
) -> Path:
    """Read-only viewer access to the file an analysis result row names.

    Only the row's own path (``path``/``details.source_path``/``details.destination``)
    is served, and only inside the analysis's validated input roots
    (``ANALYSIS_SOURCE_ROOT_OPTIONS``, re-confined to the run's input roots now)
    with the same lexical/link checks as the analysis (``confine_path`` +
    ``precheck_links``: links are never followed out). Arbitrary paths get no
    wider access.
    """
    match = ROW_LOCATOR_PATTERN.fullmatch(str(locator or "").strip())
    if match is None:
        raise HTTPException(status_code=400, detail="분석 행 로케이터는 /rows/<번호> 형식이어야 합니다")
    scope = run_scope(store, run_id, require_ready=False)
    found = read_analysis_row(scope.output_dir, analysis_id, int(match.group(1)))
    if found is None:
        raise HTTPException(status_code=404, detail="분석 결과 행을 찾을 수 없습니다")
    state, row = found
    lexical = lexical_absolute_path(raw_path, label="원본 파일")
    if os.path.normcase(lexical) not in _row_path_forms(row):
        raise HTTPException(status_code=403, detail="요청한 경로가 이 분석 결과 행의 경로가 아닙니다")
    options = state.get("options") if isinstance(state.get("options"), Mapping) else {}
    roots: list[Path] = []
    for key in ANALYSIS_SOURCE_ROOT_OPTIONS:
        value = options.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        try:
            root = scope.resolve_input_path(value, label="분석 입력 루트")
        except HTTPException:
            continue  # no longer an allowed input root: never served
        # The option as stored (lexical) and as resolved now: a row path spelled like
        # the option (a temp dir behind a symlink, a Windows 8.3 short name) is then
        # still walked by ``precheck_links`` from its own root, so a link inside it is
        # reported as a link instead of as an unrelated outside path.
        roots.extend(form for form in _root_forms([scope.locate(value), root, str(root)]) if form not in roots)
    if not roots:
        raise HTTPException(status_code=403, detail=f"원본 파일이 허용된 증거 루트와 {ANALYSIS_SOURCE_SCOPE} 밖에 있습니다: {lexical}")
    # WHY: evidence: the place where a path of a moved run is now was checked above, never the one that the row itself names.
    resolved = confine_path(scope.locate(lexical), roots, label="원본 파일", scope=ANALYSIS_SOURCE_SCOPE)
    if resolved.is_file() or (allow_directory and resolved.is_dir()):
        return resolved
    raise HTTPException(
        status_code=404,
        detail={"message": f"{ANALYSIS_SOURCE_SCOPE}에서 원본 파일을 찾을 수 없습니다", "path": str(resolved)},
    )
