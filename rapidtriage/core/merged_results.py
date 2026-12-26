"""Results that a version before 2026-12-27 merged on ``--resume`` from the changed evidence files alone.

It collected the added and changed files in a folder of their own and put the rows beside those of the earlier run. Rows
that need more than one file were lost or wrong, and ``rapidtriage-files.json`` lost its ``inventory``. A changed input is
collected from the start since then; this module finds such older results, so that nobody reads them as complete.
"""

from __future__ import annotations

import json
import logging
import shutil
from collections.abc import Mapping
from pathlib import Path

LOGGER = logging.getLogger(__name__)

MERGED_RESULT_KEY = "incremental_delta"
"""Marks a stage output that was merged."""
MERGE_MANIFEST_NAME = "rapidtriage-run-evidence-delta.json"
_MERGE_LEFTOVERS = (MERGE_MANIFEST_NAME, "rapidtriage-incremental-delta-scope.json", "incremental-delta-scope")
MERGED_RESULT_NOTICE = (
    "증거가 바뀐 뒤 이전 버전으로 이어서 처리한 결과입니다. 파일과 기록이 빠졌거나 틀릴 수 있습니다. "
    "새 출력 폴더에 처음부터 다시 처리하세요."
)


def is_merged_result(output_dir: Path) -> bool:
    """Whether the results of a run folder were merged; a later resume on unchanged evidence kept such results."""
    # WHY: provenance: a full run of an earlier version left the manifest of the merge before it beside whole outputs,
    # so an output must carry the mark too. The small provider outputs are read before the file list.
    return (output_dir / MERGE_MANIFEST_NAME).is_file() and any(
        _is_marked(path)
        for path in (*sorted((output_dir / "artifacts").glob("*.json")), output_dir / "rapidtriage-files.json")
    )


def _is_marked(path: Path) -> bool:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(payload, Mapping) and MERGED_RESULT_KEY in payload


def remove_merge_leftovers(output_dir: Path) -> None:
    """Delete what the merge wrote beside its results, once every output was written anew or was not merged."""
    for name in _MERGE_LEFTOVERS:
        path = output_dir / name
        try:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
        except OSError as exc:
            # WHY: evidence: the merge linked its files to the evidence, so making a read-only one deletable would change the
            # evidence file. No result is read from what stays.
            LOGGER.warning("leftover %s of an earlier merge stays: %s", path, exc)
