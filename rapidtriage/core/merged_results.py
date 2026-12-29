"""Results that a version before 2026-12-27 merged on ``--resume`` from the changed evidence files alone.

It collected the added and changed files in a folder of their own and put the rows beside those of the earlier run. Rows
that need more than one file were lost or wrong, and ``rapidtriage-files.json`` lost its ``inventory``. A changed input is
collected from the start since then; this module finds such older results, so that nobody reads them as complete.
"""

from __future__ import annotations

import json
import logging
import shutil
import uuid
from collections.abc import Mapping
from pathlib import Path

from .run_summary_file import RUN_SUMMARY_NAME, read_run_summary_bytes

LOGGER = logging.getLogger(__name__)

MERGED_RESULT_KEY = "incremental_delta"
"""Marks a stage output that was merged."""
MERGE_MANIFEST_NAME = "rapidtriage-run-evidence-delta.json"
MERGE_SCOPE_NAME = "rapidtriage-incremental-delta-scope.json"
"""Written when a merge starts; the manifest only when its run ends."""
_WORK_FOLDER, _STARTED = "rapidtriage-run-replaces-merged", "started.txt"
"""There while a run replaces merged results: until its summary is written, some outputs can still be the merged ones.
No evidence walk reads a folder of this prefix (``files.output_dirs``) when the output lies in the evidence."""
_MERGE_LEFTOVERS = (MERGE_MANIFEST_NAME, MERGE_SCOPE_NAME, "incremental-delta-scope")
MERGED_RESULT_NOTICE = (
    "증거가 바뀐 뒤 이전 버전으로 이어서 처리한 결과입니다. 파일과 기록이 빠졌거나 틀릴 수 있습니다. "
    "새 출력 폴더에 처음부터 다시 처리하세요."
)


def is_merged_result(output_dir: Path, summary_time: object = None) -> bool:
    """Whether results of a run folder were merged; a later resume on unchanged evidence kept such results.

    ``summary_time``: ``generated_at`` of the summary they are shown with."""
    if _being_replaced(output_dir, summary_time):
        return True
    # WHY: provenance: a full run of an earlier version left the files of the merge before it beside whole outputs,
    # so an output must carry the mark too. The small provider outputs are read before the file list.
    return any((output_dir / name).is_file() for name in (MERGE_MANIFEST_NAME, MERGE_SCOPE_NAME)) and any(
        _is_marked(path)
        for path in (*sorted((output_dir / "artifacts").glob("*.json")), output_dir / "rapidtriage-files.json")
    )


def holds_input(source: Path, output_dir: Path) -> bool:
    """Whether removing the previous merge's leftovers would remove the evidence itself."""
    resolved = source.resolve()
    return any(resolved.is_relative_to((output_dir / name).resolve()) for name in (*_MERGE_LEFTOVERS, _WORK_FOLDER))


def start_reading_again(output_dir: Path) -> bool:
    """Prepare a folder for new outputs; whether it holds merged ones, which stay marked until a newer summary is written.

    WHY: evidence: what the merge left lies in the evidence when the output folder does, so it goes before anything is read."""
    merged = is_merged_result(output_dir)
    # WHY: a folder name alone does not establish that the evidence inside was staged by an earlier merge.
    if not merged and not any((output_dir / name).is_file() for name in (MERGE_MANIFEST_NAME, MERGE_SCOPE_NAME)):
        return False
    if merged:
        started = output_dir / _WORK_FOLDER / _STARTED
        started.parent.mkdir(exist_ok=True)
        if not started.exists():
            started.write_text(json.dumps({"replaces": _summary_time(output_dir)}), encoding="utf-8")
    for name in _MERGE_LEFTOVERS:
        _remove_leftover(output_dir / name, output_dir / _WORK_FOLDER)
    return merged


def end_reading_again(output_dir: Path) -> None:
    """The summary and the report of the new outputs are written."""
    folder = output_dir / _WORK_FOLDER
    if not (folder / _STARTED).is_file():
        return
    try:
        (folder / _STARTED).unlink(missing_ok=True)
        if folder.is_dir():
            shutil.rmtree(folder)
    except OSError as exc:
        LOGGER.warning("the work folder %s stays: %s", folder, exc)


def _summary_time(output_dir: Path) -> object:
    try:
        return json.loads(read_run_summary_bytes(output_dir / RUN_SUMMARY_NAME)).get("generated_at")
    except (OSError, ValueError, AttributeError):
        return None


def _being_replaced(output_dir: Path, summary_time: object) -> bool:
    """Whether a run began to replace the merged results and has not written its summary: ``summary_time`` is still theirs."""
    started = output_dir / _WORK_FOLDER / _STARTED
    if not started.is_file():
        return False
    try:
        replaced = json.loads(started.read_text(encoding="utf-8"))["replaces"]
    except (OSError, ValueError, KeyError, TypeError):
        return True
    return summary_time is None or summary_time == replaced


def _is_marked(path: Path) -> bool:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(payload, Mapping) and MERGED_RESULT_KEY in payload


def _remove_leftover(path: Path, work_folder: Path) -> None:
    try:
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
    except OSError as exc:
        # WHY: evidence: the merge linked its files to the evidence, so making a read-only one deletable would change the
        # evidence file. It is put where no evidence walk looks.
        LOGGER.warning("leftover %s of an earlier merge cannot be deleted: %s", path, exc)
        try:
            work_folder.mkdir(exist_ok=True)
            path.rename(work_folder / f"{path.name}-{uuid.uuid4().hex[:8]}")
        except OSError as held:
            LOGGER.warning("leftover %s of an earlier merge cannot be put away: %s", path, held)
