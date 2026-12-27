"""A run that began again in the output folder of a finished one and did not reach its end.

Its stages replaced a part of the outputs, while the summary and the report are still those of the finished run.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from ..failures import INTERRUPTED, Failure, known_failure
from .plan.clock import parse_utc
from .progress import (
    RUN_PROGRESS_FILE_NAME,
    load_run_progress_view,
    read_run_progress,
)

RERUN_STOPPED, RERUN_RUNNING = "rerun-stopped", "rerun-running"
"""Outcomes of a finished run, in whose folder a later run stopped or is at work."""
EARLIER_RESULT_NOTICE = "이 결과가 나온 뒤 같은 출력 폴더에서 다시 시작한 처리가 끝나지 않았습니다."
_MIXED = "앞 처리의 결과와 새 처리의 결과가 섞여 있을 수 있으니 이 결과로 판단하지 마세요."
_AFTER_STOP = f"{_MIXED} 멈춘 처리를 ‘이어서 실행’으로 끝내거나 새 출력 폴더에 다시 처리한 뒤 보고서를 다시 만드세요."
_WHILE_RUNNING = f"{_MIXED} 처리가 끝난 뒤 보고서를 다시 만드세요."
OUTCOME_LABEL, CHECK_LABEL = "처리 결과", "누락 위험 점검"
"""The rows of the automatic report that judge the run."""
_TITLE = re.compile(r"^# .*$", re.MULTILINE)


@lru_cache(maxsize=1024)
def _has_ended(progress_file: str, _changed: int, _size: int) -> bool:
    """Whether the last run of a folder reached its end; asked again only for a file that changed since.

    A file that another program holds for a moment raises, because an answer would be kept."""
    progress = read_run_progress(Path(progress_file).parent)
    if progress is None:
        raise BlockingIOError(progress_file)
    return progress.get("status") in {"completed", "cancelled"}


def later_unfinished_run(summary: Mapping[str, object], output_dir: Path) -> dict[str, object] | None:
    """The progress of a run in ``output_dir`` that is not the one of ``summary`` and wrote no summary of its own."""
    file = output_dir / RUN_PROGRESS_FILE_NAME
    try:
        info = file.stat()
        if _has_ended(str(file), info.st_mtime_ns, info.st_size):
            return None
    except OSError:
        return None
    progress = load_run_progress_view(output_dir)
    plan = progress.get("plan") if progress is not None else None
    if progress is None or not isinstance(plan, Mapping) or progress["status"] in {"completed", "cancelled"}:
        return None
    recorded = summary.get("plan")
    own = recorded.get("started_at") if isinstance(recorded, Mapping) else None
    began, written = parse_utc(plan.get("started_at")), parse_utc(summary.get("generated_at"))
    # WHY: provenance: the clock of the PC can be set back between two runs, so another start time is another run.
    if own and own != plan.get("started_at"):
        return progress
    return progress if began is not None and written is not None and began > written else None


def later_run_outcome(progress: Mapping[str, object]) -> str:
    """The outcome that the finished run of the folder has now."""
    return RERUN_RUNNING if progress["status"] == "running" else RERUN_STOPPED


def later_run_failure(progress: Mapping[str, object]) -> Failure:
    """What the results of the earlier run are worth while the later one has not ended, and why it stopped."""
    code = later_run_outcome(progress)
    if code == RERUN_RUNNING:
        return {"code": code, "cause": EARLIER_RESULT_NOTICE, "action": _WHILE_RUNNING}
    error = progress.get("error")
    failure = error.get("failure") if isinstance(error, Mapping) else None
    cause = (failure if isinstance(failure, Mapping) else known_failure(INTERRUPTED))["cause"]
    return {"code": code, "cause": f"{EARLIER_RESULT_NOTICE} {cause}", "action": _AFTER_STOP}


def mark_earlier_report(report: Path) -> None:
    """Take the verdicts out of the report of the earlier run; the report stage of this run writes a new one.

    It is done before the first output changes, so a run that is killed leaves no report that calls the folder complete."""
    if not report.is_file():
        return
    text = report.read_text(encoding="utf-8", errors="surrogateescape")
    if EARLIER_RESULT_NOTICE in text:
        return
    for label in (OUTCOME_LABEL, CHECK_LABEL):
        # WHY: format: the table of file places at the end of the report has a row of the same name.
        text = re.sub(rf"^\| {label} \|.*$", f"| {label} | {EARLIER_RESULT_NOTICE} |", text, count=1, flags=re.MULTILINE)
    title = _TITLE.search(text)
    at = title.end() if title else 0
    report.write_text(
        f"{text[:at]}\n\n> **{EARLIER_RESULT_NOTICE} {_AFTER_STOP}**\n{text[at:]}", encoding="utf-8", errors="surrogateescape"
    )
