"""A run that began again in the output folder of a finished one and did not end complete.

Its stages replaced the outputs, or a part of them, while the row and the summary at hand are still those of the finished run.
"""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from ..failures import INTERRUPTED, Failure, known_failure
from ..run_summary_file import RUN_SUMMARY_NAME
from .plan.clock import parse_utc
from .plan.status import recorded_plan_outcome
from .progress import (
    RUN_PROGRESS_FILE_NAME,
    load_run_progress_view,
    read_run_progress,
)

RERUN_STOPPED, RERUN_RUNNING, STATE_UNKNOWN = "rerun-stopped", "rerun-running", "state-unknown"
"""Outcomes of a finished run, in whose folder a later run stopped or is at work, or whose folder cannot be read now."""
EARLIER_RESULT_NOTICE = "이 결과가 나온 뒤 같은 출력 폴더에서 다시 시작한 처리가 끝나지 않았습니다."
_MIXED = "앞 처리의 결과와 새 처리의 결과가 섞여 있을 수 있으니 이 결과로 판단하지 마세요."
_AFTER_STOP = f"{_MIXED} 멈춘 처리를 ‘이어서 실행’으로 끝내거나 새 출력 폴더에 다시 처리한 뒤 보고서를 다시 만드세요."
_WHILE_RUNNING = f"{_MIXED} 처리가 끝난 뒤 보고서를 다시 만드세요."
_REPLACED = "이 결과가 나온 뒤 같은 출력 폴더에서 다시 처리했고, 그 처리는 일부 단계를 끝내지 못했습니다."
_AFTER_PARTIAL = "폴더에는 새 처리의 결과가 들어 있습니다. 처리 목록에서 새 처리를 열어 ‘처리 문제’를 확인하세요."
_ENDED = frozenset({"completed", "cancelled"})
UNKNOWN_STATE_NOTICE = "이 폴더의 처리 상태를 확인하지 못했습니다."
_UNKNOWN_ACTION = (
    "뒤에 다시 시작한 처리가 있었는지, 결과가 모두 있는지 알 수 없습니다. 결과 폴더가 있는 드라이브가 연결되어 있는지, "
    "폴더를 옮기거나 다른 프로그램이 열고 있지 않은지 확인하세요."
)
_READ_AGAIN_SECONDS = (0.2, 0.8)
OUTCOME_LABEL, CHECK_LABEL = "처리 결과", "누락 위험 점검"
"""The rows of the automatic report that judge the run."""
_TITLE = re.compile(r"^# .*$", re.MULTILINE)


@lru_cache(maxsize=1024)
def _how_it_ended(progress_file: str, _changed: int, _size: int) -> tuple[object, object] | None:
    """The start time and outcome of the last run of a folder when it ended; asked again only for a file that changed since.

    A file that another program holds for a moment raises, because an answer would be kept."""
    progress = read_run_progress(Path(progress_file).parent)
    if progress is None:
        raise BlockingIOError(progress_file)
    plan = progress.get("plan")
    if progress.get("status") not in _ENDED or not isinstance(plan, Mapping):
        return None
    return plan.get("started_at"), "cancelled" if progress["status"] == "cancelled" else recorded_plan_outcome(plan)


def later_unfinished_run(
    summary: Mapping[str, object], output_dir: Path, *, wait: bool = False
) -> dict[str, object] | None:
    """The progress of a run in ``output_dir`` that is not the one of ``summary`` and did not end complete.

    ``{"status": STATE_UNKNOWN}`` when the results or the progress file cannot be read; ``wait`` reads again before it says so,
    for a report, which stays as it was written."""
    for seconds in (*(_READ_AGAIN_SECONDS if wait else ()), 0):
        try:
            return _later_unfinished_run(summary, output_dir)
        except OSError:
            time.sleep(seconds)
    return {"status": STATE_UNKNOWN}


def _later_unfinished_run(summary: Mapping[str, object], output_dir: Path) -> dict[str, object] | None:
    file = output_dir / RUN_PROGRESS_FILE_NAME
    try:
        info = file.stat()
    except FileNotFoundError:
        outputs = summary.get("outputs")
        files = outputs.get("files") if isinstance(outputs, Mapping) else None
        # WHY: provenance: a report can make the folder anew after it was moved away; without results in it nothing is known.
        if not any((output_dir / name).is_file() for name in (RUN_SUMMARY_NAME, Path(str(files or "")).name) if name):
            raise
        return None
    ended = _how_it_ended(str(file), info.st_mtime_ns, info.st_size)
    if ended is not None and (ended[1] in {None, "complete"} or not _is_later(ended[0], summary)):
        return None
    progress = load_run_progress_view(output_dir)
    if progress is None:
        raise BlockingIOError(str(file))
    plan = progress.get("plan")
    if not isinstance(plan, Mapping) or ended is None and progress["status"] in _ENDED:
        return None
    return progress if _is_later(plan.get("started_at"), summary) else None


def _is_later(started_at: object, summary: Mapping[str, object]) -> bool:
    recorded = summary.get("plan")
    own = recorded.get("started_at") if isinstance(recorded, Mapping) else None
    # WHY: provenance: the clock of the PC can be set back between two runs or during one, so only the start time tells a run apart.
    if own:
        return own != started_at
    began, written = parse_utc(started_at), parse_utc(summary.get("generated_at"))
    return began is not None and written is not None and began > written


def later_run_outcome(progress: Mapping[str, object]) -> str:
    """The outcome that the finished run of the folder has now."""
    return {"running": RERUN_RUNNING, STATE_UNKNOWN: STATE_UNKNOWN, "completed": "partial"}.get(str(progress["status"]), RERUN_STOPPED)


def later_run_failure(progress: Mapping[str, object]) -> Failure:
    """What the results of the earlier run are worth while the later one has not ended, and why it stopped."""
    code = later_run_outcome(progress)
    if code == STATE_UNKNOWN:
        return {"code": code, "cause": UNKNOWN_STATE_NOTICE, "action": _UNKNOWN_ACTION}
    if code == RERUN_RUNNING:
        return {"code": code, "cause": EARLIER_RESULT_NOTICE, "action": _WHILE_RUNNING}
    if code == "partial":
        return {"code": code, "cause": _REPLACED, "action": _AFTER_PARTIAL}
    if progress["status"] == "cancelled":
        return {"code": code, "cause": f"{EARLIER_RESULT_NOTICE} 사용자가 그 처리를 취소했습니다.", "action": _AFTER_STOP}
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
