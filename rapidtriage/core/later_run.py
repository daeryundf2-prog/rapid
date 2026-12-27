"""A run that began again in the output folder of a finished one and did not reach its end.

Its stages replaced a part of the outputs, while the summary and the report are still those of the finished run.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from .failures import INTERRUPTED, known_failure
from .run.plan.clock import parse_utc
from .run.progress import load_run_progress_view

OWN_PLAN_START = "summary_plan_started_at"
"""In the plan of a later run that stands in an imported summary: when the run that wrote the summary began."""
EARLIER_RESULT_NOTICE = "이 결과가 나온 뒤 같은 출력 폴더에서 다시 시작한 처리가 끝나지 않았습니다."
_MIXED = (
    "앞 처리의 결과와 새 처리의 결과가 섞여 있을 수 있으니 이 결과로 판단하지 마세요. "
    "‘이어서 실행’으로 처리를 끝낸 뒤 보고서를 다시 만드세요."
)
OUTCOME_LABEL, CHECK_LABEL = "처리 결과", "누락 위험 점검"
"""The rows of the automatic report that judge the run."""
_VERDICT_ROW = re.compile(rf"^\| ({OUTCOME_LABEL}|{CHECK_LABEL}) \|.*$", re.MULTILINE)
_TITLE = re.compile(r"^# .*$", re.MULTILINE)


def later_unfinished_run(summary: Mapping[str, object], output_dir: Path) -> dict[str, object] | None:
    """The progress of a run in ``output_dir`` that is not the one of ``summary`` and wrote no summary of its own."""
    progress = load_run_progress_view(output_dir)
    plan = progress.get("plan") if progress is not None else None
    if progress is None or not isinstance(plan, Mapping) or progress["status"] in {"completed", "cancelled"}:
        return None
    recorded = summary.get("plan")
    own = recorded if isinstance(recorded, Mapping) else {}
    began, written = parse_utc(plan.get("started_at")), parse_utc(summary.get("generated_at"))
    # WHY: provenance: the clock of the PC can be set back between two runs, so another start time is another run.
    if own.get("started_at") and own.get(OWN_PLAN_START, own["started_at"]) != plan.get("started_at"):
        return progress
    return progress if began is not None and written is not None and began > written else None


def later_run_notice(progress: Mapping[str, object]) -> str:
    """What the results of the earlier run are worth while the later one has not ended, and why it stopped."""
    cause = ""
    if progress["status"] != "running":
        error = progress.get("error")
        failure = error.get("failure") if isinstance(error, Mapping) else None
        cause = f" {(failure if isinstance(failure, Mapping) else known_failure(INTERRUPTED))['cause']}"
    return f"{EARLIER_RESULT_NOTICE}{cause} {_MIXED}"


def mark_earlier_report(report: Path) -> None:
    """Take the verdicts out of the report of the earlier run; the report stage of this run writes a new one.

    It is done before the first output changes, so a run that is killed leaves no report that calls the folder complete."""
    if not report.is_file():
        return
    text = report.read_text(encoding="utf-8", errors="surrogateescape")
    if EARLIER_RESULT_NOTICE in text:
        return
    text = _VERDICT_ROW.sub(rf"| \1 | {EARLIER_RESULT_NOTICE} |", text)
    title = _TITLE.search(text)
    at = title.end() if title else 0
    report.write_text(
        f"{text[:at]}\n\n> **{EARLIER_RESULT_NOTICE} {_MIXED}**\n{text[at:]}", encoding="utf-8", errors="surrogateescape"
    )
