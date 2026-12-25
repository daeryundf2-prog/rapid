"""The ``triage-flags`` run step (plan viewer-families §3.1 "실행 지점" ①).

At the end of a new run (after ``persist``) the rule engine runs over the
run's own outputs and writes a fresh generation directory
``analyses/run-triage-flags-<UTC time>/`` inside the run output directory --
``flags.jsonl`` + ``summary.json`` first, the ``analysis.json`` state of kind
``triage-flags`` last -- so the API joins it exactly like a manually run
``triage-flags`` analysis and the analysis workbench lists it. A new
generation never writes over files an API reader may hold open (Windows); older
run-stage generations are removed afterwards (best effort). Nothing is written
outside the output directory.

A failure never fails the run: the step row reports ``failed_isolated`` with a
Korean warning and the generation keeps no ``analysis.json`` (no half result is
ever joined). A ``partial`` set (a source could not be read to its end) is
joined but the step reports a warning.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import shutil
import time
from collections.abc import Callable, Mapping
from pathlib import Path

from ..analysis_state import STATE_FILE_NAME
from ..artifact_profiles import payload_record_count
from ..json_safe import json_default
from ..provider_progress import stage_tick
from .engine import (
    FLAGS_FILE_NAME,
    Progress,
    TriageInputs,
    replace_with_retry,
    run_triage_flags,
)

LOGGER = logging.getLogger(__name__)

TRIAGE_ANALYSIS_KIND = "triage-flags"
TRIAGE_ANALYSIS_LABEL = "특이사항"
ANALYSIS_UNIT = "행 소스"
# Mirrors api.app.analyses (the core layer does not import the API package).
ANALYSES_DIR_NAME = "analyses"
ROWS_FILE_NAME = "rows.jsonl"
ANALYSIS_STATE_VERSION = "analysis-state-v1"
SUMMARY_STATE_KEYS = (
    "status",
    "coverage",
    "catalog_version",
    "rule_set",
    "flagged_rows",
    "flag_count",
    "rows_by_best_grade",
    "flags_by_grade",
    "by_rule",
    "rows_scanned",
    "skipped_sources",
    "suppressed",
    "rule_limits",
    "rule_errors",
    "not_evaluated",
    "incident_window",
    "elapsed_s",
    "limitation",
)


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _write_state(path: Path, state: Mapping[str, object]) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2, default=json_default) + "\n", encoding="utf-8", errors="backslashreplace")
        replace_with_retry(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def new_stage_analysis_id(root: Path, prefix: str) -> str:
    """``<prefix>-<UTC time>`` of no folder in ``root`` yet: two stages can start within one tick of the Windows clock."""
    while True:
        analysis_id = f"{prefix}-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%f')}"
        if not (root / analysis_id).exists():
            return analysis_id


def _remove_older_generations(root: Path, prefix: str, *, keep: str, unsuffixed: bool) -> None:
    """Delete earlier run-stage generations (best effort: one an API reader holds open stays until next time)."""
    try:
        children = [child for child in root.iterdir() if child.is_dir()]
    except OSError:
        return
    for child in children:
        if child.name != keep and (child.name.startswith(f"{prefix}-") or (unsuffixed and child.name == prefix)):
            shutil.rmtree(child, ignore_errors=True)


def stage_progress(
    label: str, sources: list[str], artifact_payloads: Mapping[str, Mapping[str, object]]
) -> Progress:
    """Adds every source an engine pass begins to ``sources`` and reports its rows to the run."""

    def rows(kind: str, done: int) -> None:
        payload = artifact_payloads.get(kind)
        stage_tick(f"{label} · {kind} 행", done, payload_record_count(payload) if payload is not None else None)

    return Progress(begin=lambda kind, _index, _count: sources.append(kind), rows=rows)


def limit_messages(summary: Mapping[str, object]) -> list[str]:
    """What the rules left out: flags over the cap and rows a rule did not compare."""
    messages: list[str] = []
    suppressed = summary.get("suppressed")
    if isinstance(suppressed, Mapping) and suppressed:
        listed = ", ".join(f"{rule_id} {count}건" for rule_id, count in sorted(suppressed.items()))
        messages.append(f"특이사항 상한을 넘어 표시하지 않음: {listed}")
    window = summary.get("incident_window")
    undetermined = window.get("zone_undetermined_times") if isinstance(window, Mapping) else None
    if undetermined:
        messages.append(f"시간대를 알 수 없어 사건 시간대 안인지 판정하지 못한 시각: {undetermined}건")
    limits = summary.get("rule_limits")
    if isinstance(limits, Mapping) and limits:
        for key, unit, text in (
            ("rows_not_fully_compared", "행", "비교 대상이 많아 일부만 비교한 규칙"),
            ("zone_undetermined_comparisons", "건", "한쪽 시각의 시간대를 알 수 없어 앞뒤를 판정하지 못한 비교"),
        ):
            listed = ", ".join(f"{rule_id} {entry[key]}{unit}" for rule_id, entry in sorted(limits.items()) if entry.get(key))
            if listed:
                messages.append(f"{text}: {listed}")
    return messages


def run_analysis_stage(
    output_dir: Path,
    engine: Callable[..., dict[str, object]],
    *,
    kind: str,
    label: str,
    output_name: str,
    progress_label: str,
    summary_keys: tuple[str, ...],
    failure_text: Callable[[Exception], str],
    results: Callable[[Mapping[str, object]], tuple[list[str], dict[str, object]]],
    logger: logging.Logger,
    unsuffixed_generations: bool = False,
    artifact_outputs: Mapping[str, Path],
    artifact_payloads: Mapping[str, Mapping[str, object]] | None,
    files_path: Path | None,
    files_payload: Mapping[str, object] | None,
) -> dict[str, object]:
    """Run ``engine`` over a run's outputs into a new ``analyses/run-<kind>-<time>/``; returns the run-summary step row.

    ``results`` gives the warnings and the step's own fields from the engine's summary;
    ``unsuffixed_generations`` also removes an older generation whose folder has no time in its name."""
    root = Path(output_dir) / ANALYSES_DIR_NAME
    prefix = f"run-{kind}"
    analysis_id = new_stage_analysis_id(root, prefix)
    directory = root / analysis_id
    started_at = _utc_now()
    started = time.monotonic()
    step: dict[str, object] = {"name": kind, "analysis_id": analysis_id, "output": str(directory / output_name)}
    sources: list[str] = []
    try:
        directory.mkdir(parents=True, exist_ok=False)
        (directory / ROWS_FILE_NAME).touch()
        summary = engine(
            TriageInputs(
                output_dir=Path(output_dir),
                artifact_payloads=dict(artifact_outputs),
                files_path=files_path,
                artifact_payload_objects=dict(artifact_payloads or {}),
                files_payload=files_payload,
            ),
            directory,
            source_label="run-stage",
            progress=stage_progress(progress_label, sources, artifact_payloads or {}),
        )
    except Exception as exc:  # WHY: evidence outputs stay usable when one analysis pass fails
        logger.exception("%s run step failed", kind)
        step.update(
            {
                "status": "failed_isolated",
                "warning_level": "warning",
                "warning_messages": [failure_text(exc)],
                "elapsed_seconds": round(time.monotonic() - started, 3),
                "reused": False,
            }
        )
        return step
    finished_at = _utc_now()
    elapsed = round(time.monotonic() - started, 3)
    state: dict[str, object] = {
        "version": ANALYSIS_STATE_VERSION,
        "analysis_id": analysis_id,
        "run_id": None,
        "kind": kind,
        "label": label,
        "status": "completed",
        "options": {"source": "run-stage"},
        "created_at": started_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "elapsed_s": elapsed,
        "cancel_requested_at": None,
        "progress": {"done": len(sources), "total": len(sources), "unit": ANALYSIS_UNIT, "message": "완료", "percent": 100.0},
        "row_count": 0,
        "output_dir": str(directory),
        "rows_path": str(directory / ROWS_FILE_NAME),
        "summary": {"source": "run-stage", **{key: summary.get(key) for key in summary_keys}},
        "error": None,
    }
    messages, fields = results(summary)
    state_written = True
    try:
        _write_state(directory / STATE_FILE_NAME, state)
    except OSError as exc:
        state_written = False
        messages.append(f"{label} 상태 파일을 쓰지 못했습니다: {exc}"[:300])
    if state_written:
        _remove_older_generations(root, prefix, keep=analysis_id, unsuffixed=unsuffixed_generations)
    step.update(
        {
            "status": "completed" if state_written else "failed_isolated",
            "coverage": "complete" if summary.get("status") != "partial" else "partial",
            **fields,
            "elapsed_seconds": elapsed,
            "warning_level": "warning" if messages else "none",
            "warning_messages": messages,
            "reused": False,
        }
    )
    return step


def _triage_results(summary: Mapping[str, object]) -> tuple[list[str], dict[str, object]]:
    errors = summary.get("rule_errors") if isinstance(summary.get("rule_errors"), Mapping) else {}
    messages = [f"특이사항 규칙 오류 {len(errors)}종(요약의 rule_errors 참조)"] if errors else []
    messages.extend(limit_messages(summary))
    coverage = summary.get("coverage") if isinstance(summary.get("coverage"), Mapping) else {}
    if summary.get("status") == "partial":
        incomplete = ", ".join(str(kind) for kind in coverage.get("incomplete") or [])
        messages.append(f"특이사항 일부만 계산됨: 끝까지 읽지 못한 소스({incomplete})의 나머지 행에는 특이사항이 없습니다")
    return messages, {
        "flagged_rows": summary.get("flagged_rows"),
        "flag_count": summary.get("flag_count"),
        "rules_not_evaluated_count": len(summary.get("not_evaluated") or []),
        "rows_by_best_grade": summary.get("rows_by_best_grade"),
        "catalog_version": summary.get("catalog_version"),
    }


def run_triage_stage(
    output_dir: Path,
    *,
    artifact_outputs: Mapping[str, Path],
    artifact_payloads: Mapping[str, Mapping[str, object]] | None = None,
    files_path: Path | None = None,
    files_payload: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """The rule engine as a run step (:func:`run_analysis_stage`)."""
    return run_analysis_stage(
        output_dir,
        run_triage_flags,
        kind=TRIAGE_ANALYSIS_KIND,
        label=TRIAGE_ANALYSIS_LABEL,
        output_name=FLAGS_FILE_NAME,
        progress_label="특이사항 규칙 적용 중",
        summary_keys=SUMMARY_STATE_KEYS,
        failure_text=lambda exc: f"특이사항 단계 실패: {type(exc).__name__}: {exc}"[:300],
        results=_triage_results,
        logger=LOGGER,
        unsuffixed_generations=True,
        artifact_outputs=artifact_outputs,
        artifact_payloads=artifact_payloads,
        files_path=files_path,
        files_payload=files_payload,
    )
