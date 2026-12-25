"""The ``derived`` run step (통합 보기, plan axiom-adoption §3.2 "실행").

Right after ``triage-flags`` the derived engine runs over the run's own outputs
into a fresh generation directory ``analyses/run-derived-<UTC time>/`` inside the
run output directory -- the six ``<table>.jsonl`` files and ``summary.json`` first,
the ``analysis.json`` state of kind ``derived`` last -- so the API reads it exactly
like a manually run ``derived`` analysis. Older run-stage generations are removed
afterwards (best effort; one an API reader holds open stays until next time).

A failure never fails the run: the step row reports ``failed_isolated`` with a
Korean warning and the generation keeps no ``analysis.json``. A ``partial`` set is
kept and the step reports a warning.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from pathlib import Path

from ..triage_rules.stage import run_analysis_stage
from .engine import TABLES, run_derived

LOGGER = logging.getLogger(__name__)

DERIVED_ANALYSIS_KIND = "derived"
DERIVED_ANALYSIS_LABEL = "통합 보기"
SUMMARY_STATE_KEYS = ("status", "coverage", "catalog_version", "url_classes", "tables", "rows_scanned", "errors", "caps", "elapsed_s", "limitation")


def table_counts(summary: Mapping[str, object]) -> dict[str, int]:
    tables = summary.get("tables") if isinstance(summary.get("tables"), Mapping) else {}
    counts: dict[str, int] = {}
    for table in TABLES:
        entry = tables.get(table)
        counts[table] = int(entry.get("rows") or 0) if isinstance(entry, Mapping) else 0
    return counts


def _derived_results(summary: Mapping[str, object]) -> tuple[list[str], dict[str, object]]:
    messages: list[str] = []
    errors = summary.get("errors") if isinstance(summary.get("errors"), Mapping) else {}
    if errors:
        messages.append(f"통합 보기 소스 읽기 오류 {len(errors)}건(요약의 errors 참조)")
    coverage = summary.get("coverage") if isinstance(summary.get("coverage"), Mapping) else {}
    if summary.get("status") == "partial":
        incomplete = ", ".join(str(kind) for kind in coverage.get("incomplete") or [])
        messages.append(f"통합 보기 일부만 계산됨: 끝까지 읽지 못한 소스({incomplete})의 나머지 행은 빠졌습니다")
    tables = summary.get("tables") if isinstance(summary.get("tables"), Mapping) else {}
    capped = [str(name) for name, entry in tables.items() if isinstance(entry, Mapping) and entry.get("capped")]
    if capped:
        messages.append(f"통합 보기 상한 도달: {', '.join(capped)} (새 값은 더 추가하지 않음)")
    return messages, {"table_rows": table_counts(summary)}


def run_derived_stage(
    output_dir: Path,
    *,
    artifact_outputs: Mapping[str, Path],
    artifact_payloads: Mapping[str, Mapping[str, object]] | None = None,
    files_path: Path | None = None,
    files_payload: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """The derived engine as a run step (:func:`run_analysis_stage`)."""
    return run_analysis_stage(
        output_dir,
        run_derived,
        kind=DERIVED_ANALYSIS_KIND,
        label=DERIVED_ANALYSIS_LABEL,
        output_name="",
        progress_label="통합 보기 만드는 중",
        summary_keys=SUMMARY_STATE_KEYS,
        # WHY: the full text can carry evidence paths or row fragments, so the step keeps the type and
        # 100 characters of it (the traceback is in the log).
        failure_text=lambda exc: f"통합 보기 단계 실패: {type(exc).__name__}: {str(exc)[:100]}",
        results=_derived_results,
        logger=LOGGER,
        artifact_outputs=artifact_outputs,
        artifact_payloads=artifact_payloads,
        files_path=files_path,
        files_payload=files_payload,
    )
