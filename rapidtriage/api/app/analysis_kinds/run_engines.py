"""Kinds that run one core engine over a run: memory-import, search-index, artifact-export, triage-flags, derived."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import Field, field_validator, model_validator

from ....core.link_safe_walk import WalkStats
from ..analyses import (
    ANALYSIS_ID_PATTERN,
    ANALYSIS_RUNNER,
    ROWS_FILE_NAME,
    AnalysisContext,
    AnalysisFailure,
    RunScope,
    analyses_root,
)
from ..helpers import run_source_filter
from .base import _Options, iter_evidence_files

# --- memory import --------------------------------------------------------------------


class MemoryImportOptions(_Options):
    volatility_output_dir: str = Field(..., min_length=1)


def prepare_memory_import(options: MemoryImportOptions, scope: RunScope) -> dict[str, object]:
    directory = scope.resolve_input_path(options.volatility_output_dir, label="Volatility 출력 디렉터리")
    if not directory.is_dir():
        raise HTTPException(status_code=400, detail=f"Volatility 출력 디렉터리가 아닙니다: {directory}")
    return {"volatility_output_dir": str(directory)}


def run_memory_import(ctx: AnalysisContext) -> None:
    from ....artifacts.memory import MemoryVolatilityProvider

    options: MemoryImportOptions = ctx.options  # type: ignore[assignment]
    directory = Path(options.volatility_output_dir)
    walk_stats = WalkStats()
    # Links are never followed (a junction could point outside the allowed roots or loop).
    files = sorted(iter_evidence_files(ctx, directory, walk_stats), key=lambda item: str(item).lower())
    ctx.set_total(len(files), unit="출력 파일", message=f"출력 파일 {len(files)}개")
    type_counts: Counter[str] = Counter()
    seen_sources: set[str] = set()
    for record in MemoryVolatilityProvider().collect_files(files):
        ctx.check_cancel()
        payload = record.to_dict()
        details = dict(payload.get("details") or {})
        details["memory_artifact_type"] = payload.get("artifact_type")
        details["provider"] = payload.get("provider")
        details["supported"] = payload.get("supported")
        type_counts[str(payload.get("artifact_type"))] += 1
        source = str(details.get("source_path") or payload.get("path") or "")
        if source and source not in seen_sources:
            seen_sources.add(source)
            ctx.advance(message=f"{Path(source).name} 가져오는 중")
        ctx.write_row(ctx.row(details, path=str(payload.get("path") or "")))
    ctx.summary.update(
        {
            "volatility_output_dir": str(directory),
            "file_count": len(files),
            "skipped_link_count": walk_stats.skipped_links,
            "imported_file_count": len(seen_sources),
            "artifact_type_counts": dict(type_counts),
        }
    )


# --- search-index ---------------------------------------------------------------------------


class SearchIndexOptions(_Options):
    mode: Literal["full", "incremental"] = "full"
    analysis_ids: list[str] = Field(default_factory=list, max_length=200)

    @field_validator("analysis_ids")
    @classmethod
    def _analysis_ids(cls, value: list[str]) -> list[str]:
        for item in value:
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", item or ""):
                raise ValueError(f"분석 id 형식이 아닙니다: {item!r}")
        return value


def run_search_index(ctx: AnalysisContext) -> None:
    """Build (``full``) or update (``incremental``) ``rapidtriage-search.db`` (plan search §3.0).

    One progress unit per output file / analysis; the build checks for
    cancellation every 500 rows. No result rows: the summary carries
    ``doc_count``, ``by_domain``, ``text_bytes``, ``db_bytes``, ``elapsed_s``,
    ``skipped`` and ``tokenizer``.
    """
    from ....core.artifact_domains import artifact_type_domain
    from ....core.search_index.build import (
        BuildHooks,
        IndexSwapFailed,
        build_search_index,
    )

    options: SearchIndexOptions = ctx.options  # type: ignore[assignment]
    hooks = BuildHooks(
        set_total=lambda total: ctx.set_total(total, unit="출력 파일", message="색인할 출력 파일을 셌습니다"),
        advance=lambda message: ctx.advance(message=message),
        check_cancel=ctx.check_cancel,
    )
    try:
        summary = build_search_index(
            ctx.scope.output_dir,
            ctx.scope.summary,
            run_id=ctx.scope.run_id,
            mode=options.mode,
            analysis_ids=options.analysis_ids,
            hooks=hooks,
            domain_of=artifact_type_domain,
            load_state=ANALYSIS_RUNNER.load_state,
            source_allowed=run_source_filter(ctx.scope.summary),
        )
    except IndexSwapFailed as exc:
        # The old index stays; ``summary.status = build-failed-swap`` feeds GET …/search/index.
        ctx.summary.update(exc.summary)
        raise AnalysisFailure(exc.reason) from exc
    ctx.summary.update(summary)


class ArtifactExportOptions(_Options):
    tz: str | None = None


def run_artifact_export_kind(ctx: AnalysisContext) -> None:
    """Build the run's artifact-export workbook + hash manifest in the background (N18).

    Previously this ran synchronously inside the POST handler, blocking the request for the
    minutes a ~1M-row workbook takes to stream; it now runs here like ``search-index``, with
    progress read from the same per-row callback ``core.artifact_export`` already calls.
    """
    from ..runops import build_run_artifact_export

    ctx.set_total(None, unit="행", message="내보내기 준비 중")

    def progress(total_rows: int) -> None:
        ctx.check_cancel()
        done = ctx.progress_done()
        if total_rows > done:
            ctx.advance(total_rows - done)

    options: ArtifactExportOptions = ctx.options
    result = build_run_artifact_export(
        ctx.scope.store,
        ctx.scope.run_id,
        tz=options.tz,
        generated_by=ctx.state.get("requested_by") if isinstance(ctx.state.get("requested_by"), str) else None,
        progress=progress,
    )
    ctx.summary.update(result)


# --- triage-flags ---------------------------------------------------------------------------


class TriageFlagsOptions(_Options):
    # Optional incident window (ISO-8601) for the window-dependent rules.
    incident_start: str | None = Field(default=None, max_length=64)
    incident_end: str | None = Field(default=None, max_length=64)
    include_analyses: bool = True

    @field_validator("incident_start", "incident_end")
    @classmethod
    def _iso_time(cls, value: str | None) -> str | None:
        from ....core.triage_rules.base import parse_time

        if value is None or not value.strip():
            return None
        if parse_time(value.strip()) is None:
            raise ValueError(f"ISO-8601 시각 형식이 아닙니다: {value!r}")
        return value.strip()

    @model_validator(mode="after")
    def _window_order(self) -> TriageFlagsOptions:
        from ....core.triage_rules.base import parse_time

        start, end = parse_time(self.incident_start), parse_time(self.incident_end)
        if start is not None and end is not None and start > end:
            raise ValueError("사건 시작 시각이 종료 시각보다 늦습니다")
        return self


def _run_row_outputs(scope: RunScope) -> tuple[dict[str, Path], Path | None]:
    """``({artifact kind: output path}, files output path)`` of the readable outputs of a run."""
    outputs = scope.summary.get("outputs") if isinstance(scope.summary.get("outputs"), Mapping) else {}
    artifacts: dict[str, Path] = {}
    files_path: Path | None = None
    for name in sorted(outputs):
        try:
            path = scope.store.output_path(scope.run_id, str(name))
        except (KeyError, RuntimeError, PermissionError, FileNotFoundError, OSError):
            continue
        if str(name).startswith("artifacts_"):
            artifacts[str(name).removeprefix("artifacts_")] = path
        elif name == "files":
            files_path = path
    return artifacts, files_path


def _completed_analyses(
    scope: RunScope, *, skipped_kinds: Collection[str], own_id: str | None
) -> list[tuple[str, str, Path, int]]:
    """``(analysis id, kind, rows path, row count)`` of the run's other completed analyses with rows."""
    analyses: list[tuple[str, str, Path, int]] = []
    for state in ANALYSIS_RUNNER.list_states(scope.output_dir):
        analysis_id = str(state.get("analysis_id") or "")
        kind = str(state.get("kind") or "")
        row_count = int(state.get("row_count") or 0)
        if (
            analysis_id == own_id
            or kind in skipped_kinds
            or state.get("status") != "completed"
            or row_count <= 0
            or not ANALYSIS_ID_PATTERN.fullmatch(analysis_id)
        ):
            continue
        analyses.append((analysis_id, kind, analyses_root(scope.output_dir) / analysis_id / ROWS_FILE_NAME, row_count))
    return analyses


def triage_inputs(scope: RunScope, *, include_analyses: bool, own_id: str | None = None):
    """Engine inputs of a run: per-kind artifacts outputs, the files output, completed analyses some rule reads
    and the acquisition time the run's case DB records."""
    from ....core.case_db.reading import CaseDatabaseUnreadableError
    from ....core.case_db.run_locator import canonical_run_case
    from ....core.source_handling import acquisition_records
    from ....core.triage_rules import load_catalog
    from ....core.triage_rules.engine import (
        TriageInputs,
        build_rules,
        latest_acquisition_time,
    )
    from ....core.triage_rules.stage import TRIAGE_ANALYSIS_KIND

    artifacts, files_path = _run_row_outputs(scope)
    analyses: list[tuple[str, str, Path, int]] = []
    if include_analyses:
        rules = build_rules(load_catalog())
        analyses = [
            row
            for row in _completed_analyses(scope, skipped_kinds=(TRIAGE_ANALYSIS_KIND,), own_id=own_id)
            if any(rule.accepts("analysis", row[1], f"{row[1]}-row") for rule in rules)
        ]
    try:
        acquisitions = acquisition_records(*canonical_run_case(scope.summary, scope.run_id))
    except CaseDatabaseUnreadableError:
        acquisitions = []
    return TriageInputs(
        output_dir=scope.output_dir,
        artifact_payloads=artifacts,
        files_path=files_path,
        analyses=analyses,
        acquisition_time=latest_acquisition_time(acquisitions),
    )


def run_triage_flags_kind(ctx: AnalysisContext) -> None:
    """Rule engine (``core.triage_rules``) over the run's outputs into ``analyses/<id>/flags.jsonl`` + ``summary.json``.

    One progress unit per row source (artifact kind, files list, analysis);
    cancellation is checked between sources and every 2,000 rows. No result
    rows: the flags are joined onto the grid rows (``triage_flags``).
    """
    from ....core.triage_rules.engine import Progress, run_triage_flags

    options: TriageFlagsOptions = ctx.options  # type: ignore[assignment]
    inputs = triage_inputs(ctx.scope, include_analyses=options.include_analyses, own_id=str(ctx.state.get("analysis_id")))
    started: list[str] = []

    def begin(kind: str, index: int, count: int) -> None:
        if not started:
            ctx.set_total(count, message=f"행 소스 {count}개 검사 시작")
        else:
            ctx.advance(message=f"{kind} 검사 중")
        started.append(kind)

    def rows(kind: str, done: int) -> None:
        ctx.set_message(f"{kind} {done:,}행 검사")

    summary = run_triage_flags(
        inputs,
        ctx.directory,
        source_label=f"analysis:{ctx.state.get('analysis_id')}",
        incident_start=options.incident_start,
        incident_end=options.incident_end,
        progress=Progress(begin=begin, rows=rows, check_cancel=ctx.check_cancel),
    )
    if started:
        ctx.advance(message="특이사항 계산 완료")
    ctx.summary.update(
        {
            key: summary.get(key)
            for key in (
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
        }
    )


# --- derived (통합 보기) ----------------------------------------------------------------------


class DerivedOptions(_Options):
    include_analyses: bool = True


def derived_inputs(scope: RunScope, *, include_analyses: bool, own_id: str | None = None):
    """Engine inputs of a run: per-kind artifacts outputs, the files output and completed analyses with rows."""
    from ....core.derived.engine import SKIPPED_ANALYSIS_KINDS
    from ....core.triage_rules.engine import TriageInputs

    artifacts, files_path = _run_row_outputs(scope)
    analyses = _completed_analyses(scope, skipped_kinds=SKIPPED_ANALYSIS_KINDS, own_id=own_id) if include_analyses else []
    return TriageInputs(output_dir=scope.output_dir, artifact_payloads=artifacts, files_path=files_path, analyses=analyses)


def run_derived_kind(ctx: AnalysisContext) -> None:
    """Derived engine (``core.derived``) over the run's outputs into ``analyses/<id>/<table>.jsonl`` + ``summary.json``.

    One progress unit per row source; cancellation is checked between sources and every 2,000 rows.
    No result rows: the tables are read by ``GET /api/runs/{id}/derived/{table}``.
    """
    from ....core.derived.engine import run_derived
    from ....core.derived.stage import SUMMARY_STATE_KEYS
    from ....core.triage_rules.engine import Progress

    options: DerivedOptions = ctx.options  # type: ignore[assignment]
    inputs = derived_inputs(ctx.scope, include_analyses=options.include_analyses, own_id=str(ctx.state.get("analysis_id")))
    started: list[str] = []

    def begin(kind: str, _index: int, count: int) -> None:
        if not started:
            ctx.set_total(count, message=f"행 소스 {count}개 읽기 시작")
        else:
            ctx.advance(message=f"{kind} 읽는 중")
        started.append(kind)

    def rows(kind: str, done: int) -> None:
        ctx.set_message(f"{kind} {done:,}행 읽음")

    summary = run_derived(
        inputs,
        ctx.directory,
        source_label=f"analysis:{ctx.state.get('analysis_id')}",
        progress=Progress(begin=begin, rows=rows, check_cancel=ctx.check_cancel),
    )
    if started:
        ctx.advance(message="통합 보기 계산 완료")
    ctx.summary.update({key: summary.get(key) for key in SUMMARY_STATE_KEYS})
