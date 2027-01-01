"""The completed run an analysis reads from, with its path policy."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException

from ....core.jobs import RunJob, RunJobStore
from ....core.local_paths import ANALYSIS_OUTPUT_ROOTS_ENV
from ....core.moved_run import evidence_locator
from ....core.run_summary_file import RECEIVED_KEY, confined_place
from ..helpers import allowed_source_roots, get_job, served_run_output_dir
from .path_policy import (
    _root_forms,
    confine_path,
    confine_run_roots,
    extra_analysis_roots,
)
from .state import RUN_READY_STATUSES, AnalysisFailure

# --- run scope -------------------------------------------------------------

INPUT_SCOPE = "처리 작업 소스/출력 디렉터리 또는 서버 허용 입력 루트"
OUTPUT_SCOPE = f"처리 작업 출력 디렉터리 또는 서버 허용 출력 루트({ANALYSIS_OUTPUT_ROOTS_ENV})"


@dataclass
class RunScope:
    """The completed run an analysis reads from, with its path policy."""

    store: RunJobStore
    run_id: str
    job: RunJob
    summary: dict[str, object]
    output_dir: Path

    @property
    def source(self) -> Mapping[str, object]:
        source = self.summary.get("source")
        return source if isinstance(source, Mapping) else {}

    def locate(self, recorded: str) -> str:
        """Where a path the run recorded is now (its folder may have been moved)."""
        return evidence_locator(self.summary)(recorded)

    def source_path(self) -> Path | None:
        value = self.source.get("source_path") or self.summary.get("root")
        return self._place(str(value)) if value else None

    def scan_root(self) -> Path:
        for value in (self.summary.get("scan_scope_root"), self.source.get("analysis_root"), self.summary.get("root")):
            if isinstance(value, str) and value:
                return self._place(value)
        raise AnalysisFailure("처리 작업 요약에 스캔 루트가 없습니다")

    def _place(self, recorded: str) -> Path:
        return confined_place(self.summary, Path(self.locate(recorded)).expanduser().resolve())

    def input_roots(self) -> list[Path]:
        run_inputs = [self.summary.get(key) for key in ("root", "scan_scope_root")]
        run_inputs += [self.source.get(key) for key in ("analysis_root", "source_path")]
        run_outputs = [self.summary.get("output_dir"), self.source.get("stage_dir")]
        run_inputs = [self.locate(value) if isinstance(value, str) else None for value in run_inputs]
        run_outputs = [self.locate(value) if isinstance(value, str) else None for value in run_outputs]
        inputs, outputs = confine_run_roots(_root_forms(run_inputs), _root_forms(run_outputs))
        named = [root for root in (*inputs, *outputs) if confined_place(self.summary, root.resolve()) == root.resolve()]
        roots = _root_forms([*named, *allowed_source_roots(self.summary, job=self.job)])
        # WHY: evidence: the rows and options of a run from another PC can name any path, also one below the evidence folders of this PC.
        extra = () if self.summary.get(RECEIVED_KEY) else extra_analysis_roots()
        roots.extend(root for root in extra if root not in roots)
        return roots

    def output_roots(self) -> list[Path]:
        """Run output dir + ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS`` (input roots are never output targets)."""
        _, roots = confine_run_roots((), _root_forms([self.summary.get("output_dir"), self.output_dir]))
        roots.extend(root for root in extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV) if root not in roots)
        return roots

    def resolve_input_path(self, raw: str, *, label: str) -> Path:
        """Resolve an input path option; 403 unless under the run's allowed roots."""
        return confine_path(self.locate(raw), self.input_roots(), label=label, scope=INPUT_SCOPE)

    def resolve_output_path(self, raw: str, *, label: str) -> Path:
        """Resolve an output path option; 403 unless under the run output dir or server output roots."""
        return confine_path(raw, self.output_roots(), label=label, scope=OUTPUT_SCOPE)

    def allows_input(self, path: Path | str) -> bool:
        try:
            self.resolve_input_path(str(path), label="경로")
        except HTTPException:
            return False
        return True


def run_scope(store: RunJobStore, run_id: str, *, require_ready: bool = True) -> RunScope:
    job = get_job(store, run_id)
    if require_ready and job.status not in RUN_READY_STATUSES:
        raise HTTPException(status_code=409, detail="완료되거나 실패한 처리 작업에서만 분석을 실행할 수 있습니다")
    if job.summary is None:
        raise HTTPException(status_code=409, detail="처리 작업 요약이 없어 분석을 실행할 수 없습니다")
    try:
        output_dir = served_run_output_dir(job)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail="처리 작업 요약에 출력 디렉터리가 없습니다") from exc
    return RunScope(store=store, run_id=run_id, job=job, summary=job.summary, output_dir=output_dir)
