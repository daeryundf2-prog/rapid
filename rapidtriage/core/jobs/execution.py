"""Execution, progress and control of one submitted run."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ..rules import load_rule_set
from ..run import run_triage_mode
from ..run.plan import parse_utc
from ..run.progress import active_run_progress, load_run_progress_view
from .output_dirs import default_run_output_dir
from .records import RunJob, RunRequest
from .statuses import ACTIVE_JOB_STATUSES, SUPERSEDED_MESSAGE


class RunControlConflict(RuntimeError):
    """A run-plan control request for a run that is not queued/running (HTTP 409)."""


def progress_belongs_to_job(progress: Mapping[str, object] | None, job: RunJob) -> bool:
    """``True`` when the progress file was started by ``job`` (not an earlier run in the same folder)."""
    if not isinstance(progress, Mapping):
        return False
    started = parse_utc(progress.get("started_at"))
    created = parse_utc(job.created_at)
    return started is None or created is None or started >= created


def job_progress_view(job: RunJob) -> dict[str, object] | None:
    """Run progress of ``job`` as served (``load_run_progress_view``).

    A run whose output directory was taken over by a resumed retry
    (``superseded_by``) gets a stub naming the newer run instead of the newer
    run's live progress. A queued or running job has none until its own run
    started the progress file: a resume's folder holds the earlier run's until then.
    """
    if job.superseded_by:
        return {
            "command": "run-progress",
            "status": job.status,
            "superseded_by": job.superseded_by,
            "message": SUPERSEDED_MESSAGE.format(job.superseded_by),
            "live": False,
            "stale": False,
            "plan": None,
        }
    output_dir = job.output_dir()
    progress = load_run_progress_view(output_dir) if output_dir is not None else None
    if job.status in ACTIVE_JOB_STATUSES and not progress_belongs_to_job(progress, job):
        return None
    return progress


def unfinished_later_plan(summary: Mapping[str, object], output_dir: Path) -> dict[str, object] | None:
    """The plan of a later run in ``output_dir`` that stopped before it could write a new summary, else ``None``.

    That run already rewrote part of the outputs, so the earlier summary's outcome no longer describes the folder."""
    progress = load_run_progress_view(output_dir)
    plan = progress.get("plan") if progress is not None else None
    finished = summary.get("plan")
    if not isinstance(plan, Mapping) or progress["status"] not in {"interrupted", "failed"}:
        return None
    if isinstance(finished, Mapping):
        prior = parse_utc(finished.get("started_at"))
        later = parse_utc(plan.get("started_at"))
        if later is None or (prior is not None and later <= prior):
            return None
    return dict(plan)


def poke_run_control(output_dir: Path) -> None:
    """Apply a just-written control request now when the run executes in this process."""
    progress = active_run_progress(output_dir)
    watcher = getattr(progress, "control_watcher", None) if progress is not None else None
    if watcher is not None:
        watcher.poll()


def execute_run_request(
    request: RunRequest,
    *,
    run_id: str | None = None,
    actor: str = "web",
    control_since: str | None = None,
) -> dict[str, object]:
    root = Path(request.approved_root) if request.approved_root else Path(request.root).expanduser().resolve()
    output_dir = (
        Path(request.output_dir).expanduser().resolve()
        if request.output_dir
        else default_run_output_dir(root, request.mode, run_id=run_id)
    )
    rule_set = None
    if request.rules:
        expected = request.approved_inputs[request.rules] if request.approved_inputs else None
        rule_set = load_rule_set(Path(request.rules), expected=expected)
    return run_triage_mode(
        root,
        mode=request.mode,
        output_dir=output_dir,
        input_kind=request.input_kind,
        dry_run=request.dry_run,
        read_only=request.read_only,
        allow_output_in_evidence=request.allow_output_in_evidence,
        max_extract_size_bytes=request.max_extract_size_bytes,
        max_file_count=request.max_file_count,
        memory_cap_bytes=request.memory_cap_bytes,
        e01_partition_start_sector=request.e01_partition_start_sector,
        overwrite=request.overwrite,
        resume=request.resume,
        extract_enabled=request.extract,
        approved_inputs=request.approved_inputs,
        known_good_hash_feeds=request.known_good_hash_feeds,
        hide_known_good=request.hide_known_good,
        known_good_max_hash_bytes=request.known_good_max_hash_bytes,
        rule_set=rule_set,
        case_db=request.case_db,
        media_hash_profile=request.media_hash_profile,
        skip_groups=request.skip_groups,
        skip_tasks=request.skip_tasks,
        memory_residue=request.memory_residue,
        actor=actor,
        control_since=control_since,
        run_id=run_id,
    )


def persist_step_message(summary: Mapping[str, object]) -> str:
    """Job ``persist`` step message: run summary plus the case DB index state."""
    record = summary.get("case_db") if isinstance(summary, Mapping) else None
    if not isinstance(record, Mapping):
        return "Run summary persisted"
    status = str(record.get("status") or "")
    if status == "completed":
        counts = record.get("counts") if isinstance(record.get("counts"), Mapping) else {}
        total = sum(int(value) for value in counts.values() if isinstance(value, int))
        return f"Run summary persisted; case DB search index built ({total} rows)"
    if status == "failed":
        return f"Run summary persisted; case DB index failed, search uses scan ({record.get('error') or 'error'})"
    return "Run summary persisted; case DB index skipped, search uses scan"
