"""Run job store: queue, persistence, import, retry and control of runs."""

from __future__ import annotations

import builtins
import datetime as dt
import functools
import hashlib
import json
import logging
import os
import shutil
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from .. import app_log
from ..audit import write_text_atomic
from ..failures import explain_failure
from ..files import DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
from ..local_paths import one_spelling
from ..moved_run import opened_place
from ..private_files import restrict_to_owner
from ..run.output_claim import holds_run_results, same_path
from ..run.plan import (
    MESSAGE_REPORT_STARTED,
    ControlFileError,
    PlanTargetError,
    append_control_request,
    evaluate_control,
    plan_counts_brief,
    report_started,
)
from ..run.progress import (
    RUN_PROGRESS_FILE_NAME,
    load_run_progress_view,
    read_run_progress,
)
from ..run_summary_file import (
    OUTPUTS_LEFT_OUT,
    PATHS_THERE_KEY,
    RECEIVED_KEY,
    RUN_SUMMARY_NAME,
    confine_imported_output_dir,
    confine_received_run,
    imported_run_id,
    leave_out_outside_outputs,
    read_run_summary_bytes,
    received_case_sha256,
)
from .execution import (
    RunControlConflict,
    execute_run_request,
    job_progress_view,
    persist_step_message,
    poke_run_control,
    progress_belongs_to_job,
)
from .jsonl_log import append_jsonl, read_jsonl
from .output_cache import (
    _invalidate_summary_outputs,
    file_revision,
    invalidate_output_json_cache,
    read_output_json,
)
from .output_dirs import (
    confined_run_output_dir,
    default_run_output_dir,
    fresh_retry_output_dir,
    imported_summary_path,
    imported_summary_sha256,
    is_relative_to,
    job_uses_output_dir,
    resolve_run_summary_path,
    summary_evidence_root,
)
from .records import RunJob, RunRequest, int_or_default, string_tuple
from .statuses import (
    ACTIVE_JOB_STATUSES,
    INTERRUPTED_MESSAGE,
    LIVE_UNAVAILABLE_MESSAGE,
    NOT_RUNNING_MESSAGE,
    OUTPUT_DIR_BUSY_MESSAGE,
    PLAN_NOT_WRITTEN_MESSAGE,
    QUEUED_CONTROL_MESSAGE,
    REMOVE_ACTIVE_MESSAGE,
    RETRY_NOT_ALLOWED_MESSAGE,
    RETRYABLE_RUN_STATUSES,
    SHUTDOWN_INTERRUPTED_MESSAGE,
    SUPERSEDED_GONE_MESSAGE,
    SUPERSEDED_MESSAGE,
    TARGETS_REQUIRED_MESSAGE,
)
from .steps import append_job_transition, now_iso, update_step

#: Runs executed at once by the served store; more runs wait ``queued`` (``wait: true`` included).
RUN_WORKERS_ENV = "RAPIDTRIAGE_RUN_WORKERS"
DEFAULT_RUN_WORKERS = 2
STATE_READ_ATTEMPTS = 5
STATE_READ_RETRY_SECONDS = 0.2
_LOG = logging.getLogger("rapidtriage.core.jobs")
#: Append-only removal records beside ``runs.json`` (one JSON object per line).
REMOVED_RUNS_LOG_NAME = "runs-removed.jsonl"
#: Append-only log of imported run summaries a changed re-import replaced (one JSON object per line).
IMPORT_REVISIONS_LOG_NAME = "runs-import-revisions.jsonl"


def run_workers_from_env() -> int:
    """``RAPIDTRIAGE_RUN_WORKERS`` (at least 1; unset or not a number -> ``DEFAULT_RUN_WORKERS``)."""
    raw = os.environ.get(RUN_WORKERS_ENV, "").strip()
    try:
        return max(1, int(raw)) if raw else DEFAULT_RUN_WORKERS
    except ValueError:
        return DEFAULT_RUN_WORKERS


class RunOutputDirBusy(ValueError):
    """A queued/running job already writes into the requested output directory (HTTP 409, Korean)."""

    def __init__(self, run_id: str) -> None:
        super().__init__(OUTPUT_DIR_BUSY_MESSAGE.format(run_id))
        self.run_id = run_id


def _imported_run_request(summary: Mapping[str, object]) -> RunRequest:
    """The request an imported run's summary describes, from its recorded safety options."""
    safety = summary.get("safety")
    safety_options = safety if isinstance(safety, Mapping) else {}
    return RunRequest(
        root=summary_evidence_root(summary),
        mode=str(summary.get("mode") or ""),
        output_dir=str(summary["output_dir"]),
        input_kind=str(summary["input_kind"]) if summary.get("input_kind") else None,
        dry_run=bool(safety_options.get("dry_run", False)),
        read_only=bool(safety_options.get("read_only", False)),
        memory_residue=bool(safety_options.get("memory_residue", True)),
        media_hash_profile=str(safety_options.get("media_hash_profile", "full")),
        skip_groups=string_tuple(safety_options.get("skip_groups", [])),
        skip_tasks=string_tuple(safety_options.get("skip_tasks", [])),
        keywords=string_tuple(safety_options["keywords"]) if safety_options.get("keywords") is not None else None,
        max_extract_size_bytes=int(safety_options.get("max_extract_size_bytes") or 0),
        max_file_count=int(safety_options.get("max_file_count") or 0),
        memory_cap_bytes=int(safety_options.get("memory_cap_bytes") or 0),
        overwrite=bool(safety_options.get("overwrite", False)),
        read_image_on_demand=bool(safety_options.get("read_image_on_demand", False)),
        known_good_hash_feeds=string_tuple(safety_options.get("known_good_hash_feeds", [])),
        hide_known_good=bool(safety_options.get("hide_known_good", False)),
        known_good_max_hash_bytes=int_or_default(
            safety_options.get("known_good_max_hash_bytes"),
            DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
        ),
    )


class RunJobStore:
    def __init__(self, *, max_workers: int = 2, state_path: Path | None = None) -> None:
        self._jobs: dict[str, RunJob] = {}
        self._futures: dict[str, Future[dict[str, object]]] = {}
        # Runs removed from the list: who removed what. A persisted store appends each record to
        # ``runs-removed.jsonl`` beside ``runs.json`` (``runs.json`` stays bounded); an in-memory
        # store keeps them here.
        self._removed: list[dict[str, object]] = []
        self._removed_by_id: dict[str, Mapping[str, object]] | None = None
        # Summaries a changed re-import replaced (``runs-import-revisions.jsonl`` when persisted).
        self._import_revisions: list[dict[str, object]] = []
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="rapidtriage-run")
        self._lock = threading.Lock()
        self._state_path = state_path.expanduser().resolve() if state_path is not None else None
        # name -> hook(store, job) called after a run is written ``completed`` (best effort).
        self._completion_hooks: dict[str, Callable[[RunJobStore, RunJob], None]] = {}
        self._state_notices: list[str] = []
        self.case_intake: Callable[[], object] | None = None
        """Opens the case list of the server that holds this store; ``None`` for a store without one."""
        self._state_read_only = False
        self._load_state()

    @property
    def state_path(self) -> Path | None:
        """The ``runs.json`` this store persists to (``None`` = in-memory store)."""
        return self._state_path

    @property
    def state_notices(self) -> tuple[str, ...]:
        """What the user must know about the saved runs (Korean; empty when there is nothing)."""
        return tuple(self._state_notices)

    @property
    def removed_runs_log_path(self) -> Path | None:
        """Append-only removal log beside ``runs.json`` (``None`` = in-memory store)."""
        return self._state_path.with_name(REMOVED_RUNS_LOG_NAME) if self._state_path is not None else None

    def set_completion_hook(self, name: str, hook: Callable[[RunJobStore, RunJob], None] | None) -> None:
        """Register (or with ``None`` remove) a named hook run after each completed run."""
        with self._lock:
            if hook is None:
                self._completion_hooks.pop(name, None)
            else:
                self._completion_hooks[name] = hook

    def _run_completion_hooks(self, job: RunJob) -> None:
        with self._lock:
            hooks = list(self._completion_hooks.values())
        for hook in hooks:
            try:
                hook(self, job)
            except Exception:  # a hook never changes the run outcome
                _LOG.exception("run completion hook failed for %s", job.run_id)

    def submit(
        self,
        request: RunRequest,
        *,
        retry_of_run_id: str | None = None,
        retry_attempt: int = 0,
        owner: str | None = None,
        prepare_output: Callable[[Path], None] | None = None,
    ) -> RunJob:
        run_id = uuid.uuid4().hex[:12]
        if not request.output_dir and request.root:
            root = Path(request.approved_root or request.root).expanduser().resolve()
            request = replace(request, output_dir=str(default_run_output_dir(root, request.mode, run_id=run_id)))
        job = RunJob(
            run_id=run_id,
            request=request,
            retry_of_run_id=retry_of_run_id,
            retry_attempt=max(0, int(retry_attempt)),
            owner=owner,
            preparation_pending=prepare_output is not None,
        )
        append_job_transition(
            job,
            event_type="job-retry-queued" if retry_of_run_id else "job-queued",
            status="queued",
            message="Retry submitted to local queue" if retry_of_run_id else "Job submitted to local queue",
            details={"retry_of_run_id": retry_of_run_id, "retry_attempt": max(0, int(retry_attempt))} if retry_of_run_id else None,
        )
        with self._lock:
            self._raise_if_output_dir_busy_locked(job)
            previous = self._jobs[retry_of_run_id] if retry_of_run_id else None
            if previous is not None:
                if previous.status not in RETRYABLE_RUN_STATUSES:
                    raise ValueError(RETRY_NOT_ALLOWED_MESSAGE)
                if request.resume and (replacement := self._successor_locked(previous)):
                    raise ValueError(self.superseded_message(replacement))
            worker = functools.partial(self._execute, prepare_output=prepare_output) if prepare_output else self._execute
            future = self._executor.submit(worker, run_id)
            if previous is not None:
                prior_links = previous.retried_by, previous.superseded_by, previous.updated_at
                append_job_transition(
                    previous,
                    event_type="retry-requested",
                    status=previous.status,
                    message="Resume submitted" if request.resume else "Retry submitted",
                    details={"next_retry_attempt": job.retry_attempt, "retry_mode": "resume" if request.resume else "fresh", "actor": owner},
                )
                previous.retried_by = run_id
                if request.resume:
                    previous.superseded_by = run_id
                    job.resume_pending = True
                previous.updated_at = now_iso()
            self._jobs[run_id] = job
            try:
                self._write_state_locked()
            except BaseException:
                self._jobs.pop(run_id)
                future.cancel()
                if previous is not None:
                    previous.transition_log.pop()
                    previous.retried_by, previous.superseded_by, previous.updated_at = prior_links
                raise
            self._futures[run_id] = future
        return job

    def completion_future(self, run_id: str) -> Future[dict[str, object]] | None:
        """The queued run's executor future (done once the run ends); ``None`` for runs not queued here."""
        with self._lock:
            return self._futures.get(run_id)

    def list(self) -> builtins.list[RunJob]:
        with self._lock:
            return self.list_locked()

    def busy_output_dir_job(self, output_dir: Path | str | None) -> str | None:
        """Run id of a queued/running job writing into ``output_dir`` (``None`` when free)."""
        if output_dir is None:
            return None
        with self._lock:
            return self._busy_output_dir_job_locked(one_spelling(Path(output_dir).expanduser()))

    def _busy_output_dir_job_locked(self, target: Path, *, exclude: str | None = None) -> str | None:
        try:
            identity = target.stat()
        except OSError:
            identity = None
        for other in self._jobs.values():
            if other.run_id == exclude or other.status not in ACTIVE_JOB_STATUSES:
                continue
            if job_uses_output_dir(other, target, identity):
                return other.run_id
        return None

    def _raise_if_output_dir_busy_locked(self, job: RunJob) -> None:
        # Two runs in one output directory overwrite each other's progress,
        # plan, control file and outputs (a double "이어서 실행" included).
        target = job.output_dir()
        busy = self._busy_output_dir_job_locked(target, exclude=job.run_id) if target is not None else None
        if busy:
            raise RunOutputDirBusy(busy)

    def get(self, run_id: str) -> RunJob:
        with self._lock:
            if run_id not in self._jobs:
                raise KeyError(run_id)
            return self._jobs[run_id]

    def get_for_outputs(self, run_id: str) -> RunJob:
        with self._lock:
            job = self._jobs[run_id]
            if replacement := self._successor_locked(job):
                raise RunControlConflict(self.superseded_message(replacement))
            return job

    def superseded_message(self, successor: str) -> str:
        """Why a run whose folder ``successor`` took over shows no results; names that run only while it is in the list."""
        return SUPERSEDED_MESSAGE.format(successor) if successor in self._jobs else SUPERSEDED_GONE_MESSAGE

    def _successor_locked(self, job: RunJob) -> str | None:
        successor = job.superseded_by
        if not successor or successor in self._jobs or not self._resumes_locked(successor, job):
            return successor
        return None if self._same_resume_outputs_locked(job) else successor

    def _removed_by_id_locked(self) -> dict[str, Mapping[str, object]]:
        if self._removed_by_id is None:
            path = self.removed_runs_log_path
            records = read_jsonl(path) if path is not None else self._removed
            self._removed_by_id = {str(row["run_id"]): row for row in records if row.get("run_id")}
        return self._removed_by_id

    def _resumes_locked(self, run_id: str, job: RunJob) -> bool:
        """Whether an unbroken line of resumes leads from ``job`` to ``run_id``, over removed runs too."""
        seen: set[str] = set()
        current: object = run_id
        while isinstance(current, str) and current and current not in seen:
            seen.add(current)
            listed = self._jobs.get(current)
            if listed is not None:
                current = listed.retry_of_run_id if listed.request.resume else None
            else:
                record = self._removed_by_id_locked().get(current, {})
                if "resumed_run_id" not in record:
                    # WHY: provenance: older versions recorded no link at removal, so only the run's own link to its direct resume is left.
                    return job.retried_by == current
                current = record["resumed_run_id"]
            if current == job.run_id:
                return True
        return False

    def _same_resume_outputs_locked(self, job: RunJob) -> bool:
        """Check the folder of a resumed run: a resume of it wrote it last, and from the same evidence."""
        folder = job.output_dir()
        if folder is None:
            return False
        progress = read_run_progress(folder)
        if progress is None and (folder / RUN_PROGRESS_FILE_NAME).exists():
            return False
        writer = (progress or {}).get("run_id")
        if progress and writer and writer != job.run_id:
            if not self._resumes_locked(str(writer), job) or progress.get("status") not in ("completed", "cancelled"):
                return False
        try:
            current = json.loads(read_run_summary_bytes(folder / RUN_SUMMARY_NAME))
        except FileNotFoundError:
            return not writer or writer == job.run_id
        except (OSError, ValueError, RecursionError):
            return False
        if not isinstance(current, dict):
            return False
        root = summary_evidence_root(current)
        if root and ("\0" in root or not same_path(root, job.request.approved_root or job.request.root)):
            return False
        before, now = (job.summary or {}).get("evidence_state"), current.get("evidence_state")
        if isinstance(before, Mapping) and before.get("digest"):
            return isinstance(now, Mapping) and before["digest"] == now.get("digest")
        return True

    def read_output(self, run_id: str, output_name: str) -> dict[str, object]:
        output_path = self.output_path(run_id, output_name)
        return read_output_json(output_path)

    def invalidate_output_cache(self, run_id: str | None = None) -> None:
        """Drop cached parsed outputs — all entries, or one run's outputs.

        Rewrites already self-invalidate because cache keys embed
        ``(resolved path, mtime_ns, size, inode)``; explicit invalidation additionally
        frees memory and covers byte-identical rewrites.
        """
        if run_id is None:
            invalidate_output_json_cache()
            return
        job = self.get(run_id)
        _invalidate_summary_outputs(job.summary)

    def progress_view(self, run_id: str) -> dict[str, object] | None:
        """Served run progress (``load_run_progress_view``) of ``run_id``."""
        return job_progress_view(self.get(run_id), self.superseded_message)

    def provisional_outputs(self, run_id: str) -> dict[str, Path]:
        """``artifacts_<kind>`` -> path of every provider task finished (completed/partial) so far.

        Used while a run has no summary (running, interrupted, or cancelled
        before its report): the plan's ``output.path`` is only trusted when
        it resolves inside the job's output directory. The ``files`` output
        joins once the ``files`` task completed.
        """
        job = self.get(run_id)
        output_dir = job.output_dir()
        progress = job_progress_view(job)
        plan = progress.get("plan") if isinstance(progress, Mapping) else None
        outputs: dict[str, Path] = {}
        if output_dir is None or not isinstance(plan, Mapping):
            return outputs
        for group in plan.get("groups") or []:
            for task in (group.get("tasks") or []) if isinstance(group, Mapping) else []:
                if not isinstance(task, Mapping) or task.get("status") not in {"completed", "partial"}:
                    continue
                if task.get("type") == "provider":
                    output = task.get("output") if isinstance(task.get("output"), Mapping) else {}
                    raw = output.get("path") if isinstance(output, Mapping) else None
                    if not raw or "manifest-only" in Path(str(raw)).parts:
                        continue
                    path = Path(str(raw)).expanduser().resolve()
                    if is_relative_to(path, output_dir):
                        outputs[f"artifacts_{task.get('id')}"] = path
                elif task.get("id") == "files" and task.get("status") == "completed":
                    files_path = (output_dir / "rapidtriage-files.json").resolve()
                    if is_relative_to(files_path, output_dir):
                        outputs["files"] = files_path
        return outputs

    def live_unavailable_message(self, run_id: str) -> str:
        """409 detail for outputs that exist only after the run is finished."""
        try:
            progress = self.progress_view(run_id)
        except KeyError:
            return LIVE_UNAVAILABLE_MESSAGE
        brief = plan_counts_brief(progress.get("plan") if isinstance(progress, Mapping) else None)
        if not brief:
            return LIVE_UNAVAILABLE_MESSAGE
        return f"{LIVE_UNAVAILABLE_MESSAGE} (진행: 그룹 {brief['groups_done']}/{brief['groups']})"

    def output_path(self, run_id: str, output_name: str) -> Path:
        job = self.get_for_outputs(run_id)
        if job.summary is None:
            provisional = self.provisional_outputs(run_id)
            if output_name not in provisional:
                raise RuntimeError(self.live_unavailable_message(run_id))
            path = provisional[output_name]
            if not path.is_file():
                raise FileNotFoundError(str(path))
            return path
        outputs = job.summary.get("outputs")
        if not isinstance(outputs, Mapping):
            raise RuntimeError("run summary does not include outputs")
        if output_name not in outputs:
            if output_name in (job.summary.get(OUTPUTS_LEFT_OUT) or ()):  # type: ignore[operator]
                raise PermissionError(f"run output is outside output_dir: {output_name}")
            raise KeyError(output_name)
        output_path = Path(str(outputs[output_name])).expanduser().resolve()
        output_dir = confined_run_output_dir(job)
        if not is_relative_to(output_path, output_dir):
            raise PermissionError(f"run output is outside output_dir: {output_path}")
        if not output_path.is_file():
            raise FileNotFoundError(str(output_path))
        return output_path

    def output_files(self, run_id: str) -> builtins.list[dict[str, object]]:
        job = self.get_for_outputs(run_id)
        if job.summary is None:
            raise RuntimeError("run has no summary yet")
        outputs = job.summary.get("outputs")
        if not isinstance(outputs, Mapping):
            raise RuntimeError("run summary does not include outputs")
        output_dir = confined_run_output_dir(job)
        files: list[dict[str, object]] = []
        for name, raw_path in sorted(outputs.items()):
            path = Path(str(raw_path)).expanduser().resolve()
            if not is_relative_to(path, output_dir):
                raise PermissionError(f"run output is outside output_dir: {path}")
            files.append(
                {
                    "name": name,
                    "path": str(path),
                    "exists": path.is_file(),
                    "size": path.stat().st_size if path.is_file() else None,
                    "download_url": f"/api/runs/{run_id}/outputs/{name}/file",
                }
            )
        return files

    @property
    def import_revisions_log_path(self) -> Path | None:
        """Append-only log of superseded imported summaries beside ``runs.json`` (``None`` = in-memory store)."""
        return self._state_path.with_name(IMPORT_REVISIONS_LOG_NAME) if self._state_path is not None else None

    def _import_id_locked(self, summary_path: str) -> str:
        removed = self._removed_by_id_locked()
        run_id = imported_run_id(summary_path)
        while True:
            existing = self._jobs.get(run_id)
            replacement = existing.superseded_by if existing else str(removed.get(run_id, {}).get("superseded_by") or "")
            if not replacement:
                return run_id
            if replacement in self._jobs or replacement not in removed:
                raise RunControlConflict(SUPERSEDED_MESSAGE.format(replacement))
            # WHY: Old case links still name the retired import. Give the replacement evidence its own stable ID.
            run_id = imported_run_id(f"{run_id}\0{replacement}")

    def import_completed_run(self, output_dir_or_summary: str | Path, *, owner: str | None = None) -> RunJob:
        """Register a finished run folder; ``owner`` is who imports it (the server actor).

        Each import records the SHA-256 of the summary bytes it read. A re-import of
        the same bytes changes nothing (the registered run is returned). A re-import
        of changed bytes keeps the first import's times, owner and transition log,
        appends a ``job-reimported`` transition naming the importer, the new digest
        and the digest it replaced, and keeps the replaced summary in
        :meth:`import_revisions` before the new one is registered.
        """
        summary_path = resolve_run_summary_path(Path(output_dir_or_summary).expanduser())
        resolved = str(summary_path.resolve())
        with self._lock:
            busy = self._busy_output_dir_job_locked(summary_path.parent)
            if busy:
                raise RunOutputDirBusy(busy)
            run_id = self._import_id_locked(resolved)
            at_start = self._jobs.get(run_id)
        revision = file_revision(summary_path.stat())
        data = read_run_summary_bytes(summary_path)
        summary = json.loads(data.decode("utf-8"))
        if not isinstance(summary, dict):
            raise ValueError("run summary must be a JSON object")
        outputs = summary.get("outputs")
        if not isinstance(outputs, Mapping):
            raise ValueError("run summary does not include outputs")
        digest = hashlib.sha256(data).hexdigest()
        declared_output_dir = summary.get("output_dir")
        if not isinstance(summary.get("recorded_output_dir"), str):
            summary.pop("recorded_output_dir", None)
        for own in (RECEIVED_KEY, PATHS_THERE_KEY):
            summary.pop(own, None)
        # WHY: the summary's output_dir and outputs are bytes of an imported artifact, not authority; served
        # files are confined to the folder the summary file was read from (already checked against the roots).
        output_dir_replaced = confine_imported_output_dir(summary, summary_path.parent)
        leave_out_outside_outputs(summary, follow_links=True)
        if received := received_case_sha256(summary_path.parent):
            confine_received_run(summary)

        request = _imported_run_request(summary)
        if received:
            request = replace(request, root=str(opened_place(summary, request.root)))
        imported_at = now_iso()
        job = RunJob(
            run_id=run_id,
            request=request,
            status="completed",
            origin="imported",
            created_at=imported_at,
            updated_at=imported_at,
            started_at=imported_at,
            completed_at=imported_at,
            summary=summary,
            owner=owner,
            received_sha256=received or None,
        )
        details: dict[str, object] = {
            "actor": owner,
            "summary_path": str(summary_path),
            "summary_sha256": digest,
            "summary_bytes": len(data),
        }
        if output_dir_replaced:
            details["declared_output_dir"] = declared_output_dir
        with self._lock:
            self._raise_if_output_dir_busy_locked(job)
            existing = self._jobs.get(run_id)
            # WHY: A same-size rewrite can preserve the timestamp on a coarse clock.
            if self._import_id_locked(resolved) != run_id or file_revision(summary_path.stat()) != revision or (
                existing is not at_start and (existing is None or imported_summary_sha256(existing) != digest)
            ):
                raise RunControlConflict("가져오는 동안 처리 요약이 바뀌었습니다. 다시 가져오세요.")
            if existing is None:
                append_job_transition(
                    job, event_type="job-imported", status="completed", message="Completed run imported", details=details
                )
            else:
                prior_digest = imported_summary_sha256(existing)
                if (
                    prior_digest == digest
                    and imported_summary_path(existing) is not None
                    and existing.plan_outcome == job.plan_outcome
                ):
                    return existing  # the same bytes again: nothing to record
                self._record_reimport_locked(job, existing, prior_digest=prior_digest, details=details, archived_at=imported_at)
            self._jobs[run_id] = job
            try:
                self._write_state_locked()
            except BaseException:
                # runs.json still names the earlier summary: so does the store.
                if existing is None:
                    self._jobs.pop(run_id, None)
                else:
                    self._jobs[run_id] = existing
                raise
        _invalidate_summary_outputs(summary)
        return job

    def _record_reimport_locked(
        self,
        job: RunJob,
        existing: RunJob,
        *,
        prior_digest: str | None,
        details: Mapping[str, object],
        archived_at: str,
    ) -> None:
        """Carry the first import's history over to ``job`` and archive the summary it replaces."""
        # WHY: a run imported before digests or the summary path were recorded cannot be shown to hold the
        # same summary bytes from a known folder, so its next import is recorded as a revision too.
        job.created_at = existing.created_at
        job.started_at = existing.started_at
        job.completed_at = existing.completed_at
        job.owner = existing.owner  # ownership stays with the first import (also when it named nobody)
        job.transition_log = list(existing.transition_log)
        revision_id = uuid.uuid4().hex
        append_job_transition(
            job,
            event_type="job-reimported",
            status="completed",
            message=(
                "Completed run re-imported; the registered import had no recorded summary path"
                if prior_digest == details["summary_sha256"] and imported_summary_path(existing) is None
                else "Completed run re-imported; the outcome of the processing in its folder changed"
                if prior_digest == details["summary_sha256"]
                else "Completed run re-imported with a changed summary"
                if prior_digest is not None
                else "Completed run re-imported; the registered summary had no recorded digest"
            ),
            details={**details, "prior_summary_sha256": prior_digest, "revision_id": revision_id},
        )
        # The registered summary is archived before runs.json names the new one. The
        # archive says which re-import it was taken for (``revision_id``); whether that
        # re-import took effect is the run's ``job-reimported`` entry with the same id.
        self._append_jsonl_locked(
            self.import_revisions_log_path,
            self._import_revisions,
            [
                {
                    "run_id": job.run_id,
                    "summary_sha256": prior_digest,
                    "summary": existing.summary,
                    "archived_at": archived_at,
                    "revision_id": revision_id,
                    "reimport_actor": details["actor"],
                    "reimport_summary_sha256": details["summary_sha256"],
                }
            ],
        )

    def import_revisions(self, run_id: str) -> builtins.list[dict[str, object]]:
        """Summaries archived for ``run_id`` before a changed re-import, oldest first.

        Each record is the summary registered when the re-import began
        (``summary_sha256`` is ``None`` for one imported before digests were recorded),
        with the re-import's ``revision_id``, actor and new digest. The re-import took
        effect when the run's transition log holds a ``job-reimported`` entry with
        that ``revision_id``; none is there when its ``runs.json`` write failed (or the
        run was since removed and registered again).
        """
        return [
            record
            for record in self._read_jsonl(self.import_revisions_log_path, self._import_revisions)
            if record.get("run_id") == run_id
        ]

    def remove(self, run_id: str, *, actor: str | None = None) -> None:
        """Drop the run from the list (its folder stays) and keep a removal record (:meth:`removed_runs`).

        A queued/running run raises :class:`RunControlConflict` (HTTP 409): its worker keeps
        writing, so the status and the output-folder claim must stay until it ends.
        """
        with self._lock:
            if run_id not in self._jobs:
                raise KeyError(run_id)
            future = self._futures.get(run_id)
            if self._jobs[run_id].status in ACTIVE_JOB_STATUSES or (future is not None and not future.done()):
                raise RunControlConflict(REMOVE_ACTIVE_MESSAGE)
            job = self._jobs[run_id]
            output_dir = job.output_dir()
            record: dict[str, object] = {
                "run_id": run_id,
                "resumed_run_id": job.retry_of_run_id if job.request.resume else None,
                "status": job.status,
                "owner": job.owner,
                "root": job.request.root,
                "output_dir": str(output_dir) if output_dir is not None else None,
                "removed_at": now_iso(),
                "removed_by": actor,
            }
            if job.origin == "imported" and job.superseded_by:
                record["superseded_by"] = job.superseded_by
            # The record is on disk before the run leaves runs.json.
            self._append_jsonl_locked(self.removed_runs_log_path, self._removed, [record])
            if self._removed_by_id is not None:
                self._removed_by_id[run_id] = record
            resumed = [other for other in self._jobs.values() if other.superseded_by == run_id and self._resumes_locked(run_id, other)]
            del self._jobs[run_id]
            try:
                for previous in resumed:
                    if job.superseded_by:
                        previous.superseded_by = job.superseded_by
                    elif self._same_resume_outputs_locked(previous):
                        previous.superseded_by = None
                self._write_state_locked()
            except BaseException:
                self._jobs[run_id] = job
                for previous in resumed:
                    previous.superseded_by = run_id
                raise
            self._futures.pop(run_id, None)
        _invalidate_summary_outputs(job.summary)

    def removed_runs(self) -> builtins.list[dict[str, object]]:
        """Removal records, oldest first: run id, status, owner, root, output folder, when and by whom."""
        return self._read_jsonl(self.removed_runs_log_path, self._removed)

    def _read_jsonl(
        self, log_path: Path | None, memory: builtins.list[dict[str, object]]
    ) -> builtins.list[dict[str, object]]:
        """Records of an append-only log beside ``runs.json`` (``memory`` for an in-memory store)."""
        with self._lock:
            return [dict(record) for record in memory] if log_path is None else read_jsonl(log_path)

    @staticmethod
    def _append_jsonl_locked(
        log_path: Path | None,
        memory: builtins.list[dict[str, object]],
        records: builtins.list[dict[str, object]],
    ) -> None:
        if log_path is None:
            memory.extend(records)
        else:
            append_jsonl(log_path, records)

    def _release_unclaimed_locked(self, job: RunJob) -> None:
        job.resume_pending = False
        future = self._futures.get(job.run_id)
        if job.status == "queued" and future is not None:
            future.cancel()
        previous = self._jobs.get(job.retry_of_run_id) if job.retry_of_run_id else None
        if previous is not None and previous.superseded_by == job.run_id:
            previous.superseded_by = None
            previous.updated_at = now_iso()

    def _cancel_before_execution_locked(self, job: RunJob) -> None:
        self._release_unclaimed_locked(job)
        job.cancellation_requested = True
        job.status = "cancelled"
        job.completed_at = now_iso()
        job.updated_at = job.completed_at
        job.steps = update_step(job.steps, "prepare", "cancelled", message="Canceled before execution")
        append_job_transition(job, event_type="job-cancelled", status="cancelled", step="prepare", message="Canceled before execution")
        self._save_settled_locked(job)

    def cancel(self, run_id: str, *, by: str | None = None) -> RunJob:
        """"모두 취소": a queued run never starts; a running one gets ``cancel_all`` (control file).

        ``by``: the server-authenticated person or agent (``None``: recorded as ``web``).
        Raises :class:`RunControlConflict` (409) once the running run's report
        stage started: its outcome is settled and nothing is written.
        """
        control_dir: Path | None = None
        current = self.get(run_id)
        if current.status == "running":
            output_dir = current.output_dir()
            progress = load_run_progress_view(output_dir) if output_dir is not None else None
            plan = progress.get("plan") if isinstance(progress, Mapping) else None
            if isinstance(plan, Mapping) and progress_belongs_to_job(progress, current) and report_started(plan):
                raise RunControlConflict(MESSAGE_REPORT_STARTED.format("cancel_all"))
        with self._lock:
            if run_id not in self._jobs:
                raise KeyError(run_id)
            job = self._jobs[run_id]
            if job.status not in ACTIVE_JOB_STATUSES:
                return job
            append_job_transition(
                job, event_type="cancel-requested", status=job.status, message="Cancellation requested", details={"actor": by or "web"}
            )
            if job.status == "queued":
                self._cancel_before_execution_locked(job)
                return job
            if job.status == "running":
                control_dir = job.output_dir()
                try:
                    if control_dir is None:
                        raise RunControlConflict("출력 폴더를 확인할 수 없습니다.")
                    control_dir.mkdir(parents=True, exist_ok=True)
                    append_control_request(control_dir, "cancel_all", (), actor="web", by=by, run_id=run_id)
                except (ControlFileError, OSError, RunControlConflict) as exc:
                    append_job_transition(job, event_type="running-cancel-failed", status=job.status, message=str(exc))
                    job.updated_at = now_iso()
                    self._save_settled_locked(job)
                    raise RunControlConflict(str(exc)) from exc
                job.cancellation_requested = True
                job.steps = update_step(
                    job.steps,
                    "triage",
                    "running",
                    message="모두 취소 요청됨: 실행 중 공급자는 지금까지의 행을 남기고 멈추고, 요약·보고서·감사를 기록합니다.",
                )
                append_job_transition(
                    job,
                    event_type="running-cancel-recorded",
                    status="running",
                    step="triage",
                    message="cancel_all written to the run control file",
                )
            job.updated_at = now_iso()
            self._save_settled_locked(job)
        if control_dir is not None:
            poke_run_control(control_dir)
        return job

    def interrupt_queued(self) -> builtins.list[str]:
        """Server stopping: queued runs never start and are marked ``interrupted``; returns their ids.

        Without this the executor's exit join ran every queued run before the process
        ended (Ctrl-C). Running runs keep going and are marked ``interrupted`` at the
        next start if the process ends first.
        """
        interrupted: builtins.list[str] = []
        with self._lock:
            for job in self._jobs.values():
                if job.status != "queued":
                    continue
                self._release_unclaimed_locked(job)
                job.status = "interrupted"
                job.error = SHUTDOWN_INTERRUPTED_MESSAGE
                job.error_type = "ServerShutdown"
                job.completed_at = now_iso()
                job.updated_at = job.completed_at
                job.steps = update_step(job.steps, "prepare", "cancelled", message=SHUTDOWN_INTERRUPTED_MESSAGE)
                append_job_transition(
                    job, event_type="job-interrupted-shutdown", status="interrupted", step="prepare", message=SHUTDOWN_INTERRUPTED_MESSAGE
                )
                interrupted.append(job.run_id)
            if interrupted:
                self._write_state_locked()
        return interrupted

    def control(
        self,
        run_id: str,
        action: str,
        targets: Sequence[Mapping[str, object]] = (),
        *,
        by: str | None = None,
    ) -> dict[str, object]:
        """Run-plan control (plan P2 §3.4): ``cancel``/``skip`` targets, ``cancel_all``, ``finish``.

        Raises ``KeyError`` (unknown run), ``RunControlConflict`` (409: not
        queued/running) or ``PlanTargetError`` (400). Targets that cannot be
        applied are listed in ``rejected`` instead of failing the request.
        """
        job = self.get(run_id)
        if job.status not in ACTIVE_JOB_STATUSES:
            raise RunControlConflict(NOT_RUNNING_MESSAGE)
        if action not in {"cancel", "skip", "cancel_all", "finish"}:
            raise PlanTargetError(f"알 수 없는 동작입니다: {action}")
        if action in {"cancel", "skip"} and not targets:
            raise PlanTargetError(TARGETS_REQUIRED_MESSAGE)
        output_dir = job.output_dir()
        progress = load_run_progress_view(output_dir) if output_dir is not None else None
        plan = progress.get("plan") if isinstance(progress, Mapping) else None
        if action == "cancel_all":
            if job.status == "running" and isinstance(plan, Mapping) and progress_belongs_to_job(progress, job):
                _accepted, rejected, _effects = evaluate_control(plan, action)
                if rejected:
                    # The report stage started: the run ends as it is (no cancel_all written).
                    return {"accepted": [], "rejected": rejected, "plan": self.plan_view(run_id)}
            self.cancel(run_id, by=by)
            return {"accepted": [], "rejected": [], "plan": self.plan_view(run_id)}
        if job.status == "queued":
            # Its output directory may still hold an earlier run's plan (resume): never judge against that.
            raise RunControlConflict(QUEUED_CONTROL_MESSAGE)
        if output_dir is None or not isinstance(plan, Mapping) or not progress_belongs_to_job(progress, job):
            raise RunControlConflict(PLAN_NOT_WRITTEN_MESSAGE)
        control = plan.get("control") if isinstance(plan.get("control"), Mapping) else {}
        if action == "finish" and control.get("finish_at"):
            return {"accepted": [], "rejected": [], "plan": self.plan_view(run_id), "already_requested_at": control.get("finish_at")}
        accepted, rejected, _effects = evaluate_control(plan, action, targets)
        if (action == "finish" and not rejected) or (action != "finish" and accepted):
            try:
                append_control_request(output_dir, action, accepted, actor="web", by=by, run_id=run_id)
            except ControlFileError as exc:
                raise RunControlConflict(str(exc)) from exc
            poke_run_control(output_dir)
            with self._lock:
                append_job_transition(
                    job,
                    event_type=f"plan-{action.replace('_', '-')}-requested",
                    status=job.status,
                    step="triage",
                    message=f"{action} {accepted}",
                    details={"actor": by or "web"},
                )
                job.updated_at = now_iso()
                self._write_state_locked()
        return {"accepted": accepted, "rejected": rejected, "plan": self.plan_view(run_id)}

    def plan_view(self, run_id: str) -> dict[str, object] | None:
        """The run plan as served (live / interrupted view), or ``None`` before it was written."""
        progress = self.progress_view(run_id)
        plan = progress.get("plan") if isinstance(progress, Mapping) else None
        return dict(plan) if isinstance(plan, Mapping) else None

    def retry(
        self, run_id: str, *, resume: bool = False, owner: str | None = None, checked_request: RunRequest | None = None,
        prepare_output: Callable[[Path], None] | None = None,
    ) -> RunJob:
        """Run a failed/cancelled/interrupted run again.

        ``resume`` ("이어서 실행") runs in the same output directory and reuses
        its completed tasks; the previous run is then ``superseded_by`` the
        new one. A fresh retry never resumes (``resume=False`` even when the
        previous run was itself a resume) and writes a new output directory:
        the default per-run folder, or ``<previous folder>-retry-<id>`` next
        to an explicit one, so the previous run's outputs stay as they were.
        Raises :class:`RunOutputDirBusy` (409) while another queued/running
        run writes into the target directory. ``owner`` (who asked) owns the new run.
        """
        previous = self.get(run_id)
        request = checked_request or previous.request
        if resume:
            output_dir = previous.output_dir()
            request = replace(request, resume=True, output_dir=str(output_dir) if output_dir is not None else request.output_dir)
        else:
            request = replace(request, resume=False, output_dir=fresh_retry_output_dir(previous))
        return self.submit(
            request, retry_of_run_id=run_id, retry_attempt=previous.retry_attempt + 1, owner=owner, prepare_output=prepare_output,
        )

    def check_output_replacement(self, folder: Path) -> None:
        """A list we could not load may still serve these files under an earlier run ID on restart."""
        if self._state_read_only and (holds_run_results(folder) or (folder / RUN_PROGRESS_FILE_NAME).is_file()):
            raise RunControlConflict(
                "처리 작업 목록을 저장할 수 없어 기존 결과를 바꾸지 않았습니다. 새 출력 폴더를 지정하거나 목록 파일을 확인한 뒤 다시 시작하세요."
            )

    def _claim_outputs(self, run_id: str, folder: Path) -> None:
        """Retire earlier views before the first write, after the run passed its input and folder checks."""
        self.check_output_replacement(folder)
        target = folder.stat()

        with self._lock:
            earlier = [
                job for job in self._jobs.values()
                if job.run_id != run_id and not job.superseded_by and job_uses_output_dir(job, folder, target)
            ]
            writer = self._jobs.get(run_id)
            pending = writer if writer and writer.resume_pending else None
            if not earlier and pending is None:
                return
            if pending is not None:
                pending.resume_pending = False
            for job in earlier:
                job.superseded_by = run_id
            try:
                self._write_state_locked()
            except BaseException:
                if pending is not None:
                    pending.resume_pending = True
                for job in earlier:
                    job.superseded_by = None
                raise

    def _execute(self, run_id: str, *, prepare_output: Callable[[Path], None] | None = None) -> dict[str, object]:
        with self._lock:
            job = self._jobs.get(run_id)
            if job is None or job.status != "queued":
                return {}
            job.status = "running"
            job.started_at = now_iso()
            job.updated_at = job.started_at
            append_job_transition(job, event_type="job-running", status="running", message="Worker started")
            if job.cancellation_requested:
                self._cancel_before_execution_locked(job)
                return {}
            try:
                self._write_state_locked()
            except Exception as exc:
                self._release_unclaimed_locked(job)
                self._fail_locked(job, exc, step="prepare")
                raise
            _LOG.info("run %s started: mode=%s resume=%s", run_id, job.request.mode, job.request.resume)
        claimed = False

        def claim_outputs(folder: Path) -> None:
            nonlocal claimed
            self._claim_outputs(run_id, folder)
            if prepare_output is not None:
                prepare_output(folder)
                with self._lock:
                    job.preparation_pending = False
            claimed = True

        try:
            self._mark_step(run_id, "prepare", "completed", message="Run request accepted")
            self._mark_step(run_id, "triage", "running", message="Executing triage workflow")
            # Control requests written after submission (a quick "모두 취소") apply to this run.
            summary = execute_run_request(
                job.request, run_id=run_id, control_since=job.created_at,
                on_output_claimed=claim_outputs,
            )
        except Exception as exc:
            with self._lock:
                if not claimed:
                    if job.preparation_pending:
                        for earlier in self._jobs.values():
                            if earlier.superseded_by == run_id:
                                earlier.superseded_by = None
                    self._release_unclaimed_locked(job)
                self._fail_locked(job, exc, step="triage")
            raise
        plan = summary.get("plan") if isinstance(summary, Mapping) else None
        cancelled = isinstance(plan, Mapping) and plan.get("outcome") == "cancelled"
        with self._lock:
            job.steps = update_step(job.steps, "triage", "completed", message="Triage workflow completed")
            job.steps = update_step(job.steps, "persist", "completed", message=persist_step_message(summary))
            job.steps = update_step(
                job.steps,
                "finalize",
                "completed",
                message="모두 취소로 끝남 (요약·보고서·감사 기록됨)" if cancelled else "Run completed",
            )
            job.status = "cancelled" if cancelled else "completed"
            job.summary = summary
            job.completed_at = now_iso()
            job.updated_at = job.completed_at
            append_job_transition(
                job,
                event_type="job-cancelled" if cancelled else "job-completed",
                status=job.status,
                step="finalize",
                message="Run cancelled (cancel_all) with summary" if cancelled else "Run completed",
            )
            self._save_settled_locked(job)
        _LOG.info("run %s ended: %s", run_id, job.status)
        # Outputs were just (re)written by run_triage_mode — drop any stale
        # cached payloads for this run, e.g. a retry over the same output_dir.
        _invalidate_summary_outputs(summary)
        if not cancelled:
            self._run_completion_hooks(job)
        return summary

    def _fail_locked(self, job: RunJob, exc: Exception, *, step: str) -> None:
        """End ``job`` as failed because of ``exc``, also when the run list cannot be saved."""
        app_log.log_failure(exc, f"run {job.run_id} failed")
        job.status = "failed"
        job.error = str(exc)
        job.error_type = type(exc).__name__
        job.failure = explain_failure(exc)
        job.completed_at = now_iso()
        job.updated_at = job.completed_at
        job.steps = update_step(job.steps, step, "failed", message=str(exc))
        job.steps = update_step(job.steps, "finalize", "skipped", message="Run failed before finalize")
        append_job_transition(job, event_type="job-failed", status="failed", step=step, message=str(exc))
        self._save_settled_locked(job)

    def _save_settled_locked(self, job: RunJob) -> None:
        """Save a state that has already happened: a failed write is recorded on ``job``, never raised."""
        try:
            self._write_state_locked()
        except Exception as exc:
            app_log.log_failure(exc, f"run list could not be saved after run {job.run_id} became {job.status}")
            failure = explain_failure(exc)
            append_job_transition(
                job,
                event_type="job-state-save-failed",
                status=job.status,
                message=f"처리 작업 목록을 저장하지 못했습니다. {failure['cause']} {failure['action']}",
            )

    def _mark_step(self, run_id: str, name: str, status: str, *, message: str = "") -> None:
        with self._lock:
            job = self._jobs[run_id]
            job.steps = update_step(job.steps, name, status, message=message)
            job.updated_at = now_iso()
            append_job_transition(job, event_type="step-transition", status=job.status, step=name, step_status=status, message=message)
            self._save_settled_locked(job)

    def _load_state(self) -> None:
        if self._state_path is None:
            return
        for path in (self._state_path, self.removed_runs_log_path, self.import_revisions_log_path):
            restrict_to_owner(path)
        try:
            data = self._read_state_bytes(self._state_path)
        except FileNotFoundError:
            return
        except OSError as exc:
            self._state_read_only = True
            app_log.log_failure(exc, f"run list {self._state_path} could not be read")
            failure = explain_failure(exc)
            self.add_notice(
                f"처리 작업 목록 파일을 읽지 못했습니다: {self._state_path}. {failure['cause']} "
                "원본 파일을 지키기 위해 이번 실행에서는 목록을 저장하지 않습니다. "
                "파일을 쓰는 프로그램을 닫거나 접근 권한을 확인한 뒤 RapidTriage를 다시 시작하세요."
            )
            return
        jobs: dict[str, RunJob] = {}
        originals: dict[str, object] = {}
        conflicts: set[str] = set()
        problems: builtins.list[str] = []
        payload: object = None
        try:
            payload = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            problems.append(str(exc))
        records = payload.get("runs") if isinstance(payload, Mapping) else None
        if not isinstance(records, list):
            problems.append("the run list has no usable 'runs'")
            records = []
        for index, record in enumerate(records):
            try:
                job = RunJob.from_record(record)
            except (AttributeError, TypeError, ValueError, OverflowError) as exc:
                problems.append(f"record {index}: {type(exc).__name__}: {exc}")
                continue
            # WHY: Each read of a legacy record generates fresh timestamps.
            if job.run_id in jobs and originals[job.run_id] != record and jobs[job.run_id] != job:
                problems.append(f"record {index}: conflicting run id")
                conflicts.add(job.run_id)
            else:
                jobs[job.run_id] = job
                originals[job.run_id] = record
        for run_id in conflicts:
            del jobs[run_id]
        if problems and not self._set_damaged_state_aside(self._state_path, problems, kept=len(jobs)):
            return
        removed = payload.get("removed_runs") if isinstance(payload, Mapping) else None
        legacy_removed = [dict(record) for record in removed if isinstance(record, Mapping)] if isinstance(removed, list) else []
        # runs.json written before the removal log: move its records to the log (once; the
        # rewrite below drops them from runs.json).
        changed = bool(legacy_removed or (problems and jobs))
        if legacy_removed:
            with self._lock:
                self._append_jsonl_locked(self.removed_runs_log_path, self._removed, legacy_removed)
        self._jobs = jobs
        for job in jobs.values():
            if job.superseded_by and not self._successor_locked(job):
                job.superseded_by = None
                changed = True
            if job.status in {"cancelled", "interrupted"} and job.summary is None and job.retry_of_run_id:
                previous = jobs.get(job.retry_of_run_id)
                cancelled = any(step.get("name") == "prepare" and step.get("status") == "cancelled" for step in job.steps)
                if previous and previous.superseded_by == job.run_id and (not job.started_at or cancelled):
                    self._release_unclaimed_locked(job)
                    changed = True
            if job.status in ACTIVE_JOB_STATUSES:
                if job.status == "queued" or job.resume_pending:
                    self._release_unclaimed_locked(job)
                # Plan P2 §3.2: a run the server was executing when it stopped
                # is "중단됨"; "이어서 실행" (retry resume) reuses its completed tasks.
                job.status = "interrupted"
                job.error = INTERRUPTED_MESSAGE
                job.error_type = "ServerRestart"
                job.completed_at = now_iso()
                job.updated_at = job.completed_at
                append_job_transition(job, event_type="job-recovered-interrupted", status="interrupted", message=job.error)
                changed = True
        if changed:
            try:
                with self._lock:
                    self._write_state_locked()
            except OSError as exc:
                app_log.log_failure(exc, f"run list {self._state_path} could not be saved at start")
                failure = explain_failure(exc)
                self.add_notice(
                    f"처리 작업 목록을 저장하지 못했습니다: {self._state_path}. {failure['cause']} {failure['action']}"
                )

    @staticmethod
    def _read_state_bytes(path: Path) -> bytes:
        """The file's bytes; a refused read is tried again because an antivirus scan may hold it briefly."""
        for _attempt in range(STATE_READ_ATTEMPTS - 1):
            try:
                return path.read_bytes()
            except PermissionError:
                time.sleep(STATE_READ_RETRY_SECONDS)
        return path.read_bytes()

    def add_notice(self, message: str) -> None:
        """Tell the user ``message`` with the state of the run list."""
        self._state_notices.append(message)
        _LOG.warning("%s", message)

    def _set_damaged_state_aside(self, path: Path, problems: builtins.list[str], *, kept: int) -> bool:
        """Keep the damaged ``runs.json`` as ``runs.json.corrupt-<time>``; ``False`` when that failed.

        With usable records left (``kept``) the file is copied, since they stay in the list.
        """
        stamp = dt.datetime.now(dt.timezone.utc).astimezone().strftime("%Y%m%d-%H%M%S")
        target = path.with_name(f"{path.name}.corrupt-{stamp}")
        number = 1
        while target.exists():
            number += 1
            target = path.with_name(f"{path.name}.corrupt-{stamp}-{number}")
        _LOG.info("run list %s is damaged: %s", path, "; ".join(problems[:20]))
        try:
            if kept:
                shutil.copy2(path, target)
            else:
                path.rename(target)
        except OSError as exc:
            self._state_read_only = True
            app_log.log_failure(exc, f"damaged run list {path} could not be kept as {target.name}")
            self.add_notice(
                f"처리 작업 목록 파일이 손상되었습니다: {path}. 이 파일을 따로 보관하지 못해 "
                f"이번 실행에서는 목록을 저장하지 않습니다. {explain_failure(exc)['cause']} "
                "파일을 다른 폴더로 옮긴 뒤 RapidTriage를 다시 시작하세요."
            )
            return False
        state = f"읽을 수 있는 처리 작업 {kept}건만 목록에 남겼습니다" if kept else "처리 작업 목록을 새로 시작합니다"
        self.add_notice(
            f"처리 작업 목록 파일이 손상되어 {state}. 손상된 파일은 {target}에 보관했습니다. "
            "분석 결과 폴더는 그대로 있으니 빠진 처리 작업은 출력 폴더를 가져오기로 다시 등록하세요."
        )
        return True

    def _write_state_locked(self) -> None:
        if self._state_path is None or self._state_read_only:
            return
        payload = {
            "version": 1,
            "updated_at": now_iso(),
            "runs": [job.to_record() for job in self.list_locked()],
        }
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(self._state_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", owner_only=True)

    def list_locked(self) -> builtins.list[RunJob]:
        return sorted(self._jobs.values(), key=lambda item: item.created_at, reverse=True)


def default_state_path() -> Path:
    explicit = os.environ.get("RAPIDTRIAGE_STATE_PATH")
    if explicit:
        return Path(explicit).expanduser()
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "rapidtriage" / "runs.json"
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return base / "rapidtriage" / "runs.json"


@functools.lru_cache(maxsize=1)
def default_job_store() -> RunJobStore:
    """The server's run store, opened on first use.

    Opening it marks runs still listed as active ``interrupted``, so only the server may do it: a CLI
    command or a second start that merely imports this module must leave a running server's list alone.
    """
    return RunJobStore(max_workers=run_workers_from_env(), state_path=default_state_path())
