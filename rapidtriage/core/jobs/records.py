"""Run request and run job records."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from ..approved_inputs import FileIdentity
from ..failures import (
    INTERRUPTED,
    NOT_RECORDED,
    Failure,
    known_failure,
    partial_result_failure,
)
from ..files import DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
from ..local_paths import one_spelling
from ..run.later_run import (
    STATE_UNKNOWN,
    later_run_failure,
    later_run_outcome,
    later_unfinished_run,
)
from ..run.plan import settled_run_plan, unfinished_tasks
from ..run_summary_file import (
    confine_imported_output_dir,
    confine_received_run,
    leave_out_outside_outputs,
)
from .cancel_retry_evidence import cancellation_retry_assessment
from .output_dirs import (
    declared_import_dir,
    imported_summary_path,
    run_output_dir,
    summary_evidence_root,
    unrecorded_run_output_dir,
)
from .profiles import (
    job_partial_output_policy,
    job_persistence_manifest,
    job_queue_execution_manifest,
    job_retry_lineage_profile,
    job_transition_log_profile,
)
from .queue_evidence import job_queue_assessment
from .statuses import _normalize_record_spelling, normalize_run_status
from .steps import build_job_transition_record, default_job_steps, now_iso


def string_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, Sequence):
        return tuple(str(item) for item in value if str(item))
    return ()


def _failure_from_record(value: object) -> Failure | None:
    """The saved ``{code, cause, action}`` of a failed run (``None`` in lists written before it was recorded)."""
    if not isinstance(value, Mapping):
        return None
    return Failure(code=str(value.get("code")), cause=str(value.get("cause")), action=str(value.get("action")))


def int_or_default(value: object, default: int) -> int:
    if value in (None, ""):
        return default
    return int(value)


@dataclass(frozen=True)
class RunRequest:
    root: str
    mode: str
    output_dir: str | None = None
    input_kind: str | None = None
    rules: str | None = None
    dry_run: bool = False
    read_only: bool = False
    max_extract_size_bytes: int = 0
    max_file_count: int = 0
    memory_cap_bytes: int = 0
    e01_partition_start_sector: int | None = None
    overwrite: bool = False
    resume: bool = False
    extract: bool = False
    known_good_hash_feeds: tuple[str, ...] = ()
    hide_known_good: bool = False
    known_good_max_hash_bytes: int = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
    case_db: bool = True
    skip_groups: tuple[str, ...] = ()
    skip_tasks: tuple[str, ...] = ()
    keywords: tuple[str, ...] | None = None
    approved_root: str | None = None
    approved_inputs: dict[str, FileIdentity] = field(default_factory=dict)
    memory_residue: bool | None = None
    media_hash_profile: str | None = None
    allow_output_in_evidence: bool = False
    read_image_on_demand: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "approved_root": self.approved_root,
            "approved_inputs": {path: list(identity) for path, identity in self.approved_inputs.items()},
            "root": self.root,
            "mode": self.mode,
            "output_dir": self.output_dir,
            "input_kind": self.input_kind,
            "rules": self.rules,
            "dry_run": self.dry_run,
            "read_only": self.read_only,
            "max_extract_size_bytes": self.max_extract_size_bytes,
            "max_file_count": self.max_file_count,
            "memory_cap_bytes": self.memory_cap_bytes,
            "e01_partition_start_sector": self.e01_partition_start_sector,
            "overwrite": self.overwrite,
            "resume": self.resume,
            "extract": self.extract,
            "known_good_hash_feeds": list(self.known_good_hash_feeds),
            "hide_known_good": self.hide_known_good,
            "known_good_max_hash_bytes": self.known_good_max_hash_bytes,
            "case_db": self.case_db,
            "media_hash_profile": self.media_hash_profile,
            "skip_groups": list(self.skip_groups),
            "skip_tasks": list(self.skip_tasks),
            "memory_residue": self.memory_residue,
            **({} if self.keywords is None else {"keywords": list(self.keywords)}),
            **({"allow_output_in_evidence": True} if self.allow_output_in_evidence else {}),
            **({"read_image_on_demand": True} if self.read_image_on_demand else {}),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> RunRequest:
        # WHY: Requests saved under the old schema omit the option but scheduled this task in every mode.
        residue = payload.get("memory_residue", True)
        media_profile = payload.get("media_hash_profile", "full")
        return cls(
            approved_root=str(payload["approved_root"]) if payload.get("approved_root") else None,
            approved_inputs={path: tuple(identity) for path, identity in (payload.get("approved_inputs") or {}).items()},
            root=str(payload.get("root") or ""),
            mode=str(payload.get("mode") or ""),
            output_dir=str(payload["output_dir"]) if payload.get("output_dir") else None,
            input_kind=str(payload["input_kind"]) if payload.get("input_kind") else None,
            rules=str(payload["rules"]) if payload.get("rules") else None,
            dry_run=bool(payload.get("dry_run", False)),
            read_only=bool(payload.get("read_only", False)),
            allow_output_in_evidence=bool(payload.get("allow_output_in_evidence", False)),
            read_image_on_demand=bool(payload.get("read_image_on_demand", False)),
            max_extract_size_bytes=int(payload.get("max_extract_size_bytes") or 0),
            max_file_count=int(payload.get("max_file_count") or 0),
            memory_cap_bytes=int(payload.get("memory_cap_bytes") or 0),
            e01_partition_start_sector=(
                int(payload["e01_partition_start_sector"])
                if payload.get("e01_partition_start_sector") not in (None, "")
                else None
            ),
            overwrite=bool(payload.get("overwrite", False)),
            resume=bool(payload.get("resume", False)),
            extract=bool(payload.get("extract", False)),
            known_good_hash_feeds=string_tuple(payload.get("known_good_hash_feeds", [])),
            hide_known_good=bool(payload.get("hide_known_good", False)),
            known_good_max_hash_bytes=int_or_default(
                payload.get("known_good_max_hash_bytes"),
                DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
            ),
            case_db=bool(payload.get("case_db", True)),
            media_hash_profile=None if media_profile is None else str(media_profile),
            skip_groups=string_tuple(payload.get("skip_groups", [])),
            skip_tasks=string_tuple(payload.get("skip_tasks", [])),
            keywords=string_tuple(payload["keywords"]) if payload.get("keywords") is not None else None,
            memory_residue=None if residue is None else bool(residue),
        )


@dataclass
class RunJob:
    run_id: str
    request: RunRequest
    status: str = "queued"
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    started_at: str | None = None
    completed_at: str | None = None
    error: str | None = None
    error_type: str | None = None
    failure: Failure | None = None
    summary: dict[str, object] | None = None
    origin: str = "web"
    steps: list[dict[str, object]] = field(default_factory=list)
    cancellation_requested: bool = False
    transition_log: list[dict[str, object]] = field(default_factory=list)
    retry_of_run_id: str | None = None
    retry_attempt: int = 0
    # A retry may write elsewhere. Only a run taking over this folder supersedes it.
    retried_by: str | None = None
    superseded_by: str | None = None
    # Who created the run, as the server names them (per-user token or RAPIDTRIAGE_REVIEWER);
    # ``None`` when the server named nobody (single shared token).
    owner: str | None = None
    # WHY: evidence: the SHA-256 of the case file that a run came in from another PC with; such a run reads only its own folder.
    received_sha256: str | None = None
    resume_pending: bool = False
    # A deferred write (the case snapshot) must survive cancellation until a worker makes it.
    preparation_pending: bool = False

    def __post_init__(self) -> None:
        if not self.steps:
            self.steps = default_job_steps()
        if not self.transition_log:
            self.transition_log = [build_job_transition_record(self, event_type="job-created", status=self.status)]

    @property
    def file_times_recorded(self) -> bool:
        """Whether the rows give a file the time the evidence records; those of an earlier version give that of the copy."""
        source = (self.summary or {}).get("source")
        return bool(isinstance(source, Mapping) and source.get("file_times"))

    @property
    def later_run(self) -> dict[str, object] | None:
        """The progress of a run that began again in the folder of this finished one and has not ended."""
        folder = self.output_dir() if self.status == "completed" and self.summary else None
        return later_unfinished_run(self.summary or {}, folder) if folder is not None else None

    @property
    def plan_outcome(self) -> str | None:
        plan = settled_run_plan(self.summary) if self.summary else None
        own = normalize_run_status(plan["outcome"]) if plan and plan["outcome"] else None
        progress = self.later_run
        later = later_run_outcome(progress) if progress is not None else own
        return own if later == STATE_UNKNOWN and own != "complete" else later

    @property
    def stated_failure(self) -> Failure | None:
        """Why the run failed, stopped or is incomplete (``None`` for a complete, cancelled or active one)."""
        if self.failure is not None:
            return self.failure
        if self.status == "failed":
            return known_failure(NOT_RECORDED)
        if self.status == "interrupted":
            return known_failure(INTERRUPTED)
        outcome = self.plan_outcome
        if (later := self.later_run) is not None and outcome == later_run_outcome(later):
            return later_run_failure(later)
        if self.status == "completed" and outcome not in {None, "complete", "cancelled"}:
            return partial_result_failure(unfinished_tasks(settled_run_plan(self.summary) or {}))
        return None

    def to_dict(self, *, include_summary: bool = False) -> dict[str, object]:
        payload: dict[str, object] = {
            "run_id": self.run_id,
            "status": self.status,
            "plan_outcome": self.plan_outcome,
            "file_times_recorded": self.file_times_recorded,
            "origin": self.origin,
            "owner": self.owner,
            **({"received_sha256": self.received_sha256} if self.received_sha256 else {}),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "error_type": self.error_type,
            "failure": self.stated_failure,
            "request": self.request.to_dict(),
            "steps": self.steps,
            "cancellation_requested": self.cancellation_requested,
            "retry_of_run_id": self.retry_of_run_id,
            "retry_attempt": self.retry_attempt,
            "retried_by": self.retried_by,
            "superseded_by": self.superseded_by,
            "transition_log": self.transition_log,
            "transition_log_profile": job_transition_log_profile(self.transition_log),
            "retry_lineage_profile": job_retry_lineage_profile(self),
            "partial_output_policy": job_partial_output_policy(self),
            "job_persistence_manifest": job_persistence_manifest(self),
            "job_queue_execution_manifest": job_queue_execution_manifest(self),
            "job_queue_assessment": job_queue_assessment(self),
            "cancellation_retry_assessment": cancellation_retry_assessment(self),
        }
        if self.summary:
            outputs = self.summary.get("outputs", {})
            if isinstance(outputs, dict):
                payload["outputs"] = outputs
            payload["summary_path"] = outputs.get("summary") if isinstance(outputs, dict) else None
        if include_summary and self.summary is not None:
            payload["summary"] = self.summary
        return payload

    def to_record(self) -> dict[str, object]:
        # WHY: the saved record schema holds only a recorded failure; one derived from the status follows the run's later states.
        record = self.to_dict(include_summary=True)
        record["failure"] = self.failure
        if self.resume_pending:
            record["resume_pending"] = True
        if self.preparation_pending:
            record["preparation_pending"] = True
        return record

    def output_dir(self) -> Path | None:
        """Output directory the job writes to, also while it is still running."""
        if self.summary:
            try:
                return run_output_dir(self.summary)
            except RuntimeError:
                pass
        if self.request.output_dir:
            return one_spelling(Path(self.request.output_dir).expanduser())
        if not self.request.root:
            return None
        try:
            root = Path(self.request.root).expanduser().resolve()
            return unrecorded_run_output_dir(root, self.request.mode, self.run_id)
        except OSError:
            return None

    @classmethod
    def from_record(cls, payload: Mapping[str, object]) -> RunJob:
        request_payload = payload.get("request")
        request = RunRequest.from_dict(request_payload if isinstance(request_payload, Mapping) else {})
        summary_payload = payload.get("summary")
        origin = str(payload.get("origin") or "web")
        if origin == "imported" and isinstance(summary_payload, Mapping):
            # Catalogs saved before imports named the image hold the extraction folder as root.
            request = replace(request, root=summary_evidence_root(summary_payload) or request.root)
        job = cls(
            run_id=str(payload.get("run_id") or uuid.uuid4().hex[:12]),
            request=request,
            status=normalize_run_status(payload.get("status") or "failed"),
            origin=origin,
            created_at=str(payload.get("created_at") or now_iso()),
            updated_at=str(payload.get("updated_at") or now_iso()),
            started_at=str(payload["started_at"]) if payload.get("started_at") else None,
            completed_at=str(payload["completed_at"]) if payload.get("completed_at") else None,
            error=str(payload["error"]) if payload.get("error") else None,
            error_type=str(payload["error_type"]) if payload.get("error_type") else None,
            failure=_failure_from_record(payload.get("failure")),
            summary=dict(summary_payload) if isinstance(summary_payload, Mapping) else None,
            steps=[
                _normalize_record_spelling(step, ("status",))
                for step in payload.get("steps", [])
                if isinstance(step, Mapping)
            ]
            if isinstance(payload.get("steps"), list)
            else [],
            cancellation_requested=bool(payload.get("cancellation_requested", False)),
            transition_log=[
                _normalize_record_spelling(item, ("status", "step_status", "event_type"))
                for item in payload.get("transition_log", [])
                if isinstance(item, Mapping)
            ]
            if isinstance(payload.get("transition_log"), list)
            else [],
            retry_of_run_id=str(payload["retry_of_run_id"]) if payload.get("retry_of_run_id") else None,
            retry_attempt=int(payload.get("retry_attempt") or 0),
            retried_by=str(payload["retried_by"]) if payload.get("retried_by") else None,
            superseded_by=str(payload["superseded_by"]) if payload.get("superseded_by") else None,
            resume_pending=payload.get("resume_pending") is True,
            preparation_pending=payload.get("preparation_pending") is True,
            owner=str(payload["owner"]) if payload.get("owner") else None,
            received_sha256=str(payload["received_sha256"]) if payload.get("received_sha256") else None,
        )
        if job.summary is not None and str(job.summary.get("output_dir") or "").startswith("\\\\?\\"):
            # WHY: evidence: runs up to 0.2.1 could record this spelling (one_spelling); no index of their documents can be made with it.
            confine_imported_output_dir(job.summary, run_output_dir(job.summary))
        if origin == "imported" and job.summary is not None:
            # WHY: a catalog saved before imports were confined may still name the declared output_dir of a
            # crafted summary; the folder the summary file was read from is the only evidence-backed one.
            summary_path = imported_summary_path(job)
            if summary_path is not None:
                confine_imported_output_dir(job.summary, summary_path.parent, declared_dir=declared_import_dir(job))
                # WHY: provenance: checked by path alone; a run on a disconnected drive would hold up the start of the server.
                leave_out_outside_outputs(job.summary, follow_links=False)
                if job.received_sha256:
                    confine_received_run(job.summary)
                job.request = replace(job.request, output_dir=str(job.summary["output_dir"]))
        return job
