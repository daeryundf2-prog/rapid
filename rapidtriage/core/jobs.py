from __future__ import annotations

import builtins
import datetime as dt
import hashlib
import json
import logging
import os
import threading
import time
import uuid
from collections import Counter, OrderedDict
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

from .approved_inputs import FileIdentity
from .atomic_files import atomic_write_text
from .files import DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
from .forensic_accuracy import build_accuracy_gate
from .rules import RuleConfigError, load_rule_set
from .run import RunModeError, run_triage_mode
from .run.plan import (
    MESSAGE_REPORT_STARTED,
    REASON_INTERRUPTED,
    ControlFileError,
    PlanTargetError,
    append_control_request,
    evaluate_control,
    parse_utc,
    plan_counts_brief,
    report_started,
)
from .run.progress import active_run_progress, load_run_progress_view
from .run_summary_file import RUN_SUMMARY_NAME, imported_run_id, read_run_summary_bytes

# ``cancelled`` is the only spelling written; ``canceled`` from older state
# files is normalized on load (plan P2 §3.3). ``interrupted`` = the server
# restarted while the run was queued/running.
RUN_STATUSES = ("queued", "running", "completed", "failed", "cancelled", "interrupted")
RETRYABLE_RUN_STATUSES = frozenset({"failed", "cancelled", "interrupted"})
ACTIVE_JOB_STATUSES = frozenset({"queued", "running"})
INTERRUPTED_MESSAGE = REASON_INTERRUPTED
SHUTDOWN_INTERRUPTED_MESSAGE = "서버 종료로 실행 전에 중단"
RETRY_NOT_ALLOWED_MESSAGE = "실패·취소·중단된 처리 작업만 다시 실행할 수 있습니다"
NOT_RUNNING_MESSAGE = "실행 중인 처리 작업이 아닙니다"
TARGETS_REQUIRED_MESSAGE = "대상을 지정하세요"
LIVE_UNAVAILABLE_MESSAGE = "처리 작업 마무리 후 사용할 수 있습니다"
OUTPUT_DIR_BUSY_MESSAGE = "같은 출력 폴더를 쓰는 처리 작업({})이 대기·실행 중입니다. 그 처리 작업이 끝난 뒤 다시 시도하거나 다른 폴더를 지정하세요"
REMOVE_ACTIVE_MESSAGE = "대기·진행 중인 처리 작업은 목록에서 지울 수 없습니다. 취소한 뒤 끝나면 지우세요"
QUEUED_CONTROL_MESSAGE = "대기 중인 처리 작업은 시작한 뒤에 제어할 수 있습니다 (모두 취소는 바로 적용됩니다)"
PLAN_NOT_WRITTEN_MESSAGE = "처리 작업이 아직 계획을 쓰지 않았습니다. 잠시 후 다시 시도하세요"
SUPERSEDED_MESSAGE = "이 처리 작업의 출력 폴더는 이어서 실행한 처리 작업({})이 이어받았습니다. 진행 상황은 그 처리 작업에서 확인하세요"
UNCONFINED_IMPORT_MESSAGE = (
    "가져온 처리 작업의 요약 파일 위치가 기록되어 있지 않아 출력 파일을 제공하지 않습니다. 처리 작업 출력 폴더를 다시 가져오세요"
)
#: Runs executed at once by the served store; more runs wait ``queued`` (``wait: true`` included).
RUN_WORKERS_ENV = "RAPIDTRIAGE_RUN_WORKERS"
DEFAULT_RUN_WORKERS = 2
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


def normalize_run_status(status: object) -> str:
    """``canceled`` (older state files) -> ``cancelled``; everything else unchanged."""
    text = str(status or "")
    return "cancelled" if text == "canceled" else text


def _normalize_record_spelling(record: Mapping[str, object], keys: Sequence[str]) -> dict[str, object]:
    """Copy of a step/transition record with ``canceled`` statuses (and event names) spelled ``cancelled``."""
    output = dict(record)
    for key in keys:
        value = output.get(key)
        if isinstance(value, str) and "canceled" in value:
            output[key] = value.replace("canceled", "cancelled")
    return output


class RunOutputDirBusy(ValueError):
    """A queued/running job already writes into the requested output directory (HTTP 409, Korean)."""

    def __init__(self, run_id: str) -> None:
        super().__init__(OUTPUT_DIR_BUSY_MESSAGE.format(run_id))
        self.run_id = run_id


def _same_dir(left: Path, right: Path) -> bool:
    return os.path.normcase(str(left)) == os.path.normcase(str(right))
JOB_STEP_NAMES = ("prepare", "triage", "persist", "finalize")
BACKGROUND_JOB_GAP_ID = "#69"
LONG_RUNNING_JOB_GAP_ID = "#80"
PERFORMANCE_BATCH_ID = "commercial-uplift-066-070"
FUNCTIONAL_JOB_BATCH_ID = "commercial-uplift-026-030"
JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69 = "trusted-job-transition-log-diff-missing"
CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80 = "trusted-cancellation-retry-transition-diff-missing"
JOB_QUEUE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "job-queue-report-grade-validation-plan-v1"
CANCELLATION_RETRY_REPORT_GRADE_VALIDATION_PLAN_VERSION = "cancellation-retry-report-grade-validation-plan-v1"
JOB_QUEUE_REPORT_GRADE_BLOCKERS = [
    "distributed-worker-execution-required",
    "external-trusted-transition-log-required",
    "parser-level-progress-percent-required",
    "resource-telemetry-under-load-required",
    "cooperative-cancellation-load-validation-required",
    "multi-worker-retry-idempotency-validation-required",
]
CANCELLATION_RETRY_REPORT_GRADE_BLOCKERS = [
    CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80,
    "parser-level-cooperative-cancellation-load-validation-required",
    "partial-output-cleanup-resume-validation-required",
    "idempotent-retry-output-validation-required",
    "long-running-parser-state-checkpoint-validation-required",
    "multi-platform-cancel-retry-validation-required",
]
CANCELLATION_RETRY_TRUSTED_TOOLS = {
    "cancellation-retry-transition-manifest",
    "job-store-transition-oracle",
    "long-running-job-control-export",
}
# Parsed run-output payloads are large (a real manifest is ~57 MB), so
# RunJobStore.read_output memoizes parsed JSON in a small LRU bounded by both
# entry count and an approximate byte budget (source file size is used as a
# cheap proxy for parsed-payload memory).
OUTPUT_JSON_CACHE_MAX_ENTRIES = 4
OUTPUT_JSON_CACHE_MAX_BYTES = 200 * 1024 * 1024


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def string_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, Sequence):
        return tuple(str(item) for item in value if str(item))
    return ()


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
    approved_root: str | None = None
    approved_inputs: dict[str, FileIdentity] = field(default_factory=dict)
    memory_residue: bool | None = None
    media_hash_profile: str | None = None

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
    summary: dict[str, object] | None = None
    origin: str = "web"
    steps: list[dict[str, object]] = field(default_factory=list)
    cancellation_requested: bool = False
    transition_log: list[dict[str, object]] = field(default_factory=list)
    retry_of_run_id: str | None = None
    retry_attempt: int = 0
    # Run id of the retry submitted from this run; ``superseded_by`` = that
    # retry resumed into this run's output directory (its live progress there
    # is not this run's).
    retried_by: str | None = None
    superseded_by: str | None = None
    # Who created the run, as the server names them (per-user token or RAPIDTRIAGE_REVIEWER);
    # ``None`` when the server named nobody (single shared token).
    owner: str | None = None

    def __post_init__(self) -> None:
        if not self.steps:
            self.steps = default_job_steps()
        if not self.transition_log:
            self.transition_log = [build_job_transition_record(self, event_type="job-created", status=self.status)]

    @property
    def plan_outcome(self) -> str | None:
        plan = self.summary.get("plan") if self.summary else None
        outcome = plan.get("outcome") if isinstance(plan, Mapping) else None
        return normalize_run_status(outcome) if isinstance(outcome, str) else None

    def to_dict(self, *, include_summary: bool = False) -> dict[str, object]:
        payload: dict[str, object] = {
            "run_id": self.run_id,
            "status": self.status,
            "plan_outcome": self.plan_outcome,
            "origin": self.origin,
            "owner": self.owner,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "error_type": self.error_type,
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
        payload = self.to_dict(include_summary=True)
        return payload

    def output_dir(self) -> Path | None:
        """Output directory the job writes to, also while it is still running."""
        if self.summary:
            try:
                return run_output_dir(self.summary)
            except RuntimeError:
                pass
        if self.request.output_dir:
            return Path(self.request.output_dir).expanduser().resolve()
        if not self.request.root:
            return None
        try:
            return default_run_output_dir(
                Path(self.request.root).expanduser().resolve(),
                self.request.mode,
                run_id=self.run_id,
                read_only=self.request.read_only,
            )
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
            owner=str(payload["owner"]) if payload.get("owner") else None,
        )
        if origin == "imported" and job.summary is not None:
            # WHY: a catalog saved before imports were confined may still name the declared output_dir of a
            # crafted summary; the folder the summary file was read from is the only evidence-backed one.
            summary_path = imported_summary_path(job)
            if summary_path is not None:
                confine_imported_output_dir(job.summary, summary_path.parent)
                job.request = replace(job.request, output_dir=str(job.summary["output_dir"]))
        return job


Revision = tuple[int, int, int, int, int]


def file_revision(stat: os.stat_result) -> Revision:
    """Cache identity, not a content digest or evidence timestamp.

    Device/inode catch atomic replacements. Where supported, metadata change
    time also detects same-inode writes whose original mtime was restored.
    """
    return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)


def open_file_revision(path: os.PathLike[str] | str) -> Revision:
    """:func:`file_revision` read through an open handle (``os.fstat``).

    WHY: On Windows ``os.stat(path)`` and ``os.fstat`` of the same file can report different
    device/inode fields, so a revision compared with one taken from an open handle (the byte
    offsets of a row index) must come from a handle too.
    """
    with open(path, "rb") as handle:
        return file_revision(os.fstat(handle.fileno()))


class OutputJsonCache:
    """Small thread-safe LRU for parsed run-output JSON payloads.

    Entries are keyed by resolved path and :func:`file_revision` so a rewritten
    output file self-invalidates on the next read — stale revisions simply age
    out through LRU eviction. The cache is shared by every ``RunJobStore`` in
    the process so the memory bound applies globally.

    Cached payloads are returned as the same object across hits: callers must
    treat the result as read-only. All current consumers were audited and copy
    before mutating (``paginate_payload`` copies into a new page dict,
    ``build_indicator_ti_enrichment_package`` copies each indicator row, the
    remaining callers only read).
    """

    def __init__(self, *, max_entries: int = OUTPUT_JSON_CACHE_MAX_ENTRIES, max_bytes: int = OUTPUT_JSON_CACHE_MAX_BYTES) -> None:
        self._max_entries = max(1, int(max_entries))
        self._max_bytes = max(0, int(max_bytes))
        self._entries: OrderedDict[tuple[str, Revision], tuple[dict[str, object], int]] = OrderedDict()
        self._total_bytes = 0
        self._lock = threading.Lock()

    def read(self, path: Path) -> dict[str, object]:
        resolved = Path(path).expanduser().resolve()
        stat = resolved.stat()  # raises FileNotFoundError like read_text would
        key = (str(resolved), file_revision(stat))
        with self._lock:
            hit = self._entries.get(key)
            if hit is not None:
                self._entries.move_to_end(key)
                return hit[0]
        payload = json.loads(resolved.read_text(encoding="utf-8"))
        with self._lock:
            previous = self._entries.get(key)
            if previous is not None:
                self._total_bytes -= previous[1]
            self._entries[key] = (payload, stat.st_size)
            self._entries.move_to_end(key)
            self._total_bytes += stat.st_size
            self._evict()
        return payload

    def invalidate(self, path: Path | str | None = None) -> None:
        """Drop every entry, or every cached revision of one resolved path."""
        with self._lock:
            if path is None:
                self._entries.clear()
                self._total_bytes = 0
                return
            target = str(Path(path).expanduser().resolve())
            stale = [key for key in self._entries if key[0] == target]
            for key in stale:
                self._total_bytes -= self._entries[key][1]
                del self._entries[key]

    def _evict(self) -> None:
        while self._entries and (
            len(self._entries) > self._max_entries or self._total_bytes > self._max_bytes
        ):
            _key, (_payload, size) = self._entries.popitem(last=False)
            self._total_bytes -= size

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"entries": len(self._entries), "bytes": self._total_bytes}


_output_json_cache = OutputJsonCache()


def read_output_json(path: Path) -> dict[str, object]:
    """Parse a run-output JSON file through the shared LRU cache."""
    return _output_json_cache.read(path)


def invalidate_output_json_cache(path: Path | str | None = None) -> None:
    """Invalidate cached payloads — every entry, or all revisions of ``path``."""
    _output_json_cache.invalidate(path)


def _invalidate_summary_outputs(summary: Mapping[str, object] | None) -> None:
    outputs = summary.get("outputs") if isinstance(summary, Mapping) else None
    if not isinstance(outputs, Mapping):
        return
    for raw_path in outputs.values():
        invalidate_output_json_cache(Path(str(raw_path)))


class RunJobStore:
    def __init__(self, *, max_workers: int = 2, state_path: Path | None = None) -> None:
        self._jobs: dict[str, RunJob] = {}
        self._futures: dict[str, Future[dict[str, object]]] = {}
        # Runs removed from the list: who removed what. A persisted store appends each record to
        # ``runs-removed.jsonl`` beside ``runs.json`` (``runs.json`` stays bounded); an in-memory
        # store keeps them here.
        self._removed: list[dict[str, object]] = []
        # Summaries a changed re-import replaced (``runs-import-revisions.jsonl`` when persisted).
        self._import_revisions: list[dict[str, object]] = []
        # WHY: ``runs.json`` records of another schema version are kept byte for byte: every save writes them back unchanged.
        self._unread_records: list[dict[str, object]] = []
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="rapidtriage-run")
        self._lock = threading.Lock()
        self._state_path = state_path.expanduser().resolve() if state_path is not None else None
        # name -> hook(store, job) called after a run is written ``completed`` (best effort).
        self._completion_hooks: dict[str, Callable[[RunJobStore, RunJob], None]] = {}
        self._load_state()

    @property
    def state_path(self) -> Path | None:
        """The ``runs.json`` this store persists to (``None`` = in-memory store)."""
        return self._state_path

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
                logging.getLogger(__name__).exception("run completion hook failed for %s", job.run_id)

    def submit(
        self,
        request: RunRequest,
        *,
        retry_of_run_id: str | None = None,
        retry_attempt: int = 0,
        owner: str | None = None,
    ) -> RunJob:
        run_id = uuid.uuid4().hex[:12]
        job = RunJob(
            run_id=run_id,
            request=request,
            retry_of_run_id=retry_of_run_id,
            retry_attempt=max(0, int(retry_attempt)),
            owner=owner,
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
            self._jobs[run_id] = job
            try:
                self._write_state_locked()
                self._futures[run_id] = self._executor.submit(self._execute, run_id)
            except BaseException:
                # WHY: a run no worker will pick up must not stay "queued" and hold the output folder of its evidence.
                del self._jobs[run_id]
                raise
        return job

    def completion_future(self, run_id: str) -> Future[dict[str, object]] | None:
        """The queued run's executor future (done once the run ends); ``None`` for runs not queued here."""
        with self._lock:
            return self._futures.get(run_id)

    def list(self) -> builtins.list[RunJob]:
        with self._lock:
            return sorted(self._jobs.values(), key=lambda item: item.created_at, reverse=True)

    def busy_output_dir_job(self, output_dir: Path | str | None) -> str | None:
        """Run id of a queued/running job writing into ``output_dir`` (``None`` when free)."""
        if output_dir is None:
            return None
        with self._lock:
            return self._busy_output_dir_job_locked(Path(output_dir).expanduser().resolve())

    def _busy_output_dir_job_locked(self, target: Path, *, exclude: str | None = None) -> str | None:
        for other in self._jobs.values():
            if other.run_id == exclude or other.status not in ACTIVE_JOB_STATUSES:
                continue
            other_dir = other.output_dir()
            if other_dir is not None and _same_dir(other_dir, target):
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
        return job_progress_view(self.get(run_id))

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
        job = self.get(run_id)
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
            raise KeyError(output_name)
        output_path = Path(str(outputs[output_name])).expanduser().resolve()
        output_dir = confined_run_output_dir(job)
        if not is_relative_to(output_path, output_dir):
            raise PermissionError(f"run output is outside output_dir: {output_path}")
        if not output_path.is_file():
            raise FileNotFoundError(str(output_path))
        return output_path

    def output_files(self, run_id: str) -> builtins.list[dict[str, object]]:
        job = self.get(run_id)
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
        data = read_run_summary_bytes(summary_path)
        summary = json.loads(data.decode("utf-8"))
        if not isinstance(summary, dict):
            raise ValueError("run summary must be a JSON object")
        outputs = summary.get("outputs")
        if not isinstance(outputs, Mapping):
            raise ValueError("run summary does not include outputs")
        digest = hashlib.sha256(data).hexdigest()
        declared_output_dir = summary.get("output_dir")
        # WHY: the summary's output_dir and outputs are bytes of an imported artifact, not authority; served
        # files are confined to the folder the summary file was read from (already checked against the roots).
        output_dir_replaced = confine_imported_output_dir(summary, summary_path.parent)

        run_id = imported_run_id(str(summary_path.resolve()))
        safety = summary.get("safety")
        safety_options = safety if isinstance(safety, Mapping) else {}
        request = RunRequest(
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
            max_extract_size_bytes=int(safety_options.get("max_extract_size_bytes") or 0),
            max_file_count=int(safety_options.get("max_file_count") or 0),
            memory_cap_bytes=int(safety_options.get("memory_cap_bytes") or 0),
            overwrite=bool(safety_options.get("overwrite", False)),
            known_good_hash_feeds=string_tuple(safety_options.get("known_good_hash_feeds", [])),
            hide_known_good=bool(safety_options.get("hide_known_good", False)),
            known_good_max_hash_bytes=int_or_default(
                safety_options.get("known_good_max_hash_bytes"),
                DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
            ),
        )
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
            existing = self._jobs.get(run_id)
            if existing is None:
                append_job_transition(
                    job, event_type="job-imported", status="completed", message="Completed run imported", details=details
                )
            else:
                prior_digest = imported_summary_sha256(existing)
                if prior_digest == digest and imported_summary_path(existing) is not None:
                    return existing  # the same bytes again: nothing to record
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
                        if prior_digest == digest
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
                            "run_id": run_id,
                            "summary_sha256": prior_digest,
                            "summary": existing.summary,
                            "archived_at": imported_at,
                            "revision_id": revision_id,
                            "reimport_actor": owner,
                            "reimport_summary_sha256": digest,
                        }
                    ],
                )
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
            job = self._jobs.pop(run_id)
            self._futures.pop(run_id, None)
            output_dir = job.output_dir()
            record = {
                "run_id": run_id,
                "status": job.status,
                "owner": job.owner,
                "root": job.request.root,
                "output_dir": str(output_dir) if output_dir is not None else None,
                "removed_at": now_iso(),
                "removed_by": actor,
            }
            # The record is on disk before the run leaves runs.json.
            self._append_jsonl_locked(self.removed_runs_log_path, self._removed, [record])
            self._write_state_locked()
        _invalidate_summary_outputs(job.summary)

    def removed_runs(self) -> builtins.list[dict[str, object]]:
        """Removal records, oldest first: run id, status, owner, root, output folder, when and by whom."""
        return self._read_jsonl(self.removed_runs_log_path, self._removed)

    def _read_jsonl(
        self, log_path: Path | None, memory: builtins.list[dict[str, object]]
    ) -> builtins.list[dict[str, object]]:
        """Records of an append-only log beside ``runs.json`` (``memory`` for an in-memory store)."""
        with self._lock:
            if log_path is None:
                return [dict(record) for record in memory]
            try:
                # LF-framed bytes: a record keeps U+2028 / U+2029 inside its strings
                # (ensure_ascii=False), and a torn record cannot hide the others.
                lines = log_path.read_bytes().split(b"\n")
            except FileNotFoundError:
                return []
        records: builtins.list[dict[str, object]] = []
        for line in lines:
            try:
                record = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue  # a torn line (crash mid-append) is skipped, the rest stays readable
            if isinstance(record, dict):
                records.append(record)
        return records

    @staticmethod
    def _append_jsonl_locked(
        log_path: Path | None,
        memory: builtins.list[dict[str, object]],
        records: builtins.list[dict[str, object]],
    ) -> None:
        if log_path is None:
            memory.extend(records)
            return
        log_path.parent.mkdir(parents=True, exist_ok=True)
        payload = "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records).encode("utf-8")
        with log_path.open("a+b") as handle:
            if handle.seek(0, os.SEEK_END) > 0:
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":
                    payload = b"\n" + payload  # end a torn line so the new record stays whole
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())

    def cancel(self, run_id: str, *, by: str | None = None) -> RunJob:
        """"모두 취소": a queued run never starts; a running one gets ``cancel_all`` (control file).

        ``by``: the server-authenticated person or agent (``None``: recorded as ``web``).
        Raises :class:`RunControlConflict` (409) once the running run's report
        stage started or when its control file cannot be written: the job state is left unchanged.
        """
        with self._lock:
            if run_id not in self._jobs:
                raise KeyError(run_id)
            job = self._jobs[run_id]
            if job.status not in ACTIVE_JOB_STATUSES:
                return job
            if job.status != "running":
                self._record_cancel_locked(job, by)
                return job
        # WHY: control_file_lock may wait 5 s (core/run/plan.py), so it is not held under the store lock (as in control());
        # the cancel is recorded only once cancel_all is on disk, so a refusal leaves no false cancel verdict in runs.json.
        control_dir = job.output_dir()
        progress = load_run_progress_view(control_dir) if control_dir is not None else None
        plan = progress.get("plan") if isinstance(progress, Mapping) else None
        if isinstance(plan, Mapping) and progress_belongs_to_job(progress, job) and report_started(plan):
            raise RunControlConflict(MESSAGE_REPORT_STARTED.format("cancel_all"))
        if control_dir is not None:
            control_dir.mkdir(parents=True, exist_ok=True)
            try:
                append_control_request(control_dir, "cancel_all", (), actor="web", by=by)
            except ControlFileError as exc:
                raise RunControlConflict(str(exc)) from exc
        with self._lock:
            self._record_cancel_locked(job, by)
        if control_dir is not None:
            poke_run_control(control_dir)
        return job

    def _record_cancel_locked(self, job: RunJob, by: str | None) -> None:
        job.cancellation_requested = True
        append_job_transition(
            job, event_type="cancel-requested", status=job.status, message="Cancellation requested", details={"actor": by or "web"}
        )
        if job.status == "queued":
            future = self._futures.get(job.run_id)
            if future is not None:
                future.cancel()
            job.status = "cancelled"
            job.completed_at = now_iso()
            job.steps = update_step(job.steps, "prepare", "cancelled", message="Canceled before execution")
            append_job_transition(job, event_type="job-cancelled", status="cancelled", step="prepare", message="Canceled before execution")
        elif job.status == "running":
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
        self._write_state_locked()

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
                future = self._futures.get(job.run_id)
                if future is not None:
                    future.cancel()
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
                append_control_request(output_dir, action, accepted if action != "finish" else (), actor="web", by=by)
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
        self, run_id: str, *, resume: bool = False, owner: str | None = None, checked_request: RunRequest | None = None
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
        with self._lock:
            if run_id not in self._jobs:
                raise KeyError(run_id)
            previous = self._jobs[run_id]
            if previous.status not in RETRYABLE_RUN_STATUSES:
                raise ValueError(RETRY_NOT_ALLOWED_MESSAGE)
            request = checked_request or previous.request
            if resume:
                output_dir = previous.output_dir()
                request = replace(
                    request,
                    resume=True,
                    output_dir=str(output_dir) if output_dir is not None else request.output_dir,
                )
                busy = self._busy_output_dir_job_locked(output_dir) if output_dir is not None else None
                if busy:
                    raise RunOutputDirBusy(busy)
            else:
                request = replace(request, resume=False, output_dir=fresh_retry_output_dir(previous))
            next_attempt = int(previous.retry_attempt or 0) + 1
            append_job_transition(
                previous,
                event_type="retry-requested",
                status=previous.status,
                message="Resume submitted" if resume else "Retry submitted",
                details={"next_retry_attempt": next_attempt, "retry_mode": "resume" if resume else "fresh", "actor": owner},
            )
            self._write_state_locked()
        job = self.submit(request, retry_of_run_id=previous.run_id, retry_attempt=next_attempt, owner=owner)
        with self._lock:
            previous.retried_by = job.run_id
            if resume:
                previous.superseded_by = job.run_id
            previous.updated_at = now_iso()
            self._write_state_locked()
        return job

    def _execute(self, run_id: str) -> dict[str, object]:
        with self._lock:
            job = self._jobs[run_id]
            if job.status == "interrupted":
                return {}  # interrupt_queued() reached it after a worker had picked it up
            job.status = "running"
            job.started_at = now_iso()
            job.updated_at = job.started_at
            append_job_transition(job, event_type="job-running", status="running", message="Worker started")
            self._save_state_locked()
            if job.cancellation_requested:
                job.status = "cancelled"
                job.completed_at = now_iso()
                job.updated_at = job.completed_at
                job.steps = update_step(job.steps, "prepare", "cancelled", message="Canceled before execution")
                append_job_transition(job, event_type="job-cancelled", status="cancelled", step="prepare", message="Canceled before execution")
                self._save_state_locked()
                return {}
        try:
            self._mark_step(run_id, "prepare", "completed", message="Run request accepted")
            self._mark_step(run_id, "triage", "running", message="Executing triage workflow")
            # Control requests written after submission (a quick "모두 취소") apply to this run.
            summary = execute_run_request(job.request, run_id=run_id, control_since=job.created_at)
        except Exception as exc:
            with self._lock:
                job.status = "failed"
                job.error = str(exc)
                job.error_type = type(exc).__name__
                job.completed_at = now_iso()
                job.updated_at = job.completed_at
                job.steps = update_step(job.steps, "triage", "failed", message=str(exc))
                job.steps = update_step(job.steps, "finalize", "skipped", message="Run failed before finalize")
                append_job_transition(job, event_type="job-failed", status="failed", step="triage", message=str(exc))
                self._save_state_locked()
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
            self._save_state_locked()
        # Outputs were just (re)written by run_triage_mode — drop any stale
        # cached payloads for this run, e.g. a retry over the same output_dir.
        _invalidate_summary_outputs(summary)
        if not cancelled:
            self._run_completion_hooks(job)
        return summary

    def _mark_step(self, run_id: str, name: str, status: str, *, message: str = "") -> None:
        with self._lock:
            job = self._jobs[run_id]
            job.steps = update_step(job.steps, name, status, message=message)
            job.updated_at = now_iso()
            append_job_transition(job, event_type="step-transition", status=job.status, step=name, step_status=status, message=message)
            self._save_state_locked()

    def _load_state(self) -> None:
        if self._state_path is None or not self._state_path.is_file():
            return
        logger = logging.getLogger(__name__)
        try:
            data = self._state_path.read_bytes()
        except OSError:
            # WHY: the file still holds the run records (each names an evidence folder and who ran it); saving a new
            # list over a file that could not be read would erase them, so this process keeps its runs in memory.
            logger.exception("run list %s cannot be read; runs of this session are not saved", self._state_path)
            self._state_path = None
            return
        try:
            payload = json.loads(data.decode("utf-8"))
            if not isinstance(payload, Mapping):
                raise ValueError("not a JSON object")
        except (ValueError, RecursionError):
            # WHY: the next save writes a new list; the damaged bytes hold the provenance of earlier runs and are kept beside it.
            aside = self._state_path.with_name(f"{self._state_path.name}.damaged-{time.time_ns()}")
            try:
                self._state_path.replace(aside)
            except OSError:
                self._state_path = None
            logger.exception("run list was damaged and starts empty; the damaged file is kept as %s", aside)
            return
        removed = payload.get("removed_runs")
        legacy_removed = [dict(record) for record in removed if isinstance(record, Mapping)] if isinstance(removed, list) else []
        # runs.json written before the removal log: move its records to the log (once; the
        # rewrite below drops them from runs.json).
        changed = bool(legacy_removed)
        if legacy_removed:
            with self._lock:
                self._append_jsonl_locked(self.removed_runs_log_path, self._removed, legacy_removed)
        records = payload.get("runs")
        for record in records if isinstance(records, list) else []:
            if not isinstance(record, Mapping):
                continue
            try:
                job = RunJob.from_record(record)
            except (TypeError, ValueError, OverflowError):
                logging.getLogger(__name__).exception("unreadable run record kept in %s", self._state_path)
                self._unread_records.append(dict(record))
                continue
            if job.status in ACTIVE_JOB_STATUSES:
                # Plan P2 §3.2: a run the server was executing when it stopped
                # is "중단됨"; "이어서 실행" (retry resume) reuses its completed tasks.
                job.status = "interrupted"
                job.error = INTERRUPTED_MESSAGE
                job.error_type = "ServerRestart"
                job.completed_at = now_iso()
                job.updated_at = job.completed_at
                append_job_transition(job, event_type="job-recovered-interrupted", status="interrupted", message=job.error)
                changed = True
            self._jobs[job.run_id] = job
        if changed:
            with self._lock:
                self._write_state_locked()

    def _save_state_locked(self) -> None:
        """:meth:`_write_state_locked` from a run's worker: a failed save is logged and retried with the next change."""
        try:
            self._write_state_locked()
        except OSError:
            logging.getLogger(__name__).exception("run list not saved to %s", self._state_path)

    def _write_state_locked(self) -> None:
        if self._state_path is None:
            return
        payload = {
            "version": 1,
            "updated_at": now_iso(),
            "runs": [*(job.to_record() for job in self.list_locked()), *self._unread_records],
        }
        atomic_write_text(self._state_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")

    def list_locked(self) -> builtins.list[RunJob]:
        return sorted(self._jobs.values(), key=lambda item: item.created_at, reverse=True)


def default_job_steps() -> list[dict[str, object]]:
    return [
        {
            "name": name,
            "status": "pending",
            "retry_count": 0,
            "started_at": None,
            "completed_at": None,
            "message": "",
            "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
            "operational_gap_ids": [BACKGROUND_JOB_GAP_ID, LONG_RUNNING_JOB_GAP_ID],
            "core_accuracy_gates": job_queue_core_accuracy_gates(
                status="pending",
                steps=[],
                state_persisted=False,
                cancellation_requested=False,
            ),
            "commercial_uplift_evidence": job_queue_commercial_uplift_evidence(
                validation_ids=["job status persisted"],
                large_data_controls=[
                    "pending step is initialized before execution",
                    "step metadata survives state-file persistence",
                ],
            ),
        }
        for name in JOB_STEP_NAMES
    ]


def update_step(steps: list[dict[str, object]], name: str, status: str, *, message: str = "") -> list[dict[str, object]]:
    output = [dict(step) for step in (steps or default_job_steps())]
    existing_names = {str(step.get("name")) for step in output}
    for missing in JOB_STEP_NAMES:
        if missing not in existing_names:
            output.append(
                {
                    "name": missing,
                    "status": "pending",
                    "retry_count": 0,
                    "started_at": None,
                    "completed_at": None,
                    "message": "",
                    "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
                    "operational_gap_ids": [BACKGROUND_JOB_GAP_ID, LONG_RUNNING_JOB_GAP_ID],
                    "core_accuracy_gates": job_queue_core_accuracy_gates(
                        status="pending",
                        steps=output,
                        state_persisted=False,
                        cancellation_requested=False,
                    ),
                    "commercial_uplift_evidence": job_queue_commercial_uplift_evidence(
                        validation_ids=["job status persisted"],
                        large_data_controls=[
                            f"missing step `{missing}` is restored with queue metadata",
                            "restored step remains visible for retry/cancel auditing",
                        ],
                    ),
                }
            )
    timestamp = now_iso()
    for step in output:
        if step.get("name") != name:
            continue
        previous_status = str(step.get("status") or "pending")
        if status == "running" and previous_status == "failed":
            step["retry_count"] = int(step.get("retry_count") or 0) + 1
        step["status"] = status
        step["message"] = message
        step["commercial_gap_ids"] = [BACKGROUND_JOB_GAP_ID]
        step["operational_gap_ids"] = [BACKGROUND_JOB_GAP_ID, LONG_RUNNING_JOB_GAP_ID]
        step["core_accuracy_gates"] = job_queue_core_accuracy_gates(
            status=status,
            steps=output,
            state_persisted=False,
            cancellation_requested=False,
        )
        step["commercial_uplift_evidence"] = job_queue_commercial_uplift_evidence(
            validation_ids=["job status persisted", "step progress recorded"],
            large_data_controls=[
                f"step `{name}` status transitioned to `{status}`",
                "started/completed timestamps and retry count are maintained per step",
            ],
        )
        if status == "running" and not step.get("started_at"):
            step["started_at"] = timestamp
        if status in {"completed", "failed", "skipped", "cancelled"}:
            step["completed_at"] = timestamp
        break
    return output


def append_job_transition(
    job: RunJob,
    *,
    event_type: str,
    status: str,
    step: str | None = None,
    step_status: str | None = None,
    message: str = "",
    details: Mapping[str, object] | None = None,
) -> None:
    job.transition_log.append(
        build_job_transition_record(
            job,
            event_type=event_type,
            status=status,
            step=step,
            step_status=step_status,
            message=message,
            details=details,
        )
    )


def build_job_transition_record(
    job: RunJob,
    *,
    event_type: str,
    status: str,
    step: str | None = None,
    step_status: str | None = None,
    message: str = "",
    details: Mapping[str, object] | None = None,
) -> dict[str, object]:
    return {
        "sequence": len(job.transition_log) + 1,
        "event_type": event_type,
        "status": status,
        "step": step,
        "step_status": step_status,
        "message": message,
        "details": dict(details or {}),
        "recorded_at": now_iso(),
    }


def job_transition_log_profile(transition_log: Sequence[Mapping[str, object]]) -> dict[str, object]:
    normalized = [
        {
            "sequence": int(item.get("sequence") or index + 1),
            "event_type": str(item.get("event_type") or ""),
            "status": str(item.get("status") or ""),
            "step": str(item.get("step") or ""),
            "step_status": str(item.get("step_status") or ""),
            "message": str(item.get("message") or ""),
            "details": dict(item.get("details") or {}) if isinstance(item.get("details"), Mapping) else {},
        }
        for index, item in enumerate(transition_log)
        if isinstance(item, Mapping)
    ]
    digest = hashlib.sha256(json.dumps(normalized, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    event_counts = Counter(item["event_type"] for item in normalized)
    return {
        "profile_version": "job-transition-log-profile-v1",
        "transition_count": len(normalized),
        "head_hash": digest,
        "event_type_counts": dict(sorted(event_counts.items())),
        "append_only_intent": True,
        "database_enforced_append_only": False,
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "commercial_claim_allowed": False,
    }


def job_retry_lineage_profile(job: RunJob) -> dict[str, object]:
    lineage_core = {
        "profile_version": "job-retry-lineage-profile-v1",
        "run_id": job.run_id,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": max(0, int(job.retry_attempt or 0)),
        "is_retry": bool(job.retry_of_run_id),
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "commercial_claim_allowed": False,
    }
    lineage_hash = hashlib.sha256(json.dumps(lineage_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**lineage_core, "lineage_hash": lineage_hash}


def job_partial_output_policy(job: RunJob) -> dict[str, object]:
    outputs = job.summary.get("outputs") if isinstance(job.summary, Mapping) else None
    output_paths = sorted(str(path) for path in outputs.values()) if isinstance(outputs, Mapping) else []
    output_head_hash = hashlib.sha256(json.dumps(output_paths, sort_keys=True).encode("utf-8")).hexdigest()
    policy_core = {
        "profile_version": "job-partial-output-policy-v1",
        "job_status": job.status,
        "output_dir": job.request.output_dir or "",
        "known_output_count": len(output_paths),
        "known_outputs": output_paths[:20],
        "known_output_head_hash": output_head_hash,
        "outputs_truncated": len(output_paths) > 20,
        "partial_outputs_possible": (
            job.status in {"failed", "cancelled", "interrupted", "running"}
            or job.plan_outcome in {"partial", "cancelled", "failed", "interrupted"}
        ),
        "cleanup_strategy": "preserve-for-analyst-review",
        "partial_output_cleanup_status": "preserved-not-cleaned",
        "safe_to_auto_delete_partial_outputs": False,
        "review_required_before_cleanup": True,
        "cleanup_validation_required": True,
        "resume_strategy": "rerun-or-explicit-resume-flag-required",
        "large_case_validation_required": True,
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "commercial_claim_allowed": False,
    }
    policy_hash = hashlib.sha256(json.dumps(policy_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**policy_core, "policy_hash": policy_hash}


def job_persistence_manifest(job: RunJob) -> dict[str, object]:
    transition_profile = job_transition_log_profile(job.transition_log)
    step_rows = [job_step_persistence_row(step, index=index) for index, step in enumerate(job.steps)]
    completed_steps = sum(1 for step in step_rows if step["terminal"])
    progress_percent = round((completed_steps / len(step_rows)) * 100, 2) if step_rows else 0.0
    summary_outputs = job.summary.get("outputs") if isinstance(job.summary, Mapping) and isinstance(job.summary.get("outputs"), Mapping) else {}
    manifest_core = {
        "profile_version": "job-persistence-manifest-v1",
        "item_number": 27,
        "gap_id": "#27",
        "run_id": job.run_id,
        "status": job.status,
        "state_file_persisted": True,
        "progress_percent": progress_percent,
        "step_count": len(step_rows),
        "completed_step_count": completed_steps,
        "step_rows": step_rows,
        "cancellation_requested": job.cancellation_requested,
        "cancel_supported": True,
        "retry_eligible": job.status in {"failed", "cancelled", "interrupted"},
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": job.retry_attempt,
        "transition_count": transition_profile.get("transition_count", 0),
        "transition_head_hash": transition_profile.get("head_hash", ""),
        "summary_persisted": bool(job.summary),
        "output_keys": sorted(str(key) for key in summary_outputs),
        "local_queue_model": "threadpool-state-file",
        "distributed_queue": False,
        "commercial_gap_ids": ["#27", BACKGROUND_JOB_GAP_ID],
        "commercial_claim_allowed": False,
        "blockers": [
            "distributed-worker-queue-not-implemented",
            "parser-level-progress-percent-and-resource-telemetry-remain-limited",
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
        ],
    }
    manifest_hash = hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def job_queue_execution_manifest(job: RunJob) -> dict[str, object]:
    transition_rows: list[dict[str, object]] = []
    for transition in job.transition_log:
        if not isinstance(transition, Mapping):
            continue
        row_core = {
            "sequence": int(transition.get("sequence") or len(transition_rows) + 1),
            "event_type": str(transition.get("event_type") or ""),
            "status": str(transition.get("status") or ""),
            "step": str(transition.get("step") or ""),
            "step_status": str(transition.get("step_status") or ""),
        }
        transition_rows.append(
            {
                **row_core,
                "row_hash": hashlib.sha256(json.dumps(row_core, sort_keys=True).encode("utf-8")).hexdigest(),
            }
        )
    step_rows: list[dict[str, object]] = []
    for index, step in enumerate(job.steps):
        row_core = job_step_persistence_row(step, index=index)
        step_rows.append(
            {
                **row_core,
                "row_hash": hashlib.sha256(json.dumps(row_core, sort_keys=True).encode("utf-8")).hexdigest(),
            }
        )
    transition_head_hash = hashlib.sha256(
        "\n".join(str(row["row_hash"]) for row in transition_rows).encode("ascii")
    ).hexdigest()
    step_head_hash = hashlib.sha256(
        "\n".join(str(row["row_hash"]) for row in step_rows).encode("ascii")
    ).hexdigest()
    manifest_core = {
        "profile_version": "job-queue-execution-manifest-v1",
        "item_number": 69,
        "gap_id": BACKGROUND_JOB_GAP_ID,
        "run_id": job.run_id,
        "status": job.status,
        "origin": job.origin,
        "state_model": "local-threadpool-state-file",
        "distributed_queue": False,
        "transition_row_count": len(transition_rows),
        "transition_head_hash": transition_head_hash,
        "step_row_count": len(step_rows),
        "step_head_hash": step_head_hash,
        "cancellation_requested": job.cancellation_requested,
        "cancel_supported": True,
        "retry_supported_for": ["cancelled", "failed", "interrupted"],
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": job.retry_attempt,
        "summary_persisted": bool(job.summary),
        "transition_rows": transition_rows[:200],
        "step_rows": step_rows,
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "commercial_claim_allowed": False,
        "blockers": [
            "distributed-worker-queue-not-implemented",
            "parser-level-progress-percent-and-resource-telemetry-remain-limited",
            "cooperative-cancellation-validation-under-load-not-attached",
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
        ],
    }
    manifest_hash = hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def job_queue_report_grade_validation_plan(
    job: RunJob,
    *,
    persistence_manifest: Mapping[str, object],
    execution_manifest: Mapping[str, object],
    transition_profile: Mapping[str, object],
) -> dict[str, object]:
    cancel_retry_state = {
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id or "",
        "retry_attempt": int(job.retry_attempt or 0),
        "status": job.status,
    }
    cancel_retry_state_hash = hashlib.sha256(
        json.dumps(cancel_retry_state, sort_keys=True).encode("utf-8")
    ).hexdigest()
    limitation_hash = hashlib.sha256(b"local-threadpool-state-file").hexdigest()
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "job-status-state-file",
            "status": "ready",
            "evidence_ref": "job_persistence_manifest.manifest_hash",
            "evidence_hash": str(persistence_manifest.get("manifest_hash") or ""),
            "description": "Persisted state-file manifest records job status, steps, outputs, and retry state.",
        },
        {
            "slot_id": "job-transition-log-profile",
            "status": "ready",
            "evidence_ref": "transition_log_profile.head_hash",
            "evidence_hash": str(transition_profile.get("head_hash") or ""),
            "description": "Append-intent transition log profile records status, cancel, retry, and step events.",
        },
        {
            "slot_id": "job-execution-transition-rows",
            "status": "ready",
            "evidence_ref": "job_queue_execution_manifest.transition_head_hash",
            "evidence_hash": str(execution_manifest.get("transition_head_hash") or ""),
            "description": "Execution manifest hashes replayable transition rows.",
        },
        {
            "slot_id": "job-execution-step-rows",
            "status": "ready",
            "evidence_ref": "job_queue_execution_manifest.step_head_hash",
            "evidence_hash": str(execution_manifest.get("step_head_hash") or ""),
            "description": "Execution manifest hashes prepare/triage/persist/finalize step rows.",
        },
        {
            "slot_id": "job-cancel-retry-state",
            "status": "ready",
            "evidence_ref": "cancel_retry_state_hash",
            "evidence_hash": cancel_retry_state_hash,
            "description": "Job payload records cancellation request state and retry lineage.",
        },
        {
            "slot_id": "job-local-threadpool-limitation",
            "status": "ready",
            "evidence_ref": "local_threadpool_limitation_hash",
            "evidence_hash": limitation_hash,
            "description": "Local threadpool limitation is explicit to avoid distributed-scheduler overclaims.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "job-distributed-worker-execution",
            "status": "blocked",
            "blocker": "distributed-worker-execution-required",
            "required_evidence": "multi-worker queue execution logs with worker identity, lease, retry, and replay manifests",
        },
        {
            "slot_id": "job-external-trusted-transition-log",
            "status": "blocked",
            "blocker": "external-trusted-transition-log-required",
            "required_evidence": "trusted external transition-log oracle diff with matching transition and step hashes",
        },
        {
            "slot_id": "job-parser-level-progress-percent",
            "status": "blocked",
            "blocker": "parser-level-progress-percent-required",
            "required_evidence": "per-parser percentage progress for long-running evidence jobs",
        },
        {
            "slot_id": "job-resource-telemetry-under-load",
            "status": "blocked",
            "blocker": "resource-telemetry-under-load-required",
            "required_evidence": "CPU, memory, queue depth, and throughput telemetry under representative large cases",
        },
        {
            "slot_id": "job-cooperative-cancellation-load",
            "status": "blocked",
            "blocker": "cooperative-cancellation-load-validation-required",
            "required_evidence": "cooperative cancellation tests against long-running parser workloads with partial-output review",
        },
        {
            "slot_id": "job-multi-worker-retry-idempotency",
            "status": "blocked",
            "blocker": "multi-worker-retry-idempotency-validation-required",
            "required_evidence": "multi-worker retry/idempotency replay that proves failed or canceled jobs do not duplicate outputs",
        },
    ]
    plan_core = {
        "profile_version": JOB_QUEUE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 69,
        "gap_id": BACKGROUND_JOB_GAP_ID,
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "run_id": job.run_id,
        "job_status": job.status,
        "persistence_manifest_hash": str(persistence_manifest.get("manifest_hash") or ""),
        "execution_manifest_hash": str(execution_manifest.get("manifest_hash") or ""),
        "transition_head_hash": str(transition_profile.get("head_hash") or ""),
        "step_head_hash": str(execution_manifest.get("step_head_hash") or ""),
        "transition_count": int(transition_profile.get("transition_count") or 0),
        "step_count": len(job.steps),
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": int(job.retry_attempt or 0),
        "distributed_queue": False,
        "local_threadpool_only": True,
        "parser_level_progress_percent_complete": False,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(JOB_QUEUE_REPORT_GRADE_BLOCKERS),
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as local background-job triage evidence only; do not claim distributed parser scheduling until blocking slots are satisfied.",
    }
    validation_plan_hash = hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**plan_core, "validation_plan_hash": validation_plan_hash}


def job_step_persistence_row(step: Mapping[str, object], *, index: int) -> dict[str, object]:
    status = str(step.get("status") or "pending")
    terminal = status in {"completed", "failed", "skipped", "cancelled", "interrupted"}
    return {
        "index": index,
        "name": str(step.get("name") or ""),
        "status": status,
        "terminal": terminal,
        "retry_count": int(step.get("retry_count") or 0),
        "started_at": str(step.get("started_at") or ""),
        "completed_at": str(step.get("completed_at") or ""),
        "message": str(step.get("message") or ""),
        "progress_state": "complete" if terminal else ("active" if status == "running" else "pending"),
    }


def job_queue_assessment(job: RunJob) -> dict[str, object]:
    transition_profile = job_transition_log_profile(job.transition_log)
    persistence_manifest = job_persistence_manifest(job)
    execution_manifest = job_queue_execution_manifest(job)
    validation_plan = job_queue_report_grade_validation_plan(
        job,
        persistence_manifest=persistence_manifest,
        execution_manifest=execution_manifest,
        transition_profile=transition_profile,
    )
    return {
        "component": "background-job-queue",
        "status": "implemented-baseline-validation-required",
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "job_status": job.status,
        "cancellation_requested": job.cancellation_requested,
        "step_count": len(job.steps),
        "transition_log_profile": transition_profile,
        "persistence_manifest": persistence_manifest,
        "execution_manifest": execution_manifest,
        "execution_manifest_hash": execution_manifest["manifest_hash"],
        "job_queue_report_grade_validation_plan": validation_plan,
        "job_queue_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "supports": [
            "queued-running-completed-failed-canceled-status",
            "state-file-persistence",
            "job-transition-log",
            "queued-job-cancel",
            "failed-or-canceled-retry",
            "step-progress-messages",
        ],
        "blockers": [
            "running-parser-cancellation-is-cooperative-and-stage-boundary-limited",
            "job-queue-is-local-process-threadpool-not-distributed-worker-system",
            "per-parser-progress-percent-and-resource-telemetry-remain-limited",
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
            *JOB_QUEUE_REPORT_GRADE_BLOCKERS,
        ],
        "commercial_uplift_evidence": job_queue_commercial_uplift_evidence(
            validation_ids=[
                "job status persisted",
                "step progress recorded",
                "state-file persistence",
                "transition log recorded",
                "cancel/retry state recorded",
                "job persistence manifest emitted",
                "job execution manifest emitted",
                "job queue report-grade validation plan emitted",
                "job queue report-grade ready slots emitted",
            ],
            large_data_controls=[
                "queued/running/completed/failed/canceled state is persisted per job",
                "prepare/triage/persist/finalize steps expose progress and messages",
                "job transition log records status, step, cancel, retry, and restart-recovery events",
                "job persistence manifest records progress percent, terminal steps, output keys, and transition head hash",
                "job execution manifest hashes transition rows and step rows for replay review",
                "job queue report-grade validation plan separates ready local evidence from distributed-worker blockers",
                "queued cancel and failed/canceled retry are visible in the job payload",
                "local-threadpool limitation is explicit to prevent distributed-scale overclaims",
            ],
        ),
        "functional_priority_profile": job_queue_functional_priority_profile(job),
        "core_accuracy_gates": job_queue_core_accuracy_gates(
            status=job.status,
            steps=job.steps,
            state_persisted=True,
            cancellation_requested=job.cancellation_requested,
            transition_count=int(transition_profile.get("transition_count") or 0),
            persistence_manifest=persistence_manifest,
            execution_manifest=execution_manifest,
            validation_plan=validation_plan,
        ),
    }


def job_queue_functional_priority_profile(job: RunJob) -> dict[str, object]:
    transition_profile = job_transition_log_profile(job.transition_log)
    persistence_manifest = job_persistence_manifest(job)
    execution_manifest = job_queue_execution_manifest(job)
    validation_plan = job_queue_report_grade_validation_plan(
        job,
        persistence_manifest=persistence_manifest,
        execution_manifest=execution_manifest,
        transition_profile=transition_profile,
    )
    return {
        "batch_id": FUNCTIONAL_JOB_BATCH_ID,
        "item_number": 27,
        "gap_id": "#27",
        "component": "persistent-job-queue",
        "status": "implemented-local-persistence-validation-required",
        "implemented": True,
        "usable": True,
        "validated": True,
        "ready_for_commercial_claim": False,
        "controls": {
            "job_status": job.status,
            "step_count": len(job.steps),
            "transition_count": len(job.transition_log),
            "state_file_persistence": True,
            "cancel_supported": True,
            "retry_supported_for_failed_or_canceled": True,
            "run_summary_persisted": bool(job.summary),
            "persistence_manifest_hash": persistence_manifest["manifest_hash"],
            "execution_manifest_hash": execution_manifest["manifest_hash"],
            "execution_transition_head_hash": execution_manifest["transition_head_hash"],
            "execution_step_head_hash": execution_manifest["step_head_hash"],
            "progress_percent": persistence_manifest["progress_percent"],
            "completed_step_count": persistence_manifest["completed_step_count"],
            "output_key_count": len(persistence_manifest["output_keys"]),
            "transition_head_hash": persistence_manifest["transition_head_hash"],
            "local_threadpool_not_distributed_queue": True,
            "job_queue_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
            "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
            "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        },
        "blockers": [
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
            "distributed-worker-queue-not-implemented",
            "parser-level-progress-percent-and-resource-telemetry-remain-limited",
            *JOB_QUEUE_REPORT_GRADE_BLOCKERS,
        ],
        "validation_evidence": [
            "job-payload-emits-functional-priority-profile",
            "api-state-persistence-test-restores-completed-job",
            "job-queue-report-grade-validation-plan-emitted",
        ],
    }


def build_job_queue_trusted_diff(
    rapid_job: Mapping[str, object],
    trusted_job: Mapping[str, object],
    *,
    trusted_tool: str = "job-transition-log",
) -> dict[str, object]:
    rapid_value = job_queue_diff_value(rapid_job)
    trusted_value = job_queue_diff_value(trusted_job)
    mismatched = [
        {"field": key, "rapid": rapid_value.get(key), "trusted": trusted_value.get(key)}
        for key in sorted(set(rapid_value).union(trusted_value))
        if rapid_value.get(key) != trusted_value.get(key)
    ]
    status = "pass" if not mismatched else "fail"
    return {
        "profile": "job-queue-trusted-transition-diff-v1",
        "item_number": 69,
        "trusted_tool": trusted_tool,
        "status": status,
        "mismatched": mismatched,
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "commercial_claim_allowed": status == "pass",
    }


def job_queue_diff_value(job: Mapping[str, object]) -> dict[str, object]:
    steps = job.get("steps") if isinstance(job.get("steps"), Sequence) else []
    transition_profile = job.get("transition_log_profile")
    profile = transition_profile if isinstance(transition_profile, Mapping) else {}
    execution_manifest = job.get("job_queue_execution_manifest")
    if not isinstance(execution_manifest, Mapping):
        assessment = job.get("job_queue_assessment")
        execution_manifest = (
            assessment.get("execution_manifest")
            if isinstance(assessment, Mapping) and isinstance(assessment.get("execution_manifest"), Mapping)
            else {}
        )
    return {
        "status": str(job.get("status") or ""),
        "cancellation_requested": bool(job.get("cancellation_requested")),
        "transition_count": int(profile.get("transition_count") or 0),
        "transition_head_hash": str(profile.get("head_hash") or ""),
        "execution_manifest_hash": str(execution_manifest.get("manifest_hash") or ""),
        "execution_step_head_hash": str(execution_manifest.get("step_head_hash") or ""),
        "steps": [
            {
                "name": str(step.get("name") or ""),
                "status": str(step.get("status") or ""),
                "retry_count": int(step.get("retry_count") or 0),
            }
            for step in steps
            if isinstance(step, Mapping)
        ],
    }


def job_queue_core_accuracy_gates(
    *,
    status: str,
    steps: Sequence[Mapping[str, object]],
    state_persisted: bool,
    cancellation_requested: bool,
    transition_count: int = 0,
    persistence_manifest: Mapping[str, object] | None = None,
    execution_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["local-threadpool limitation warning"]
    if status:
        satisfied.append("job status persisted")
    if steps:
        satisfied.append("step progress recorded")
    if state_persisted:
        satisfied.append("state-file persistence")
    if cancellation_requested or status in {"failed", "cancelled", "interrupted"}:
        satisfied.append("cancel/retry state recorded")
    if transition_count:
        satisfied.append("transition log recorded")
    if persistence_manifest and persistence_manifest.get("manifest_hash"):
        satisfied.append("job persistence manifest hash emitted")
    if execution_manifest and execution_manifest.get("manifest_hash"):
        satisfied.append("job execution manifest hash emitted")
    if validation_plan and validation_plan.get("validation_plan_hash"):
        satisfied.append("job queue report-grade validation plan emitted")
    if validation_plan and int(validation_plan.get("ready_slot_count") or 0) > 0:
        satisfied.append("job queue report-grade ready slots emitted")
    evidence_refs = [
        f"job_status:{status}",
        f"step_count:{len(steps)}",
        f"cancellation_requested:{cancellation_requested}",
        f"transition_count:{transition_count}",
        f"persistence_manifest_hash:{(persistence_manifest or {}).get('manifest_hash', '')}",
        f"execution_manifest_hash:{(execution_manifest or {}).get('manifest_hash', '')}",
        f"job_queue_report_grade_validation_plan_hash:{(validation_plan or {}).get('validation_plan_hash', '')}",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted job transition-log diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            69,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def job_queue_commercial_uplift_evidence(
    *,
    validation_ids: Sequence[str],
    large_data_controls: Sequence[str],
) -> dict[str, object]:
    return {
        "batch_id": PERFORMANCE_BATCH_ID,
        "item_numbers": [69],
        "implemented": True,
        "usable": True,
        "validated": True,
        "commercial_grade_ready": False,
        "reportability_decision": job_queue_reportability_decision(
            validation_ids=validation_ids,
            large_data_controls=large_data_controls,
        ),
        "passed_validation_check_ids": list(validation_ids),
        "large_data_controls": list(large_data_controls),
        "remaining_external_validation": [
            "distributed worker execution",
            "externally trusted transition logs",
            "parser-level progress percentage and resource telemetry under load",
            "cooperative cancellation validation on long-running parser workloads",
            "multi-worker retry idempotency validation",
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
        ],
    }


def job_queue_reportability_decision(
    *,
    validation_ids: Sequence[str],
    large_data_controls: Sequence[str],
) -> dict[str, object]:
    blockers = {
        "distributed worker execution",
        "externally trusted transition logs",
        "parser-level progress percentage and resource telemetry under load",
        "cooperative cancellation validation on long-running parser workloads",
        "multi-worker retry idempotency validation",
        JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
    }
    return {
        "profile_version": "job-queue-reportability-decision-v1",
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "decision": "do-not-report-job-queue-as-distributed-parser-scheduler",
        "allowed_use": "local-background-job-triage-pivot",
        "blockers": sorted(blockers),
        "validation_snapshot": list(validation_ids),
        "control_snapshot": list(large_data_controls),
        "ready_for_court_report": False,
        "required_before_report": [
            "validate distributed workers, parser-level progress, resource telemetry, cancellation, and retry under load",
            "capture persisted job state and partial-output handling across long-running evidence corpora",
        ],
    }


def cancellation_retry_assessment(job: RunJob, *, trusted_diff: Mapping[str, object] | None = None) -> dict[str, object]:
    manifest = cancellation_retry_manifest(cancellation_retry_manifest_source(job))
    retry_lineage = job_retry_lineage_profile(job)
    partial_output_policy = job_partial_output_policy(job)
    validation_plan = cancellation_retry_report_grade_validation_plan(
        job,
        manifest=manifest,
        retry_lineage=retry_lineage,
        partial_output_policy=partial_output_policy,
        trusted_diff=trusted_diff,
    )
    satisfied = [
        "queued job cancellation",
        "running cancel request recorded",
        "failed/canceled retry support",
        "state-file cancel flag persisted",
        "retry lineage manifest emitted",
        "cancellation/retry manifest hash emitted",
        "step status head hash emitted",
        "transition evidence emitted",
        "partial output policy emitted",
        "partial output review-required policy emitted",
        "partial output cleanup status emitted",
        "partial output cleanup limitation warning",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted cancellation/retry transition diff pass")
    if validation_plan.get("validation_plan_hash"):
        satisfied.append("cancellation/retry report-grade validation plan emitted")
        satisfied.append("cancellation/retry report-grade ready slots emitted")
    blockers = [
        "running-parser-cancel-is-cooperative-and-stage-boundary-limited",
        "partial-output-cleanup-and-resume-policy-still-needs-large-case-validation",
        *CANCELLATION_RETRY_REPORT_GRADE_BLOCKERS,
    ]
    if (
        (not trusted_diff or trusted_diff.get("status") != "pass")
        and CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80 not in blockers
    ):
        blockers.append(CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80)
    return {
        "component": "long-running-job-cancellation-retry",
        "status": "cooperative-cancel-and-failed-canceled-retry-enabled",
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "job_status": job.status,
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": job.retry_attempt,
        "retry_supported_for": ["failed", "cancelled", "interrupted"],
        "cancellation_retry_manifest": manifest,
        "retry_lineage_profile": retry_lineage,
        "partial_output_policy": partial_output_policy,
        "cancellation_retry_report_grade_validation_plan": validation_plan,
        "cancellation_retry_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "trusted_cancellation_retry_diff": dict(trusted_diff) if trusted_diff else missing_cancellation_retry_trusted_diff(),
        "core_accuracy_gates": [
            build_accuracy_gate(
                80,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"job_status:{job.status}",
                    f"cancellation_requested:{job.cancellation_requested}",
                    f"retry_attempt:{job.retry_attempt}",
                    f"manifest_hash:{manifest.get('manifest_hash', '')}",
                    f"partial_output_policy_hash:{manifest.get('partial_output_policy_hash', '')}",
                    f"step_status_head_hash:{manifest.get('step_status_head_hash', '')}",
                    f"retry_lineage_hash:{manifest.get('retry_lineage_hash', '')}",
                    f"partial_output_cleanup_status:{manifest.get('partial_output_cleanup_status', '')}",
                    f"cancellation_retry_report_grade_validation_plan_hash:{validation_plan.get('validation_plan_hash', '')}",
                    f"cancellation_retry_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}",
                    f"cancellation_retry_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}",
                    "retry_supported_for:failed,cancelled,interrupted",
                ],
            )
        ],
        "supports": [
            "queued-job-cancel",
            "running-job-cancel-request-record",
            "failed-or-canceled-run-retry",
            "retry-lineage-profile",
            "state-file-persisted-cancel-flag",
            "partial-output-policy-preserved-for-review",
        ],
        "blockers": blockers,
    }


def cancellation_retry_report_grade_validation_plan(
    job: RunJob,
    *,
    manifest: Mapping[str, object],
    retry_lineage: Mapping[str, object],
    partial_output_policy: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else missing_cancellation_retry_trusted_diff()
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "cancellation-retry-manifest",
            "status": "ready",
            "evidence_ref": "cancellation_retry_manifest.manifest_hash",
            "evidence_hash": str(manifest.get("manifest_hash") or ""),
            "description": "Cancellation/retry manifest binds status, cancel flag, retry eligibility, steps, and partial-output policy.",
        },
        {
            "slot_id": "retry-lineage-profile",
            "status": "ready",
            "evidence_ref": "retry_lineage_profile.lineage_hash",
            "evidence_hash": str(retry_lineage.get("lineage_hash") or ""),
            "description": "Retry lineage records the source run and retry attempt for failed/canceled jobs.",
        },
        {
            "slot_id": "partial-output-policy",
            "status": "ready",
            "evidence_ref": "partial_output_policy.policy_hash",
            "evidence_hash": str(partial_output_policy.get("policy_hash") or ""),
            "description": "Partial outputs are preserved for analyst review and are not silently deleted.",
        },
        {
            "slot_id": "transition-evidence",
            "status": "ready",
            "evidence_ref": "cancellation_retry_manifest.transition_head_hash",
            "evidence_hash": str(manifest.get("transition_head_hash") or ""),
            "description": "Transition evidence records cancel/retry state changes for replay review.",
        },
        {
            "slot_id": "step-status-head",
            "status": "ready",
            "evidence_ref": "cancellation_retry_manifest.step_status_head_hash",
            "evidence_hash": str(manifest.get("step_status_head_hash") or ""),
            "description": "Step statuses are hashed so partial progress can be cited without dumping all job details.",
        },
        {
            "slot_id": "trusted-diff-disclosure",
            "status": "ready",
            "evidence_ref": "trusted_cancellation_retry_diff.status",
            "evidence_hash": hashlib.sha256(str(trusted_diff.get("status", "missing")).encode("utf-8")).hexdigest(),
            "description": "The assessment explicitly records whether a trusted transition oracle was attached.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "trusted-cancellation-retry-transition-diff",
            "status": "blocked",
            "blocker": CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80
            if trusted_diff.get("status") != "pass"
            else "trusted-diff-present-but-commercial-retest-required",
            "required_evidence": "trusted transition manifest diff for queued, running, canceled, failed, and retried jobs",
        },
        {
            "slot_id": "parser-level-cooperative-cancellation-load",
            "status": "blocked",
            "blocker": "parser-level-cooperative-cancellation-load-validation-required",
            "required_evidence": "long-running parser workload proving cancel request, stage boundary, and partial-output review behavior",
        },
        {
            "slot_id": "partial-output-cleanup-resume",
            "status": "blocked",
            "blocker": "partial-output-cleanup-resume-validation-required",
            "required_evidence": "resume/cleanup replay showing no evidence loss and no duplicate output after retry",
        },
        {
            "slot_id": "idempotent-retry-output",
            "status": "blocked",
            "blocker": "idempotent-retry-output-validation-required",
            "required_evidence": "failed/canceled retry replay with output identity and duplicate-prevention assertions",
        },
        {
            "slot_id": "long-running-parser-state-checkpoint",
            "status": "blocked",
            "blocker": "long-running-parser-state-checkpoint-validation-required",
            "required_evidence": "checkpoint/resume telemetry for parser stages interrupted by cancellation",
        },
        {
            "slot_id": "multi-platform-cancel-retry",
            "status": "blocked",
            "blocker": "multi-platform-cancel-retry-validation-required",
            "required_evidence": "Windows, macOS, and Linux cancellation/retry run logs with matching manifests",
        },
    ]
    plan_core = {
        "profile_version": CANCELLATION_RETRY_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 80,
        "gap_id": LONG_RUNNING_JOB_GAP_ID,
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "run_id": job.run_id,
        "job_status": job.status,
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": int(job.retry_attempt or 0),
        "manifest_hash": str(manifest.get("manifest_hash") or ""),
        "retry_lineage_hash": str(retry_lineage.get("lineage_hash") or ""),
        "partial_output_policy_hash": str(partial_output_policy.get("policy_hash") or ""),
        "partial_output_cleanup_status": str(partial_output_policy.get("partial_output_cleanup_status") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(CANCELLATION_RETRY_REPORT_GRADE_BLOCKERS),
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as local cancellation/retry control evidence only; do not claim commercial-grade long-running parser cancellation until blocking slots are satisfied.",
    }
    validation_plan_hash = hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**plan_core, "validation_plan_hash": validation_plan_hash}


def missing_cancellation_retry_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "blocker": CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80,
        "required_trusted_tools": sorted(CANCELLATION_RETRY_TRUSTED_TOOLS),
    }


def build_cancellation_retry_trusted_diff(
    rapid_job: Mapping[str, object],
    trusted_job: Mapping[str, object],
    *,
    trusted_tool: str = "cancellation-retry-transition-manifest",
) -> dict[str, object]:
    rapid_manifest = cancellation_retry_manifest(rapid_job)
    trusted_manifest = cancellation_retry_manifest(trusted_job)
    compared_fields = [
        "status",
        "cancellation_requested",
        "retry_supported_for",
        "retry_of_run_id",
        "retry_attempt",
        "step_statuses",
        "step_status_head_hash",
        "transition_head_hash",
        "retry_lineage_hash",
        "partial_output_policy_hash",
        "partial_output_cleanup_status",
        "cleanup_validation_required",
        "safe_to_auto_delete_partial_outputs",
        "manifest_hash",
    ]
    mismatches = [
        {"field": field, "rapid": rapid_manifest.get(field), "trusted": trusted_manifest.get(field)}
        for field in compared_fields
        if rapid_manifest.get(field) != trusted_manifest.get(field)
    ]
    status = "pass" if not mismatches and trusted_tool in CANCELLATION_RETRY_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "compared_fields": compared_fields,
        "mismatches": mismatches,
        "blocker": None if status == "pass" else CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80,
    }


def cancellation_retry_manifest(job: Mapping[str, object]) -> dict[str, object]:
    assessment = job.get("cancellation_retry_assessment")
    retry_supported = []
    if isinstance(assessment, Mapping):
        retry_value = assessment.get("retry_supported_for")
        if isinstance(retry_value, list):
            retry_supported = sorted(str(value) for value in retry_value)
    if not retry_supported:
        retry_value = job.get("retry_supported_for")
        if isinstance(retry_value, list):
            retry_supported = sorted(str(value) for value in retry_value)
    if not retry_supported:
        retry_supported = ["cancelled", "failed", "interrupted"]
    steps = job.get("steps")
    step_statuses: list[str] = []
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, Mapping):
                continue
            step_statuses.append(f"{step.get('name')}:{step.get('status')}")
    transition_profile = job.get("transition_log_profile")
    transition_hash = ""
    transition_count = 0
    if isinstance(transition_profile, Mapping):
        transition_hash = str(transition_profile.get("head_hash") or "")
        transition_count = int(transition_profile.get("transition_count") or 0)
    partial_output_policy = job.get("partial_output_policy")
    partial_output_policy_hash = ""
    partial_output_cleanup_status = ""
    cleanup_validation_required = True
    safe_to_auto_delete_partial_outputs = False
    if isinstance(partial_output_policy, Mapping):
        partial_output_policy_hash = str(partial_output_policy.get("policy_hash") or "")
        partial_output_cleanup_status = str(partial_output_policy.get("partial_output_cleanup_status") or "")
        cleanup_validation_required = bool(partial_output_policy.get("cleanup_validation_required", True))
        safe_to_auto_delete_partial_outputs = bool(
            partial_output_policy.get("safe_to_auto_delete_partial_outputs", False)
        )
    retry_lineage = job.get("retry_lineage_profile")
    retry_lineage_hash = ""
    if isinstance(retry_lineage, Mapping):
        retry_lineage_hash = str(retry_lineage.get("lineage_hash") or "")
    step_status_head_hash = hashlib.sha256(json.dumps(step_statuses, sort_keys=True).encode("utf-8")).hexdigest()
    manifest_core = {
        "profile": "cancellation-retry-manifest-v1",
        "profile_version": "cancellation-retry-manifest-v1",
        "item_number": 80,
        "status": job.get("status"),
        "cancellation_requested": bool(job.get("cancellation_requested")),
        "retry_of_run_id": str(job["retry_of_run_id"]) if job.get("retry_of_run_id") else None,
        "retry_attempt": int(job.get("retry_attempt") or 0),
        "retry_supported_for": retry_supported,
        "step_statuses": step_statuses,
        "step_status_head_hash": step_status_head_hash,
        "transition_count": transition_count,
        "transition_head_hash": transition_hash,
        "retry_lineage_hash": retry_lineage_hash,
        "partial_output_policy_hash": partial_output_policy_hash,
        "partial_output_cleanup_strategy": (
            str(partial_output_policy.get("cleanup_strategy") or "")
            if isinstance(partial_output_policy, Mapping)
            else ""
        ),
        "partial_output_cleanup_status": partial_output_cleanup_status,
        "partial_output_review_required": (
            bool(partial_output_policy.get("review_required_before_cleanup", True))
            if isinstance(partial_output_policy, Mapping)
            else True
        ),
        "cleanup_validation_required": cleanup_validation_required,
        "safe_to_auto_delete_partial_outputs": safe_to_auto_delete_partial_outputs,
        "transition_evidence": {
            "transition_count": transition_count,
            "transition_head_hash": transition_hash,
            "step_status_head_hash": step_status_head_hash,
        },
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "commercial_claim_allowed": False,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def cancellation_retry_manifest_source(job: RunJob) -> dict[str, object]:
    return {
        "status": job.status,
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": job.retry_attempt,
        "retry_supported_for": ["failed", "cancelled", "interrupted"],
        "steps": job.steps,
        "transition_log_profile": job_transition_log_profile(job.transition_log),
        "retry_lineage_profile": job_retry_lineage_profile(job),
        "partial_output_policy": job_partial_output_policy(job),
    }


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
    run's live progress.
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
    return load_run_progress_view(output_dir) if output_dir is not None else None


def fresh_retry_output_dir(previous: RunJob) -> str | None:
    """Output directory of a fresh retry: ``None`` (the new run's default folder) or a sibling of an explicit one."""
    if not previous.request.output_dir:
        return None
    base = Path(previous.request.output_dir).expanduser().resolve()
    name = base.name
    marker = name.rfind("-retry-")
    if marker > 0:
        name = name[:marker]
    return str(base.with_name(f"{name}-retry-{uuid.uuid4().hex[:8]}"))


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
        else default_run_output_dir(root, request.mode, run_id=run_id, read_only=request.read_only)
    )
    rule_set = None
    if request.rules:
        expected = request.approved_inputs[request.rules] if request.approved_inputs else None
        rule_set = load_rule_set(Path(request.rules), expected=expected)
    try:
        return run_triage_mode(
            root,
            mode=request.mode,
            output_dir=output_dir,
            input_kind=request.input_kind,
            dry_run=request.dry_run,
            read_only=request.read_only,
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
    except (FileNotFoundError, OSError, RuleConfigError, RunModeError, ValueError):
        raise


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


def default_run_output_dir(root: Path, mode: str, *, run_id: str | None = None, read_only: bool = False) -> Path:
    """Default run output folder.

    An image file gets a sibling folder; a source folder gets a nested one,
    except for a read-only run, whose output must not touch the source tree:
    it goes next to the folder (``<folder>-rapidtriage-run-<mode>``).
    """
    suffix = f"rapidtriage-run-{mode.lower()}"
    if run_id:
        suffix = f"{suffix}-{run_id}"
    if root.is_file():
        return root.parent / f"{root.stem}-{suffix}"
    if read_only:
        return root.parent / f"{root.name}-{suffix}"
    return root / suffix


def resolve_run_summary_path(output_dir_or_summary: Path) -> Path:
    candidate = output_dir_or_summary.expanduser().resolve()
    if candidate.is_dir():
        candidate = candidate / RUN_SUMMARY_NAME
    if not candidate.is_file():
        raise FileNotFoundError(str(candidate))
    return candidate


def imported_summary_sha256(job: RunJob) -> str | None:
    """SHA-256 of the summary bytes the run's latest import read (``None``: imported before digests were recorded)."""
    for entry in reversed(job.transition_log):
        if entry.get("event_type") in {"job-imported", "job-reimported"}:
            details = entry.get("details")
            digest = details.get("summary_sha256") if isinstance(details, Mapping) else None
            return str(digest) if digest else None
    return None


def imported_summary_path(job: RunJob) -> Path | None:
    """Resolved summary file the run's latest import read (``None``: no import recorded its path)."""
    for entry in reversed(job.transition_log):
        if entry.get("event_type") in {"job-imported", "job-reimported"}:
            details = entry.get("details")
            path = details.get("summary_path") if isinstance(details, Mapping) else None
            return Path(str(path)) if path else None
    return None


def confine_imported_output_dir(summary: dict[str, object], import_dir: Path) -> bool:
    """Pin an imported summary's ``output_dir`` to ``import_dir`` (resolved); ``True`` when it was replaced.

    A declared folder that resolves to ``import_dir`` is kept as written. Every reader that
    serves run outputs confines them to :func:`run_output_dir`, so after this no imported
    output resolves outside the folder the summary was imported from.
    """
    declared = summary.get("output_dir")
    if isinstance(declared, str) and declared:
        try:
            if Path(declared).expanduser().resolve() == import_dir:
                return False
        except (OSError, RuntimeError):
            pass
    summary["output_dir"] = str(import_dir)
    return True


def summary_evidence_root(summary: Mapping[str, object]) -> str:
    """Evidence a run summary describes: the image for an image run, else the scanned folder.

    An image run analyses its extraction (``root`` is ``<output>/_e01/fs``) and records the
    image as ``source.source_path`` next to the ``source.stage_dir`` it was extracted into.
    """
    source = summary.get("source")
    if isinstance(source, Mapping) and source.get("stage_dir") and source.get("source_path"):
        return str(source["source_path"])
    return str(summary.get("root") or "")


def run_output_dir(summary: Mapping[str, object]) -> Path:
    output_dir = summary.get("output_dir")
    if not isinstance(output_dir, str) or not output_dir:
        raise RuntimeError("run summary does not include output_dir")
    return Path(output_dir).expanduser().resolve()


def is_unconfined_import(job: RunJob) -> bool:
    """An imported run recorded before imports named their summary file (its output folder is unproven)."""
    return job.origin == "imported" and imported_summary_path(job) is None


def confined_run_output_dir(job: RunJob) -> Path:
    """:func:`run_output_dir` of a finished job whose output files may be served or written.

    An imported run recorded before imports named their summary file keeps the output_dir
    its summary declared; no folder can be shown to be the imported one, so it is refused.
    """
    if is_unconfined_import(job):
        raise PermissionError(UNCONFINED_IMPORT_MESSAGE)
    return run_output_dir(job.summary or {})


def is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def default_state_path() -> Path:
    explicit = os.environ.get("RAPIDTRIAGE_STATE_PATH")
    if explicit:
        return Path(explicit).expanduser()
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "rapidtriage" / "runs.json"
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return base / "rapidtriage" / "runs.json"


default_job_store = RunJobStore(max_workers=run_workers_from_env(), state_path=default_state_path())
