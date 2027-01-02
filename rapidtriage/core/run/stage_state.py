"""What the run's stages share: the run options, the output paths and the reuse and checkpoint records."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path

from ..approved_inputs import FileIdentity
from ..evidence_state import EvidenceState
from ..extract import DEFAULT_EXTRACT_MANIFEST_NAME
from ..files import DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
from ..provider_progress import stage_control
from ..rules import RuleSet
from .checkpoints import record_run_checkpoint
from .persist import CASE_DB_FILE_NAME, DOCS_TEXT_SPOOL_NAME
from .plan import PLAN_FILE_NAME, REASON_RUNNING_CANCEL
from .planned_out import mark_stage_cancelled
from .profiles import RunProfile
from .progress import RunProgress


@dataclass(frozen=True)
class RunOptions:
    """The checked settings of one run."""

    profile: RunProfile
    mode: str
    dry_run: bool
    read_only: bool
    max_extract_size_bytes: int
    max_file_count: int
    memory_cap_bytes: int
    effective_memory_cap: int
    overwrite: bool
    resume: bool
    live_fingerprint_listing: bool
    extract_enabled: bool
    known_good_hash_feeds: Sequence[str | Path]
    known_good_feed_records: Sequence[Mapping[str, object]]
    feed_identities: Mapping[Path, FileIdentity]
    feed_skipped_links: Sequence[str]
    approved_inputs: Mapping[str, FileIdentity] | None
    hide_known_good: bool
    known_good_max_hash_bytes: int
    rule_set: RuleSet | None
    columnar_store: bool
    carve: bool
    collector_options: Mapping[str, Mapping[str, object]]
    case_db: bool
    skip_groups: Sequence[str]
    skip_tasks: Sequence[str]
    keywords: tuple[str, ...] | None
    """The words that the examiner chose; None for those of the mode."""
    e01_partition_start_sector: int | None
    source_image: Mapping[str, object] | None
    evidence_state: EvidenceState
    """The state of the evidence before anything of it was read."""
    image_partition: int | None
    """Start sector of the part of an image that is read."""
    unread_partitions: Mapping[str, object]
    """The other partitions of the image that can hold evidence."""
    read_image_on_demand: bool = False

    @property
    def scan_limit(self) -> int:
        """Candidate cap of the docs and files stages (0 = no cap)."""
        return max(0, self.max_file_count)

    @property
    def known_good_unset(self) -> bool:
        """Whether no known-good setting changes which files are candidates."""
        return (
            not self.known_good_hash_feeds
            and not self.hide_known_good
            and self.known_good_max_hash_bytes == DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
        )


class RunPaths:
    """Where each stage of a run writes."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        self.manifest = output_dir / "rapidtriage-manifest.json"
        self.docs = output_dir / "rapidtriage-docs.json"
        self.docs_text_spool = output_dir / DOCS_TEXT_SPOOL_NAME
        self.files = output_dir / "rapidtriage-files.json"
        self.inventory_spool = output_dir / "rapidtriage-files-inventory.tmp.jsonl"
        self.artifacts_dir = output_dir / "artifacts"
        self.docs_extract_dir = output_dir / "docs-extract"
        self.files_extract_dir = output_dir / "files-extract"
        self.docs_extract_manifest = self.docs_extract_dir / DEFAULT_EXTRACT_MANIFEST_NAME
        self.files_extract_manifest = self.files_extract_dir / DEFAULT_EXTRACT_MANIFEST_NAME
        self.carve = output_dir / "carving" / "rapidtriage-carve.json"
        self.timeline = output_dir / "rapidtriage-timeline.json"
        self.timeline_spool = output_dir / "rapidtriage-timeline-events.tmp.sqlite3"
        self.timeline_report = output_dir / "rapidtriage-timeline-report.md"
        self.indicators = output_dir / "rapidtriage-indicators.json"
        self.case_db = output_dir / CASE_DB_FILE_NAME
        self.summary = output_dir / "rapidtriage-run-summary.json"
        self.report = output_dir / "rapidtriage-run-report.md"
        self.plan = output_dir / PLAN_FILE_NAME
        self.audit = output_dir / "rapidtriage-run-audit.json"
        self.fingerprint = output_dir / "rapidtriage-run-fingerprint.json"
        self.checkpoints = output_dir / "rapidtriage-run-checkpoints.json"
        self.scheduler = output_dir / "rapidtriage-parser-scheduler.json"
        self.parser_crash_ledger = output_dir / "rapidtriage-parser-crash-isolation.json"
        self.memory_cap_ledger = output_dir / "rapidtriage-memory-cap-enforcement.json"
        self.preview_sandbox_policy = output_dir / "rapidtriage-preview-sandbox-policy.json"
        self.sqlite_fts_optimization = output_dir / "rapidtriage-sqlite-fts-optimization.json"

    def artifact(self, kind: str) -> Path:
        return self.artifacts_dir / f"rapidtriage-artifacts-{kind}.json"


@dataclass
class StageState:
    """Progress of a run's stages and the record of what each one reused and wrote."""

    progress: RunProgress
    record_memory_cap: Callable[..., None]
    paths: RunPaths
    reused_outputs: set[str] = field(default_factory=set)
    reused_decoder_history: dict[str, object] = field(default_factory=dict)
    checkpoints: list[dict[str, object]] = field(default_factory=list)

    def finish(self, stage: str, details: Mapping[str, object] | None = None) -> None:
        self.record_memory_cap(stage)
        self.progress.complete_stage(stage, details)

    def run_cancellable(
        self,
        task_id: str,
        produce: Callable[[], dict[str, object]],
        kept_rows: Callable[[Mapping[str, object]], int],
    ) -> dict[str, object]:
        """``produce()`` with the plan's cancel check and file-count messages of ``task_id``.

        A payload the cancel cut short is marked with ``plan_status``, so
        ``--resume`` never reuses it.
        """
        with stage_control(self.progress.cancel_checker(task_id), self.progress.message_reporter(task_id)) as control:
            payload = produce()
        if control.interrupted:
            reason = str((self.progress.task_record(task_id) or {}).get("reason") or REASON_RUNNING_CANCEL)
            mark_stage_cancelled(payload, reason, kept_rows=kept_rows(payload))
        return payload

    def reporting(self, task_id: str) -> AbstractContextManager[object]:
        """Show the row counts of ``task_id``'s loops while the block runs; the stage always runs to its end."""
        return stage_control(lambda: False, self.progress.message_reporter(task_id))

    def finish_cancellable(self, stage: str, payload: Mapping[str, object], kept_rows: int) -> None:
        """:meth:`finish` with the partial state and kept row count when a cancel cut ``payload`` short."""
        status = payload.get("plan_status")
        self.finish(stage, {
            "status": status, "reason": payload.get("plan_reason"), "artifact_count": kept_rows,
        } if status else None)

    def planned_out(self, task_id: str) -> tuple[str, str] | None:
        """``(status, reason)`` when the plan skipped/cancelled ``task_id`` (cancel_all, skip, finish)."""
        if self.progress.task_should_run(task_id):
            return None
        task = self.progress.task_record(task_id) or {}
        return str(task.get("status") or "skipped"), str(task.get("reason") or "")

    def checkpoint(
        self,
        stage: str,
        path: Path,
        *,
        reused: bool,
        planned: tuple[str | None, str | None] | None = None,
    ) -> None:
        """Record ``stage``'s output; ``planned`` is its ``(plan status, reason)`` when the plan changed it."""
        status, reason = planned or (None, None)
        record_run_checkpoint(
            self.checkpoints, stage, path,
            reused=reused, plan_status=status, plan_reason=reason,
        )
