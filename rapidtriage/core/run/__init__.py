"""Triage run orchestration (split from the former run.py module)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import mimetypes
import multiprocessing
import os
import stat
import sys
import time
import uuid
from collections import Counter
from collections.abc import (
    Callable,
    Iterator,
    Mapping,
    Sequence,
)
from concurrent.futures import (
    FIRST_COMPLETED,
    ProcessPoolExecutor,
    ThreadPoolExecutor,
    as_completed,
    wait,
)
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from ...artifacts import all_providers, clear_collect_cache
from ...artifacts.media import (
    DERIVED_SEMANTICS_VERSION,
    MEDIA_HASH_ALGORITHMS_BY_PROFILE,
    MEDIA_HASH_PROFILES,
)
from .. import collection_index, telemetry
from ..approved_inputs import FileIdentity
from ..archive_image import (
    ArchiveImageExtractionError,
    ArchiveImageExtractionResult,
    extract_archive_image_to_directory,
    is_archive_image_path,
)
from ..artifact_profiles import iter_payload_records, resolve_records_path
from ..artifact_store import artifact_record_with_fields, write_jsonl_artifacts
from ..artifacts import (
    UNREADABLE_PARTIAL_STATUS,
    finalize_artifact_payload,
    materialize_artifact_payload,
    media_hash_audit_files,
    run_artifact_collection,
)
from ..audit import (
    compute_sha256,
    describe_file,
    write_audit_record,
)
from ..carving import CarvingError, run_bounded_carving
from ..collection_scope import (
    capture_provider_decoders,
    current_scope,
    decoder_audit_fields,
)
from ..collection_scope import scopes as collection_scopes
from ..columnar_store import (
    ColumnarStoreUnavailable,
    convert_jsonl_to_parquet,
)
from ..derived.stage import run_derived_stage
from ..disk_image import (
    DiskImageExtractionError,
    DiskImageExtractionResult,
    build_raw_split_integrated_workflow_manifest,
    extract_raw_image_to_directory,
    is_raw_image_path,
)
from ..docs import (
    OFFICE_SEARCH_TEXT_VERSION,
    build_manifest,
    build_manifest_summary,
    provider_progress_key,
    run_docs_search,
    write_result,
)
from ..e01 import (
    E01ExtractionError,
    E01ExtractionResult,
    build_e01_ex01_integrated_workflow_manifest,
    build_e01_operator_runbook,
    build_image_stage_control_contract,
    e01_failure_guidance,
    extract_e01_to_directory,
    is_e01_path,
)
from ..e01_extract_engine import (
    E01_EXTRACT_METADATA_PREFIX,
    E01_PYTHON_EXTRACT_ENGINE_LABEL,
    e01_extract_finished_props,
)
from ..e01_lazy import PLAN_FILE_NAME as LAZY_PLAN_FILE_NAME
from ..e01_lazy import read_plan_meta
from ..extract import (
    DEFAULT_EXTRACT_MANIFEST_NAME,
    SUPPORTED_DOC_KINDS,
    build_disabled_extract_payload,
    extract_manifest_disabled,
    run_extract,
)
from ..files import (
    DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
    MOBILE_INNER_DIR_NAME,
    MOBILE_INNER_INDEX_NAME,
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    inner_dir_pruned_below,
    path_is_within,
    register_run_output_dir,
    register_tool_output_dir,
    run_files_scan,
    unregister_run_output_dir,
    unregister_tool_output_dir,
)
from ..filetime import parse_iso_utc
from ..forensic_accuracy import build_accuracy_gate
from ..hash_cache import invalidate_hash_cache_paths
from ..incremental import (
    EVIDENCE_DELTA_MANIFEST_NAME,
    EVIDENCE_DELTA_SCOPE_DIR_NAME,
    EvidenceDeltaContext,
    build_evidence_delta,
    build_evidence_delta_manifest,
    fingerprint_file_index,
    materialize_delta_scope,
    media_delta_needs_source_tree,
    merge_delta_artifact_payload,
    merge_delta_files_payload,
    qualify_legacy_delta_report,
)
from ..indicators import build_indicator_summary
from ..input_root import (
    InputRoot,
    derive_child_input_root,
    resolve_input_root,
)
from ..mediascan_engine import build_ref, receipt_builds, summarize_builds
from ..mediascan_engine import execution_outcome as mediascan_execution_outcome
from ..native_engines import (
    PYTHON,
    RUST,
    collection_index_enabled,
    engine_statuses,
    package_source_identity,
)
from ..reporting import (
    build_run_report_context,
    render_run_markdown_report,
)
from ..rules import (
    RuleSet,
    summarize_payload_annotations,
)
from ..run_resources import collect_run_resources
from ..run_workflow import build_run_workflow_contract
from ..silent_failure import build_silent_failure_report
from ..timeline import (
    build_timeline_report,
    run_timeline,
    write_timeline_result,
)
from ..triage_rules.stage import run_triage_stage
from ..virtual_disk import (
    VirtualDiskExtractionError,
    VirtualDiskExtractionResult,
    build_virtual_disk_integrated_workflow_manifest,
    extract_virtual_disk_to_directory,
    is_virtual_disk_path,
)
from ..vsc import build_vsc_image_workflow_handoff
from ..wsl import warn_wsl_drive_paths
from .approved_image import approved_image, check_approved_root
from .artifact_processes import (
    artifact_processes_enabled,
    collect_in_worker,
    merge_scope_records,
)
from .artifact_processes import cancel_events as artifact_cancel_events
from .artifact_processes import init_worker as init_artifact_worker
from .artifact_processes import worker_state as artifact_worker_state
from .checkpoints import (
    build_checkpoint_resume_trusted_diff,
    checkpoint_diff_key,
    checkpoint_diff_value,
    checkpoint_integrity_profile,
    checkpoint_record_hash,
    checkpoint_resume_assessment,
    checkpoint_resume_core_accuracy_gates,
    checkpoint_resume_decision_manifest,
    checkpoint_resume_report_grade_validation_plan,
    record_run_checkpoint,
    write_run_checkpoints,
)
from .constants import (
    CHECKPOINT_RESUME_GAP_ID,
    CHECKPOINT_RESUME_REPORT_GRADE_BLOCKERS,
    CHECKPOINT_RESUME_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    CHECKPOINT_TRUSTED_DIFF_BLOCKER_70,
    CROSS_PLATFORM_SYSTEM_ARTIFACT_KINDS,
    DEFAULT_INCREMENTAL_HASH_MAX_BYTES,
    DEFAULT_REUSABLE_JSON_MAX_BYTES,
    FUNCTIONAL_LARGE_DATA_BATCH_ID,
    GENERAL_FORENSIC_ARTIFACT_KINDS,
    IMPLEMENTED_RUN_MODES,
    INCREMENTAL_INDEXING_GAP_ID,
    INCREMENTAL_INDEXING_REPORT_GRADE_BLOCKERS,
    INCREMENTAL_INDEXING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
    LARGE_SQLITE_FTS_GAP_ID,
    LARGE_SQLITE_FTS_REPORT_GRADE_BLOCKERS,
    LARGE_SQLITE_FTS_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    LARGE_SQLITE_FTS_TRUSTED_DIFF_BLOCKER_74,
    MEMORY_CAP_ENV,
    MEMORY_CAP_GAP_ID,
    MEMORY_CAP_REPORT_GRADE_BLOCKERS,
    MEMORY_CAP_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MEMORY_CAP_TRUSTED_DIFF_BLOCKER_72,
    PARALLEL_PARSER_SCHEDULER_GAP_ID,
    PARSER_CRASH_ISOLATION_GAP_ID,
    PARSER_CRASH_REPORT_GRADE_BLOCKERS,
    PARSER_CRASH_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    PARSER_CRASH_TRUSTED_DIFF_BLOCKER_71,
    PERFORMANCE_BATCH_ID,
    PREVIEW_SANDBOX_GAP_ID,
    PREVIEW_SANDBOX_REPORT_GRADE_BLOCKERS,
    PREVIEW_SANDBOX_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    PREVIEW_SANDBOX_TRUSTED_DIFF_BLOCKER_73,
    REUSABLE_JSON_MAX_BYTES_ENV,
    RUN_DOC_EXTRACT_KINDS,
    RUNTIME_DEFENSIBILITY_BATCH_ID,
    SCHEDULER_REPORT_GRADE_BLOCKERS,
    SCHEDULER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    SCHEDULER_TRUSTED_DIFF_BLOCKER_75,
    SUPPORTED_RUN_MODES,
    WINDOWS_FORENSIC_ARTIFACT_KINDS,
)
from .feed_archive import (
    FEED_CHANGED_NOTE,
    archive_known_good_feeds,
    verified_feed_outputs,
)
from .incremental_indexing import (
    STAGE_REUSE_PROFILE_VERSION,
    build_incremental_indexing_manifest,
    build_incremental_indexing_trusted_diff,
    build_incremental_indexing_validation_plan,
    build_incremental_reuse_decision_manifest,
    build_incremental_reuse_plan,
    build_run_evidence_identity,
    build_run_input_fingerprint,
    build_stage_reuse_binding,
    compare_replay_input_fingerprint,
    fingerprint_reuse_blockers,
    hash_incremental_file_content,
    incremental_file_record_index,
    incremental_file_records_head_hash,
    incremental_fingerprint_content_hashed,
    incremental_fingerprint_diff_value,
    incremental_fingerprints_equivalent,
    incremental_indexing_assessment,
    incremental_indexing_core_accuracy_gates,
    load_or_build_json,
    load_reusable_json,
    refresh_incremental_fingerprint_manifest,
    reusable_json_max_bytes,
    stage_reuse_binding_matches,
)
from .markdown import (
    append_artifact_summary_rows,
    append_extract_rows,
    append_related_document_rows,
    append_timeline_rows,
    apply_report_disclosures,
    build_disclosure_section,
    build_key_hit_rows,
    build_markdown_report,
    build_plan_section,
    document_index_counts,
    format_status_counts,
)
from .memory import (
    DEFAULT_MEMORY_CAP_FALLBACK_BYTES,
    DEFAULT_MEMORY_CAP_RAM_FRACTION,
    MemoryCapExceeded,
    build_memory_cap_trusted_diff,
    current_memory_rss_bytes,
    enforce_memory_cap,
    memory_cap_enforcement_assessment,
    memory_cap_enforcement_manifest,
    memory_cap_policy_profile,
    memory_cap_report_grade_validation_plan,
    memory_cap_source,
    memory_cap_stage_check_row,
    memory_cap_stage_telemetry_manifest,
    peak_memory_rss_bytes,
    physical_memory_bytes,
    resolve_memory_cap_bytes,
)
from .parser_isolation import (
    build_parser_crash_isolation_ledger,
    build_parser_crash_trusted_diff,
    isolated_parser_error_payload,
    isolated_parser_error_record,
    parser_crash_continuation_manifest,
    parser_crash_diff_errors,
    parser_crash_isolation_assessment,
    parser_crash_isolation_manifest,
    parser_crash_report_grade_validation_plan,
    parser_error_inventory_profile,
)
from .performance import (
    performance_commercial_uplift_evidence,
    performance_reportability_decision,
)
from .persist import (
    CASE_DB_FILE_NAME,
    DOCS_TEXT_SPOOL_NAME,
    DocumentTextSpool,
    build_run_case_db,
    skipped_case_db_record,
)
from .plan import (
    MEMORY_RESIDUE_TASK,
    PLAN_FILE_NAME,
    REASON_FOLDER_INPUT,
    REASON_OPTION_OFF,
    PlanTargetError,
    RunControlWatcher,
    build_run_plan,
    find_task,
    iter_tasks,
    utc_now,
)
from .planned_out import (
    mark_inputs_partial,
    partial_provider_kinds,
    planned_out_artifact_payload,
    planned_out_docs_payload,
    planned_out_files_payload,
    planned_out_indicators_payload,
    planned_out_step,
    planned_out_timeline_payload,
)
from .preview_sandbox import (
    build_preview_sandbox_run_policy_manifest,
    preview_sandbox_report_grade_validation_plan,
    preview_sandbox_run_output_policy_row,
)
from .profiles import (
    RUN_PROFILES,
    RunModeError,
    RunProfile,
    resolve_scan_root,
)
from .progress import (
    RUN_PROGRESS_FILE_NAME,
    RunProgress,
    active_run_progress,
    load_run_progress_view,
    read_run_progress,
)
from .scheduler import (
    artifact_scheduler_workers,
    build_parser_scheduler_manifest,
    build_scheduler_event,
    build_scheduler_trusted_diff,
    parallel_parser_scheduler_assessment,
    parser_scheduler_report_grade_validation_plan,
    scheduler_event_with_row_hash,
)
from .source import (
    build_completed_e01_workflow_status,
    build_run_source_record,
)
from .sqlite_fts import (
    build_sqlite_fts_run_optimization_manifest,
    sqlite_fts_report_grade_validation_plan,
    sqlite_fts_tracked_output_row,
)
from .steps import (
    annotate_step,
    apply_cap_disclosures,
    apply_row_truncation_warnings,
    apply_silent_failure_verdicts,
    build_extract_step,
    build_silent_failure_step,
    build_step_rows,
    collect_cap_disclosures,
    count_skip_reasons,
    docs_index_warning_level,
    docs_index_warning_messages,
    docs_warning_level,
    docs_warning_messages,
    extract_warning_level,
    extract_warning_messages,
    files_warning_level,
    files_warning_messages,
    highest_warning_level,
    mark_reused_step,
)
from .summary import (
    build_functional_large_data_profile,
    build_functional_large_data_profiles,
    build_processing_summary,
    build_run_summary,
    build_runtime_defensibility_profile,
    build_runtime_defensibility_profiles,
    build_streaming_parser_boundary_manifest,
    collect_preferred_candidates,
    count_artifact_types,
    count_matched_keywords,
    derive_counts,
    infer_processing_profile_label,
    streaming_parser_stage_row,
    summarize_document_hits,
    summarize_file_candidates,
    summarize_large_file_candidates,
)

__all__ = [
    "CHECKPOINT_RESUME_GAP_ID",
    "CHECKPOINT_RESUME_REPORT_GRADE_BLOCKERS",
    "CHECKPOINT_RESUME_REPORT_GRADE_VALIDATION_PLAN_VERSION",
    "CHECKPOINT_TRUSTED_DIFF_BLOCKER_70",
    "CROSS_PLATFORM_SYSTEM_ARTIFACT_KINDS",
    "DEFAULT_EXTRACT_MANIFEST_NAME",
    "DEFAULT_INCREMENTAL_HASH_MAX_BYTES",
    "DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES",
    "EVIDENCE_DELTA_MANIFEST_NAME",
    "EVIDENCE_DELTA_SCOPE_DIR_NAME",
    "FUNCTIONAL_LARGE_DATA_BATCH_ID",
    "GENERAL_FORENSIC_ARTIFACT_KINDS",
    "IMPLEMENTED_RUN_MODES",
    "INCREMENTAL_INDEXING_GAP_ID",
    "INCREMENTAL_INDEXING_REPORT_GRADE_BLOCKERS",
    "INCREMENTAL_INDEXING_REPORT_GRADE_VALIDATION_PLAN_VERSION",
    "INCREMENTAL_TRUSTED_DIFF_BLOCKER_68",
    "LARGE_SQLITE_FTS_GAP_ID",
    "LARGE_SQLITE_FTS_REPORT_GRADE_BLOCKERS",
    "LARGE_SQLITE_FTS_REPORT_GRADE_VALIDATION_PLAN_VERSION",
    "LARGE_SQLITE_FTS_TRUSTED_DIFF_BLOCKER_74",
    "MEMORY_CAP_ENV",
    "MEMORY_CAP_GAP_ID",
    "MEMORY_CAP_REPORT_GRADE_BLOCKERS",
    "MEMORY_CAP_REPORT_GRADE_VALIDATION_PLAN_VERSION",
    "MEMORY_CAP_TRUSTED_DIFF_BLOCKER_72",
    "PARALLEL_PARSER_SCHEDULER_GAP_ID",
    "PARSER_CRASH_ISOLATION_GAP_ID",
    "PARSER_CRASH_REPORT_GRADE_BLOCKERS",
    "PARSER_CRASH_REPORT_GRADE_VALIDATION_PLAN_VERSION",
    "PARSER_CRASH_TRUSTED_DIFF_BLOCKER_71",
    "PERFORMANCE_BATCH_ID",
    "PLAN_FILE_NAME",
    "PREVIEW_SANDBOX_GAP_ID",
    "PREVIEW_SANDBOX_REPORT_GRADE_BLOCKERS",
    "PREVIEW_SANDBOX_REPORT_GRADE_VALIDATION_PLAN_VERSION",
    "PREVIEW_SANDBOX_TRUSTED_DIFF_BLOCKER_73",
    "RUNTIME_DEFENSIBILITY_BATCH_ID",
    "RUN_DOC_EXTRACT_KINDS",
    "RUN_PROFILES",
    "RUN_PROGRESS_FILE_NAME",
    "SCHEDULER_REPORT_GRADE_BLOCKERS",
    "SCHEDULER_REPORT_GRADE_VALIDATION_PLAN_VERSION",
    "SCHEDULER_TRUSTED_DIFF_BLOCKER_75",
    "SUPPORTED_DOC_KINDS",
    "SUPPORTED_RUN_MODES",
    "WINDOWS_FORENSIC_ARTIFACT_KINDS",
    "ArchiveImageExtractionError",
    "ArchiveImageExtractionResult",
    "ColumnarStoreUnavailable",
    "Counter",
    "DiskImageExtractionError",
    "DiskImageExtractionResult",
    "E01ExtractionError",
    "E01ExtractionResult",
    "EvidenceDeltaContext",
    "InputRoot",
    "Mapping",
    "Path",
    "PlanTargetError",
    "RuleSet",
    "RunModeError",
    "RunProfile",
    "RunProgress",
    "Sequence",
    "ThreadPoolExecutor",
    "VirtualDiskExtractionError",
    "VirtualDiskExtractionResult",
    "active_run_progress",
    "annotate_step",
    "append_artifact_summary_rows",
    "append_extract_rows",
    "append_related_document_rows",
    "append_timeline_rows",
    "artifact_payload_count",
    "artifact_payload_progress_status",
    "artifact_scheduler_workers",
    "as_completed",
    "build_accuracy_gate",
    "build_checkpoint_resume_trusted_diff",
    "build_columnar_artifacts_sidecar",
    "build_completed_e01_workflow_status",
    "build_disabled_extract_payload",
    "build_e01_ex01_integrated_workflow_manifest",
    "build_e01_operator_runbook",
    "build_evidence_delta",
    "build_evidence_delta_manifest",
    "build_extract_step",
    "build_functional_large_data_profile",
    "build_functional_large_data_profiles",
    "build_image_stage_control_contract",
    "build_incremental_indexing_manifest",
    "build_incremental_indexing_trusted_diff",
    "build_incremental_indexing_validation_plan",
    "build_incremental_reuse_decision_manifest",
    "build_incremental_reuse_plan",
    "build_indicator_summary",
    "build_key_hit_rows",
    "build_manifest",
    "build_manifest_summary",
    "build_markdown_report",
    "build_memory_cap_trusted_diff",
    "build_parser_crash_isolation_ledger",
    "build_parser_crash_trusted_diff",
    "build_parser_scheduler_manifest",
    "build_preview_sandbox_run_policy_manifest",
    "build_processing_summary",
    "build_raw_split_integrated_workflow_manifest",
    "build_run_input_fingerprint",
    "build_run_report_context",
    "build_run_source_record",
    "build_run_summary",
    "build_run_workflow_contract",
    "build_runtime_defensibility_profile",
    "build_runtime_defensibility_profiles",
    "build_scheduler_event",
    "build_scheduler_trusted_diff",
    "build_silent_failure_report",
    "build_silent_failure_step",
    "build_sqlite_fts_run_optimization_manifest",
    "build_step_rows",
    "build_streaming_parser_boundary_manifest",
    "build_timeline_report",
    "build_virtual_disk_integrated_workflow_manifest",
    "build_vsc_image_workflow_handoff",
    "checkpoint_diff_key",
    "checkpoint_diff_value",
    "checkpoint_integrity_profile",
    "checkpoint_record_hash",
    "checkpoint_resume_assessment",
    "checkpoint_resume_core_accuracy_gates",
    "checkpoint_resume_decision_manifest",
    "checkpoint_resume_report_grade_validation_plan",
    "collect_artifact_stages",
    "collect_preferred_candidates",
    "compute_sha256",
    "convert_jsonl_to_parquet",
    "count_artifact_types",
    "count_matched_keywords",
    "count_skip_reasons",
    "current_memory_rss_bytes",
    "dataclass",
    "derive_child_input_root",
    "docs_index_warning_level",
    "docs_index_warning_messages",
    "docs_warning_level",
    "docs_warning_messages",
    "dt",
    "e01_failure_guidance",
    "enforce_memory_cap",
    "extract_archive_image_to_directory",
    "extract_e01_to_directory",
    "extract_manifest_disabled",
    "extract_raw_image_to_directory",
    "extract_virtual_disk_to_directory",
    "extract_warning_level",
    "extract_warning_messages",
    "files_warning_level",
    "files_warning_messages",
    "fingerprint_file_index",
    "hash_incremental_file_content",
    "hashlib",
    "highest_warning_level",
    "incremental_file_record_index",
    "incremental_file_records_head_hash",
    "incremental_fingerprint_content_hashed",
    "incremental_fingerprint_diff_value",
    "incremental_fingerprints_equivalent",
    "incremental_indexing_assessment",
    "incremental_indexing_core_accuracy_gates",
    "infer_processing_profile_label",
    "is_archive_image_path",
    "is_e01_path",
    "is_raw_image_path",
    "is_virtual_disk_path",
    "isolated_parser_error_payload",
    "isolated_parser_error_record",
    "json",
    "load_or_build_json",
    "load_reusable_json",
    "load_run_progress_view",
    "mark_reused_step",
    "materialize_delta_scope",
    "memory_cap_enforcement_assessment",
    "memory_cap_enforcement_manifest",
    "memory_cap_policy_profile",
    "memory_cap_report_grade_validation_plan",
    "memory_cap_stage_check_row",
    "memory_cap_stage_telemetry_manifest",
    "merge_delta_artifact_payload",
    "merge_delta_files_payload",
    "mimetypes",
    "os",
    "parallel_parser_scheduler_assessment",
    "parser_crash_continuation_manifest",
    "parser_crash_diff_errors",
    "parser_crash_isolation_assessment",
    "parser_crash_isolation_manifest",
    "parser_crash_report_grade_validation_plan",
    "parser_error_inventory_profile",
    "parser_scheduler_report_grade_validation_plan",
    "performance_commercial_uplift_evidence",
    "performance_reportability_decision",
    "prepare_run_input_root",
    "preview_sandbox_report_grade_validation_plan",
    "preview_sandbox_run_output_policy_row",
    "read_run_progress",
    "record_run_checkpoint",
    "refresh_incremental_fingerprint_manifest",
    "render_run_markdown_report",
    "resolve_input_root",
    "resolve_memory_cap_bytes",
    "resolve_scan_root",
    "run_artifact_collection",
    "run_docs_search",
    "run_extract",
    "run_files_scan",
    "run_timeline",
    "run_triage_mode",
    "scheduler_event_with_row_hash",
    "sqlite_fts_report_grade_validation_plan",
    "sqlite_fts_tracked_output_row",
    "streaming_parser_stage_row",
    "summarize_document_hits",
    "summarize_file_candidates",
    "summarize_large_file_candidates",
    "summarize_payload_annotations",
    "sys",
    "time",
    "timed_artifact_collection",
    "tracked_artifact_collection",
    "write_audit_record",
    "write_jsonl_artifacts",
    "write_result",
    "write_run_checkpoints",
]


def run_triage_mode(
    root: InputRoot | Path,
    *,
    mode: str,
    output_dir: Path,
    input_kind: str | None = None,
    dry_run: bool = False,
    read_only: bool = False,
    max_extract_size_bytes: int = 0,
    max_file_count: int = 0,
    memory_cap_bytes: int = 0,
    e01_partition_start_sector: int | None = None,
    overwrite: bool = False,
    resume: bool = False,
    live_fingerprint_listing: bool = False,
    extract_enabled: bool = False,
    known_good_hash_feeds: Sequence[str | Path] = (),
    approved_inputs: Mapping[str, FileIdentity] | None = None,
    hide_known_good: bool = False,
    known_good_max_hash_bytes: int = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
    rule_set: RuleSet | None = None,
    columnar_store: bool = False,
    carve: bool = False,
    collector_options: Mapping[str, Mapping[str, object]] | None = None,
    media_hash_profile: str | None = None,
    case_db: bool = True,
    skip_groups: Sequence[str] = (),
    skip_tasks: Sequence[str] = (),
    memory_residue: bool | None = None,
    actor: str = "cli",
    control_since: str | None = None,
    source_image: Mapping[str, object] | None = None,
    replay_of: Mapping[str, object] | None = None,
    run_id: str | None = None,
) -> dict[str, object]:
    """Run every triage stage for ``root`` into ``output_dir``.

    ``case_db`` (default on) makes the ``persist`` stage build the run-local
    search index ``<output_dir>/rapidtriage-case.db``.

    Run plan (plan P2): the run is planned as groups -> tasks
    (``core/run/plan.py``); ``skip_groups``/``skip_tasks`` are left out
    before the run starts (``actor`` = ``web``/``cli`` is recorded). While
    the run goes, ``rapidtriage-run-control.json`` requests (cancel/skip a
    task or group, ``cancel_all``, ``finish``) are applied: a cancelled
    provider keeps the rows written so far (``partial``), ``cancel_all``
    still writes the summary/report/audit, and the run's summary carries
    the final plan (``plan.outcome``). The progress status ends
    ``cancelled`` after ``cancel_all``.

    ``control_since`` (ISO time; the web job's submit time) marks which
    control requests in the output directory belong to this run: requests
    written at or after it are applied even when they were written before
    the run process started watching (default: when this call started).

    ``source_image`` (``{path, sha256, size}``) names the evidence image a
    selected folder was extracted from; ``replay_of`` the audit a
    ``--replay-audit`` run reproduces. Both go into the run audit, so a
    colleague's replay links back to the original image and run.

    ``run_id`` (the web job id) keys this run's local telemetry events; a CLI
    run uses the id the web store gives the imported output folder.
    """
    control_since = control_since or utc_now()
    normalized_mode = mode.lower()
    if normalized_mode not in SUPPORTED_RUN_MODES:
        supported = ", ".join(SUPPORTED_RUN_MODES)
        raise RunModeError(f"unsupported run mode: {mode} (supported: {supported})")
    if normalized_mode not in IMPLEMENTED_RUN_MODES:
        available = ", ".join(sorted(IMPLEMENTED_RUN_MODES))
        raise RunModeError(f"run mode '{normalized_mode}' is not implemented yet (currently available: {available})")

    eventlog_options = (collector_options or {}).get("eventlog") or {}
    if eventlog_options.get("message_catalog_path"):
        catalog_path = Path(str(eventlog_options["message_catalog_path"])).expanduser().resolve()
        revision = known_good_feed_sha256(catalog_path)
        if not revision or eventlog_options.get("message_catalog_sha256", revision) != revision:
            raise RunModeError(f"message_catalog_path: cannot verify the message catalog at {catalog_path}")
        collector_options = {
            **collector_options,
            "eventlog": {**eventlog_options, "message_catalog_path": str(catalog_path), "message_catalog_sha256": revision},
        }

    profile = RUN_PROFILES[normalized_mode]
    media_options = dict((collector_options or {}).get("media-image", {}))
    if media_hash_profile is None:
        media_hash_profile = str(media_options.get("media_hash_profile", profile.media_hash_profile))
    if media_hash_profile not in MEDIA_HASH_PROFILES:
        raise RunModeError(f"unsupported media hash profile: {media_hash_profile}")
    media_options["media_hash_profile"] = media_hash_profile
    collector_options = {**(collector_options or {}), "media-image": media_options}
    if not extract_enabled:
        # Extraction is opt-in (--extract). RUN_PROFILES still documents the
        # extraction kinds/categories each mode uses when it is enabled; with
        # it off, the effective profile is empty so no docs-extract/ or
        # files-extract/ copy+hash work runs and the summary reports the
        # effective (empty) extraction scope.
        profile = replace(profile, docs_extract_kinds=(), file_extract_categories=())
    plan = build_run_plan(
        mode=normalized_mode,
        carve=carve,
        extract=extract_enabled,
        case_db=case_db,
        skip_groups=skip_groups,
        skip_tasks=skip_tasks,
        memory_residue=memory_residue,
        actor=actor,
    )
    if (find_task(plan, MEMORY_RESIDUE_TASK) or {}).get("status") == "skipped":
        # WHY: both checkpoint keys and the manifest fallback must honor the planned evidence providers.
        # The disabled memory provider cannot be entered through the catch-all registry pass.
        profile = replace(
            profile, artifacts_kinds=tuple(kind for kind in profile.artifacts_kinds if kind != MEMORY_RESIDUE_TASK)
        )
    output_dir = output_dir.expanduser().resolve()
    source_path = Path(root.source_path if isinstance(root, InputRoot) else root).expanduser().resolve()
    warn_wsl_drive_paths(source_path, output_dir, mode=normalized_mode, read_only=read_only, dry_run=dry_run)
    if read_only and source_path.is_dir() and path_is_within(output_dir, source_path):
        raise RunModeError(
            f"read-only run: output directory {output_dir} is inside the evidence source {source_path}; "
            "choose an --output-dir outside the source folder"
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    # A resumed run reuses stage outputs (manifest/docs/files/timeline/...)
    # only when the previous run's plan finished ``complete``: after a
    # partial/cancelled/failed run, or one that died before it ended (outcome
    # still ``None``: interrupted, e.g. a resume that was itself rebuilding),
    # the stage outputs on disk may be placeholders or built from partial
    # provider inputs. Every reused stage payload is also checked for
    # ``plan_status``/``inputs_partial`` (load_reusable_json), so a chain of
    # resumes never carries a placeholder forward. Provider outputs are judged
    # one by one.
    previous_progress = read_run_progress(output_dir) if resume else None
    previous_plan = previous_progress.get("plan") if isinstance(previous_progress, Mapping) else None
    stage_reuse_blocked = isinstance(previous_plan, Mapping) and previous_plan.get("outcome") != "complete"
    if isinstance(previous_plan, Mapping):
        # The new progress file replaces the old one: keep the earlier run's
        # cancel/skip requests and how it ended as evidence in this plan.
        previous_control = previous_plan.get("control") if isinstance(previous_plan.get("control"), Mapping) else {}
        plan["resumed_from"] = {
            "outcome": previous_plan.get("outcome")
            or ("interrupted" if isinstance(previous_progress, Mapping) and previous_progress.get("status") == "running" else None),
            "status": previous_progress.get("status") if isinstance(previous_progress, Mapping) else None,
            "started_at": previous_plan.get("started_at"),
            "updated_at": previous_plan.get("updated_at"),
            "control_requests": list(previous_control.get("requests") or []) if isinstance(previous_control, Mapping) else [],
            "partial_or_cancelled_tasks": [
                {"id": task.get("id"), "status": task.get("status"), "reason": task.get("reason"), "requested_by": task.get("requested_by")}
                for group in previous_plan.get("groups") or []
                if isinstance(group, Mapping)
                for task in group.get("tasks") or []
                if isinstance(task, Mapping) and task.get("status") in {"partial", "cancelled", "running"}
            ],
        }
    # The collect cache lets the manifest stage and the artifacts stage share
    # one provider collection per run; clearing here guarantees a long-lived
    # server process never reuses stale results for a changed root.
    clear_collect_cache()
    effective_memory_cap = resolve_memory_cap_bytes(memory_cap_bytes)
    memory_cap_stage_checks: list[dict[str, object]] = []
    progress = RunProgress(
        output_dir,
        run_id=run_id or uuid.uuid5(uuid.NAMESPACE_URL, str(output_dir / "rapidtriage-run-summary.json")).hex[:12],
    )
    # The watcher notes the control requests of earlier runs in this output
    # directory before the progress file announces this run, so a request
    # written after that is never mistaken for an old one.
    control_watcher = RunControlWatcher(output_dir, progress.apply_control, since=control_since)
    progress.start(stage="prepare")
    progress.set_plan(plan)
    telemetry.record(
        "run_started",
        {
            "profile": normalized_mode,
            "input_kind": input_kind or "auto",
            "resume": resume,
            "memory_cap_source": memory_cap_source(memory_cap_bytes),
            "provider_count": sum(1 for task in iter_tasks(plan) if task.get("type") == "provider"),
            "actor": actor,
        },
        run_id=progress.run_id,
    )
    # WHY: event:run.resources' schema (approved-p0.json, H-B1) wants this once per run, from the
    # run's own input and output paths -- no need to wait for input-root resolution, both are
    # already this call's own arguments.
    telemetry.record(
        "run_resources",
        collect_run_resources(Path(root.root_path) if isinstance(root, InputRoot) else Path(root), output_dir),
        run_id=progress.run_id,
    )
    control_watcher.start()
    progress.control_watcher = control_watcher

    def record_memory_cap(stage: str) -> None:
        memory_cap_stage_checks.append(
            enforce_memory_cap(stage, effective_memory_cap, sequence=len(memory_cap_stage_checks) + 1)
        )

    try:
        record_memory_cap("prepare")
        feed_identities: dict[Path, FileIdentity] = {}
        feed_skipped_links: list[str] = []
        known_good_feed_records = archive_known_good_feeds(
            known_good_hash_feeds, output_dir / KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME,
            approved_inputs=approved_inputs, observed=feed_identities, skipped_links=feed_skipped_links,
        )
        extract_reporter = image_extract_reporter(progress)
        try:
            input_root, image_result = prepare_run_input_root(
                root,
                input_kind=input_kind,
                run_id=progress.run_id,
                output_dir=output_dir,
                e01_partition_start_sector=e01_partition_start_sector,
                on_extract_progress=extract_reporter,
                approved_inputs=approved_inputs,
            )
        finally:
            # The last throttled-away update: the task ends on the recovered tree's real counts.
            extract_reporter.flush()
        progress.set_run_root(str(input_root.root_path))
        if image_result is None:
            progress.task_finished("image-extract", status="skipped", reason=REASON_FOLDER_INPUT)
        progress.complete_stage("prepare")
        # Every provider walks the same evidence tree; the run-scoped path
        # cache makes each tree walk happen once per run (see core/files.py).
        # R6 S2: this run's own adb copy folder is the only ``mobile-inner`` pruned from walks.
        own_inner_dir = output_dir / MOBILE_INNER_DIR_NAME
        register_tool_output_dir(own_inner_dir)
        register_run_output_dir(output_dir)
        # A writable run can intentionally include its own changing output as evidence.
        # Retain the original lazy provider snapshot and live files/docs reads in this layout.
        live_output = (
            path_is_within(output_dir, input_root.root_path)
            and not inner_dir_pruned_below(input_root.root_path, output_dir)
        )
        use_index = not live_output and collection_index_enabled()
        cache_enabled = False
        try:
            if not use_index:
                # WHY: without an index the scope still names the evidence root, so private snapshot
                # copies never land in a TEMP folder inside it (live triage of C:\Users).
                enable_evidence_path_cache(scratch_root=input_root.root_path, scratch_parent=output_dir.parent)
            else:
                enable_evidence_path_cache(
                    input_root.root_path, scan_root=resolve_scan_root(input_root.root_path, profile),
                    # Fingerprint, media and duplicate digests belong to their tasks,
                    # where progress and cooperative cancellation are available.
                    prefetch_hashes=False,
                    files_enabled=progress.task_should_run("files"),
                    scratch_parent=output_dir.parent,
                    signature_scan=progress.task_should_run("windows-filesystem"),
                )
            cache_enabled = True
            summary_payload = _run_triage_stages(
                input_root,
                image_result,
                profile=profile,
                normalized_mode=normalized_mode,
                output_dir=output_dir,
                progress=progress,
                record_memory_cap=record_memory_cap,
                memory_cap_stage_checks=memory_cap_stage_checks,
                effective_memory_cap=effective_memory_cap,
                dry_run=dry_run,
                read_only=read_only,
                max_extract_size_bytes=max_extract_size_bytes,
                max_file_count=max_file_count,
                memory_cap_bytes=memory_cap_bytes,
                overwrite=overwrite,
                resume=resume,
                live_fingerprint_listing=live_fingerprint_listing,
                extract_enabled=extract_enabled,
                known_good_hash_feeds=known_good_hash_feeds,
                known_good_feed_records=known_good_feed_records,
                feed_identities=feed_identities,
                feed_skipped_links=feed_skipped_links,
                approved_inputs=approved_inputs,
                hide_known_good=hide_known_good,
                known_good_max_hash_bytes=known_good_max_hash_bytes,
                rule_set=rule_set,
                columnar_store=columnar_store,
                carve=carve,
                collector_options=collector_options,
                case_db=case_db,
                stage_reuse_blocked=stage_reuse_blocked,
                live_output=live_output,
                skip_groups=plan["options"]["skip_groups"],
                skip_tasks=plan["options"]["skip_tasks"],
                e01_partition_start_sector=e01_partition_start_sector,
                source_image=source_image,
                replay_of=replay_of,
            )
        finally:
            unregister_tool_output_dir(own_inner_dir)
            unregister_run_output_dir(output_dir)
            if cache_enabled:
                disable_evidence_path_cache(input_root.root_path if use_index else None)
    except BaseException as exc:
        control_watcher.stop()
        progress.fail(exc)
        raise
    control_watcher.stop()
    # The status follows plan.outcome (a cancel_all after the report stage started is rejected).
    progress.finish()
    return summary_payload


# Run-pipeline indicator cap: ``None`` = uncapped (the CLI ``indicators
# --limit N`` caps explicitly). Disclosed in the indicators summary.
RUN_MAX_INDICATORS: int | None = None


def timeline_reference_time(
    fingerprint: Mapping[str, object],
    run_started_at: dt.datetime,
    files_payload: Mapping[str, object] | None = None,
) -> tuple[dt.datetime, str]:
    """Upper bound reference for timeline plausibility (+1 day is added).

    No evidence time can be later than the newest file that holds it, so the
    acquisition time is anchored, in order, to

    1. ``acquisition``: the newest input mtime of a complete (untruncated)
       run fingerprint;
    2. ``acquisition-listing``: the newest ``source_file_mtime`` of the files
       stage listing (candidates + inventory) of an acquisition copy when that
       scan was not capped (``limit_reached`` false);
    3. ``run-start``: the run start otherwise (a truncated listing may have
       missed newer files).

    The chosen basis is recorded as the timeline ``valid_range.max_basis``.
    """
    summary = fingerprint.get("summary") if isinstance(fingerprint.get("summary"), Mapping) else {}
    latest = summary.get("latest_mtime_epoch") if isinstance(summary, Mapping) else None
    if isinstance(latest, (int, float)) and latest > 0 and not summary.get("truncated"):
        try:
            acquired = dt.datetime.fromtimestamp(float(latest), dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            acquired = None
        if acquired is not None and acquired <= run_started_at:
            return acquired, "acquisition"
    listed = files_listing_latest_mtime(files_payload)
    if listed is not None and listed <= run_started_at:
        return listed, "acquisition-listing"
    return run_started_at, "run-start"


def files_listing_latest_mtime(files_payload: Mapping[str, object] | None) -> dt.datetime | None:
    """Newest acquisition-copy ``source_file_mtime`` of an uncapped files listing."""
    if not isinstance(files_payload, Mapping):
        return None
    summary = files_payload.get("summary") if isinstance(files_payload.get("summary"), Mapping) else {}
    if not isinstance(summary, Mapping) or summary.get("limit_reached") or summary.get("time_origin") != "acquisition-copy":
        return None
    latest: dt.datetime | None = None
    for key in ("candidates", "inventory"):
        rows = files_payload.get(key)
        for row in rows if isinstance(rows, list) else ():
            if not isinstance(row, Mapping):
                continue
            parsed = parse_iso_utc(row.get("source_file_mtime"))
            if parsed is not None and (latest is None or parsed > latest):
                latest = parsed
    return latest


def _run_triage_stages(
    input_root: InputRoot,
    image_result: E01ExtractionResult
    | DiskImageExtractionResult
    | ArchiveImageExtractionResult
    | VirtualDiskExtractionResult
    | None,
    *,
    profile: RunProfile,
    normalized_mode: str,
    output_dir: Path,
    progress: RunProgress,
    record_memory_cap: Callable[[str], None],
    memory_cap_stage_checks: list[dict[str, object]],
    effective_memory_cap: int,
    dry_run: bool,
    read_only: bool,
    max_extract_size_bytes: int,
    max_file_count: int,
    memory_cap_bytes: int,
    overwrite: bool,
    resume: bool,
    live_fingerprint_listing: bool,
    extract_enabled: bool,
    known_good_hash_feeds: Sequence[str | Path],
    known_good_feed_records: Sequence[Mapping[str, object]],
    feed_identities: Mapping[Path, FileIdentity],
    feed_skipped_links: Sequence[str],
    approved_inputs: Mapping[str, FileIdentity] | None,
    hide_known_good: bool,
    known_good_max_hash_bytes: int,
    rule_set: RuleSet | None,
    columnar_store: bool,
    carve: bool,
    collector_options: Mapping[str, Mapping[str, object]] | None = None,
    case_db: bool = True,
    stage_reuse_blocked: bool = False,
    live_output: bool = False,
    skip_groups: Sequence[str] = (),
    skip_tasks: Sequence[str] = (),
    e01_partition_start_sector: int | None = None,
    source_image: Mapping[str, object] | None = None,
    replay_of: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Run every stage after the input root is prepared (see run_triage_mode)."""

    def finish_stage(stage: str, details: Mapping[str, object] | None = None) -> None:
        record_memory_cap(stage)
        progress.complete_stage(stage, details)

    def stage_planned_out(task_id: str) -> tuple[str, str] | None:
        """``(status, reason)`` when the plan skipped/cancelled ``task_id`` (cancel_all, skip, finish)."""
        if progress.task_should_run(task_id):
            return None
        task = progress.task_record(task_id) or {}
        return str(task.get("status") or "skipped"), str(task.get("reason") or "")

    planned_out_steps: list[dict[str, object]] = []

    progress.register_providers(
        [*profile.artifacts_kinds, *(provider_progress_key(provider) for provider in all_providers())]
    )
    progress.begin_stage("fingerprint")
    run_started_at = dt.datetime.now(dt.timezone.utc)
    scan_root = resolve_scan_root(input_root.root_path, profile)
    scan_input_root = derive_child_input_root(input_root, scan_root)
    run_scan_limit = max(0, max_file_count)

    manifest_path = output_dir / "rapidtriage-manifest.json"
    docs_path = output_dir / "rapidtriage-docs.json"
    docs_index_path = output_dir / "rapidtriage-docs-index.json"
    files_path = output_dir / "rapidtriage-files.json"
    artifacts_dir = output_dir / "artifacts"
    docs_extract_dir = output_dir / "docs-extract"
    files_extract_dir = output_dir / "files-extract"
    docs_extract_manifest = docs_extract_dir / DEFAULT_EXTRACT_MANIFEST_NAME
    files_extract_manifest = files_extract_dir / DEFAULT_EXTRACT_MANIFEST_NAME
    timeline_path = output_dir / "rapidtriage-timeline.json"
    timeline_report_path = output_dir / "rapidtriage-timeline-report.md"
    indicators_path = output_dir / "rapidtriage-indicators.json"
    summary_path = output_dir / "rapidtriage-run-summary.json"
    report_path = output_dir / "rapidtriage-run-report.md"
    e01_metadata_path = output_dir / "rapidtriage-e01.json"
    disk_image_metadata_path = output_dir / "rapidtriage-disk-image.json"
    archive_image_metadata_path = output_dir / "rapidtriage-archive-image.json"
    virtual_disk_metadata_path = output_dir / "rapidtriage-virtual-disk.json"
    fingerprint_path = output_dir / "rapidtriage-run-fingerprint.json"
    checkpoint_path = output_dir / "rapidtriage-run-checkpoints.json"
    scheduler_path = output_dir / "rapidtriage-parser-scheduler.json"
    parser_crash_ledger_path = output_dir / "rapidtriage-parser-crash-isolation.json"
    memory_cap_ledger_path = output_dir / "rapidtriage-memory-cap-enforcement.json"
    preview_sandbox_policy_path = output_dir / "rapidtriage-preview-sandbox-policy.json"
    sqlite_fts_optimization_path = output_dir / "rapidtriage-sqlite-fts-optimization.json"

    if isinstance(image_result, E01ExtractionResult):
        write_result(image_result.to_dict(), e01_metadata_path)
    if isinstance(image_result, DiskImageExtractionResult):
        write_result(image_result.to_dict(), disk_image_metadata_path)
    if isinstance(image_result, ArchiveImageExtractionResult):
        write_result(image_result.to_dict(), archive_image_metadata_path)
    if isinstance(image_result, VirtualDiskExtractionResult):
        write_result(image_result.to_dict(), virtual_disk_metadata_path)

    # WHY: the default resume fingerprint hashes evidence bytes (bounded per file) so that a later
    # invocation can verify the same content. The fingerprint is
    # also bound to the evidence identity (input path, kind, scan root).
    # It covers the input root, not the profile's narrower scan scope: the
    # artifact providers read the whole input (event logs, registry hives...),
    # so a file they read must be part of the proof, or a revised log outside
    # the scan scope would leave the previous run's rows in a resumed run.
    progress.task_set_message(
        "fingerprint",
        "입력 지문 계산 중 (파일 메타데이터)" if live_fingerprint_listing else "입력 지문 계산 중 (파일 내용 해시, 파일당 16 MB 상한)",
    )
    evidence_identity = build_run_evidence_identity(
        input_root.source_path,
        input_kind=input_root.kind,
        scan_root=scan_root,
    )
    fingerprint_root = input_root.root_path
    current_fingerprint = build_run_input_fingerprint(
        fingerprint_root, evidence_identity=evidence_identity, live_listing=live_fingerprint_listing
    )
    replay_comparison = None
    if replay_of:
        replay_comparison = compare_replay_input_fingerprint(replay_of, current_fingerprint)
        replay_of = {**replay_of, "input_comparison": replay_comparison}
    finish_stage("fingerprint")
    previous_fingerprint = (
        load_reusable_json(
            fingerprint_path,
            expected_command="run-fingerprint",
            required_keys=("fingerprint",),
        )
        if fingerprint_path.is_file()
        else None
    )
    identity_blockers = (
        fingerprint_reuse_blockers(previous_fingerprint, current_fingerprint)
        if previous_fingerprint is not None else ["previous fingerprint is missing or unreadable"]
    )
    fingerprint_changed = previous_fingerprint is None or not incremental_fingerprints_equivalent(
        previous_fingerprint,
        current_fingerprint,
    )
    resume_disabled_reason = ""
    effective_resume = resume and not live_fingerprint_listing
    if resume and live_fingerprint_listing:
        resume_disabled_reason = "metadata-only fingerprint cannot prove evidence content"
    if effective_resume and stage_reuse_blocked and not fingerprint_changed:
        resume_disabled_reason = (
            "previous run plan did not end complete (partial/cancelled/failed/interrupted); "
            "stage outputs are rebuilt, completed provider outputs are reused"
        )
    if resume and fingerprint_changed:
        effective_resume = False
        resume_disabled_reason = (
            f"evidence identity not proven ({'; '.join(identity_blockers)}); rebuilding stage outputs"
            if identity_blockers
            else "input fingerprint changed; rebuilding stage outputs"
        )
        current_fingerprint["core_accuracy_gates"] = incremental_indexing_core_accuracy_gates(
            scanned_files=int(current_fingerprint.get("summary", {}).get("scanned_file_count", 0))
            if isinstance(current_fingerprint.get("summary"), Mapping)
            else 0,
            max_files=int(current_fingerprint.get("summary", {}).get("max_files", 0))
            if isinstance(current_fingerprint.get("summary"), Mapping)
            else 0,
            truncated=bool(current_fingerprint.get("summary", {}).get("truncated", False))
            if isinstance(current_fingerprint.get("summary"), Mapping)
            else False,
            fingerprint=str(current_fingerprint.get("fingerprint") or ""),
            reuse_disabled=True,
            content_hashed_files=int(current_fingerprint.get("summary", {}).get("content_hashed_file_count", 0))
            if isinstance(current_fingerprint.get("summary"), Mapping)
            else 0,
        )
    if previous_fingerprint:
        current_fingerprint["incremental_reuse_plan"] = build_incremental_reuse_plan(
            previous_fingerprint,
            current_fingerprint,
            resume_requested=resume,
            resume_effective=effective_resume,
            resume_disabled_reason=resume_disabled_reason,
        )
        refresh_incremental_fingerprint_manifest(
            current_fingerprint,
            reuse_disabled=bool(resume_disabled_reason),
        )
    write_result(current_fingerprint, fingerprint_path)

    # R-7c: when --resume is requested but the input fingerprint changed,
    # compute a per-file delta so unchanged evidence paths can keep their
    # prior files/artifact stage rows instead of being recollected.
    evidence_delta: dict[str, object] | None = None
    evidence_delta_context: EvidenceDeltaContext | None = None
    if resume and not live_fingerprint_listing and fingerprint_changed and previous_fingerprint:
        evidence_delta = build_evidence_delta(previous_fingerprint, current_fingerprint)
        # WHY: The in-process digest cache keys on size/mtime/inode/device, which an in-place rewrite can
        # keep; the content fingerprint proved these paths changed, so any source-tree recollection
        # (media with sidecars, unusable deltas) must read their current bytes. relative_path folds "\\"
        # into "/", so the cache key of a POSIX name containing a backslash needs relative_path_exact.
        delta_paths = {str(path) for key in ("added", "changed") for path in evidence_delta.get(key) or []}
        invalidate_hash_cache_paths(
            fingerprint_root / str(record.get("relative_path_exact") or record["relative_path"])
            for record in current_fingerprint.get("files") or []
            if isinstance(record, Mapping) and record.get("relative_path") in delta_paths
        )
        if evidence_delta.get("usable"):
            blockers = [str(item) for item in evidence_delta.get("blockers") or []]
            scope_manifest = materialize_delta_scope(
                fingerprint_root,
                output_dir / EVIDENCE_DELTA_SCOPE_DIR_NAME,
                evidence_delta.get("scope_paths") or [],
            )
            files_delta_enabled = (
                not known_good_hash_feeds
                and not hide_known_good
                and known_good_max_hash_bytes == DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
            )
            if not files_delta_enabled:
                blockers.append(
                    "known-good feeds change candidate classification; files stage delta disabled"
                )
            # WHY: The file cap applies to the whole evidence tree. A change can displace an unchanged
            # row or admit a previously omitted file that has no saved row to reuse.
            if run_scan_limit and any(
                len(fingerprint["files"]) > run_scan_limit
                for fingerprint in (previous_fingerprint, current_fingerprint)
            ):
                files_delta_enabled = False
                blockers.append("file collection cap may affect candidate selection; files stage delta disabled")
            if scan_root != fingerprint_root:
                files_delta_enabled = False
                blockers.append(
                    "scan scope narrower than the fingerprinted input root; files stage delta disabled"
                )
            evidence_delta_context = EvidenceDeltaContext(
                scope_root=Path(str(scope_manifest["scope_root"])),
                source_root=fingerprint_root,
                scope_file_count=int(scope_manifest.get("file_count") or 0),
                added=frozenset(str(path) for path in (evidence_delta.get("added") or [])),
                removed=frozenset(str(path) for path in (evidence_delta.get("removed") or [])),
                changed=frozenset(str(path) for path in (evidence_delta.get("changed") or [])),
                unchanged=frozenset(str(path) for path in (evidence_delta.get("unchanged_paths") or [])),
                files_delta_enabled=files_delta_enabled,
                # Fingerprint and providers share the input root.
                artifacts_delta_enabled=True,
                blockers=tuple(blockers),
                scope_manifest=scope_manifest,
            )
            if blockers:
                evidence_delta["blockers"] = blockers

    reused_outputs: set[str] = set()
    reused_decoder_history: dict[str, object] = {}
    delta_applied_outputs: set[str] = set()
    checkpoint_records: list[dict[str, object]] = []
    # Per-stage cache keys: a stage output is reused only with the same
    # evidence identity, the same content-hashed input fingerprint and the
    # same output-affecting options (e.g. --max-file-count).
    stage_bindings = run_stage_reuse_bindings(
        evidence_identity=evidence_identity,
        input_fingerprint=str(current_fingerprint.get("fingerprint") or ""),
        mode=normalized_mode,
        input_kind=input_root.kind,
        artifact_kinds=profile.artifacts_kinds,
        max_file_count=run_scan_limit,
        rule_set=rule_set,
        collector_options=collector_options,
        known_good={
            "feeds": [record["path"] for record in known_good_feed_records],
            # Content, not just path: revising a feed in place changes which
            # files are hidden/skipped, so files and files-extract must rebuild.
            "feed_sha256": [record["sha256"] for record in known_good_feed_records],
            "hide": hide_known_good,
            "max_hash_bytes": known_good_max_hash_bytes,
        },
        extract={
            "enabled": extract_enabled,
            "dry_run": dry_run,
            "read_only": read_only,
            "max_extract_size_bytes": max_extract_size_bytes,
            "overwrite": overwrite,
        },
    )

    # Artifact providers run first, in parallel on the scheduler's worker
    # pool, and each provider's output file is written the moment it
    # completes (collect_artifact_stages). The manifest stage afterwards only
    # assembles cached collections plus providers outside the profile.
    progress.begin_stage("artifacts")
    artifact_outputs: dict[str, Path] = {}
    artifact_payloads: dict[str, dict[str, object]] = {}
    artifact_results, artifact_scheduler_manifest = collect_artifact_stages(
        input_root,
        profile.artifacts_kinds,
        artifacts_dir=artifacts_dir,
        resume=effective_resume,
        rule_set=rule_set,
        delta=(
            evidence_delta_context
            if evidence_delta_context is not None and evidence_delta_context.artifacts_delta_enabled
            else None
        ),
        progress=progress,
        memory_check=record_memory_cap,
        collector_options=collector_options,
        reuse_bindings=stage_bindings,
    )
    write_result(artifact_scheduler_manifest, scheduler_path)
    for kind in RUN_PROFILES[normalized_mode].artifacts_kinds:
        if kind not in artifact_results:
            planned = stage_planned_out(kind) or ("skipped", "")
            artifact_path = artifacts_dir / f"rapidtriage-artifacts-{kind}.json"
            if planned == ("skipped", REASON_OPTION_OFF):
                # WHY: plan and receipt record the disabled option, but there is no collection checkpoint.
                payload = planned_out_artifact_payload(input_root, kind, artifact_records_path(artifact_path))
                write_result(payload, artifact_path)
                artifact_outputs[kind] = artifact_path
                artifact_payloads[kind] = payload
                continue
            record_run_checkpoint(
                checkpoint_records,
                f"artifacts-{kind}",
                artifact_path,
                reused=False,
                plan_status=planned[0],
                plan_reason=planned[1],
            )
            continue
        artifact_payload, artifact_path, reused, delta_merged = artifact_results[kind]
        if reused:
            reused_outputs.add(f"artifacts-{kind}")
            reused_decoder_history[f"artifacts-{kind}"] = output_decoder_history(artifact_payload)
        if delta_merged:
            delta_applied_outputs.add(f"artifacts-{kind}")
            if artifact_payload.get("reused_decoder_history"):
                reused_decoder_history[f"artifacts-{kind}"] = artifact_payload["reused_decoder_history"]
        partial = artifact_payload_cancelled(artifact_payload)
        record_run_checkpoint(
            checkpoint_records,
            f"artifacts-{kind}",
            artifact_path,
            reused=reused,
            delta_merged=delta_merged,
            plan_status=("partial" if artifact_payload_count(artifact_payload) else "cancelled") if partial else None,
            plan_reason=str((progress.task_record(kind) or {}).get("reason") or "") if partial else None,
        )
        artifact_outputs[kind] = artifact_path
        artifact_payloads[kind] = artifact_payload
    parser_crash_ledger = build_parser_crash_isolation_ledger(
        artifact_payloads=artifact_payloads,
        scheduler_manifest=artifact_scheduler_manifest,
    )
    write_result(parser_crash_ledger, parser_crash_ledger_path)
    finish_stage("artifacts")

    # Stage outputs (manifest .. indicators) are reused only after a run whose
    # plan finished without cancels/skips (they are built from all providers).
    stage_resume = effective_resume and not stage_reuse_blocked
    progress.begin_stage("manifest")
    manifest_payload, reused = load_or_build_json(
        manifest_path,
        resume=stage_resume,
        required_keys=("providers",),
        reuse_binding=stage_bindings["manifest"],
        producer=lambda: build_manifest(
            input_root,
            profile.keywords,
            progress=progress,
            artifact_payloads=artifact_payloads,
            artifact_outputs=artifact_outputs,
            records_dir=artifacts_dir,
        ),
    )
    # Every provider row is now a summary pointing at its per-kind JSONL;
    # nothing later in the run needs memoized provider collections.
    clear_collect_cache()
    if reused:
        reused_outputs.add("manifest")
        progress.mark_unfinished_reused()
    else:
        # Built after a cancelled/skipped provider: never reused by a later --resume.
        mark_inputs_partial(manifest_payload, partial_provider_kinds(progress.plan_snapshot()))
    write_result(manifest_payload, manifest_path)
    record_run_checkpoint(checkpoint_records, "manifest", manifest_path, reused=reused)
    finish_stage("manifest")
    # docs.json carries only per-provider counts; the full artifact rows live
    # in manifest.json and artifacts/rapidtriage-artifacts-<kind>.json.
    manifest_summary = build_manifest_summary(manifest_payload)

    progress.begin_stage("docs")
    # The docs stage spools each document's extracted text for the persist
    # step's case DB (documents are not extracted twice); a stale spool from
    # an interrupted run is dropped first.
    docs_text_spool_path = output_dir / DOCS_TEXT_SPOOL_NAME
    docs_text_spool_path.unlink(missing_ok=True)

    def report_docs(documents: int, message: str) -> None:
        progress.task_progress("docs", rows=documents, message=message)

    def produce_docs_payload() -> dict[str, object]:
        if not case_db:
            return run_docs_search(
                scan_input_root,
                profile.keywords,
                limit=run_scan_limit,
                rule_set=rule_set,
                index_output=docs_index_path,
                manifest=manifest_payload,
                on_progress=report_docs,
            )
        with DocumentTextSpool(docs_text_spool_path) as spool:
            return run_docs_search(
                scan_input_root,
                profile.keywords,
                limit=run_scan_limit,
                rule_set=rule_set,
                index_output=docs_index_path,
                manifest=manifest_payload,
                text_sink=spool.write,
                on_progress=report_docs,
            )

    docs_planned = stage_planned_out("docs")
    if docs_planned is not None:
        docs_payload = planned_out_docs_payload(
            scan_input_root,
            profile.keywords,
            index_output=docs_index_path,
            manifest=manifest_payload,
            status=docs_planned[0],
            reason=docs_planned[1],
        )
        reused = False
    else:
        docs_payload, reused = load_or_build_json(
            docs_path,
            resume=stage_resume and docs_index_path.is_file(),
            expected_command="docs",
            required_keys=("summary", "results"),
            reuse_binding=stage_bindings["docs"],
            producer=produce_docs_payload,
        )
    if reused:
        reused_outputs.update({"docs", "docs-index"})
    record_run_checkpoint(
        checkpoint_records,
        "docs",
        docs_path,
        reused=reused,
        plan_status=docs_planned[0] if docs_planned else None,
        plan_reason=docs_planned[1] if docs_planned else None,
    )
    docs_payload["manifest"] = manifest_summary
    docs_payload["scan_scope_root"] = str(scan_input_root.root_path)
    finish_stage("docs")

    progress.begin_stage("files")

    files_planned = stage_planned_out("files")
    files_scan_resume = (
        stage_resume
        and not known_good_hash_feeds
        and not hide_known_good
        and known_good_max_hash_bytes == DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
    )
    files_payload: dict[str, object] | None = None
    files_profile_reused = False
    if files_planned is not None:
        files_payload = planned_out_files_payload(scan_input_root, status=files_planned[0], reason=files_planned[1])
    elif evidence_delta_context is not None and evidence_delta_context.files_delta_enabled:
        previous_files_payload = load_reusable_json(
            files_path,
            expected_command="files",
            required_keys=("summary", "candidates"),
            reuse_binding=stage_bindings["files"],
            same_input=False,
        )
        if previous_files_payload is not None:
            delta_files_payload = (
                run_files_scan(
                    derive_child_input_root(input_root, evidence_delta_context.scope_root),
                    duplicate_report_root=evidence_delta_context.source_root,
                    categories=profile.file_scan_categories,
                    path_contains=profile.file_scan_path_contains or None,
                    limit=run_scan_limit,
                    rule_set=rule_set,
                )
                if evidence_delta_context.scope_file_count
                else None
            )
            files_payload = merge_delta_files_payload(
                previous_files_payload,
                delta_files_payload,
                delta=evidence_delta_context,
                current_fingerprint=stage_bindings["files"]["input_fingerprint"],
            )
            files_payload["stage_reuse"] = dict(stage_bindings["files"])
            files_profile_reused = delta_files_payload is None
            delta_applied_outputs.add("files")
    if files_payload is None:
        files_payload, reused = load_or_build_json(
            files_path,
            resume=files_scan_resume,
            expected_command="files",
            required_keys=("summary", "candidates"),
            reuse_binding=stage_bindings["files"],
            producer=lambda: run_files_scan(
                scan_input_root,
                categories=profile.file_scan_categories,
                path_contains=profile.file_scan_path_contains or None,
                limit=run_scan_limit,
                rule_set=rule_set,
                known_good_hash_feeds=known_good_hash_feeds,
                known_good_feed_records=known_good_feed_records,
                hide_known_good=hide_known_good,
                known_good_max_hash_bytes=known_good_max_hash_bytes,
                inventory_all_files=profile.inventory_all_files,
            ),
        )
    else:
        reused = False
    if reused:
        qualify_legacy_delta_report(files_payload, stage_bindings["files"]["input_fingerprint"])
        reused_outputs.add("files")
        files_profile_reused = True
    record_run_checkpoint(
        checkpoint_records,
        "files",
        files_path,
        reused=reused,
        delta_merged="files" in delta_applied_outputs,
        plan_status=files_planned[0] if files_planned else None,
        plan_reason=files_planned[1] if files_planned else None,
    )
    files_payload["scan_scope_root"] = str(scan_input_root.root_path)
    finish_stage("files")

    carve_payload: dict[str, object] | None = None
    carve_output_path = output_dir / "carving" / "rapidtriage-carve.json"
    carve_planned = stage_planned_out("carve") if carve else None
    if carve and carve_planned is not None:
        planned_out_steps.append(planned_out_step("carve", status=carve_planned[0], reason=carve_planned[1]))
    if carve and carve_planned is None:
        progress.begin_stage("carve")
        # Opt-in bounded carving over the same scan root. The carve stage
        # keeps its own checkpoint so --resume continues mid-scan rather
        # than re-running completed sources.
        try:
            carve_payload = run_bounded_carving(
                scan_input_root,
                carve_output_path.parent,
                resume=resume,
            )
        except CarvingError as exc:
            raise RunModeError(f"carve stage failed: {exc}") from exc
        partial = carve_payload["status"] == "partial"
        reason = "카빙 중 입출력 오류" if partial else None
        record_run_checkpoint(
            checkpoint_records, "carve", carve_output_path, reused=False,
            plan_status="partial" if partial else None, plan_reason=reason,
        )
        finish_stage("carve", {
            "status": "partial" if partial else "completed",
            "artifact_count": carve_payload["summary"]["candidate_count"],
            "output": {"path": str(carve_output_path.relative_to(output_dir))},
            "reason": reason,
        })

    write_result(docs_payload, docs_path)
    write_result(files_payload, files_path)

    progress.begin_stage("extract")
    extract_planned = (
        stage_planned_out("docs-extract") and stage_planned_out("files-extract") if extract_enabled else None
    )
    if extract_enabled and extract_planned is None:
        docs_extract_payload, reused = load_or_build_json(
            docs_extract_manifest,
            resume=stage_resume,
            expected_command="extract",
            required_keys=("summary", "entries", "skipped"),
            reuse_binding=stage_bindings["docs-extract"],
            producer=lambda: run_extract(
                docs_path,
                docs_extract_dir,
                kinds=profile.docs_extract_kinds,
                dry_run=dry_run,
                read_only=read_only,
                max_extract_size_bytes=max_extract_size_bytes,
                max_file_count=max_file_count,
                overwrite=overwrite,
                payload=docs_payload,
            ),
        )
        if reused:
            reused_outputs.add("docs-extract")
        record_run_checkpoint(checkpoint_records, "docs-extract", docs_extract_manifest, reused=reused)
        files_extract_payload, reused = load_or_build_json(
            files_extract_manifest,
            resume=stage_resume,
            expected_command="extract",
            required_keys=("summary", "entries", "skipped"),
            reuse_binding=stage_bindings["files-extract"],
            producer=lambda: run_extract(
                files_path,
                files_extract_dir,
                categories=profile.file_extract_categories,
                dry_run=dry_run,
                read_only=read_only,
                max_extract_size_bytes=max_extract_size_bytes,
                max_file_count=max_file_count,
                overwrite=overwrite,
                payload=files_payload,
            ),
        )
        if reused:
            reused_outputs.add("files-extract")
        record_run_checkpoint(checkpoint_records, "files-extract", files_extract_manifest, reused=reused)
        write_result(docs_extract_payload, docs_extract_manifest)
        write_result(files_extract_payload, files_extract_manifest)
    else:
        # Extraction is opt-in: write manifest-shaped placeholders so output
        # paths stay present and downstream summary/report consumers see the
        # same keys with zero counts — only the copy+hash work is skipped.
        docs_extract_payload = build_disabled_extract_payload(
            docs_path,
            docs_extract_dir,
            source_command="docs",
        )
        files_extract_payload = build_disabled_extract_payload(
            files_path,
            files_extract_dir,
            source_command="files",
        )
        write_result(docs_extract_payload, docs_extract_manifest)
        write_result(files_extract_payload, files_extract_manifest)
    finish_stage("extract")

    progress.begin_stage("timeline")
    timeline_reference = timeline_reference_time(current_fingerprint, run_started_at, files_payload)

    timeline_planned = stage_planned_out("timeline")
    # Stage outputs built from incomplete provider inputs say so (P2 U-P2-6).
    partial_kinds = partial_provider_kinds(progress.plan_snapshot())
    timeline_payload, reused = (planned_out_timeline_payload(
        input_root, status=timeline_planned[0], reason=timeline_planned[1]
    ), False) if timeline_planned is not None else load_or_build_json(
        timeline_path,
        resume=stage_resume,
        expected_command="timeline",
        required_keys=("summary", "events"),
        reuse_binding=stage_bindings["timeline"],
        producer=lambda: run_timeline(
            root=input_root.root_path,
            input_kind=input_root.kind,
            files_inputs=[files_path],
            docs_inputs=[docs_path],
            artifacts_inputs=list(artifact_outputs.values()),
            rule_set=rule_set,
            reference_time=timeline_reference[0],
            reference_basis=timeline_reference[1],
            input_payloads={
                str(files_path.expanduser().resolve()): files_payload,
                str(docs_path.expanduser().resolve()): docs_payload,
                **{
                    str(path.expanduser().resolve()): artifact_payloads[kind]
                    for kind, path in artifact_outputs.items()
                },
            },
        ),
    )
    if reused:
        reused_outputs.add("timeline")
    if timeline_planned is None:
        mark_inputs_partial(timeline_payload, partial_kinds)
    record_run_checkpoint(
        checkpoint_records,
        "timeline",
        timeline_path,
        reused=reused,
        plan_status=timeline_planned[0] if timeline_planned else None,
        plan_reason=timeline_planned[1] if timeline_planned else None,
    )
    write_timeline_result(timeline_payload, timeline_path)
    timeline_report_path.write_text(build_timeline_report(timeline_payload), encoding="utf-8")
    finish_stage("timeline")

    progress.begin_stage("indicators")

    provisional_outputs = {
        "manifest": manifest_path,
        "docs": docs_path,
        "docs_index": docs_index_path,
        "files": files_path,
        "docs_extract_manifest": docs_extract_manifest,
        "files_extract_manifest": files_extract_manifest,
        "timeline": timeline_path,
        "timeline_report": timeline_report_path,
        **{f"artifacts_{kind}": path for kind, path in artifact_outputs.items()},
    }
    indicators_planned = stage_planned_out("indicators")
    indicators_payload, reused = (planned_out_indicators_payload(
        status=indicators_planned[0], reason=indicators_planned[1]
    ), False) if indicators_planned is not None else load_or_build_json(
        indicators_path,
        resume=stage_resume,
        expected_command="indicators",
        required_keys=("summary", "indicators"),
        reuse_binding=stage_bindings["indicators"],
        producer=lambda: build_indicator_summary(
            {"outputs": {key: str(path) for key, path in provisional_outputs.items()}},
            rule_set=rule_set,
            # Uncapped in a run (parser-quality r2): the CLI ``indicators
            # --limit`` caps explicitly; the cap policy is disclosed.
            max_indicators=RUN_MAX_INDICATORS,
            output_payloads={
                "docs": docs_payload,
                "files": files_payload,
                "timeline": timeline_payload,
                **{f"artifacts_{kind}": payload for kind, payload in artifact_payloads.items()},
            },
        ),
    )
    if reused:
        reused_outputs.add("indicators")
    if indicators_planned is None:
        mark_inputs_partial(indicators_payload, partial_kinds)
    record_run_checkpoint(
        checkpoint_records,
        "indicators",
        indicators_path,
        reused=reused,
        plan_status=indicators_planned[0] if indicators_planned else None,
        plan_reason=indicators_planned[1] if indicators_planned else None,
    )
    write_result(indicators_payload, indicators_path)
    finish_stage("indicators")

    # persist: build the run-local case DB (SQLite FTS5) that unified search
    # queries instead of rescanning every output. A failure leaves the run
    # completed and searchable through the bounded scan backend.
    progress.begin_stage("persist")
    persist_planned = stage_planned_out("persist") if case_db else None
    if case_db and persist_planned is not None:
        docs_text_spool_path.unlink(missing_ok=True)
        case_db_record = skipped_case_db_record(f"run plan: {persist_planned[0]} ({persist_planned[1]})")
        case_db_record["plan_status"] = persist_planned[0]
        case_db_record["plan_reason"] = persist_planned[1]
    elif case_db:
        case_db_record = build_run_case_db(
            output_dir,
            {**provisional_outputs, "indicators": indicators_path},
            root=str(input_root.root_path),
            run_id=progress.run_id,
            input_fingerprint=str(current_fingerprint["fingerprint"]),
            same_evidence=not fingerprint_changed,
            docs_reused="docs" in reused_outputs,
            source={"type": input_root.kind, "analysis_root": str(input_root.root_path)},
            docs_text_spool=docs_text_spool_path,
            on_progress=lambda rows, message: progress.task_progress("persist", rows=rows, message=message),
        )
    else:
        docs_text_spool_path.unlink(missing_ok=True)
        case_db_record = skipped_case_db_record("disabled by --no-case-db")
    if case_db_record.get("status") == "completed":
        if partial_kinds:
            case_db_record["inputs_partial"] = True
            case_db_record["partial_kinds"] = list(partial_kinds)
        reused = bool(case_db_record.get("reused"))
        if reused:
            reused_outputs.add("persist")
        record_run_checkpoint(checkpoint_records, "persist", output_dir / CASE_DB_FILE_NAME, reused=reused)
    elif persist_planned is not None:
        record_run_checkpoint(
            checkpoint_records,
            "persist",
            output_dir / CASE_DB_FILE_NAME,
            reused=False,
            plan_status=persist_planned[0],
            plan_reason=persist_planned[1],
        )
    finish_stage(
        "persist",
        {
            key: case_db_record[key]
            for key in ("started_at", "status", "search_backend", "counts", "elapsed_seconds", "error", "reason")
            if key in case_db_record
        },
    )
    # triage-flags (plan viewer-families §3.1): rule engine over the run's own outputs into
    # a new analyses/run-triage-flags-<time>/ generation under the output dir; a failure is isolated to the step row.
    progress.begin_stage("triage-flags")
    triage_planned = stage_planned_out("triage-flags")
    triage_step = planned_out_step(
        "triage-flags", status=triage_planned[0], reason=triage_planned[1]
    ) if triage_planned is not None else run_triage_stage(
        output_dir,
        artifact_outputs=artifact_outputs,
        artifact_payloads=artifact_payloads,
        files_path=files_path,
        files_payload=files_payload,
    )
    finish_stage(
        "triage-flags",
        {key: triage_step[key] for key in ("status", "flagged_rows", "flag_count", "elapsed_seconds") if key in triage_step},
    )
    # derived (통합 보기, plan axiom-adoption §3.2): semantic-tagged column values of every output into
    # a new analyses/run-derived-<time>/ generation; a failure is isolated to the step row.
    progress.begin_stage("derived")
    derived_planned = stage_planned_out("derived")
    derived_step = planned_out_step(
        "derived", status=derived_planned[0], reason=derived_planned[1]
    ) if derived_planned is not None else run_derived_stage(
        output_dir,
        artifact_outputs=artifact_outputs,
        artifact_payloads=artifact_payloads,
        files_path=files_path,
        files_payload=files_payload,
    )
    finish_stage(
        "derived",
        {key: derived_step[key] for key in ("status", "table_rows", "elapsed_seconds") if key in derived_step},
    )
    progress.begin_stage("report")
    write_run_checkpoints(
        checkpoint_path,
        output_dir=output_dir,
        input_fingerprint=current_fingerprint,
        resume_requested=resume,
        resume_effective=effective_resume,
        resume_disabled_reason=resume_disabled_reason,
        checkpoints=checkpoint_records,
    )
    evidence_delta_manifest: dict[str, object] | None = None
    if evidence_delta is not None:
        evidence_delta_manifest = build_evidence_delta_manifest(
            delta=evidence_delta,
            context=evidence_delta_context,
            output_dir=output_dir,
            files_stage=files_payload,
            artifact_stages=artifact_payloads,
            resume_requested=resume,
        )

    outputs = {
        "fingerprint": fingerprint_path,
        "checkpoints": checkpoint_path,
        "parser_scheduler": scheduler_path,
        "parser_crash_isolation": parser_crash_ledger_path,
        "memory_cap_enforcement": memory_cap_ledger_path,
        "preview_sandbox_policy": preview_sandbox_policy_path,
        "sqlite_fts_optimization": sqlite_fts_optimization_path,
        "manifest": manifest_path,
        "docs": docs_path,
        "docs_index": docs_index_path,
        "files": files_path,
        "docs_extract_manifest": docs_extract_manifest,
        "files_extract_manifest": files_extract_manifest,
        "timeline": timeline_path,
        "timeline_report": timeline_report_path,
        "indicators": indicators_path,
        **{f"artifacts_{kind}": path for kind, path in artifact_outputs.items()},
        "summary": summary_path,
        "report": report_path,
        "plan": output_dir / PLAN_FILE_NAME,
    }
    if case_db_record.get("status") == "completed":
        outputs["case_db"] = output_dir / CASE_DB_FILE_NAME
    elif case_db_record.get("status") == "failed" and (output_dir / CASE_DB_FILE_NAME).is_file():
        outputs["previous_case_db"] = output_dir / CASE_DB_FILE_NAME
    if evidence_delta_manifest is not None:
        outputs["evidence_delta"] = output_dir / EVIDENCE_DELTA_MANIFEST_NAME
    if carve_payload is not None:
        outputs["carve"] = carve_output_path
    mobile_inner_index = output_dir / MOBILE_INNER_DIR_NAME / MOBILE_INNER_INDEX_NAME
    if mobile_inner_index.is_file():
        # R6 S2: index of the adb inner-database copies (label_ko "해제 사본, 증거 아님").
        outputs["mobile_inner_copies"] = mobile_inner_index
    if isinstance(image_result, E01ExtractionResult):
        outputs = {"e01": e01_metadata_path, **outputs}
    if isinstance(image_result, DiskImageExtractionResult):
        outputs = {"disk_image": disk_image_metadata_path, **outputs}
    if isinstance(image_result, ArchiveImageExtractionResult):
        outputs = {"archive_image": archive_image_metadata_path, **outputs}
    if isinstance(image_result, VirtualDiskExtractionResult):
        outputs = {"virtual_disk": virtual_disk_metadata_path, **outputs}
    preview_sandbox_policy = build_preview_sandbox_run_policy_manifest(outputs=outputs)
    write_result(preview_sandbox_policy, preview_sandbox_policy_path)
    sqlite_fts_optimization = build_sqlite_fts_run_optimization_manifest(outputs=outputs)
    write_result(sqlite_fts_optimization, sqlite_fts_optimization_path)
    columnar_artifacts_sidecar: dict[str, object] | None = None
    if columnar_store:
        columnar_artifacts_sidecar = build_columnar_artifacts_sidecar(outputs=outputs, output_dir=output_dir)
        write_result(columnar_artifacts_sidecar, output_dir / COLUMNAR_ARTIFACTS_SIDECAR_NAME)
        if columnar_artifacts_sidecar.get("parquet_path"):
            outputs["columnar_artifacts"] = Path(str(columnar_artifacts_sidecar["parquet_path"]))
        if columnar_artifacts_sidecar.get("jsonl_path"):
            outputs["columnar_artifacts_jsonl"] = Path(str(columnar_artifacts_sidecar["jsonl_path"]))
    final_plan = progress.finalize_plan()
    summary_payload = build_run_summary(
        root=input_root.root_path,
        output_dir=output_dir,
        profile=profile,
        manifest_payload=manifest_payload,
        docs_payload=docs_payload,
        files_payload=files_payload,
        docs_extract_payload=docs_extract_payload,
        files_extract_payload=files_extract_payload,
        artifact_payloads=artifact_payloads,
        timeline_payload=timeline_payload,
        indicators_payload=indicators_payload,
        outputs=outputs,
        safety={
            "dry_run": dry_run,
            "read_only": read_only,
            "max_extract_size_bytes": max_extract_size_bytes,
            "max_file_count": max_file_count,
            "memory_cap_bytes": effective_memory_cap,
            "memory_cap_source": memory_cap_source(memory_cap_bytes),
            "media_hash_profile": collector_options["media-image"]["media_hash_profile"],
            "overwrite": overwrite,
            "resume": resume,
            "extract": extract_enabled,
            "resume_effective": effective_resume,
            "resume_disabled_reason": resume_disabled_reason,
            "known_good_hash_feeds": [str(path) for path in known_good_hash_feeds],
            "hide_known_good": hide_known_good,
            "known_good_max_hash_bytes": known_good_max_hash_bytes,
            "skip_groups": list(skip_groups),
            "skip_tasks": list(skip_tasks),
            "memory_residue": final_plan["options"]["memory_residue"],
            "reused_outputs": sorted(reused_outputs),
            "delta_applied_outputs": sorted(delta_applied_outputs),
            "evidence_delta": evidence_delta_manifest or {},
            "input_fingerprint": current_fingerprint,
            "artifact_scheduler": {
                "strategy": "parallel-threaded-deterministic-output",
                "max_workers": artifact_scheduler_workers(profile.artifacts_kinds),
                "scheduled_count": len(profile.artifacts_kinds),
                "commercial_gap_ids": [PARALLEL_PARSER_SCHEDULER_GAP_ID],
                "manifest": artifact_scheduler_manifest,
                "assessment": parallel_parser_scheduler_assessment(
                    profile.artifacts_kinds,
                    scheduler_manifest=artifact_scheduler_manifest,
                ),
            },
            "parser_crash_isolation_ledger": parser_crash_ledger,
            "memory_cap_stage_checks": memory_cap_stage_checks,
            "preview_sandbox_policy": preview_sandbox_policy,
            "sqlite_fts_optimization": sqlite_fts_optimization,
        },
        rule_set=rule_set,
        source=build_run_source_record(input_root, image_result=image_result, outputs=outputs),
        extra_steps=[*planned_out_steps, triage_step, derived_step],
        plan=final_plan,
    )
    if changes := collection_index.collection_errors():
        summary_payload["collection_errors"] = changes
    audit_output = output_dir / "rapidtriage-run-audit.json"
    if replay_comparison:
        summary_payload["replay_input_comparison"] = replay_comparison
    summary_payload["audit"] = str(audit_output)
    summary_payload["search_backend"] = str(case_db_record["search_backend"])
    summary_payload["case_db"] = dict(case_db_record)
    if carve_payload is not None:
        summary_payload["carving"] = {
            "enabled": True,
            "status": carve_payload["status"],
            "output": str(carve_output_path),
            "skipped": carve_payload["skipped"],
            "summary": carve_payload.get("summary", {}),
            "limitation": (
                "Signature carving over the scan root is a bounded triage aid; "
                "candidates are not validated against unallocated space."
            ),
        }
    memory_cap_manifest = summary_payload.get("processing", {}).get("memory_cap_enforcement", {}).get(
        "memory_cap_enforcement_manifest",
        {},
    )
    if isinstance(memory_cap_manifest, Mapping):
        write_result(dict(memory_cap_manifest), memory_cap_ledger_path)
    report_path.write_text(
        build_markdown_report(
            summary_payload,
            docs_payload=docs_payload,
            files_payload=files_payload,
            docs_extract_payload=docs_extract_payload,
            files_extract_payload=files_extract_payload,
            artifact_payloads=artifact_payloads,
            timeline_payload=timeline_payload,
            indicators_payload=indicators_payload,
        ),
        encoding="utf-8",
    )
    write_result(summary_payload, summary_path)
    run_stage_output_files: list[tuple[str, Path]] = [
        *([("e01-metadata", e01_metadata_path)] if isinstance(image_result, E01ExtractionResult) else []),
        *(
            [("disk-image-metadata", disk_image_metadata_path)]
            if isinstance(image_result, DiskImageExtractionResult)
            else []
        ),
        *(
            [("archive-image-metadata", archive_image_metadata_path)]
            if isinstance(image_result, ArchiveImageExtractionResult)
            else []
        ),
        *(
            [("virtual-disk-metadata", virtual_disk_metadata_path)]
            if isinstance(image_result, VirtualDiskExtractionResult)
            else []
        ),
        ("manifest", manifest_path),
        ("docs", docs_path),
        ("docs-index", docs_index_path),
        ("files", files_path),
        ("parser-scheduler", scheduler_path),
        ("parser-crash-isolation", parser_crash_ledger_path),
        ("memory-cap-enforcement", memory_cap_ledger_path),
        ("preview-sandbox-policy", preview_sandbox_policy_path),
        ("sqlite-fts-optimization", sqlite_fts_optimization_path),
        ("docs-extract-manifest", docs_extract_manifest),
        ("files-extract-manifest", files_extract_manifest),
        ("timeline-json", timeline_path),
        ("timeline-report", timeline_report_path),
        ("indicators", indicators_path),
        *[(f"artifacts-{kind}", path) for kind, path in artifact_outputs.items()],
        # Row files carry the records the JSON summaries point to; their
        # final bytes must be re-verifiable from the audit alone.
        *[
            (f"artifacts-{kind}-jsonl", artifact_records_path(path))
            for kind, path in artifact_outputs.items()
        ],
        *([("evidence-delta", output_dir / EVIDENCE_DELTA_MANIFEST_NAME)] if evidence_delta_manifest else []),
        *([("carve", carve_output_path)] if carve_payload is not None else []),
        ("run-summary", summary_path),
        ("run-report", report_path),
        ("run-plan", output_dir / PLAN_FILE_NAME),
        *[
            (f"docs-extract:{entry['relative_path']}", Path(entry["extracted_path"]).resolve())
            for entry in docs_extract_payload.get("entries", [])
        ],
        *[
            (f"files-extract:{entry['relative_path']}", Path(entry["extracted_path"]).resolve())
            for entry in files_extract_payload.get("entries", [])
        ],
    ]
    listed_outputs: list[tuple[str, Path]] = [
        ("run-fingerprint", fingerprint_path),
        ("run-checkpoints", checkpoint_path),
        *([("case-db", output_dir / CASE_DB_FILE_NAME)] if "case_db" in outputs else []),
        *(
            [("columnar-artifacts-sidecar", output_dir / COLUMNAR_ARTIFACTS_SIDECAR_NAME)]
            if columnar_artifacts_sidecar is not None
            else []
        ),
        *([("columnar-artifacts-parquet", outputs["columnar_artifacts"])] if "columnar_artifacts" in outputs else []),
        *(
            [("columnar-artifacts-jsonl", outputs["columnar_artifacts_jsonl"])]
            if "columnar_artifacts_jsonl" in outputs
            else []
        ),
    ]
    approved_image_identity = (approved_inputs or {}).get(str(image_result.source_path)) if image_result else None
    rule_record = rule_set.source_record if rule_set else None
    media_profile = collector_options["media-image"]["media_hash_profile"]
    audit_payload = write_audit_record(
        audit_output,
        command="run",
        media_hash_files=media_hash_audit_files(
            artifact_payloads.get("media-image", {}),
            payload_path=artifact_outputs.get("media-image"),
            reused="artifacts-media-image" in reused_outputs,
        ),
        options={
            "mode": normalized_mode,
            "media_hash_profile": media_profile,
            "image_video_hash_algorithms": list(MEDIA_HASH_ALGORITHMS_BY_PROFILE[media_profile]),
            "output_dir": str(output_dir),
            "input_kind": input_root.kind,
            "scan_scope_root": str(scan_input_root.root_path),
            "rules": rule_set.path if rule_set else None,
            "dry_run": dry_run,
            "read_only": read_only,
            "max_extract_size_bytes": max_extract_size_bytes,
            "max_file_count": max_file_count,
            "memory_cap_bytes": effective_memory_cap,
            "memory_cap_bytes_requested": memory_cap_bytes,
            "e01_partition_start_sector": e01_partition_start_sector,
            "overwrite": overwrite,
            "resume": resume,
            "resume_effective": effective_resume,
            "resume_disabled_reason": resume_disabled_reason,
            "fingerprint_listing": current_fingerprint["listing"],
            "extract": extract_enabled,
            "known_good_hash_feeds": [str(path) for path in known_good_hash_feeds],
            # Path, SHA-256, size and the archived copy of each feed revision used.
            "known_good_hash_feed_files": known_good_feed_records,
            "known_good_feed_snapshot_version": 1,
            # Links inside feed folders whose names are not feeds: neither followed nor read.
            "known_good_feed_skipped_links": list(feed_skipped_links),
            "hide_known_good": hide_known_good,
            "known_good_max_hash_bytes": known_good_max_hash_bytes,
            "columnar_store": columnar_store,
            "case_db": case_db,
            "carve": carve,
            "collector_options": {str(kind): dict(value) for kind, value in (collector_options or {}).items()},
            "reused_decoder_history": reused_decoder_history,
            "reused_outputs": sorted(reused_outputs),
            "skip_groups": list(skip_groups),
            "skip_tasks": list(skip_tasks),
            "memory_residue": final_plan["options"]["memory_residue"],
            "plan_control": plan_control_requests(final_plan),
            "plan_outcome": (final_plan or {}).get("outcome"),
            "image_source": str(image_result.source_path) if image_result else None,
            "source_image": dict(source_image) if source_image else None,
            "replay_of": dict(replay_of) if replay_of else None,
            "image_extracted_root": str(image_result.extract_dir) if image_result else None,
            "image_extraction_command": str(image_result.to_dict().get("command")) if image_result else None,
            # native_e01_extract_engine* when the Rust E01 extraction engine ran or a requested one fell back.
            **{
                key: value
                for key, value in (getattr(image_result, "recovered_root_manifest", None) or {}).items()
                if key.startswith("native_e01_extract_engine")
            },
            "tool_build": run_tool_build_identity(
                ((collector_options or {}).get("eventlog") or {}).get("evtx_engine"),
                executed={
                    **native_engine_executions(
                        getattr(image_result, "recovered_root_manifest", None),
                        files_payload=files_payload,
                        files_profile_reused=files_profile_reused,
                    ),
                    **mediascan_execution_outcome(),
                },
                media_scan_builds=receipt_builds(artifact_payloads.get("media-image", {}).get("media_scan_builds", {})),
                live_output=live_output,
            ),
        },
        input_root=input_root,
        notes=[
            *plan_audit_notes(final_plan),
            *short_read_audit_notes(artifact_payloads),
            AUDIT_OUTPUT_SNAPSHOT_NOTE,
        ],
        input_records=[
            *([describe_file(image_result.source_path, label="image-source", expected=approved_image_identity)]
              if image_result and approved_image_identity else []),
            *[{k: record[k] for k in ("label", "path", "sha256", "size", "modified_at")}
              for record in known_good_feed_records if record["archived_copy"]],
            *([rule_record] if rule_record else []),
        ],
        input_files=[
            *([("image-source", image_result.source_path)] if image_result and not approved_image_identity else []),
            *([("rules", Path(str(rule_set.path)))] if rule_set and rule_set.path and not rule_record else []),
        ],
        verify_outputs=lambda: verified_feed_outputs(known_good_feed_records, feed_identities),
        output_files=audited_run_outputs(
            output_dir,
            [*listed_outputs, *run_stage_output_files],
            live_files=(
                audit_output, output_dir / RUN_PROGRESS_FILE_NAME,
                *(Path(str(row["archived_copy"])) for row in known_good_feed_records),
            ),
        ),
    )
    # The receipt names what the run classified with (the archived feed bytes) and, in
    # its notes, any feed original that changed meanwhile; such a run is not reported
    # as completed against a feed revision that no longer exists.
    feed_changes = [note for note in audit_payload["provenance"]["notes"] if note.startswith(FEED_CHANGED_NOTE)]
    if feed_changes:
        raise OSError("; ".join(feed_changes))
    return summary_payload


def audited_run_outputs(
    output_dir: Path,
    listed: Sequence[tuple[str, Path]],
    *,
    live_files: Sequence[Path],
) -> list[tuple[str, Path]]:
    """Every file in the output folder, for the audit's integrity list.

    ``listed`` keeps its stage labels; any other regular file under
    ``output_dir`` (derived analyses, row stores, earlier runs' files in a
    resumed folder...) is added as ``output-file:<relative path>``, so the
    receipt re-verifies every byte a recipient gets. ``live_files`` (the audit
    itself and the progress file, still written after the audit) are left out.
    """
    excluded = {path.resolve() for path in live_files}
    seen = {path.expanduser().resolve() for _label, path in listed}
    on_demand = on_demand_tree_roots(output_dir)
    candidates = _files_outside(output_dir, on_demand) if on_demand else output_dir.rglob("*")
    swept = [
        (f"output-file:{path.relative_to(output_dir).as_posix()}", path)
        for path in sorted(candidates)
        if path.is_file() and not path.is_symlink() and path.resolve() not in excluded and path.resolve() not in seen
    ]
    return [*listed, *swept]


def on_demand_tree_roots(output_dir: Path) -> set[str]:
    """Extraction folders under ``output_dir`` served on demand from their E01 image: no bytes of
    theirs were written by the run, and the catalog and plan beside each bind every file to it."""
    roots: set[str] = set()
    for plan in (*output_dir.glob(LAZY_PLAN_FILE_NAME), *output_dir.glob(f"*/{LAZY_PLAN_FILE_NAME}")):
        roots.add(os.path.normcase(os.path.abspath(str(read_plan_meta(plan)["extract_dir"]))))
    return roots


def _files_outside(output_dir: Path, skipped_roots: set[str]) -> list[Path]:
    found: list[Path] = []
    for current, directories, names in os.walk(output_dir):
        directories[:] = [
            name for name in directories
            if os.path.normcase(os.path.abspath(os.path.join(current, name))) not in skipped_roots
        ]
        found.extend(Path(current) / name for name in names)
    return found


AUDIT_OUTPUT_SNAPSHOT_NOTE = (
    "산출물 해시 시점: 모든 단계가 끝난 뒤 감사 기록 직전. 이후에도 갱신되는 "
    f"{RUN_PROGRESS_FILE_NAME}와 감사 파일 자체는 목록에서 제외."
)
KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME = "rapidtriage-known-good-feeds"
COLUMNAR_ARTIFACTS_SIDECAR_NAME = "rapidtriage-columnar-artifacts-sidecar.json"


def native_engine_executions(
    image_manifest: Mapping[str, object] | None, *,
    files_payload: Mapping[str, object] | None = None, files_profile_reused: bool = False,
) -> dict[str, dict[str, str | None]]:
    """Which engines produced the extraction and files outputs, including runtime fallbacks.
    Media scan outcomes are accumulated from the image rows in the final media checkpoint."""
    outcomes: dict[str, dict[str, str | None]] = {}
    manifest = image_manifest or {}
    prefix = E01_EXTRACT_METADATA_PREFIX
    if manifest.get(prefix):
        outcomes["e01-extract"] = {"engine": str(manifest[prefix]), "fallback_reason": str(manifest.get(f"{prefix}_fallback_reason") or "")}
    elif manifest.get("engine") == E01_PYTHON_EXTRACT_ENGINE_LABEL:
        outcomes["e01-extract"] = {"engine": PYTHON, "fallback_reason": ""}

    summary = (files_payload or {}).get("summary")
    profile = summary.get("fuzzy_text_duplicate_profile") if isinstance(summary, Mapping) else None
    if isinstance(profile, Mapping) and "engine" in profile:
        outcomes["textdup"] = {
            "engine": str(profile["engine"]) if profile["engine"] else None,
            "fallback_reason": str(profile.get("engine_fallback_reason") or ""),
            "execution_source": "reused-files-profile" if files_profile_reused else "files-profile",
        }
        if profile["engine"] == RUST:
            outcomes["textdup"]["executed_sha256"] = str(profile.get("engine_sha256") or "") or None
    return outcomes


def run_tool_build_identity(
    evtx_engine: object = None, *, live_output: bool = False, executed: Mapping[str, Mapping[str, str | None]] | None = None,
    media_scan_builds: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Version and source digest of the rapidtriage package that ran, and its native engines.

    ``native_engines`` names per engine (:func:`~rapidtriage.core.native_engines.engine_statuses`)
    the loaded Rust build (file, sha256, version, source digest: the package digest covers no
    compiled engine) and the engine selected from it and the request (``selected``; why Python in
    ``fallback_reason``). ``executed`` (:func:`native_engine_executions`) is the engine that
    processed the run's input and why it is not the selected one (``executed_fallback_reason``):
    a Rust engine that fails on an input hands it to Python while its build still loads. ``None``
    when there was no observed execution; rows name the engine that decoded them.
    Media scans that used both backends report ``mixed``.
    For Rust text comparisons, ``executed_sha256`` identifies the producer even on resume,
    while ``sha256`` still describes the installation at the time of this receipt.
    The Prefetch XPRESS decoder and the streaming row writer report their observed engines
    (mixed when both ran) and runtime retry counts from the run scope.
    The legacy active selection is unambiguous when there was no runtime fallback.
    ``evtx_engine`` is the eventlog collector option (``collector_options``), which overrides the
    environment for EVTX, so the EVTX entry is the selection the rows got."""
    outcomes = executed or {}
    decoder_fields = decoder_audit_fields()
    engines = []
    for status in engine_statuses(str(evtx_engine) if evtx_engine else None):
        entry = dict(status)
        if live_output and status["engine"] == "collect":
            entry["active"] = PYTHON
            entry["fallback_reason"] = "live-output-in-evidence: Python reads the changing run output"
        outcome = outcomes.get(str(status["engine"]))
        if status["engine"] == "mediascan" and media_scan_builds is not None:
            entry["executed_this_run"] = outcome["engine"] if outcome else None
            entry["row_builds"] = media_scan_builds
            outcome = summarize_builds(media_scan_builds)
        entry["selected"] = entry["active"]
        entry["executed"] = outcome["engine"] if outcome else None
        entry["executed_fallback_reason"] = outcome["fallback_reason"] if outcome else ""
        if outcome and "execution_source" in outcome:
            entry["execution_source"] = outcome["execution_source"]
        if outcome and "executed_sha256" in outcome:
            entry["executed_sha256"] = outcome["executed_sha256"]
        entry.update(decoder_fields.get(str(status["engine"]), {}))
        if entry["executed"] and entry["executed"] != entry["selected"]:
            del entry["active"]
        engines.append(entry)
    return {**package_source_identity(), "native_engines": engines}


def plan_control_requests(plan: Mapping[str, object] | None) -> list[dict[str, object]]:
    """Every control request the run applied (who/when/what), for the audit record."""
    control = plan.get("control") if isinstance(plan, Mapping) and isinstance(plan.get("control"), Mapping) else {}
    requests = control.get("requests") if isinstance(control, Mapping) else None
    return [dict(item) for item in requests if isinstance(item, Mapping)] if isinstance(requests, list) else []


def short_read_audit_notes(artifact_payloads: Mapping[str, Mapping[str, object]]) -> list[str]:
    notes = []
    for kind, payload in sorted(artifact_payloads.items()):
        errors = payload.get("parser_errors")
        if isinstance(errors, list):
            for error in errors:
                if isinstance(error, Mapping) and error.get("error_type") == "ShortReadError":
                    notes.append(f"{kind}: {error.get('path')}: {error.get('message')}")
    return notes


def plan_audit_notes(plan: Mapping[str, object] | None) -> list[str]:
    """Korean audit notes: one per skipped/cancelled/partial plan task ("부분 처리 작업: ...")."""
    if not isinstance(plan, Mapping):
        return []
    notes: list[str] = []
    labels = {"skipped": "건너뜀", "cancelled": "취소", "partial": "일부 완료(취소)"}
    for group in plan.get("groups") or []:
        if not isinstance(group, Mapping):
            continue
        for task in group.get("tasks") or []:
            if not isinstance(task, Mapping):
                continue
            status = str(task.get("status") or "")
            if status not in labels or task.get("reason") in {"옵션 꺼짐", "케이스 DB 꺼짐", "폴더 입력"}:
                continue
            requested = task.get("requested_by") if isinstance(task.get("requested_by"), Mapping) else {}
            who = f"{requested.get('actor')}, {requested.get('at')}" if requested else "사유 기록"
            label = labels[status]
            if status == "partial" and not requested:
                label = "일부 완료(읽기 오류)" if task.get("parser_error_count") else "일부 완료"
            notes.append(
                f"부분 처리 작업: 그룹 {group.get('label')} · 태스크 {task.get('label')} {label} ({who}) — {task.get('reason') or ''}"
            )
    if plan.get("outcome") in {"partial", "cancelled"}:
        notes.append(f"처리 작업 결과: {plan.get('outcome')}")
    resumed = plan.get("resumed_from") if isinstance(plan.get("resumed_from"), Mapping) else None
    if resumed:
        requests = resumed.get("control_requests") or []
        notes.append(
            f"이어서 실행: 이전 처리 작업 결과 {resumed.get('outcome') or resumed.get('status')}, 이전 제어 요청 {len(requests)}건"
            " (plan.resumed_from)"
        )
    return notes


def build_columnar_artifacts_sidecar(
    *,
    outputs: Mapping[str, Path],
    output_dir: Path,
) -> dict[str, object]:
    """Stage run artifact records as JSONL and convert to row-grouped Parquet.

    Opt-in sidecar for the columnar large-case lane: reads each completed
    ``artifacts_{kind}`` JSON payload written by the run, extracts the
    per-row ``artifact_record`` (ArtifactRecordV1) values, stages them into
    one JSONL file, and converts to Parquet when pyarrow is installed.
    JSONL remains the canonical audit format; the Parquet sidecar is a
    derived index for large-case query (DuckDB) use. Failures mark the
    sidecar ``skipped``/``failed`` without failing the run.
    """
    manifest_core: dict[str, object] = {
        "profile_version": "columnar-artifacts-sidecar-manifest-v1",
        "item_number": 140,
        "commercial_gap_ids": [LARGE_SQLITE_FTS_GAP_ID],
        "commercial_claim_allowed": False,
        "source_output_names": [],
        "status": "skipped",
        "record_count": 0,
        "invalid_record_count": 0,
        "jsonl_path": None,
        "jsonl_manifest_path": None,
        "parquet_path": None,
        "row_group_size": None,
        "install_hint": "pip install .[columnar]",
    }
    artifact_outputs = sorted(
        (name, path)
        for name, path in outputs.items()
        if name.startswith("artifacts_") and path is not None and path.is_file()
    )
    manifest_core["source_output_names"] = [name for name, _ in artifact_outputs]
    if not artifact_outputs:
        manifest_core["status"] = "skipped"
        manifest_core["reason"] = "no-artifact-payload-outputs"
        return manifest_core
    invalid = 0
    staged = 0

    def iter_records() -> Iterator[dict[str, object]]:
        # Rows stream from each per-kind JSONL (profile-expanded) and the
        # ArtifactRecordV1 ``fields`` are rebuilt from ``details`` (I10).
        nonlocal invalid, staged
        for _, path in artifact_outputs:
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                rows = iter_payload_records(payload, payload_path=path, expand=True)
                for row in rows:
                    record = artifact_record_with_fields(row)
                    if record is not None:
                        staged += 1
                        yield record
                    elif row.get("artifact_record") is not None:
                        invalid += 1
            except (OSError, ValueError):
                invalid += 1

    jsonl_path = output_dir / "rapidtriage-artifacts-records.jsonl"
    jsonl_manifest_path = output_dir / "rapidtriage-artifacts-records.jsonl.manifest.json"
    parquet_path = output_dir / "rapidtriage-artifacts-records.parquet"
    try:
        write_jsonl_artifacts(iter_records(), output_path=jsonl_path, manifest_path=jsonl_manifest_path)
        manifest_core["record_count"] = staged
        manifest_core["invalid_record_count"] = invalid
    except Exception as exc:
        manifest_core["status"] = "failed"
        manifest_core["reason"] = f"jsonl-stage-write-failed: {exc}"
        return manifest_core
    manifest_core["jsonl_path"] = str(jsonl_path)
    manifest_core["jsonl_manifest_path"] = str(jsonl_manifest_path)
    try:
        parquet_result = convert_jsonl_to_parquet(input_jsonl=jsonl_path, output_parquet=parquet_path)
        manifest_core["status"] = "written"
        manifest_core["parquet_path"] = str(parquet_path)
        manifest_core["row_group_size"] = parquet_result.get("row_group_size")
        manifest_core["parquet_size_bytes"] = parquet_result.get("size_bytes")
        manifest_core["record_count"] = parquet_result.get("record_count", staged)
        manifest_core["rejected_count"] = parquet_result.get("rejected_count", 0)
    except ColumnarStoreUnavailable as exc:
        manifest_core["status"] = "skipped"
        manifest_core["reason"] = f"columnar-dependency-unavailable: {exc}"
    except Exception as exc:
        manifest_core["status"] = "failed"
        manifest_core["reason"] = f"parquet-convert-failed: {exc}"
    return manifest_core


NON_REUSABLE_COLLECTION_STATUSES = frozenset(
    {"cancelled-partial", "failed-isolated", UNREADABLE_PARTIAL_STATUS}
)


def artifact_output_ref(artifact_path: Path) -> dict[str, str]:
    """Plan task ``output`` block of a per-kind artifacts output."""
    return {"path": str(artifact_path), "records_path": str(artifact_records_path(artifact_path))}


def artifact_records_path(artifact_path: Path) -> Path:
    """JSONL row stream that sits next to a per-kind ``.json`` summary."""
    return artifact_path.with_suffix(".jsonl")


def known_good_feed_sha256(path: Path) -> str | None:
    """SHA-256 of a known-good hash feed file, or ``None`` when it cannot be read."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def run_stage_reuse_bindings(
    *,
    evidence_identity: Mapping[str, object],
    input_fingerprint: str,
    mode: str,
    input_kind: str,
    artifact_kinds: Sequence[str],
    max_file_count: int,
    rule_set: RuleSet | None,
    collector_options: Mapping[str, Mapping[str, object]] | None,
    known_good: Mapping[str, object],
    extract: Mapping[str, object],
) -> dict[str, dict[str, str]]:
    """Per-stage reuse bindings (cache keys) of one run.

    Each stage's options are the run settings that change that stage's
    output; stages built from other stages' outputs (manifest, timeline,
    indicators) take the options of every input stage.
    """
    rules = (
        hashlib.sha256(
            json.dumps(asdict(rule_set), sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
        ).hexdigest()
        if rule_set is not None
        else None
    )
    options_by_kind = {str(kind): dict(value) for kind, value in (collector_options or {}).items()}
    media_options = options_by_kind.get("media-image", {})
    if media_options.get("media_hash_profile") == "full":
        # WHY: the original three-digest format had no explicit profile option.
        del media_options["media_hash_profile"]
        if not media_options:
            del options_by_kind["media-image"]
    elif media_options.get("media_hash_profile") == "evidence":
        # WHY: the first evidence profile recorded only SHA-256 under the same name.
        media_options["image_video_algorithms"] = MEDIA_HASH_ALGORITHMS_BY_PROFILE["evidence"]
        # WHY: older checkpoints reported rejected headers as metadata-only evidence.
        media_options["image_header_policy"] = "distinguish-unreadable-v2"
    common = {"mode": mode, "input_kind": input_kind, "rule_set": rules}
    docs = {**common, "max_file_count": max_file_count}
    if MEMORY_RESIDUE_TASK not in artifact_kinds:
        docs["memory_residue"] = False  # WHY: the document manifest includes memory-residue evidence counts.
    files = {**docs, "known_good": dict(known_good), "fuzzy_comparison_version": 2}
    # WHY: only checkpoints that consume document search evidence depend on its text recipe.
    office_search_semantics = {"office_search_text_version": OFFICE_SEARCH_TEXT_VERSION}
    doc_search = {**docs, **office_search_semantics}
    # WHY: media evidence field semantics are part of the media stage's checkpoint identity.
    media_semantics = {"media_semantics": DERIVED_SEMANTICS_VERSION} if "media-image" in artifact_kinds else {}
    stage_options: dict[str, Mapping[str, object]] = {
        f"artifacts-{kind}": {
            "kind": kind,
            "input_kind": input_kind,
            "rule_set": rules,
            "collector_options": options_by_kind.get(kind, {}),
            **(media_semantics if kind == "media-image" else {}),
        }
        for kind in artifact_kinds
    }
    manifest = {
        **common, "artifact_kinds": list(artifact_kinds), "collector_options": options_by_kind, **media_semantics,
    }
    downstream = {**files, "manifest": manifest, **office_search_semantics}
    stage_options.update(
        {
            "manifest": manifest,
            "docs": doc_search,
            "files": files,
            "docs-extract": {**doc_search, "extract": dict(extract)},
            "files-extract": {**files, "extract": dict(extract)},
            "timeline": downstream,
            "indicators": downstream,
        }
    )
    return {
        stage: build_stage_reuse_binding(
            evidence_identity=evidence_identity,
            input_fingerprint=input_fingerprint,
            options=options,
        )
        for stage, options in stage_options.items()
    }


def output_decoder_history(payload: Mapping[str, object]) -> list[object]:
    """Collection-level observations for the output, including any contributing delta inputs."""
    # WHY: older outputs have no per-provider record. Never infer their provenance from today's
    # engine selection.
    current = payload.get("decoder_history")
    if not isinstance(current, list):
        current = [{"executed": "unknown"}]
    inherited = payload.get("reused_decoder_history")
    return [*(inherited if isinstance(inherited, list) else []), *current]


def load_reusable_artifact_payload(
    artifact_path: Path,
    *,
    reuse_binding: Mapping[str, str] | None = None,
) -> dict[str, object] | None:
    """Reusable per-kind payload, or ``None`` when its JSONL rows are missing.

    With ``reuse_binding`` the payload must come from the same evidence and
    options; its input fingerprint may differ (evidence-delta merge), so a
    whole-output reuse also checks ``stage_reuse_binding_matches``.
    """
    payload = load_reusable_json(
        artifact_path,
        expected_command="artifacts",
        required_keys=("summary", "artifacts"),
        reuse_binding=reuse_binding,
        same_input=False,
    )
    if payload is None:
        return None
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    if summary.get("collection_status") in NON_REUSABLE_COLLECTION_STATUSES:
        # A cancelled (partial rows) or failed provider is collected again on resume.
        return None
    if payload.get("records_path") or payload.get("records_file"):
        records_path = resolve_records_path(payload, artifact_path)
        if records_path is None or not records_path.is_file():
            return None
    if payload.get("kind") == "media-image" and not restore_media_scan_builds(payload, artifact_path):
        return None
    return payload


def restore_media_scan_builds(payload: Mapping[str, object], artifact_path: Path) -> bool:
    """Resolve the checkpoint's per-image references against the producing run's audit."""
    references = payload.get("media_scan_builds")
    scope = current_scope()
    if scope is None or not isinstance(references, dict):
        return False
    audit_path = artifact_path.parent.parent / "rapidtriage-run-audit.json"
    try:
        audit = json.loads(audit_path.read_bytes())
        hashes = {row["label"]: row["sha256"] for row in audit["integrity"]["generated_outputs"]}
        records = resolve_records_path(payload, artifact_path)
        if records is None or hashes.get("artifacts-media-image-jsonl") != compute_sha256(records):
            return False
        if hashes.get("artifacts-media-image") != compute_sha256(artifact_path):
            return False
        engines = audit["provenance"]["options"]["tool_build"]["native_engines"]
        entry = next(engine for engine in engines if engine["engine"] == "mediascan")
        producers = {}
        counts = Counter(references.values())
        for group in entry["row_builds"]:
            build = dict(group)
            if build.get("engine") not in ("python", "rust") or not isinstance(build.get("fallback_reason"), str):
                return False
            count = build.pop("row_count")
            ref = build_ref(build)
            if type(count) is not int or count <= 0 or counts.get(ref) != count or ref in producers:
                return False
            producers[ref] = build
        if not all(isinstance(ref, str) and ref in producers for ref in references.values()):
            return False
    except (OSError, ValueError, TypeError, KeyError, StopIteration):
        return False
    with scope.lock:
        scope.media_scan_builds.update(producers)
    return True


def collect_artifact_stages(
    input_root: InputRoot,
    kinds: Sequence[str],
    *,
    artifacts_dir: Path,
    resume: bool,
    rule_set: RuleSet | None,
    delta: EvidenceDeltaContext | None = None,
    progress: RunProgress | None = None,
    memory_check: Callable[[str], None] | None = None,
    collector_options: Mapping[str, Mapping[str, object]] | None = None,
    reuse_bindings: Mapping[str, Mapping[str, str]] | None = None,
) -> tuple[dict[str, tuple[dict[str, object], Path, bool, bool]], dict[str, object]]:
    """Collect artifact kinds on the bounded worker pool.

    Each kind streams its rows to ``artifacts/rapidtriage-artifacts-<kind>.jsonl``
    inside the worker and writes a small ``.json`` summary (summary,
    ``artifact_type_profiles``, a row preview, ``records_path``) as soon as
    it completes, so a later failure never loses finished provider outputs
    and no provider's full row list outlives its own collection. Reused
    payloads are already on disk and are not rewritten. ``progress``
    (optional) receives queued/running/terminal state per kind;
    ``memory_check`` runs after every provider and fails the run fast when
    it raises (memory cap). With ``reuse_bindings`` (``run_stage_reuse_bindings``)
    a stored output is reused only for the same evidence, input fingerprint
    and options, and every new output is stamped with its binding.
    """
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, tuple[dict[str, object], Path, bool, bool]] = {}
    pending: list[tuple[str, Path]] = []
    delta_pending: list[tuple[str, Path, dict[str, object]]] = []
    events: list[dict[str, object]] = []
    output_order = list(kinds)
    max_workers = artifact_scheduler_workers(kinds)
    options_by_kind = dict(collector_options or {})
    # R6 S2: adb backup inner databases are copied under the run output (never the evidence
    # tree); the marked ``mobile-inner`` folder is pruned from evidence rescans.
    mobile_options = dict(options_by_kind.get("mobile-export") or {})
    mobile_options.setdefault("inner_dir", artifacts_dir.parent / MOBILE_INNER_DIR_NAME)
    options_by_kind["mobile-export"] = mobile_options

    def binding_for(kind: str) -> Mapping[str, str] | None:
        return reuse_bindings.get(f"artifacts-{kind}") if reuse_bindings is not None else None

    def stamp(kind: str, payload: dict[str, object]) -> None:
        binding = binding_for(kind)
        if binding is not None:
            payload["stage_reuse"] = dict(binding)

    for kind in kinds:
        artifact_path = artifacts_dir / f"rapidtriage-artifacts-{kind}.json"
        binding = binding_for(kind)
        reusable = (
            load_reusable_artifact_payload(artifact_path, reuse_binding=binding)
            if (resume or delta is not None)
            else None
        )
        same_input = reusable is not None and (binding is None or stage_reuse_binding_matches(reusable, binding))
        if same_input and resume and (progress is None or progress.task_should_run(kind)):
            results[kind] = (reusable, artifact_path, True, False)
            if progress is not None:
                progress.provider_reused(
                    kind,
                    artifact_count=artifact_payload_count(reusable),
                    output=artifact_output_ref(artifact_path),
                )
            events.append(
                build_scheduler_event(
                    kind=kind,
                    output_path=artifact_path,
                    status="reused",
                    reused=True,
                    queued_order=output_order.index(kind),
                    output_order=output_order.index(kind),
                    payload=reusable,
                    started_at=None,
                    completed_at=None,
                    duration_ms=0,
                )
            )
        elif reusable is not None and delta is not None and not (
            kind == "media-image" and media_delta_needs_source_tree(delta)
        ):
            delta_pending.append((kind, artifact_path, reusable))
        else:
            pending.append((kind, artifact_path))

    def check_memory(kind: str) -> None:
        if memory_check is not None:
            memory_check(f"artifacts:{kind}")

    def record_delta_merge(
        kind: str,
        artifact_path: Path,
        previous: Mapping[str, object],
        delta_payload: Mapping[str, object] | None,
        *,
        started_at: str | None,
        completed_at: str | None,
        duration_ms: int,
    ) -> None:
        assert delta is not None
        merged = merge_delta_artifact_payload(
            materialize_artifact_payload(previous, payload_path=artifact_path),
            materialize_artifact_payload(delta_payload) if delta_payload is not None else None,
            delta=delta,
        )
        delta_counts = merged["incremental_delta"]
        merged["reused_decoder_history"] = (
            output_decoder_history(previous)
            if delta_counts["reused_record_count"] or delta_counts["reused_scope_independent_count"] else []
        )
        merged["decoder_history"] = delta_payload.get("decoder_history", []) if delta_payload else []
        merged = finalize_artifact_payload(merged, records_path=artifact_records_path(artifact_path))
        results[kind] = (merged, artifact_path, False, True)
        stamp(kind, merged)
        write_result(merged, artifact_path)
        if progress is not None:
            progress.provider_finished(
                kind,
                status=artifact_payload_progress_status(merged, "completed"),
                artifact_count=artifact_payload_count(merged),
            )
        events.append(
            build_scheduler_event(
                kind=kind,
                output_path=artifact_path,
                status="delta-merged",
                reused=False,
                delta_merged=True,
                queued_order=output_order.index(kind),
                output_order=output_order.index(kind),
                payload=merged,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
        )
        check_memory(kind)

    scope_input_root = (
        derive_child_input_root(input_root, delta.scope_root) if delta is not None and delta_pending else input_root
    )

    # WHY: providers are CPU-bound Python sharing one interpreter lock on threads; a delta run keeps
    # threads (its scope is the narrowed delta root, not the run's evidence index).
    use_processes = artifact_processes_enabled() and not delta_pending

    def handle_completed(future: object, mode: str, kind: str, artifact_path: Path, previous: object) -> None:
        try:
            outcome = future.result()  # type: ignore[attr-defined]
            if outcome is None:
                return  # the plan cancelled the task between submit and start
            if use_processes:
                outcome, scope_records = outcome
                merge_scope_records(scope_records)
            payload, started_at, completed_at, duration_ms = outcome
            status = "completed"
        except Exception as exc:
            started_at = dt.datetime.now(dt.timezone.utc).isoformat()
            completed_at = started_at
            duration_ms = 0
            payload = isolated_parser_error_payload(
                kind,
                input_root=scope_input_root if mode == "delta" else input_root,
                exc=exc,
            )
            status = "error"
        cancelled = artifact_payload_cancelled(payload)
        if mode == "delta" and status == "completed" and not cancelled and delta is not None:
            record_delta_merge(
                kind,
                artifact_path,
                previous if isinstance(previous, dict) else {},
                payload,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
            return
        if mode == "delta" and cancelled:
            # A cancelled delta collection leaves the previous complete output untouched.
            if progress is not None:
                progress.provider_finished(kind, status="cancelled", artifact_count=0)
            return
        if mode == "delta" and status == "error" and delta is not None:
            # Delta-scope collection failed; fall back to a full
            # collection so coverage is preserved (crash isolation).
            try:
                payload, started_at, completed_at, duration_ms = timed_artifact_collection(
                    input_root,
                    kind=kind,
                    rule_set=rule_set,
                    records_path=artifact_records_path(artifact_path),
                    collector_options=options_by_kind.get(kind),
                )
                status = "completed"
            except Exception as exc:
                started_at = dt.datetime.now(dt.timezone.utc).isoformat()
                completed_at = started_at
                duration_ms = 0
                payload = isolated_parser_error_payload(kind, input_root=input_root, exc=exc)
                status = "error"
        results[kind] = (payload, artifact_path, False, False)
        # Persist each provider the moment it finishes (I4); the run does not
        # rewrite these files later. A cancelled provider's output holds the
        # rows written before the cancel (``cancelled-partial``).
        stamp(kind, payload)
        write_result(payload, artifact_path)
        cancelled = artifact_payload_cancelled(payload)
        if progress is not None:
            count = artifact_payload_count(payload)
            summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
            progress.provider_finished(
                kind,
                status=("partial" if count else "cancelled") if cancelled else artifact_payload_progress_status(payload, status),
                artifact_count=count,
                output=artifact_output_ref(artifact_path),
                parser_error_count=int(summary.get("parser_error_count") or 0),
                stuck_thread=str(summary.get("provider_thread") or "") if summary.get("provider_stop_timeout") else None,
            )
        events.append(
            build_scheduler_event(
                kind=kind,
                output_path=artifact_path,
                status="cancelled" if cancelled else status,
                reused=False,
                queued_order=output_order.index(kind),
                output_order=output_order.index(kind),
                payload=payload,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
        )
        check_memory(kind)

    if pending or delta_pending:
        spawn = multiprocessing.get_context("spawn")
        cancel_events = (
            artifact_cancel_events((kind for kind, _path in pending), spawn)
            if use_processes and progress is not None
            else {}
        )
        executor = (
            ProcessPoolExecutor(
                max_workers=max_workers, mp_context=spawn,
                initializer=init_artifact_worker, initargs=(artifact_worker_state(), cancel_events),
            )
            if use_processes
            else ThreadPoolExecutor(
                max_workers=max_workers, thread_name_prefix="rapidtriage-artifact",
                initializer=collection_scopes.set, initargs=(collection_scopes.get(),),
            )
        )
        try:
            futures: dict[object, tuple[str, str, Path, object]] = {}
            # Run plan (P2 §3.3 b): only ``max_workers`` providers are submitted
            # at a time and the next queued one when a worker frees up, so a
            # skip/cancel of a queued task lands before it is ever submitted.
            queue: list[tuple[str, str, Path, object]] = [("full", kind, path, None) for kind, path in pending]
            if delta is not None:
                for kind, artifact_path, previous in delta_pending:
                    if delta.scope_file_count:
                        queue.append(("delta", kind, artifact_path, previous))
                    else:
                        # Removal-only delta: no scope files to recollect.
                        record_delta_merge(
                            kind,
                            artifact_path,
                            previous,
                            None,
                            started_at=None,
                            completed_at=None,
                            duration_ms=0,
                        )
            if progress is not None:
                queue.sort(key=lambda item: progress.task_order(item[1]))

            def submit_next() -> bool:
                while queue:
                    mode, kind, artifact_path, previous = queue.pop(0)
                    if progress is not None and not progress.task_should_run(kind):
                        continue  # skipped/cancelled before it started: never submitted
                    if use_processes:
                        if progress is not None:
                            progress.provider_running(kind)
                        future = executor.submit(
                            collect_in_worker,
                            input_root,
                            kind=kind,
                            rule_set=rule_set,
                            records_path=artifact_records_path(artifact_path),
                            collector_options=dict(options_by_kind.get(kind) or {}) or None,
                        )
                        futures[future] = (mode, kind, artifact_path, previous)
                        return True
                    future = executor.submit(
                        tracked_artifact_collection,
                        progress,
                        scope_input_root if mode == "delta" else input_root,
                        kind=kind,
                        rule_set=rule_set,
                        records_path=artifact_records_path(artifact_path) if mode == "full" else None,
                        collector_options=options_by_kind.get(kind),
                    )
                    futures[future] = (mode, kind, artifact_path, previous)
                    return True
                return False

            for _slot in range(max_workers):
                if not submit_next():
                    break
            while futures:
                # A 1 s timeout keeps the main thread responsive to Ctrl+C on Windows.
                done, _not_done = wait(list(futures), timeout=1.0, return_when=FIRST_COMPLETED)
                for _mode, running_kind, _path, _previous in futures.values():
                    event = cancel_events.get(running_kind)
                    if event is not None and progress is not None and progress.task_cancel_requested(running_kind):
                        event.set()
                for future in done:
                    mode, kind, artifact_path, previous = futures.pop(future)
                    handle_completed(future, mode, kind, artifact_path, previous)
                    submit_next()
        except BaseException:
            # Fail fast (e.g. memory cap): drop queued providers instead of
            # waiting for the whole pool; running workers finish on their own.
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        executor.shutdown(wait=True)
    scheduler_manifest = build_parser_scheduler_manifest(
        kinds=kinds,
        max_workers=max_workers,
        events=events,
        pending_count=len(pending),
    )
    return results, scheduler_manifest


def tracked_artifact_collection(
    progress: RunProgress | None,
    input_root: InputRoot,
    *,
    kind: str,
    rule_set: RuleSet | None,
    records_path: Path | None = None,
    collector_options: Mapping[str, object] | None = None,
) -> tuple[dict[str, object], str, str, int] | None:
    """Worker entry point: mark ``kind`` running when its thread starts.

    Returns ``None`` (nothing collected) when the run plan skipped or
    cancelled ``kind`` after it was submitted but before it started; a
    running collection gets the plan's cooperative cancel check and row
    counter.
    """
    if progress is None:
        return timed_artifact_collection(
            input_root,
            kind=kind,
            rule_set=rule_set,
            records_path=records_path,
            collector_options=collector_options,
        )
    if not progress.task_should_run(kind):
        return None
    progress.provider_running(kind)
    return timed_artifact_collection(
        input_root,
        kind=kind,
        rule_set=rule_set,
        records_path=records_path,
        collector_options=collector_options,
        check_cancel=progress.cancel_checker(kind),
        on_rows=progress.rows_reporter(kind),
        on_message=progress.message_reporter(kind),
    )


def artifact_payload_count(payload: Mapping[str, object]) -> int:
    summary = payload.get("summary")
    if isinstance(summary, Mapping):
        try:
            return int(summary.get("artifact_count") or 0)
        except (TypeError, ValueError):
            return 0
    return 0


def artifact_payload_cancelled(payload: Mapping[str, object]) -> bool:
    """The provider was cancelled through the run plan (rows before the cancel are kept)."""
    summary = payload.get("summary")
    return isinstance(summary, Mapping) and summary.get("collection_status") == "cancelled-partial"


def artifact_payload_progress_status(payload: Mapping[str, object], status: str) -> str:
    """``error`` for scheduler errors and isolated collector failures, ``partial`` for a
    collection an unreadable path cut short after it had already found rows."""
    if status == "error":
        return "error"
    summary = payload.get("summary")
    collection_status = summary.get("collection_status") if isinstance(summary, Mapping) else None
    if collection_status == "failed-isolated":
        return "error"
    if collection_status == UNREADABLE_PARTIAL_STATUS:
        return "partial"
    return "completed"


def timed_artifact_collection(
    input_root: InputRoot,
    *,
    kind: str,
    rule_set: RuleSet | None,
    records_path: Path | None = None,
    collector_options: Mapping[str, object] | None = None,
    check_cancel: Callable[[], bool] | None = None,
    on_rows: Callable[[int], None] | None = None,
    on_message: Callable[[str], None] | None = None,
) -> tuple[dict[str, object], str, str, int]:
    start = time.perf_counter()
    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    # use_cache=False: the manifest stage reuses this payload's summary, so
    # nothing needs the provider's full row list after it is streamed out.
    with capture_provider_decoders() as counts:
        payload = run_artifact_collection(
            input_root,
            kind=kind,
            rule_set=rule_set,
            records_path=records_path,
            collector_options=dict(collector_options) if collector_options else None,
            use_cache=False,
            check_cancel=check_cancel,
            on_rows=on_rows,
            on_message=on_message,
        )
    fields = decoder_audit_fields(counts)
    # WHY: store the observations with the provider output before its checkpoint can be reused,
    # so a resumed run keeps their provenance.
    history = []
    if fields:
        for status in engine_statuses():
            role = str(status["engine"])
            if role in fields:
                history.append({
                    "engine": role,
                    "collected_at": started_at,
                    "package_source_sha256": package_source_identity()["package_source_sha256"],
                    "selected": status["active"],
                    "sha256": status["sha256"],
                    **fields[role],
                })
    payload["decoder_history"] = history
    completed_at = dt.datetime.now(dt.timezone.utc).isoformat()
    duration_ms = max(0, int((time.perf_counter() - start) * 1000))
    return payload, started_at, completed_at, duration_ms


class _ImageExtractReporter:
    """Native E01 recovery progress -> the plan's image-extract task (files so far + a GB message).

    The prepare stage can run for an hour on a large image; without this the progress file (and the
    console) showed 0/0 until extraction ended. One progress write per `interval` seconds at most;
    :meth:`flush` writes the last throttled-away stats once extraction returns or fails.
    """

    def __init__(self, progress: RunProgress, *, interval: float = 1.0) -> None:
        self._progress = progress
        self._interval = interval
        self._last_write = float("-inf")
        self._pending: tuple[int, ...] | None = None

    def __call__(self, stats: Mapping[str, int]) -> None:
        self._pending = tuple(
            int(stats.get(key) or 0) for key in ("files", "bytes", "deleted_files", "truncated", "disk_space_skips")
        )
        now = time.monotonic()
        if now - self._last_write >= self._interval:
            self._last_write = now
            self.flush()

    def flush(self) -> None:
        if self._pending is None:
            return
        files, size, deleted, skipped, no_space = self._pending
        self._pending = None
        message = f"파일 {files:,}개 · {size / (1 << 30):.1f} GB 추출"
        if deleted:
            message += f" · 삭제 파일 {deleted:,}개"
        if skipped:
            message += f" · 상한 초과 {skipped:,}개 건너뜀"
        if no_space:
            message += f" · 디스크 여유 공간 부족으로 {no_space:,}개 중단"
        self._progress.task_set_message("image-extract", message, rows=files)


def image_extract_reporter(progress: RunProgress, *, interval: float = 1.0) -> _ImageExtractReporter:
    """``on_progress`` callable for native E01 extraction; call ``flush()`` when extraction ends."""
    return _ImageExtractReporter(progress, interval=interval)


def prepare_run_input_root(
    root: InputRoot | Path,
    *,
    input_kind: str | None,
    output_dir: Path,
    e01_partition_start_sector: int | None = None,
    approved_inputs: Mapping[str, FileIdentity] | None = None,
    on_extract_progress: Callable[[Mapping[str, int]], None] | None = None,
    run_id: str | None = None,
) -> tuple[
    InputRoot,
    E01ExtractionResult | DiskImageExtractionResult | ArchiveImageExtractionResult | VirtualDiskExtractionResult | None,
]:
    if isinstance(root, InputRoot):
        return resolve_input_root(root, kind=input_kind), None

    root_path = Path(root).expanduser()
    if approved_inputs:
        expected = approved_inputs.get(str(root_path))
        if expected is None:
            raise OSError(f"Missing approval for run input: {root_path}")
        check_approved_root(root_path, expected)
        if stat.S_ISDIR(expected[4]):
            return resolve_input_root(root_path, kind=input_kind), None
        # The readers open the original segments by name (no private copy); every segment's
        # identity is checked against the approval before and after they run.
        with approved_image(root_path, approved_inputs) as image_path:
            prepared, result = prepare_run_input_root(
                image_path, input_kind=input_kind, output_dir=output_dir,
                e01_partition_start_sector=e01_partition_start_sector, on_extract_progress=on_extract_progress,
                run_id=run_id,
            )
            if result is None:
                raise RunModeError(f"Approved file has no image reader: {root_path}")
            # Display the examiner's approved spelling of the source.
            result = replace(result, source_path=root_path)
            return replace(prepared, source_path=str(root_path)), result

    root_path = root_path.resolve()
    if is_e01_path(root_path):
        extraction_started = time.monotonic()
        try:
            result = extract_e01_to_directory(
                root_path,
                output_dir / "_e01",
                partition_start_sector=e01_partition_start_sector,
                on_progress=on_extract_progress,
            )
        except E01ExtractionError as exc:
            guidance = e01_failure_guidance(str(exc))
            next_actions = "; ".join(str(item) for item in guidance.get("next_actions") or [])
            raise RunModeError(
                f"{guidance['title']}: {guidance['analyst_message']} "
                f"Category={guidance['category']}. Next actions: {next_actions}. Raw error: {exc}"
            ) from exc
        # WHY: event:e01.extract_finished's schema (approved-p0.json, H-B1) records engine/
        # fallback/duration of one extraction, tied to the run through ``run_id`` so TTR can split
        # by source_disk x engine.
        telemetry.record(
            "e01_extract_finished",
            e01_extract_finished_props(
                result.recovered_root_manifest, duration_ms=(time.monotonic() - extraction_started) * 1000
            ),
            run_id=run_id,
        )
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="e01-derived"), result
    if is_raw_image_path(root_path):
        try:
            result = extract_raw_image_to_directory(
                root_path,
                output_dir / "_disk_image",
                partition_start_sector=e01_partition_start_sector,
            )
        except DiskImageExtractionError as exc:
            raise RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="disk-image-derived"), result
    if is_archive_image_path(root_path):
        try:
            result = extract_archive_image_to_directory(root_path, output_dir / "_archive_image")
        except ArchiveImageExtractionError as exc:
            raise RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="archive-image-derived"), result
    if is_virtual_disk_path(root_path):
        try:
            result = extract_virtual_disk_to_directory(root_path, output_dir / "_virtual_disk")
        except VirtualDiskExtractionError as exc:
            raise RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="disk-image-derived"), result
    return resolve_input_root(root_path, kind=input_kind), None
