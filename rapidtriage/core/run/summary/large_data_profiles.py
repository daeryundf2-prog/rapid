"""Streaming, large-data and runtime-defensibility profiles of the processing block."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ...independent_reference import not_validated
from ..constants import (
    FUNCTIONAL_LARGE_DATA_BATCH_ID,
    INCREMENTAL_INDEXING_REPORT_GRADE_BLOCKERS,
    INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
    LARGE_SQLITE_FTS_REPORT_GRADE_BLOCKERS,
    MEMORY_CAP_TRUSTED_DIFF_BLOCKER_72,
    PARSER_CRASH_TRUSTED_DIFF_BLOCKER_71,
    PREVIEW_SANDBOX_REPORT_GRADE_BLOCKERS,
    RUNTIME_DEFENSIBILITY_BATCH_ID,
    SCHEDULER_REPORT_GRADE_BLOCKERS,
)
from ..memory import current_memory_rss_bytes, memory_cap_policy_profile
from ..scheduler import parser_scheduler_report_grade_validation_plan


def build_runtime_defensibility_profiles(
    *,
    parser_error_count: int,
    parser_crash_ledger: Mapping[str, object],
    memory_cap_bytes: int,
    memory_cap_stage_telemetry: Mapping[str, object],
    scheduled_count: int,
    scheduler_max_workers: int,
    scheduler_manifest: Mapping[str, object] | None = None,
    warning_count: int,
    preview_sandbox_policy: Mapping[str, object] | None = None,
    sqlite_fts_optimization: Mapping[str, object] | None = None,
) -> dict[str, object]:
    preview_sandbox_validation_plan = (
        (preview_sandbox_policy or {}).get("preview_sandbox_report_grade_validation_plan")
        if isinstance((preview_sandbox_policy or {}).get("preview_sandbox_report_grade_validation_plan"), Mapping)
        else {}
    )
    sqlite_fts_validation_plan = (
        (sqlite_fts_optimization or {}).get("large_sqlite_fts_report_grade_validation_plan")
        if isinstance((sqlite_fts_optimization or {}).get("large_sqlite_fts_report_grade_validation_plan"), Mapping)
        else {}
    )
    scheduler_validation_plan = parser_scheduler_report_grade_validation_plan(
        kinds=tuple(str(kind) for kind in (scheduler_manifest or {}).get("deterministic_output_order", []))
        if isinstance((scheduler_manifest or {}).get("deterministic_output_order"), list)
        else tuple(),
        scheduler_manifest=scheduler_manifest,
    )
    profiles = [
        build_runtime_defensibility_profile(
            item_number=71,
            component="parser-crash-isolation",
            status="implemented-usable-validation-required",
            controls={
                "parser_error_count": parser_error_count,
                "isolated_error_payloads": True,
                "failed_parser_json_output": True,
                "run_continuation_after_parser_exception": True,
                "summary_warning_propagation": True,
                "warning_count": warning_count,
                "parser_crash_continuation_manifest_hash": str(
                    parser_crash_ledger.get("parser_crash_continuation_manifest_hash") or ""
                ),
                "parser_crash_continuation_row_count": int(
                    (
                        parser_crash_ledger.get("parser_crash_continuation_manifest")
                        if isinstance(parser_crash_ledger.get("parser_crash_continuation_manifest"), Mapping)
                        else {}
                    ).get("parser_status_row_count")
                    or 0
                ),
                "parser_crash_report_grade_validation_plan_hash": str(
                    parser_crash_ledger.get("parser_crash_report_grade_validation_plan_hash") or ""
                ),
                "parser_crash_report_grade_ready_slot_count": int(
                    parser_crash_ledger.get("report_grade_ready_slot_count") or 0
                ),
                "parser_crash_report_grade_blocking_slot_count": int(
                    parser_crash_ledger.get("report_grade_blocking_slot_count") or 0
                ),
            },
            blockers=[
                PARSER_CRASH_TRUSTED_DIFF_BLOCKER_71,
                "native-process-sandboxing-not-enabled-for-every-parser",
                "corrupt-input-fuzz-crash-corpus-not-attached",
            ],
        ),
        build_runtime_defensibility_profile(
            item_number=72,
            component="memory-cap-enforcement",
            status="implemented-stage-boundary-validation-required",
            controls={
                "memory_cap_bytes": memory_cap_bytes,
                "memory_cap_configured": memory_cap_bytes > 0,
                "rss_reading_captured": True,
                "memory_cap_policy_profile": memory_cap_policy_profile(
                    memory_cap_bytes=memory_cap_bytes,
                    current_rss_bytes=current_memory_rss_bytes(),
                ),
                "stage_boundary_checks": True,
                "stage_telemetry_manifest_hash": str(memory_cap_stage_telemetry.get("manifest_hash") or ""),
                "stage_check_count": int(memory_cap_stage_telemetry.get("stage_check_count") or 0),
                "stage_row_head_hash": str(memory_cap_stage_telemetry.get("row_head_hash") or ""),
                "over_cap_stage_count": int(memory_cap_stage_telemetry.get("over_cap_stage_count") or 0),
                "hard_os_job_object_or_cgroup_limit": False,
            },
            blockers=[
                MEMORY_CAP_TRUSTED_DIFF_BLOCKER_72,
                "hard-os-level-memory-limit-not-configured",
                "platform-specific-rss-validation-not-attached",
            ],
        ),
        build_runtime_defensibility_profile(
            item_number=73,
            component="preview-sandboxing",
            status="implemented-api-viewer-report-grade-plan-validation-required",
            controls={
                "source_preview_contract_available": True,
                "read_only_bounded_preview_metadata": True,
                "active_content_blocking_declared": True,
                "external_network_prohibited": True,
                "run_preview_sandbox_policy_manifest_hash": str((preview_sandbox_policy or {}).get("manifest_hash", "")),
                "preview_policy_row_count": int((preview_sandbox_policy or {}).get("preview_policy_row_count") or 0),
                "preview_policy_row_head_hash": str((preview_sandbox_policy or {}).get("preview_policy_row_head_hash") or ""),
                "active_content_blocked_count": int((preview_sandbox_policy or {}).get("active_content_blocked_count") or 0),
                "preview_sandbox_report_grade_validation_plan_hash": str(
                    preview_sandbox_validation_plan.get("validation_plan_hash") or ""
                ),
                "preview_sandbox_report_grade_ready_slot_count": int(
                    preview_sandbox_validation_plan.get("ready_slot_count") or 0
                ),
                "preview_sandbox_report_grade_blocking_slot_count": int(
                    preview_sandbox_validation_plan.get("blocking_slot_count") or 0
                ),
                "risky_codec_or_macro_os_sandbox": False,
            },
            blockers=list(preview_sandbox_validation_plan.get("blockers") or PREVIEW_SANDBOX_REPORT_GRADE_BLOCKERS),
        ),
        build_runtime_defensibility_profile(
            item_number=74,
            component="large-sqlite-fts-optimization",
            status="implemented-bounded-viewer-report-grade-plan-validation-required",
            controls={
                "case_db_performance_pragmas_enabled": True,
                "bounded_sqlite_preview_contract": True,
                "fts_optimization_metadata_available": True,
                "run_sqlite_fts_optimization_manifest_hash": str((sqlite_fts_optimization or {}).get("manifest_hash", "")),
                "tracked_output_row_count": int((sqlite_fts_optimization or {}).get("tracked_output_row_count") or 0),
                "tracked_output_row_head_hash": str((sqlite_fts_optimization or {}).get("tracked_output_row_head_hash") or ""),
                "large_sqlite_fts_report_grade_validation_plan_hash": str(
                    sqlite_fts_validation_plan.get("validation_plan_hash") or ""
                ),
                "large_sqlite_fts_report_grade_ready_slot_count": int(
                    sqlite_fts_validation_plan.get("ready_slot_count") or 0
                ),
                "large_sqlite_fts_report_grade_blocking_slot_count": int(
                    sqlite_fts_validation_plan.get("blocking_slot_count") or 0
                ),
                "ten_million_row_query_plan_regression_attached": False,
                "deleted_row_wal_replay_validation_attached": False,
            },
            blockers=list(sqlite_fts_validation_plan.get("blockers") or LARGE_SQLITE_FTS_REPORT_GRADE_BLOCKERS),
        ),
        build_runtime_defensibility_profile(
            item_number=75,
            component="parallel-parser-scheduler",
            status="implemented-local-threadpool-report-grade-plan-validation-required",
            controls={
                "scheduled_count": scheduled_count,
                "max_workers": scheduler_max_workers,
                "bounded_worker_count": scheduler_max_workers > 0,
                "deterministic_output_paths": True,
                "per_parser_result_capture": True,
                "scheduler_manifest_profile": scheduler_manifest.get("profile") if scheduler_manifest else "",
                "scheduler_manifest_hash": scheduler_manifest.get("manifest_hash") if scheduler_manifest else "",
                "scheduler_events_head_hash": scheduler_manifest.get("events_head_hash") if scheduler_manifest else "",
                "scheduler_event_row_head_hash": scheduler_manifest.get("scheduler_event_row_head_hash")
                if scheduler_manifest
                else "",
                "scheduler_event_row_count": int(scheduler_manifest.get("event_row_count") or 0)
                if scheduler_manifest
                else 0,
                "resource_policy_hash": scheduler_manifest.get("resource_policy_hash") if scheduler_manifest else "",
                "deterministic_order_verified": bool(scheduler_manifest.get("deterministic_order_verified"))
                if scheduler_manifest
                else False,
                "per_worker_duration_telemetry": bool(scheduler_manifest),
                "cpu_worker_quota_policy": bool(scheduler_manifest),
                "io_output_policy": bool(scheduler_manifest),
                "parser_scheduler_report_grade_validation_plan_hash": str(
                    scheduler_validation_plan.get("validation_plan_hash") or ""
                ),
                "parser_scheduler_report_grade_ready_slot_count": int(
                    scheduler_validation_plan.get("ready_slot_count") or 0
                ),
                "parser_scheduler_report_grade_blocking_slot_count": int(
                    scheduler_validation_plan.get("blocking_slot_count") or 0
                ),
                "distributed_priority_scheduler": False,
            },
            blockers=list(scheduler_validation_plan.get("blockers") or SCHEDULER_REPORT_GRADE_BLOCKERS),
        ),
    ]
    return {
        "batch_id": RUNTIME_DEFENSIBILITY_BATCH_ID,
        "item_numbers": [71, 72, 73, 74, 75],
        "status": "implemented-usable-validation-required",
        "profile_count": len(profiles),
        "profiles": profiles,
        "blockers": sorted({blocker for profile in profiles for blocker in profile.get("blockers", [])}),
        "ready_for_commercial_claim": False,
        "reportability_rule": (
            "Use these controls as runtime safety evidence only; commercial claims still require trusted crash, "
            "RSS, no-exec preview, large SQLite query-plan, scheduler, and large-case validation manifests."
        ),
    }


def build_runtime_defensibility_profile(
    *,
    item_number: int,
    component: str,
    status: str,
    controls: Mapping[str, object],
    blockers: Sequence[str],
) -> dict[str, object]:
    return {
        "batch_id": RUNTIME_DEFENSIBILITY_BATCH_ID,
        "item_number": item_number,
        "gap_id": f"#{item_number}",
        "component": component,
        "status": status,
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": dict(controls),
        "blockers": list(blockers),
        "validation_evidence": [
            "run-summary-emits-runtime-defensibility-profile",
            "unit-test-asserts-runtime-defensibility-profile-contract",
        ],
    }


def build_functional_large_data_profiles(
    *,
    max_extract_size_bytes: int,
    max_file_count: int,
    memory_cap_bytes: int,
    read_only: bool,
    dry_run: bool,
    streaming_boundary: Mapping[str, object],
    memory_cap_manifest: Mapping[str, object],
    memory_cap_stage_telemetry: Mapping[str, object],
    incremental_manifest: Mapping[str, object],
    reuse_decision_manifest: Mapping[str, object],
    incremental_validation_plan: Mapping[str, object],
    resume: bool,
    resume_effective: bool,
    reused_output_count: int,
    parser_error_count: int,
    step_count: int,
    warning_count: int,
) -> dict[str, object]:
    profiles = [
        build_functional_large_data_profile(
            item_number=26,
            component="streaming-parser-boundary",
            status="implemented-guarded-boundary-validation-required",
            controls={
                "read_only": read_only,
                "dry_run": dry_run,
                "max_extract_size_bytes": max_extract_size_bytes,
                "max_file_count": max_file_count,
                "stage_outputs_are_bounded_json": True,
                "streaming_boundary_manifest_hash": str(streaming_boundary.get("manifest_hash") or ""),
                "parser_stage_count": streaming_boundary.get("parser_stage_count", 0),
                "bounded_stage_count": streaming_boundary.get("bounded_stage_count", 0),
                "full_read_risk_stage_count": streaming_boundary.get("full_read_risk_stage_count", 0),
                "streaming_safe_claim_count": streaming_boundary.get("streaming_safe_claim_count", 0),
                "benchmark_required": streaming_boundary.get("benchmark_required", True),
                "full_file_reads_are_not_reported_as_streaming_safe": True,
                "large_parser_read_audit_required": True,
            },
            blockers=[
                "per-parser-full-read-audit-not-complete",
                "large-binary-parser-streaming-benchmark-not-attached",
            ],
        ),
        build_functional_large_data_profile(
            item_number=28,
            component="parser-crash-isolation",
            status="implemented-usable-validation-required",
            controls={
                "parser_error_count": parser_error_count,
                "isolated_error_payloads": True,
                "parser_crash_isolation_manifest_available_for_errors": True,
                "run_continues_after_parser_exception": True,
                "failed_parser_json_output": True,
            },
            blockers=[
                PARSER_CRASH_TRUSTED_DIFF_BLOCKER_71,
                "native-os-process-sandboxing-not-enabled-for-every-parser",
            ],
        ),
        build_functional_large_data_profile(
            item_number=29,
            component="memory-cap-enforcement",
            status="implemented-stage-boundary-validation-required",
            controls={
                "memory_cap_bytes": memory_cap_bytes,
                "memory_cap_configured": memory_cap_bytes > 0,
                "rss_stage_boundary_checks": True,
                "memory_cap_manifest_hash": str(memory_cap_manifest.get("manifest_hash") or ""),
                "memory_cap_manifest_profile": str(memory_cap_manifest.get("profile_version") or ""),
                "memory_cap_stage_telemetry_manifest_hash": str(memory_cap_stage_telemetry.get("manifest_hash") or ""),
                "memory_cap_stage_check_count": int(memory_cap_stage_telemetry.get("stage_check_count") or 0),
                "memory_cap_stage_row_head_hash": str(memory_cap_stage_telemetry.get("row_head_hash") or ""),
                "memory_cap_platform": str(memory_cap_manifest.get("platform") or ""),
                "memory_cap_current_rss_bytes": int(memory_cap_manifest.get("current_rss_bytes") or 0),
                "memory_cap_over_cap": bool(memory_cap_manifest.get("over_cap")),
                "hard_os_job_object_or_cgroup_limit": False,
                "warning_count": warning_count,
            },
            blockers=[
                MEMORY_CAP_TRUSTED_DIFF_BLOCKER_72,
                "hard-os-level-memory-limit-not-configured",
                "per-parser-live-rss-telemetry-not-complete",
            ],
        ),
        build_functional_large_data_profile(
            item_number=30,
            component="incremental-indexing",
            status="implemented-stage-output-reuse-validation-required",
            controls={
                "resume_requested": resume,
                "resume_effective": resume_effective,
                "reused_output_count": reused_output_count,
                "step_count": step_count,
                "input_fingerprint_controls_reuse": True,
                "incremental_indexing_manifest_hash": str(incremental_manifest.get("manifest_hash") or ""),
                "incremental_indexing_manifest_profile": str(incremental_manifest.get("profile_version") or ""),
                "incremental_reuse_decision_manifest_hash": str(reuse_decision_manifest.get("manifest_hash") or ""),
                "incremental_reuse_decision_row_head_hash": str(
                    reuse_decision_manifest.get("decision_row_head_hash") or ""
                ),
                "incremental_indexing_report_grade_validation_plan_hash": str(
                    incremental_validation_plan.get("validation_plan_hash") or ""
                ),
                "report_grade_ready_slot_count": int(incremental_validation_plan.get("ready_slot_count") or 0),
                "report_grade_blocking_slot_count": int(incremental_validation_plan.get("blocking_slot_count") or 0),
                "reuse_decision_row_count": int(reuse_decision_manifest.get("decision_row_count") or 0),
                "file_record_head_hash": str(incremental_manifest.get("file_record_head_hash") or ""),
                "content_hashed_file_count": int(incremental_manifest.get("content_hashed_file_count") or 0),
                "reindex_recommendation": str(incremental_manifest.get("reindex_recommendation") or ""),
                "per-file_content_hash_reindexing": False,
            },
            blockers=[
                INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
                *INCREMENTAL_INDEXING_REPORT_GRADE_BLOCKERS,
            ],
        ),
    ]
    return {
        "batch_id": FUNCTIONAL_LARGE_DATA_BATCH_ID,
        "item_numbers": [26, 28, 29, 30],
        "status": "implemented-usable-validation-required",
        "profile_count": len(profiles),
        "profiles": profiles,
        "blockers": sorted({blocker for profile in profiles for blocker in profile.get("blockers", [])}),
        "ready_for_commercial_claim": False,
    }


def build_streaming_parser_boundary_manifest(
    steps: Sequence[Mapping[str, object]],
    *,
    max_extract_size_bytes: int,
    max_file_count: int,
    memory_cap_bytes: int,
    read_only: bool,
    dry_run: bool,
) -> dict[str, object]:
    parser_rows = [streaming_parser_stage_row(step) for step in steps]
    bounded_count = sum(1 for row in parser_rows if row["bounded_output"])
    full_read_risk_count = sum(1 for row in parser_rows if row["full_read_risk"] != "low")
    benchmark_required = bool(parser_rows)
    manifest_core = {
        "profile_version": "streaming-parser-boundary-manifest-v1",
        "item_number": 26,
        "gap_id": "#26",
        "parser_stage_count": len(parser_rows),
        "bounded_stage_count": bounded_count,
        "full_read_risk_stage_count": full_read_risk_count,
        "streaming_safe_claim_count": 0,
        "read_only": read_only,
        "dry_run": dry_run,
        "caps": {
            "max_extract_size_bytes": max_extract_size_bytes,
            "max_file_count": max_file_count,
            "memory_cap_bytes": memory_cap_bytes,
        },
        "parser_rows": parser_rows,
        "policy": {
            "default_claim": "validation-required-unless-parser-row-is-audited",
            "full_file_reads_are_reportable_only_when_explicitly_bounded": True,
            "large_binary_inputs_require_streaming_or_mmap_boundary": True,
            "stage_outputs_must_remain_bounded_json": True,
        },
        "benchmark_required": benchmark_required,
        "required_external_evidence": [
            "per-parser full-read audit",
            "large binary streaming benchmark",
            "RSS profile for representative 1GB+ files",
            "trusted parser boundary review",
        ],
        "commercial_gap_ids": ["#26"],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()}


def streaming_parser_stage_row(step: Mapping[str, object]) -> dict[str, object]:
    name = str(step.get("name") or "")
    status = str(step.get("status") or "")
    output = str(step.get("output") or "")
    output_path = Path(output) if output else Path()
    output_is_json = output_path.suffix.lower() in {".json", ".jsonl", ".ndjson"} if output else False
    # WHY: extract step rows keep their counts at the top level (run/steps.py build_extract_step); no step row has a
    # "summary" key, so reading one left every count 0 in the boundary manifest evidence.
    selected_count = int(step.get("selected_count") or 0)
    extracted_count = int(step.get("extracted_count") or 0)
    skipped_count = int(step.get("skipped_count") or 0)
    parser_errors = int(step.get("parser_error_count") or 0)
    reads_source_content = any(token in name for token in ("extract", "docs", "files", "artifacts", "timeline", "indicators"))
    bounded_output = bool(output_is_json or status in {"skipped", "reused"})
    full_read_risk = "medium" if reads_source_content else "low"
    if status in {"skipped", "reused"}:
        full_read_risk = "low"
    if selected_count or extracted_count:
        full_read_risk = "medium"
    return {
        "stage": name,
        "status": status,
        "output": output,
        "output_format": output_path.suffix.lower().lstrip(".") if output else "",
        "bounded_output": bounded_output,
        "source_content_reading": reads_source_content,
        "full_read_risk": full_read_risk,
        "selected_count": selected_count,
        "extracted_count": extracted_count,
        "skipped_count": skipped_count,
        "parser_error_count": parser_errors,
        "streaming_safe_claimed": False,
        "audit_required": full_read_risk != "low",
        "reporting_note": "Do not claim streaming-safe parser behavior until this stage has a full-read audit and large-file benchmark.",
    }


def build_functional_large_data_profile(
    *,
    item_number: int,
    component: str,
    status: str,
    controls: Mapping[str, object],
    blockers: Sequence[str],
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_LARGE_DATA_BATCH_ID,
        "item_number": item_number,
        "gap_id": f"#{item_number}",
        "component": component,
        "status": status,
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": dict(controls),
        "blockers": list(blockers),
        "validation_evidence": [
            "run-summary-emits-large-data-profile",
            "unit-test-asserts-functional-large-data-profile-contract",
        ],
    }
