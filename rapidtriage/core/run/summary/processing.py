"""The summary's processing block: warnings, resume, isolation and optimization state."""

from __future__ import annotations

from collections.abc import Mapping

from ...collector_errors import merge_reason_counts, reason_next_actions
from ...forensic_accuracy import build_accuracy_gate
from ..constants import (
    CHECKPOINT_RESUME_GAP_ID,
    CHECKPOINT_TRUSTED_DIFF_BLOCKER_70,
    INCREMENTAL_INDEXING_GAP_ID,
    INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
    LARGE_SQLITE_FTS_GAP_ID,
    LARGE_SQLITE_FTS_REPORT_GRADE_BLOCKERS,
    PREVIEW_SANDBOX_GAP_ID,
    PREVIEW_SANDBOX_REPORT_GRADE_BLOCKERS,
)
from ..memory import memory_cap_enforcement_assessment
from ..parser_isolation import parser_crash_isolation_assessment
from ..performance import performance_commercial_uplift_evidence
from ..scheduler import parallel_parser_scheduler_assessment
from ..steps import highest_warning_level
from .large_data_profiles import (
    build_functional_large_data_profiles,
    build_runtime_defensibility_profiles,
    build_streaming_parser_boundary_manifest,
)


def build_processing_summary(
    steps: list[dict[str, object]],
    *,
    safety: Mapping[str, object],
) -> dict[str, object]:
    warnings: list[dict[str, object]] = []
    for step in steps:
        level = str(step.get("warning_level") or "none")
        messages = step.get("warning_messages", [])
        if level == "none" or not isinstance(messages, list):
            continue
        for message in messages:
            warnings.append(
                {
                    "step": str(step.get("name", "")),
                    "level": level,
                    "message": str(message),
                }
            )

    max_extract_size = int(safety.get("max_extract_size_bytes") or 0)
    max_file_count = int(safety.get("max_file_count") or 0)
    memory_cap_bytes = int(safety.get("memory_cap_bytes") or 0)
    memory_cap_stage_checks = (
        safety.get("memory_cap_stage_checks")
        if isinstance(safety.get("memory_cap_stage_checks"), list)
        else []
    )
    read_only = bool(safety.get("read_only"))
    dry_run = bool(safety.get("dry_run"))
    resume = bool(safety.get("resume"))
    reused_outputs = [str(item) for item in safety.get("reused_outputs", [])] if isinstance(safety.get("reused_outputs"), list) else []
    parser_error_count = sum(int(step.get("parser_error_count") or 0) for step in steps)
    # Why the failed collections failed, run-wide: locked files need a shadow
    # copy, permission errors need an elevated re-run, corrupt files need neither.
    parser_error_reasons = merge_reason_counts(step.get("parser_error_reasons") for step in steps)
    parser_error_next_actions = reason_next_actions(parser_error_reasons)
    artifact_scheduler = safety.get("artifact_scheduler") if isinstance(safety.get("artifact_scheduler"), Mapping) else {}
    parser_crash_ledger = (
        safety.get("parser_crash_isolation_ledger")
        if isinstance(safety.get("parser_crash_isolation_ledger"), Mapping)
        else {}
    )
    parser_crash_error_hashes = [
        str(value)
        for value in parser_crash_ledger.get("error_hashes", [])
        if isinstance(parser_crash_ledger.get("error_hashes"), list)
    ]
    input_fingerprint = safety.get("input_fingerprint") if isinstance(safety.get("input_fingerprint"), Mapping) else {}
    incremental_manifest = (
        input_fingerprint.get("incremental_indexing_manifest")
        if isinstance(input_fingerprint.get("incremental_indexing_manifest"), Mapping)
        else {}
    )
    reuse_decision_manifest = (
        input_fingerprint.get("incremental_reuse_decision_manifest")
        if isinstance(input_fingerprint.get("incremental_reuse_decision_manifest"), Mapping)
        else {}
    )
    incremental_validation_plan = (
        input_fingerprint.get("incremental_indexing_report_grade_validation_plan")
        if isinstance(input_fingerprint.get("incremental_indexing_report_grade_validation_plan"), Mapping)
        else {}
    )
    profile_label = infer_processing_profile_label(
        read_only=read_only,
        dry_run=dry_run,
        max_extract_size_bytes=max_extract_size,
        max_file_count=max_file_count,
        caps_applied=any(step.get("truncated") for step in steps),
    )
    streaming_boundary = build_streaming_parser_boundary_manifest(
        steps,
        max_extract_size_bytes=max_extract_size,
        max_file_count=max_file_count,
        memory_cap_bytes=memory_cap_bytes,
        read_only=read_only,
        dry_run=dry_run,
    )
    memory_cap_enforcement = memory_cap_enforcement_assessment(
        memory_cap_bytes=memory_cap_bytes,
        warning_count=len(warnings),
        stage_checks=memory_cap_stage_checks,
    )
    preview_sandbox_policy = (
        safety.get("preview_sandbox_policy")
        if isinstance(safety.get("preview_sandbox_policy"), Mapping)
        else {}
    )
    preview_sandbox_validation_plan = (
        preview_sandbox_policy.get("preview_sandbox_report_grade_validation_plan")
        if isinstance(preview_sandbox_policy.get("preview_sandbox_report_grade_validation_plan"), Mapping)
        else {}
    )
    sqlite_fts_optimization = (
        safety.get("sqlite_fts_optimization")
        if isinstance(safety.get("sqlite_fts_optimization"), Mapping)
        else {}
    )
    sqlite_fts_validation_plan = (
        sqlite_fts_optimization.get("large_sqlite_fts_report_grade_validation_plan")
        if isinstance(sqlite_fts_optimization.get("large_sqlite_fts_report_grade_validation_plan"), Mapping)
        else {}
    )
    return {
        "profile_label": profile_label,
        "dry_run": dry_run,
        "read_only": read_only,
        "overwrite": bool(safety.get("overwrite")),
        "resume": resume,
        "reused_output_count": len(reused_outputs),
        "reused_outputs": reused_outputs,
        "incremental_indexing": {
            "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
            "status": "fingerprint-controlled-output-reuse",
            "resume_effective": bool(safety.get("resume_effective")),
            "resume_disabled_reason": str(safety.get("resume_disabled_reason") or ""),
            "incremental_indexing_manifest": dict(incremental_manifest),
            "incremental_indexing_manifest_hash": str(incremental_manifest.get("manifest_hash") or ""),
            "incremental_reuse_decision_manifest": dict(reuse_decision_manifest),
            "incremental_reuse_decision_manifest_hash": str(reuse_decision_manifest.get("manifest_hash") or ""),
            "incremental_indexing_report_grade_validation_plan": dict(incremental_validation_plan),
            "incremental_indexing_report_grade_validation_plan_hash": str(
                incremental_validation_plan.get("validation_plan_hash") or ""
            ),
            "report_grade_ready_slot_count": int(incremental_validation_plan.get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(incremental_validation_plan.get("blocking_slot_count") or 0),
            "commercial_uplift_evidence": performance_commercial_uplift_evidence(
                item_number=68,
                validation_ids=[
                    "input fingerprint emitted",
                    "path/size/mtime metadata captured",
                    "reuse decision manifest emitted",
                    "incremental indexing report-grade validation plan emitted",
                    "incremental indexing report-grade ready slots emitted",
                    "per-file reindex limitation warning",
                ],
                large_data_controls=[
                    "bounded fingerprint controls whether stage outputs can be reused",
                    "per-path reuse/rebuild decisions are hashed for reviewer traceability",
                    "changed-source runs disable reuse instead of silently trusting stale outputs",
                    "resume state is surfaced in the run summary for analyst review",
                    "report-grade validation slots identify remaining row-level delta and large-corpus blockers",
                ],
                external_validation=[
                    "content-hash per-file incremental reindexing",
                    "row-level stage delta indexing",
                    "large-case changed-source validation",
                    "case-db deduplication validation",
                    INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
                ],
            ),
        },
        "checkpoint_resume": {
            "commercial_gap_ids": [CHECKPOINT_RESUME_GAP_ID],
            "status": "stage-checkpoints-written",
            "reused_output_count": len(reused_outputs),
            "commercial_uplift_evidence": performance_commercial_uplift_evidence(
                item_number=70,
                validation_ids=["stage checkpoints emitted", "reused flag captured", "resume status summarized"],
                large_data_controls=[
                    "stage status records summarize completed and reused outputs",
                    "checkpoint JSON preserves output paths and byte sizes for resumed runs",
                    "run summary exposes reused output count for review triage",
                ],
                external_validation=[
                    "mid-parser checkpointing",
                    "failed-stage replay validation on long-running evidence",
                    CHECKPOINT_TRUSTED_DIFF_BLOCKER_70,
                ],
            ),
        },
        "parser_crash_isolation": parser_crash_isolation_assessment(
            error_count=parser_error_count,
            error_hashes=parser_crash_error_hashes,
            crash_manifest=parser_crash_ledger,
        ),
        "memory_cap_enforcement": memory_cap_enforcement,
        "preview_sandboxing": {
            "component": "preview-sandboxing",
            "status": "run-policy-manifest-and-validation-plan-emitted",
            "commercial_gap_ids": [PREVIEW_SANDBOX_GAP_ID],
            "preview_sandbox_policy_manifest": dict(preview_sandbox_policy),
            "preview_sandbox_policy_manifest_hash": str(preview_sandbox_policy.get("manifest_hash") or ""),
            "preview_sandbox_report_grade_validation_plan": dict(preview_sandbox_validation_plan),
            "preview_sandbox_report_grade_validation_plan_hash": str(
                preview_sandbox_validation_plan.get("validation_plan_hash") or ""
            ),
            "report_grade_ready_slot_count": int(preview_sandbox_validation_plan.get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(preview_sandbox_validation_plan.get("blocking_slot_count") or 0),
            "ready_for_court_report": False,
            "core_accuracy_gates": [
                build_accuracy_gate(
                    73,
                    satisfied_checks=[
                        "read-only bounded preview policy emitted",
                        "no content execution policy emitted",
                        "external network access disabled",
                        "active content blocking policy emitted",
                        "preview policy row hashes emitted",
                        "OS sandbox limitation warning",
                        "preview sandbox report-grade validation plan emitted",
                        "preview sandbox report-grade ready slots emitted",
                    ],
                    evidence_refs=[
                        "run-summary:processing.preview_sandboxing",
                        f"preview_sandbox_policy_hash:{preview_sandbox_policy.get('manifest_hash', '')}",
                        (
                            "preview_sandbox_report_grade_validation_plan_hash:"
                            f"{preview_sandbox_validation_plan.get('validation_plan_hash', '')}"
                        ),
                    ],
                )
            ],
            "blockers": list(preview_sandbox_validation_plan.get("blockers") or PREVIEW_SANDBOX_REPORT_GRADE_BLOCKERS),
        },
        "parallel_parser_scheduler": artifact_scheduler.get("assessment")
        if isinstance(artifact_scheduler.get("assessment"), Mapping)
        else parallel_parser_scheduler_assessment(()),
        "sqlite_fts_optimization": {
            "component": "large-sqlite-fts-optimization",
            "status": "run-optimization-manifest-and-validation-plan-emitted",
            "commercial_gap_ids": [LARGE_SQLITE_FTS_GAP_ID],
            "sqlite_fts_optimization_manifest": dict(sqlite_fts_optimization),
            "sqlite_fts_optimization_manifest_hash": str(sqlite_fts_optimization.get("manifest_hash") or ""),
            "large_sqlite_fts_report_grade_validation_plan": dict(sqlite_fts_validation_plan),
            "large_sqlite_fts_report_grade_validation_plan_hash": str(
                sqlite_fts_validation_plan.get("validation_plan_hash") or ""
            ),
            "report_grade_ready_slot_count": int(sqlite_fts_validation_plan.get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(sqlite_fts_validation_plan.get("blocking_slot_count") or 0),
            "ready_for_court_report": False,
            "core_accuracy_gates": [
                build_accuracy_gate(
                    74,
                    satisfied_checks=[
                        "SQLite/FTS run optimization manifest emitted",
                        "tracked output hashes emitted",
                        "cursor pagination requirement recorded",
                        "10M-row regression blocker disclosed",
                        "large SQLite/FTS report-grade validation plan emitted",
                        "large SQLite/FTS report-grade ready slots emitted",
                    ],
                    evidence_refs=[
                        "run-summary:processing.sqlite_fts_optimization",
                        f"sqlite_fts_manifest_hash:{sqlite_fts_optimization.get('manifest_hash', '')}",
                        (
                            "large_sqlite_fts_report_grade_validation_plan_hash:"
                            f"{sqlite_fts_validation_plan.get('validation_plan_hash', '')}"
                        ),
                    ],
                )
            ],
            "blockers": list(sqlite_fts_validation_plan.get("blockers") or LARGE_SQLITE_FTS_REPORT_GRADE_BLOCKERS),
        },
        "functional_large_data_profiles": build_functional_large_data_profiles(
            max_extract_size_bytes=max_extract_size,
            max_file_count=max_file_count,
            memory_cap_bytes=memory_cap_bytes,
            read_only=read_only,
            dry_run=dry_run,
            streaming_boundary=streaming_boundary,
            memory_cap_manifest=memory_cap_enforcement.get("memory_cap_enforcement_manifest")
            if isinstance(memory_cap_enforcement.get("memory_cap_enforcement_manifest"), Mapping)
            else {},
            memory_cap_stage_telemetry=memory_cap_enforcement.get("memory_cap_stage_telemetry_manifest")
            if isinstance(memory_cap_enforcement.get("memory_cap_stage_telemetry_manifest"), Mapping)
            else {},
            incremental_manifest=incremental_manifest,
            reuse_decision_manifest=reuse_decision_manifest,
            incremental_validation_plan=incremental_validation_plan,
            resume=resume,
            resume_effective=bool(safety.get("resume_effective")),
            reused_output_count=len(reused_outputs),
            parser_error_count=parser_error_count,
            step_count=len(steps),
            warning_count=len(warnings),
        ),
        "runtime_defensibility_profiles": build_runtime_defensibility_profiles(
            parser_error_count=parser_error_count,
            parser_crash_ledger=parser_crash_ledger,
            memory_cap_bytes=memory_cap_bytes,
            memory_cap_stage_telemetry=memory_cap_enforcement.get("memory_cap_stage_telemetry_manifest")
            if isinstance(memory_cap_enforcement.get("memory_cap_stage_telemetry_manifest"), Mapping)
            else {},
            scheduled_count=int(artifact_scheduler.get("scheduled_count") or 0),
            scheduler_max_workers=int(artifact_scheduler.get("max_workers") or 0),
            scheduler_manifest=artifact_scheduler.get("manifest")
            if isinstance(artifact_scheduler.get("manifest"), Mapping)
            else None,
            warning_count=len(warnings),
            preview_sandbox_policy=preview_sandbox_policy,
            sqlite_fts_optimization=sqlite_fts_optimization,
        ),
        "caps": {
            "max_extract_size_bytes": max_extract_size,
            "max_file_count": max_file_count,
            "memory_cap_bytes": memory_cap_bytes,
        },
        "streaming_parser_boundary": streaming_boundary,
        **({"parser_error_reasons": parser_error_reasons} if parser_error_reasons else {}),
        **({"parser_error_next_actions": parser_error_next_actions} if parser_error_next_actions else {}),
        "step_count": len(steps),
        "warning_count": len(warnings),
        "highest_warning_level": highest_warning_level([str(item["level"]) for item in warnings]),
        "warnings": warnings,
    }


def infer_processing_profile_label(
    *,
    read_only: bool,
    dry_run: bool,
    max_extract_size_bytes: int,
    max_file_count: int,
    caps_applied: bool = False,
) -> str:
    if dry_run:
        return "Dry run - no extraction"
    if read_only:
        return "Fast first pass - read-only"
    if max_extract_size_bytes or max_file_count:
        return "Standard - bounded extraction"
    if caps_applied:
        # Parser/stage/row caps were hit: never call such a run "without size
        # limits" (parser-quality r2).
        return "Deep - parser/stage caps applied (disclosed)"
    return "Deep - extraction without size limits"
