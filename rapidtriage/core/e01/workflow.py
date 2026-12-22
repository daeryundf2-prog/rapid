"""Ingest, provenance, and end-to-end workflow manifests of one E01/Ex01 case."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..audit import compute_sha256
from ..vsc import build_vsc_image_workflow_handoff
from .contract import (
    DIRECT_IMAGE_HASH_LIMIT_BYTES,
    E01_STAGE_CHECKPOINT_NAME,
    stable_manifest_sha256,
)
from .partitions import build_e01_partition_browser_contract
from .reportability import image_reportability_decision
from .stage_control import (
    build_e01_operator_runbook,
    build_image_stage_control_contract,
)

E01_INTEGRATED_WORKFLOW_MANIFEST_VERSION = "e01-ex01-integrated-workflow-manifest-v1"


def build_e01_ingest_workflow_profile(
    source_path: Path,
    *,
    supported: bool,
    ready: bool,
    preflight_summary: Mapping[str, object] | None = None,
    segment_set_profile: Mapping[str, object] | None = None,
    source_integrity: Mapping[str, object] | None = None,
    failure_guidance: Mapping[str, object] | None = None,
) -> dict[str, object]:
    missing_tools = list((preflight_summary or {}).get("missing_tools") or [])
    dependency_status = str((preflight_summary or {}).get("status") or "not-run")
    selection_ready = bool(source_path.is_file() and supported)
    direct_extract_ready = bool(ready and not missing_tools)
    blocked_reason = ""
    if not selection_ready:
        blocked_reason = "Select a readable .E01/.Ex01 first segment before analysis."
    elif missing_tools:
        blocked_reason = "Install libewf/Sleuth Kit or scan a trusted read-only export folder."
    elif not ready:
        blocked_reason = "Evidence support is not ready for direct extraction."
    stages = [
        {
            "id": "select-e01",
            "label": "Select E01/Ex01",
            "status": "complete" if selection_ready else "blocked",
            "operator_action": "Choose the first EWF segment and keep all split segments in the same folder.",
            "evidence": [
                f"source={source_path.name}",
                f"segments={(segment_set_profile or {}).get('segment_count', 'unknown')}",
                f"hash_status={(source_integrity or {}).get('hash_status', 'not-run')}",
            ],
        },
        {
            "id": "dependency-preflight",
            "label": "Dependency preflight",
            "status": "complete" if dependency_status.startswith("ready") else "blocked",
            "operator_action": "Verify ewfmount, mmls, and tsk_recover before direct extraction.",
            "evidence": [
                f"status={dependency_status}",
                f"available={(preflight_summary or {}).get('available_count', 0)}",
                f"missing={(preflight_summary or {}).get('missing_count', 0)}",
            ],
        },
        {
            "id": "partition-selection",
            "label": "Partition selection",
            "status": "ready" if direct_extract_ready else "blocked",
            "operator_action": "Use auto largest supported filesystem first, or enter a known start sector for manual override.",
            "evidence": ["mmls partition table will be captured during extraction."],
        },
        {
            "id": "filesystem-extraction",
            "label": "Read-only extraction",
            "status": "ready" if direct_extract_ready else "blocked",
            "operator_action": "Recover the selected filesystem into the output stage and preserve command history.",
            "evidence": ["ewfmount + tsk_recover command history becomes provenance."],
        },
        {
            "id": "artifact-analysis",
            "label": "Artifact analysis",
            "status": "pending-after-extraction" if direct_extract_ready else "blocked",
            "operator_action": "Run Windows artifact collectors, document/file indexing, OCR sidecars, and timeline generation.",
            "evidence": ["analysis starts from the extracted filesystem root."],
        },
        {
            "id": "search-review-report",
            "label": "Search, review, report",
            "status": "pending-after-analysis" if direct_extract_ready else "blocked",
            "operator_action": "Search all evidence, verify in source viewer, mark review decisions, and export report material.",
            "evidence": ["Case DB review marks and report bundles keep source citations."],
        },
    ]
    runbook = build_e01_operator_runbook(
        source_path,
        direct_extract_ready=direct_extract_ready,
        blocked_reason=blocked_reason,
    )
    partition_browser = build_e01_partition_browser_contract(
        partition_selection=None,
        partition_table=None,
        direct_extract_ready=direct_extract_ready,
        blocked_reason=blocked_reason,
    )
    vsc_handoff = build_vsc_image_workflow_handoff(
        current_root=None,
        source_kind="e01-ex01",
        source_path=source_path,
        stage_dir="./rapidtriage-run-e01",
        status="pending-after-extraction" if direct_extract_ready else "blocked",
    )
    handoff_contract = {
        "profile_version": "qc-prep-e01-end-to-end-handoff-v1",
        "qc_prep_item": 1,
        "goal": "Keep E01 preflight, partition selection, extraction, artifact run, search, review, and report actions connected as one analyst workflow.",
        "gui_entrypoints": [
            {
                "id": "e01-evidence-check",
                "label": "Check evidence support",
                "required_before": "start-run",
                "status": "complete" if selection_ready else "blocked",
            },
            {
                "id": "start-configured-run",
                "label": "Start configured E01 analysis",
                "required_before": "search",
                "status": "ready" if direct_extract_ready else "blocked",
            },
            {
                "id": "search-review-report",
                "label": "Search, review, report after run completion",
                "required_before": "qc-signoff",
                "status": "pending-after-run" if direct_extract_ready else "blocked",
            },
        ],
        "required_output_chain": [
            "rapidtriage-evidence-preflight.json",
            "rapidtriage-e01.json",
            "rapidtriage-run-summary.json",
            "source viewer citations",
            "review decisions",
            "rapidtriage-run-report.md or reviewer bundle",
        ],
        "blocked_reason": blocked_reason,
        "run_command": runbook["recommended_commands"]["run"],
        "review_url_hint": runbook["recommended_commands"]["review"],
        "commercial_note": "This is an end-to-end usability/QC-prep handoff, not proof of native commercial EWF parser completeness.",
    }
    return {
        "profile_version": "windows11-e01-single-case-workflow-v1",
        "qc_prep_item": 1,
        "workflow_goal": "Select an E01, verify dependencies, choose a partition, extract read-only, analyze artifacts, search/review, and export report evidence from one flow.",
        "source_path": str(source_path),
        "direct_extract_ready": direct_extract_ready,
        "blocked": not direct_extract_ready,
        "blocked_reason": blocked_reason,
        "failure_category": (failure_guidance or {}).get("category"),
        "recommended_processing_profile": "fast-first-pass",
        "recommended_input_kind": "e01-derived" if direct_extract_ready else "mounted-or-exported-folder",
        "ui_primary_action": "Start run" if direct_extract_ready else "Mount/export first or install tools",
        "large_case_controls": [
            "Use Fast first pass before deep extraction.",
            "Keep extraction caps unless a focused deep review requires more output.",
            "Use cursor pages and virtualized tables for high-volume result sets.",
        ],
        "stages": stages,
        "operator_runbook": runbook,
        "recommended_commands": runbook["recommended_commands"],
        "handoff_contract": handoff_contract,
        "partition_browser": partition_browser,
        "vsc_workflow_handoff": vsc_handoff,
        "stage_control_contract": build_image_stage_control_contract(
            source_kind="e01-ex01",
            stage_dir="./rapidtriage-run-e01/_e01",
            checkpoint_path="./rapidtriage-run-e01/_e01/rapidtriage-e01-stage-status.json",
            resume_status=None,
            stages=stages,
            failure_category=str((failure_guidance or {}).get("category") or ""),
            failure_guidance=failure_guidance,
            checkpoint_supported=True,
            resume_supported=True,
        ),
        "commercial_gap_ids": ["#22", "#23", "#78", "#79"],
        "commercial_note": "This workflow is usable for triage, but commercial-grade E01 claims still require external corpus validation and trusted tool logs.",
    }


def build_e01_ex01_integrated_workflow_manifest(
    *,
    source_path: Path,
    source_integrity: Mapping[str, object] | None,
    segment_set_profile: Mapping[str, object] | None,
    tool_preflight: Sequence[Mapping[str, object]] | None,
    preflight_summary: Mapping[str, object] | None,
    partition_selection: Mapping[str, object] | None,
    partition_table: Sequence[Mapping[str, object]] | None,
    command_history: Sequence[Mapping[str, object]] | None,
    recovered_root_manifest: Mapping[str, object] | None,
    resume_status: Mapping[str, object] | None,
    run_outputs: Mapping[str, object] | None = None,
    status_context: str = "extraction-result",
) -> dict[str, object]:
    """Build the #22 E01/Ex01 single-case workflow contract.

    This is intentionally workflow-level evidence, not a claim that RapidForensic
    has a complete native EWF parser. It gives GUI/API/report code one stable
    object that connects source selection through report export readiness.
    """

    tool_rows = [dict(row) for row in tool_preflight or []]
    partition_rows = [dict(row) for row in partition_table or []]
    command_rows = [dict(row) for row in command_history or []]
    recovered_manifest = dict(recovered_root_manifest or {})
    outputs = dict(run_outputs or {})
    output_status = {
        key: {
            "path": str(value),
            "expected": key
            in {
                "e01",
                "manifest",
                "docs",
                "docs_index",
                "files",
                "timeline",
                "timeline_report",
                "indicators",
                "summary",
                "report",
            }
            or key.startswith("artifacts_"),
        }
        for key, value in outputs.items()
    }
    analysis_outputs = [
        key
        for key in output_status
        if key
        in {
            "manifest",
            "docs",
            "docs_index",
            "files",
            "timeline",
            "timeline_report",
            "indicators",
        }
        or key.startswith("artifacts_")
    ]
    report_outputs = [key for key in output_status if key in {"summary", "report"}]
    provenance_profile = build_e01_provenance_profile(
        source_path=source_path,
        source_integrity=source_integrity,
        segment_set_profile=segment_set_profile,
        tool_preflight=tool_preflight,
        partition_selection=partition_selection,
        partition_table=partition_table,
        command_history=command_history,
        recovered_root_manifest=recovered_root_manifest,
        resume_status=resume_status,
        run_outputs=run_outputs,
    )
    source_hash_status = str((source_integrity or {}).get("hash_status") or "not-recorded")
    dependency_status = str((preflight_summary or {}).get("status") or "not-recorded")
    selected_sector = (partition_selection or {}).get("selected_start_sector")
    recovered_count = int(
        recovered_manifest.get("visited_file_count")
        or recovered_manifest.get("hashed_file_count")
        or recovered_manifest.get("file_count")
        or 0
    )
    extraction_complete = bool(recovered_count or any(row.get("purpose") == "read-only-filesystem-recovery" and row.get("returncode") == 0 for row in command_rows))
    vsc_ready = extraction_complete or bool(analysis_outputs) or (status_context == "run-summary" and bool(outputs))
    stage_hint = Path(str(outputs.get("e01") or source_path.parent))
    if stage_hint.suffix:
        stage_hint = stage_hint.parent
    vsc_handoff = build_vsc_image_workflow_handoff(
        current_root=str((recovered_manifest or {}).get("root") or "<analysis-root>") if vsc_ready else None,
        source_kind="e01-ex01",
        source_path=source_path,
        stage_dir=stage_hint,
        status="ready-after-extraction" if vsc_ready else "blocked",
    )
    stages = [
        {
            "id": "select-e01",
            "label": "E01/Ex01 selection",
            "status": "complete" if source_path.is_file() else "blocked",
            "evidence": {
                "source_path": str(source_path),
                "hash_status": source_hash_status,
                "segment_count": int((segment_set_profile or {}).get("segment_count") or 0),
                "selected_is_first_segment": bool((segment_set_profile or {}).get("selected_is_first_segment", True)),
            },
        },
        {
            "id": "dependency-preflight",
            "label": "Dependency preflight",
            "status": "complete" if dependency_status.startswith("ready") else "blocked",
            "evidence": {
                "status": dependency_status,
                "available_tools": list((preflight_summary or {}).get("available_tools") or []),
                "missing_tools": list((preflight_summary or {}).get("missing_tools") or []),
                "tool_count": len(tool_rows),
            },
        },
        {
            "id": "partition-selection",
            "label": "Partition selection",
            "status": "complete" if selected_sector is not None else "blocked",
            "evidence": {
                "selected_start_sector": selected_sector,
                "requested_start_sector": (partition_selection or {}).get("requested_start_sector"),
                "recommended_start_sector": (partition_selection or {}).get("recommended_start_sector"),
                "partition_count": len(partition_rows),
                "supported_partition_count": (partition_selection or {}).get("supported_partition_count"),
            },
        },
        {
            "id": "filesystem-extraction",
            "label": "Read-only filesystem extraction",
            "status": "complete" if extraction_complete else "blocked",
            "evidence": {
                "command_history_count": len(command_rows),
                "recovered_file_count": recovered_count,
                "resume_ready": bool((resume_status or {}).get("resume_ready")),
                "resumed_from_checkpoint": bool((resume_status or {}).get("resumed_from_checkpoint")),
            },
        },
        {
            "id": "vsc-discovery-extraction",
            "label": "Volume Shadow Copy discovery/extraction handoff",
            "status": "ready-after-extraction" if vsc_ready else "blocked",
            "evidence": {
                "handoff_profile": vsc_handoff["profile_version"],
                "direct_image_level_mount_supported": vsc_handoff["direct_image_level_mount_supported"],
                "discover_command_available": bool(vsc_handoff["commands"].get("discover")),
                "extract_command_available": bool(vsc_handoff["commands"].get("extract")),
            },
        },
        {
            "id": "artifact-analysis",
            "label": "Artifact analysis",
            "status": "complete" if analysis_outputs else ("ready-after-extraction" if extraction_complete else "blocked"),
            "evidence": {
                "analysis_output_keys": sorted(analysis_outputs),
                "artifact_output_count": sum(1 for key in output_status if key.startswith("artifacts_")),
            },
        },
        {
            "id": "unified-search-indexing",
            "label": "Unified search and indexing",
            "status": "complete" if {"docs", "docs_index", "files"}.issubset(output_status) else ("ready-after-analysis" if analysis_outputs else "blocked"),
            "evidence": {
                "docs_output": "docs" in output_status,
                "docs_index_output": "docs_index" in output_status,
                "files_output": "files" in output_status,
            },
        },
        {
            "id": "review-workflow",
            "label": "Review and source verification",
            "status": "ready" if analysis_outputs else "blocked",
            "evidence": {
                "source_viewer_required": True,
                "case_db_review_required": True,
                "report_only_reviewed_items": True,
            },
        },
        {
            "id": "report-export",
            "label": "Report/export package",
            "status": "complete" if report_outputs else ("ready-after-review" if analysis_outputs else "blocked"),
            "evidence": {
                "report_output_keys": sorted(report_outputs),
                "source_hash_required": True,
                "trusted_tool_diff_required": True,
            },
        },
    ]
    blockers = [
        "native-e01-ex01-segment-metadata-decoding-not-implemented",
        "trusted-e01-ex01-known-answer-diff-required",
        "real-windows11-e01-run-log-required",
        "encrypted-corrupt-image-corpus-required",
    ]
    stage_control = build_image_stage_control_contract(
        source_kind="e01-ex01",
        stage_dir=stage_hint,
        checkpoint_path=Path(str(stage_hint)) / E01_STAGE_CHECKPOINT_NAME,
        resume_status=resume_status,
        stages=stages,
        checkpoint_supported=True,
        resume_supported=True,
    )
    payload: dict[str, object] = {
        "profile_version": E01_INTEGRATED_WORKFLOW_MANIFEST_VERSION,
        "item_number": 22,
        "gap_id": "#22",
        "status_context": status_context,
        "workflow_goal": "One Windows 11 E01/Ex01 case flows from selection, dependency preflight, partition selection, read-only extraction, artifact analysis, unified search, review, and report export.",
        "source_ref": {
            "path": str(source_path),
            "hash_status": source_hash_status,
            "sha256": (source_integrity or {}).get("sha256"),
        },
        "segment_set_profile": dict(segment_set_profile or {}),
        "dependency_preflight": dict(preflight_summary or {}),
        "partition_selection": dict(partition_selection or {}),
        "partition_table_row_count": len(partition_rows),
        "command_history_count": len(command_rows),
        "recovered_root_summary": {
            "profile_version": recovered_manifest.get("profile_version"),
            "visited_file_count": recovered_manifest.get("visited_file_count", 0),
            "hashed_file_count": recovered_manifest.get("hashed_file_count", 0),
            "skipped_large_file_count": recovered_manifest.get("skipped_large_file_count", 0),
            "truncated": bool(recovered_manifest.get("truncated", False)),
        },
        "run_output_status": output_status,
        "provenance_profile": provenance_profile,
        "vsc_workflow_handoff": vsc_handoff,
        "stage_control_contract": stage_control,
        "stages": stages,
        "large_data_controls": {
            "direct_image_hash_limit_bytes": DIRECT_IMAGE_HASH_LIMIT_BYTES,
            "bounded_recovered_root_manifest": True,
            "cursor_table_required_for_gui": True,
            "virtualized_table_required_for_gui": True,
            "checkpoint_resume_profile": (resume_status or {}).get("profile_version"),
        },
        "reportability_decision": image_reportability_decision(
            22,
            blockers=blockers,
            failed_validation_matrix_ids=["#22-native-commercial-parser"],
            details={
                "source_integrity": source_integrity or {},
                "image_trusted_diff": {"status": "not-attached"},
            },
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": blockers,
        "operator_next_steps": [
            "Run against a real Windows 11 E01 with libewf/Sleuth Kit or a trusted export.",
            "Attach ewfverify/mmls/tsk_recover or vendor transcripts and trusted-tool diff output.",
            "Mount/export any VSC snapshots read-only, then run vsc-discover, vsc-compare, and vsc-extract against the recovered current root.",
            "Use review/source viewer citations before report export.",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload


def build_e01_provenance_profile(
    *,
    source_path: Path,
    source_integrity: Mapping[str, object] | None,
    segment_set_profile: Mapping[str, object] | None,
    tool_preflight: Sequence[Mapping[str, object]] | None,
    partition_selection: Mapping[str, object] | None,
    partition_table: Sequence[Mapping[str, object]] | None,
    command_history: Sequence[Mapping[str, object]] | None,
    recovered_root_manifest: Mapping[str, object] | None,
    resume_status: Mapping[str, object] | None,
    run_outputs: Mapping[str, object] | None = None,
) -> dict[str, object]:
    output_rows: list[dict[str, object]] = []
    for key, value in dict(run_outputs or {}).items():
        path = Path(str(value))
        row: dict[str, object] = {"key": str(key), "path": str(path), "exists": path.is_file()}
        if path.is_file():
            try:
                stat_result = path.stat()
                row.update({"size_bytes": stat_result.st_size, "sha256": compute_sha256(path)})
            except OSError as exc:
                row.update({"hash_status": "unavailable", "error": str(exc)})
        output_rows.append(row)
    command_rows = [
        {
            "purpose": str(row.get("purpose") or ""),
            "command": list(row.get("command") or []),
            "returncode": row.get("returncode"),
            "stdout_sha256": hashlib.sha256(str(row.get("stdout_preview") or "").encode("utf-8")).hexdigest()
            if row.get("stdout_preview")
            else "",
            "stderr_sha256": hashlib.sha256(str(row.get("stderr_preview") or "").encode("utf-8")).hexdigest()
            if row.get("stderr_preview")
            else "",
        }
        for row in command_history or []
        if isinstance(row, Mapping)
    ]
    profile: dict[str, object] = {
        "profile_version": "e01-provenance-profile-v1",
        "checklist_item": 7,
        "qc_gap_id": "#7",
        "source_image": {
            "path": str(source_path),
            "name": source_path.name,
            "sha256": (source_integrity or {}).get("sha256"),
            "hash_status": (source_integrity or {}).get("hash_status", "not-recorded"),
            "size_bytes": (source_integrity or {}).get("size"),
        },
        "segment_set": {
            "profile_version": (segment_set_profile or {}).get("profile_version"),
            "segment_count": (segment_set_profile or {}).get("segment_count", 0),
            "selected_is_first_segment": (segment_set_profile or {}).get("selected_is_first_segment"),
            "warnings": list((segment_set_profile or {}).get("warnings") or []),
        },
        "selected_partition": {
            "selected_start_sector": (partition_selection or {}).get("selected_start_sector"),
            "selected_byte_offset": (partition_selection or {}).get("selected_byte_offset"),
            "selected_filesystem_guess": (partition_selection or {}).get("selected_filesystem_guess"),
            "partition_table_row_count": len(list(partition_table or [])),
        },
        "tool_versions": [
            {
                "tool": str(row.get("tool") or ""),
                "path": row.get("path"),
                "available": bool(row.get("available")),
                "version": row.get("version"),
                "version_attempts": list(row.get("version_attempts") or []),
            }
            for row in tool_preflight or []
            if isinstance(row, Mapping)
        ],
        "command_history": command_rows,
        "recovered_root": {
            "profile_version": (recovered_root_manifest or {}).get("profile_version"),
            "root": (recovered_root_manifest or {}).get("root"),
            "visited_file_count": (recovered_root_manifest or {}).get("visited_file_count", 0),
            "hashed_file_count": (recovered_root_manifest or {}).get("hashed_file_count", 0),
            "truncated": bool((recovered_root_manifest or {}).get("truncated", False)),
        },
        "run_outputs": output_rows,
        "resume_status": dict(resume_status or {}),
        "read_only_posture": {
            "source_mutation_allowed": False,
            "writes_to_stage_or_output_only": True,
            "provenance_required_before_report": True,
        },
    }
    profile["manifest_sha256"] = stable_manifest_sha256(profile)
    return profile
