from __future__ import annotations

import datetime as dt
import json
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path

from .atomic_files import atomic_write_text
from .audit import compute_sha256
from .docs import write_result
from .e01 import (
    build_e01_report_grade_validation_plan,
    build_windows11_e01_known_answer_manifest,
    e01_failure_guidance,
    is_e01_path,
)
from .evidence import identify_evidence
from .run import RunModeError, run_triage_mode

E01_SMOKE_PROFILE_VERSION = "windows11-e01-end-to-end-smoke-v1"
E01_SMOKE_OUTPUT_NAME = "rapidforensic-e01-smoke.json"
E01_KNOWN_ANSWER_OUTPUT_NAME = "windows11-e01-known-answer.json"
E01_EVIDENCE_PREFLIGHT_OUTPUT_NAME = "rapidtriage-evidence-preflight.json"
E01_STAGE_STATUS_OUTPUT_NAME = "rapidforensic-e01-workflow-stage-status.json"
E01_VALIDATION_PLAN_OUTPUT_NAME = "rapidforensic-e01-validation-plan.json"
E01_STAGE_STATUS_RUN_OUTPUT_KEY = "e01_smoke_stage_status"
E01_STAGE_STATUS_RUN_COPY_NAME = "rapidforensic-e01-smoke-stage-status.json"
EWF_HEADER_SIGNATURES = (b"EVF\t\r\n\xff\x00", b"EVF2\r\n\x81\x00")


def register_stage_status_with_run(run_dir: Path, stage_status_path: Path) -> Path | None:
    """Copy the E01 smoke stage-status sidecar into the run output dir.

    The workbench only serves files registered in the run summary's
    ``outputs`` map (RunJobStore.read_output validates every name against
    that map and confines reads to the run output dir). Copying the
    stage-status file into ``run_dir`` and appending its relative name to
    the summary's ``outputs`` map makes the stage status reachable through
    the existing ``/api/runs/{run_id}/outputs/e01_smoke_stage_status``
    endpoints without weakening any path validation.
    """
    if not stage_status_path.is_file():
        return None
    copy_path = run_dir / E01_STAGE_STATUS_RUN_COPY_NAME
    if stage_status_path != copy_path:
        shutil.copyfile(stage_status_path, copy_path)
    summary_path = run_dir / "rapidtriage-run-summary.json"
    if not summary_path.is_file():
        return copy_path
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return copy_path
    outputs = summary.get("outputs")
    if not isinstance(outputs, dict):
        outputs = {}
    outputs[E01_STAGE_STATUS_RUN_OUTPUT_KEY] = E01_STAGE_STATUS_RUN_COPY_NAME
    summary["outputs"] = outputs
    atomic_write_text(summary_path, json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return copy_path


def _evidence_preflight_stage_status(source: Path, evidence: Mapping[str, object]) -> tuple[str, list[str]]:
    warnings: list[str] = []
    if not evidence.get("supported"):
        return "blocked", warnings
    if str(evidence.get("detected_format") or "").lower() in {"e01", "ex01"} and source.is_file():
        try:
            with source.open("rb") as handle:
                header = handle.read(8)
        except OSError as exc:
            return "blocked", [f"EWF header could not be read: {exc}"]
        if header not in EWF_HEADER_SIGNATURES:
            warnings.append("EWF header signature is not recognized; treat this source as malformed until validated.")
            return "blocked", warnings
    return "complete", warnings


def _output_status(path: Path) -> dict[str, object]:
    status: dict[str, object] = {
        "path": str(path),
        "exists": path.is_file(),
    }
    if path.is_file():
        stat = path.stat()
        status.update(
            {
                "size_bytes": stat.st_size,
                "sha256": compute_sha256(path),
            }
        )
    return status


def _stage(
    stage_id: str,
    name: str,
    status: str,
    *,
    output_path: Path | None = None,
    details: Mapping[str, object] | None = None,
    warnings: Sequence[str] | None = None,
) -> dict[str, object]:
    row: dict[str, object] = {
        "id": stage_id,
        "name": name,
        "status": status,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    if output_path is not None:
        row["output"] = _output_status(output_path)
    if details:
        row["details"] = dict(details)
    if warnings:
        row["warnings"] = list(warnings)
    return row


def _run_output_statuses(outputs: Mapping[str, object]) -> dict[str, object]:
    rows: dict[str, object] = {}
    for key, value in outputs.items():
        if isinstance(value, str):
            rows[key] = _output_status(Path(value))
    return rows


def run_windows11_e01_smoke(
    source: Path,
    *,
    output_dir: Path,
    case_id: str = "windows11-e01-smoke",
    mode: str = "hacking",
    input_kind: str | None = None,
    expected_partition_start_sector: int | None = None,
    expected_artifacts: Sequence[str] | None = None,
    validation_commands: Sequence[str] | None = None,
    execute: bool = True,
    read_only: bool = True,
    resume: bool = False,
    max_file_count: int = 0,
    max_extract_size_bytes: int = 0,
    memory_cap_bytes: int = 0,
) -> dict[str, object]:
    """Build a single-case E01 workflow smoke report with honest blockers.

    The smoke report is intentionally broader than extraction: it preserves the
    known-answer draft, evidence adapter preflight, attempted end-to-end run, and
    report/checkpoint outputs so an analyst can see where the workflow breaks.
    """

    source = source.expanduser().resolve()
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    if not source.is_file():
        guidance = e01_failure_guidance(
            f"E01 smoke source must be an E01/Ex01 image file, not found as file: {source}"
            if source.exists()
            else f"E01 smoke source not found: {source}"
        )
        stage_status_payload: dict[str, object] = {
            "schema": "rapidforensic-e01-workflow-stage-status-v1",
            "profile_version": "windows11-e01-stage-status-v1",
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "case_id": case_id,
            "source_path": str(source),
            "status": "blocked",
            "read_only": read_only,
            "resume_requested": resume,
            "run_dir": str(output_dir / "run"),
            "stage_counts": {"total": 1, "complete": 0, "blocked": 1, "skipped": 0},
            "blocked_stage_ids": ["source-validation"],
            "stages": [
                _stage(
                    "source-validation",
                    "E01/Ex01 source image validation",
                    "blocked",
                    details={
                        "error": "source is not an image file",
                        "failure_guidance": guidance,
                    },
                )
            ],
            "checkpoint_resume_policy": {
                "resume_supported": True,
                "resume_requested": resume,
                "reuse_completed_extraction_stages_when_source_fingerprint_matches": True,
                "stage_status_sidecar": E01_STAGE_STATUS_OUTPUT_NAME,
            },
            "qc_links": {
                "known_answer_manifest": str(output_dir / E01_KNOWN_ANSWER_OUTPUT_NAME),
                "evidence_preflight": str(output_dir / E01_EVIDENCE_PREFLIGHT_OUTPUT_NAME),
                "validation_plan": str(output_dir / E01_VALIDATION_PLAN_OUTPUT_NAME),
                "smoke_report": str(output_dir / E01_SMOKE_OUTPUT_NAME),
            },
        }
        write_result(stage_status_payload, output_dir / E01_STAGE_STATUS_OUTPUT_NAME)
        payload: dict[str, object] = {
            "schema": "rapidforensic-e01-smoke-report-v1",
            "profile_version": E01_SMOKE_PROFILE_VERSION,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "case_id": case_id,
            "source_path": str(source),
            "mode": mode,
            "input_kind": input_kind,
            "status": "blocked",
            "stages": stage_status_payload["stages"],
            "stage_status": stage_status_payload,
            "known_answer_manifest": {},
            "evidence_preflight": {},
            "report_grade_validation_plan": {},
            "run_summary": {},
            "run_error": {
                "error": "source is not an image file",
                "failure_guidance": guidance,
                "run_dir": str(output_dir / "run"),
            },
            "outputs": {
                "stage_status": _output_status(output_dir / E01_STAGE_STATUS_OUTPUT_NAME),
                "smoke_report": {
                    "path": str(output_dir / E01_SMOKE_OUTPUT_NAME),
                    "exists": True,
                    "sha256": None,
                    "hash_note": "Self-referential smoke report hash is omitted; hash the saved file externally when packaging evidence.",
                },
            },
            "commercial_gap_ids": ["#22", "#64", "#85", "#90"],
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "The smoke source must be a real E01/Ex01 image file before any workflow stage can run.",
                "Known-answer assertions must be executed against a real Windows 11 E01 and trusted-tool outputs.",
                "Direct E01 extraction depends on libewf/Sleuth Kit availability and platform mount behavior.",
            ],
            "operator_next_steps": [
                "Point e01-smoke at an actual E01/Ex01 image file (not a folder or missing path).",
                "For folder evidence, use rapidtriage run with --input-kind folder instead.",
                "Attach trusted-tool diff output before claiming commercial-grade E01 support.",
            ],
        }
        write_result(payload, output_dir / E01_SMOKE_OUTPUT_NAME)
        return payload

    known_answer_path = output_dir / E01_KNOWN_ANSWER_OUTPUT_NAME
    evidence_path = output_dir / E01_EVIDENCE_PREFLIGHT_OUTPUT_NAME
    smoke_path = output_dir / E01_SMOKE_OUTPUT_NAME
    stage_status_path = output_dir / E01_STAGE_STATUS_OUTPUT_NAME
    validation_plan_path = output_dir / E01_VALIDATION_PLAN_OUTPUT_NAME
    run_dir = output_dir / "run"

    expected_artifacts = list(expected_artifacts or [])
    validation_commands = list(validation_commands or [])
    stages: list[dict[str, object]] = []

    known_answer = build_windows11_e01_known_answer_manifest(
        source,
        case_id=case_id,
        expected_partition_start_sector=expected_partition_start_sector,
        expected_artifacts=expected_artifacts,
        validation_commands=validation_commands,
    )
    write_result(known_answer, known_answer_path)
    stages.append(
        _stage(
            "known-answer-manifest",
            "Windows 11 E01 known-answer manifest",
            "complete",
            output_path=known_answer_path,
            details={
                "manifest_sha256": known_answer.get("manifest_sha256"),
                "commercial_grade_ready": known_answer.get("commercial_grade_ready"),
            },
        )
    )

    evidence = identify_evidence(source).to_dict()
    write_result(evidence, evidence_path)
    evidence_status, evidence_warnings = _evidence_preflight_stage_status(source, evidence)
    stages.append(
        _stage(
            "evidence-preflight",
            "Evidence adapter and dependency preflight",
            evidence_status,
            output_path=evidence_path,
            details={
                "adapter": evidence.get("adapter"),
                "detected_format": evidence.get("detected_format"),
                "missing_tools": evidence.get("missing_tools") or [],
                "support_level": evidence.get("support_level"),
            },
            warnings=evidence_warnings,
        )
    )

    validation_plan = build_e01_report_grade_validation_plan(
        source,
        case_id=case_id,
        output_dir=output_dir / "validation",
        expected_partition_start_sector=expected_partition_start_sector,
        expected_artifacts=expected_artifacts,
        validation_commands=validation_commands,
        source_integrity=evidence.get("source_integrity") if isinstance(evidence.get("source_integrity"), Mapping) else None,
        segment_set_profile=evidence.get("segment_set_profile") if isinstance(evidence.get("segment_set_profile"), Mapping) else None,
        tool_preflight=evidence.get("tool_preflight") if isinstance(evidence.get("tool_preflight"), list) else None,
        preflight_summary=evidence.get("preflight_summary") if isinstance(evidence.get("preflight_summary"), Mapping) else None,
    )
    write_result(validation_plan, validation_plan_path)
    stages.append(
        _stage(
            "report-grade-validation-plan",
            "Report-grade E01 validation evidence plan",
            "complete",
            output_path=validation_plan_path,
            details={
                "manifest_sha256": validation_plan.get("manifest_sha256"),
                "blocking_slot_ids": validation_plan.get("blocking_slot_ids", []),
            },
        )
    )

    run_payload: dict[str, object] | None = None
    run_error: dict[str, object] | None = None
    if execute:
        try:
            run_payload = run_triage_mode(
                source,
                mode=mode,
                output_dir=run_dir,
                input_kind=input_kind,
                read_only=read_only,
                max_extract_size_bytes=max_extract_size_bytes,
                max_file_count=max_file_count,
                memory_cap_bytes=memory_cap_bytes,
                e01_partition_start_sector=expected_partition_start_sector,
                resume=resume,
            )
            stages.append(
                _stage(
                    "triage-run",
                    "E01 extraction, artifact analysis, search indexes, and report",
                    "complete",
                    details={
                        "summary": run_payload.get("summary", {}),
                        "outputs": _run_output_statuses(run_payload.get("outputs", {})),
                    },
                )
            )
        except (RunModeError, OSError, ValueError) as exc:
            raw_error = str(exc)
            guidance = e01_failure_guidance(raw_error) if is_e01_path(source) else {"raw_error": raw_error}
            run_error = {
                "error": raw_error,
                "failure_guidance": guidance,
                "run_dir": str(run_dir),
            }
            stages.append(
                _stage(
                    "triage-run",
                    "E01 extraction, artifact analysis, search indexes, and report",
                    "blocked",
                    details=run_error,
                )
            )
    else:
        stages.append(
            _stage(
                "triage-run",
                "E01 extraction, artifact analysis, search indexes, and report",
                "skipped",
                details={"reason": "plan-only"},
            )
        )

    completed = run_payload is not None
    blocked = any(stage.get("status") == "blocked" for stage in stages)
    status = "complete" if completed else "blocked" if blocked else "planned"
    stage_status_payload: dict[str, object] = {
        "schema": "rapidforensic-e01-workflow-stage-status-v1",
        "profile_version": "windows11-e01-stage-status-v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "case_id": case_id,
        "source_path": str(source),
        "status": status,
        "read_only": read_only,
        "resume_requested": resume,
        "run_dir": str(run_dir),
        "stage_counts": {
            "total": len(stages),
            "complete": sum(1 for stage in stages if stage.get("status") == "complete"),
            "blocked": sum(1 for stage in stages if stage.get("status") == "blocked"),
            "skipped": sum(1 for stage in stages if stage.get("status") == "skipped"),
        },
        "blocked_stage_ids": [str(stage.get("id")) for stage in stages if stage.get("status") == "blocked"],
        "stages": stages,
        "checkpoint_resume_policy": {
            "resume_supported": True,
            "resume_requested": resume,
            "reuse_completed_extraction_stages_when_source_fingerprint_matches": True,
            "stage_status_sidecar": stage_status_path.name,
        },
        "qc_links": {
            "known_answer_manifest": str(known_answer_path),
            "evidence_preflight": str(evidence_path),
            "validation_plan": str(validation_plan_path),
            "smoke_report": str(smoke_path),
        },
    }
    write_result(stage_status_payload, stage_status_path)
    stage_status_run_copy: Path | None = None
    if run_payload is not None:
        stage_status_run_copy = register_stage_status_with_run(run_dir, stage_status_path)
        if stage_status_run_copy is not None:
            run_payload_outputs = run_payload.get("outputs")
            if isinstance(run_payload_outputs, dict):
                run_payload_outputs[E01_STAGE_STATUS_RUN_OUTPUT_KEY] = str(stage_status_run_copy)
    outputs: dict[str, object] = {
        "known_answer_manifest": _output_status(known_answer_path),
        "evidence_preflight": _output_status(evidence_path),
        "validation_plan": _output_status(validation_plan_path),
        "stage_status": _output_status(stage_status_path),
    }
    if stage_status_run_copy is not None:
        outputs["stage_status_run_copy"] = _output_status(stage_status_run_copy)
    if run_payload and isinstance(run_payload.get("outputs"), Mapping):
        outputs["run"] = _run_output_statuses(run_payload["outputs"])

    payload: dict[str, object] = {
        "schema": "rapidforensic-e01-smoke-report-v1",
        "profile_version": E01_SMOKE_PROFILE_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "case_id": case_id,
        "source_path": str(source),
        "mode": mode,
        "input_kind": input_kind,
        "status": status,
        "stages": stages,
        "stage_status": stage_status_payload,
        "known_answer_manifest": known_answer,
        "evidence_preflight": evidence,
        "report_grade_validation_plan": validation_plan,
        "run_summary": run_payload.get("summary", {}) if run_payload else {},
        "run_error": run_error,
        "outputs": outputs,
        "commercial_gap_ids": ["#22", "#64", "#85", "#90"],
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "Known-answer assertions must be executed against a real Windows 11 E01 and trusted-tool outputs.",
            "Direct E01 extraction depends on libewf/Sleuth Kit availability and platform mount behavior.",
            "Report citations still require reviewer validation against original source paths, offsets, and hashes.",
        ],
        "operator_next_steps": [
            "Run this command against the real Windows 11 E01 on the target workstation.",
            "If triage-run is blocked, follow failure_guidance and rerun with --resume.",
            "Attach trusted-tool diff output before claiming commercial-grade E01 support.",
        ],
    }
    payload["outputs"]["smoke_report"] = {
        "path": str(smoke_path),
        "exists": True,
        "sha256": None,
        "hash_note": "Self-referential smoke report hash is omitted; hash the saved file externally when packaging evidence.",
    }
    write_result(payload, smoke_path)
    return payload
