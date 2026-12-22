"""Known-answer manifest and report-grade validation plan for E01/Ex01."""

from __future__ import annotations

import json
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path

from .contract import E01_REPORT_GRADE_BLOCKERS, stable_manifest_sha256
from .reportability import (
    image_core_accuracy_gates,
    image_reportability_decision,
    image_validation_matrix,
)
from .segments import (
    build_e01_intake_profile,
    build_e01_segment_set_profile,
    describe_source_integrity,
    is_e01_path,
)
from .tools import E01_VALIDATION_TOOLS

E01_REPORT_GRADE_VALIDATION_PLAN_VERSION = "e01-ex01-report-grade-validation-plan-v1"


def build_windows11_e01_known_answer_manifest(
    source_path: Path,
    *,
    case_id: str = "windows11-e01-known-answer",
    expected_partition_start_sector: int | None = None,
    expected_artifacts: Sequence[str] | None = None,
    validation_commands: Sequence[str] | None = None,
) -> dict[str, object]:
    source = source_path.expanduser().resolve()
    source_integrity = describe_source_integrity(source)
    segment_profile = build_e01_segment_set_profile(source) if source.is_file() and is_e01_path(source) else {
        "profile_version": "ewf-segment-set-v1",
        "selected_segment": str(source),
        "segment_count": 0,
        "segments": [],
        "warnings": ["source image is missing or is not a supported E01/Ex01 path"],
        "validation_status": "missing-or-unsupported",
    }
    intake_profile = build_e01_intake_profile(
        source,
        source_integrity=source_integrity,
        segment_set_profile=segment_profile,
    )
    expected_artifact_rows = [
        {
            "id": f"artifact-{index + 1:03d}",
            "description": str(item),
            "required": True,
            "validation_status": "not-run",
        }
        for index, item in enumerate(expected_artifacts or [])
        if str(item).strip()
    ]
    validation_command_values = list(default_windows11_e01_validation_commands(source))
    validation_command_values.extend(
        str(command)
        for command in validation_commands or []
        if str(command).strip() and str(command) not in validation_command_values
    )
    command_rows = [
        {
            "id": f"validation-command-{index + 1:03d}",
            "command": str(command),
            "purpose": "known-answer-validation",
            "status": "not-run",
        }
        for index, command in enumerate(validation_command_values)
        if str(command).strip()
    ]
    partition_rows = []
    if expected_partition_start_sector is not None:
        partition_rows.append(
            {
                "start_sector": expected_partition_start_sector,
                "expected_filesystem": "NTFS or analyst-confirmed Windows filesystem",
                "required": True,
                "validation_status": "not-run",
            }
        )
    details = {
        "source_path": str(source),
        "source_integrity": source_integrity,
        "segment_set_profile": segment_profile,
        "partition_start_sector": expected_partition_start_sector,
        "command_history": command_rows,
        "warnings": segment_profile.get("warnings", []),
        "limitations": E01_REPORT_GRADE_BLOCKERS,
    }
    validation_matrix = image_validation_matrix(
        gap_id="#22",
        source_integrity=source_integrity.get("hash_status") in {"computed", "deferred-large-source"},
        tool_preflight=False,
        partition_table=bool(partition_rows),
        command_history=bool(command_rows),
        native_complete=False,
    )
    payload: dict[str, object] = {
        "schema": "rapidforensic-windows11-e01-known-answer-manifest-v1",
        "compatible_known_answer_schema": "rapidtriage-known-answer-manifest-v1",
        "case_id": case_id,
        "name": f"{case_id} Windows 11 E01 known-answer manifest",
        "status": "draft-needs-execution",
        "commercial_grade_ready": False,
        "generated_for": {
            "workflow": "Windows 11 E01 single-case validation",
            "backlog_items": [22],
            "commercial_gap_ids": ["#22"],
        },
        "source_image": {
            "path": str(source),
            "name": source.name,
            "exists": source.is_file(),
            "is_supported_e01": is_e01_path(source),
            "integrity": source_integrity,
            "segment_set_profile": segment_profile,
            "intake_profile": intake_profile,
        },
        "expected": {
            "partitions": partition_rows,
            "high_value_artifacts": expected_artifact_rows,
            "minimum_workflow_outputs": [
                "dependency preflight",
                "partition table and selected offset",
                "read-only extraction command history",
                "artifact collection summary",
                "search/review/report bundle metadata",
            ],
        },
        "validation_commands": command_rows,
        "report_grade_validation_plan": build_e01_report_grade_validation_plan(
            source,
            case_id=case_id,
            expected_partition_start_sector=expected_partition_start_sector,
            expected_artifacts=expected_artifacts,
            validation_commands=validation_commands,
            source_integrity=source_integrity,
            segment_set_profile=segment_profile,
        ),
        "trusted_diff_targets": [
            "libewf/ewfverify source integrity transcript",
            "mmls partition table transcript",
            "tsk_recover or trusted export manifest",
            "RapidForensic run summary",
            "selected trusted suite export log when direct extraction is unavailable",
        ],
        "required_evidence_slots": {
            "source_image_hash": "Full E01/Ex01 acquisition hash or deferred-large-source acquisition hash record.",
            "segment_set_inventory": "All EWF split segments with path, size, order, and missing-segment warnings.",
            "partition_assertions": "Expected Windows partition start sector and filesystem description.",
            "artifact_assertions": "Expected EVTX/Registry/MFT/USN/browser/document rows for this case.",
            "command_transcripts": "Tool versions, commands, stdout/stderr, and exit codes for extraction and validation.",
            "report_bundle": "Generated report/manifest hashes and citation coverage after the smoke run.",
        },
        "validation_matrix": validation_matrix,
        "core_accuracy_gates": image_core_accuracy_gates(22, details),
        "commercial_grade_blockers": list(E01_REPORT_GRADE_BLOCKERS),
        "reportability_decision": image_reportability_decision(
            22,
            blockers=E01_REPORT_GRADE_BLOCKERS,
            failed_validation_matrix_ids=[
                str(item.get("id"))
                for item in validation_matrix
                if isinstance(item, Mapping) and not item.get("passed")
            ],
            details=details,
        ),
        "operator_next_steps": [
            "Fill expected high-value artifacts from a trusted baseline case review.",
            "Run the validation commands and attach command transcripts plus output hashes.",
            "Diff extracted artifacts against trusted parser/export outputs before changing status to pass.",
            "Keep this manifest with the case validation package and cite it in commercial-readiness input.",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload


def default_windows11_e01_validation_commands(source: Path) -> list[str]:
    source_arg = str(source)
    return [
        f"rapidtriage e01-hash {json.dumps(source_arg)} --output-dir rapidforensic-e01-validation/source-hash --json",
        f"rapidtriage evidence {json.dumps(source_arg)} --json",
        f"rapidtriage run {json.dumps(source_arg)} --mode hacking --output-dir rapidforensic-e01-smoke --read-only",
        "rapidtriage image-workflow-validate --item-number 22 --rapid-output rapidforensic-e01-smoke/run/rapidtriage-e01.json --trusted-output rapidforensic-e01-validation/trusted-e01-workflow.csv --trusted-tool ewfverify --output rapidforensic-e01-validation/e01-trusted-diff.json --json",
        "rapidtriage commercial-readiness --json",
    ]


def build_e01_report_grade_validation_plan(
    source_path: Path,
    *,
    case_id: str = "windows11-e01-validation",
    output_dir: Path | str | None = None,
    expected_partition_start_sector: int | None = None,
    expected_artifacts: Sequence[str] | None = None,
    validation_commands: Sequence[str] | None = None,
    source_integrity: Mapping[str, object] | None = None,
    segment_set_profile: Mapping[str, object] | None = None,
    tool_preflight: Sequence[Mapping[str, object]] | None = None,
    preflight_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Create the #22 report-grade validation handoff.

    The plan is executable guidance: it tells the analyst which machine-readable
    artifacts to produce before E01/Ex01 output can be cited as report-grade.
    It does not mark #22 commercial-grade by itself.
    """

    source = source_path.expanduser().resolve()
    output_root = Path(output_dir).expanduser().resolve() if output_dir else Path("rapidforensic-e01-validation")
    expected_artifact_rows = [
        {
            "id": f"expected-artifact-{index + 1:03d}",
            "description": str(item),
            "status": "pending-trusted-comparison",
        }
        for index, item in enumerate(expected_artifacts or [])
        if str(item).strip()
    ]
    segment_profile = dict(segment_set_profile or {})
    integrity = dict(source_integrity or {})
    preflight = dict(preflight_summary or {})
    tool_rows = [dict(row) for row in tool_preflight or []]
    smoke_argv = [
        "rapidtriage",
        "e01-smoke",
        str(source),
        "--output-dir",
        str(output_root / "smoke"),
        "--case-id",
        case_id,
    ]
    if expected_partition_start_sector is not None:
        smoke_argv.extend(["--expected-partition-start-sector", str(expected_partition_start_sector)])
    command_rows = [
        _e01_validation_command(
            "source-full-hash",
            ["rapidtriage", "e01-hash", str(source), "--output-dir", str(output_root / "source-hash"), "--json"],
            purpose="Compute full source-image hashes with checkpoint evidence.",
            expected_output=str(output_root / "source-hash" / "e01-streaming-hash.json"),
        ),
        _e01_validation_command(
            "dependency-preflight",
            ["rapidtriage", "evidence", str(source), "--output", str(output_root / "rapidtriage-evidence-preflight.json"), "--json"],
            purpose="Record E01 adapter, dependency versions, segment inventory, and blocker guidance.",
            expected_output=str(output_root / "rapidtriage-evidence-preflight.json"),
        ),
        _e01_validation_command(
            "trusted-ewfverify",
            ["ewfverify", str(source)],
            purpose="Preserve libewf/acquisition validation transcript for source integrity comparison.",
            expected_output=str(output_root / "ewfverify-transcript.txt"),
            trusted_tool=True,
        ),
        _e01_validation_command(
            "workflow-smoke",
            smoke_argv,
            purpose="Run the end-to-end smoke workflow and preserve stage status, extraction, analysis, and report outputs.",
            expected_output=str(output_root / "smoke" / "rapidforensic-e01-smoke.json"),
        ),
        _e01_validation_command(
            "trusted-workflow-diff",
            [
                "rapidtriage",
                "image-workflow-validate",
                "--item-number",
                "22",
                "--rapid-output",
                str(output_root / "smoke" / "run" / "rapidtriage-e01.json"),
                "--trusted-output",
                str(output_root / "trusted-e01-workflow.csv"),
                "--trusted-tool",
                "ewfverify",
                "--output",
                str(output_root / "e01-trusted-diff.json"),
                "--json",
            ],
            purpose="Compare RapidForensic source/partition/recovered-file provenance against trusted workflow rows.",
            expected_output=str(output_root / "e01-trusted-diff.json"),
            trusted_tool=True,
        ),
    ]
    for index, command in enumerate(validation_commands or [], start=1):
        if not str(command).strip():
            continue
        command_rows.append(
            {
                "id": f"custom-validation-command-{index:03d}",
                "command": str(command),
                "argv": [],
                "purpose": "Analyst-provided known-answer validation command.",
                "expected_output": "",
                "status": "pending-run",
                "trusted_tool_required": False,
            }
        )
    evidence_slots = [
        {
            "id": "full-source-hash",
            "label": "Full E01/Ex01 source hash evidence",
            "status": "available-from-preflight" if integrity.get("hash_status") == "computed" else "pending-e01-hash-run",
            "required_before_report": True,
            "accepted_artifacts": ["e01-streaming-hash.json", "acquisition hash log", "ewfverify transcript"],
        },
        {
            "id": "segment-inventory",
            "label": "EWF segment inventory and order",
            "status": "complete" if segment_profile.get("segment_count") else "pending-source-scan",
            "required_before_report": True,
            "warnings": list(segment_profile.get("warnings") or []),
        },
        {
            "id": "dependency-version-matrix",
            "label": "libewf/Sleuth Kit path and version matrix",
            "status": "complete" if preflight.get("direct_extract_ready") and not preflight.get("version_unverified_tools") else "pending-preflight",
            "required_before_report": True,
            "tool_count": len(tool_rows),
            "optional_validation_tools": list(E01_VALIDATION_TOOLS),
        },
        {
            "id": "partition-and-recovery-diff",
            "label": "Trusted partition/recovered-file diff",
            "status": "pending-image-workflow-validate",
            "required_before_report": True,
            "required_fields": [
                "source_sha256",
                "selected_start_sector",
                "workflow",
                "segment_count",
                "segment_numbers",
                "recovered_file_count",
                "recovered_file_sha256",
            ],
        },
        {
            "id": "corrupt-encrypted-corpus",
            "label": "Malformed/corrupt/encrypted E01 corpus coverage",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["clean", "split", "missing-segment", "corrupt", "encrypted-or-locked"],
        },
        {
            "id": "platform-tool-matrix",
            "label": "macOS/Linux/Windows tool behavior matrix",
            "status": "external-run-required",
            "required_before_commercial_grade": True,
            "platforms": ["macOS", "Windows WSL2", "Linux"],
        },
    ]
    ready_slots = [slot["id"] for slot in evidence_slots if str(slot.get("status", "")).startswith(("complete", "available"))]
    blocker_slots = [
        slot["id"]
        for slot in evidence_slots
        if slot.get("required_before_report") and not str(slot.get("status", "")).startswith(("complete", "available"))
    ]
    payload: dict[str, object] = {
        "profile_version": E01_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 22,
        "gap_id": "#22",
        "case_id": case_id,
        "source_path": str(source),
        "output_root": str(output_root),
        "status": "report-validation-blocked" if blocker_slots else "ready-for-report-review",
        "commercial_grade_ready": False,
        "expected_partition_start_sector": expected_partition_start_sector,
        "expected_artifacts": expected_artifact_rows,
        "source_integrity": integrity,
        "segment_set_profile": segment_profile,
        "dependency_preflight": preflight,
        "tool_preflight": tool_rows,
        "validation_commands": command_rows,
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slots,
        "blocking_slot_ids": blocker_slots,
        "report_claim_boundary": (
            "This plan can make one E01/Ex01 case reviewable when all report-required slots pass; "
            "commercial-grade product claims still require external corpus and platform matrix evidence."
        ),
        "commercial_grade_blockers": list(E01_REPORT_GRADE_BLOCKERS),
        "operator_next_steps": [
            "Run source-full-hash and dependency-preflight first.",
            "Run trusted-ewfverify or preserve the acquisition suite validation transcript.",
            "Run workflow-smoke, then normalize trusted rows and run trusted-workflow-diff.",
            "Attach this plan, command transcripts, output hashes, and reviewer signoff to the validation package.",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload


def _e01_validation_command(
    command_id: str,
    argv: Sequence[str],
    *,
    purpose: str,
    expected_output: str,
    trusted_tool: bool = False,
) -> dict[str, object]:
    clean_argv = [str(item) for item in argv if str(item) != ""]
    return {
        "id": command_id,
        "argv": clean_argv,
        "command": " ".join(shlex.quote(item) for item in clean_argv),
        "purpose": purpose,
        "expected_output": expected_output,
        "status": "pending-run",
        "trusted_tool_required": trusted_tool,
    }
