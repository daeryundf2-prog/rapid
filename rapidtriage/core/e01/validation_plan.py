"""Report-grade validation plan for E01/Ex01."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from .contract import E01_REPORT_GRADE_BLOCKERS, stable_manifest_sha256
from .segments import single_complete_segment
from .tools import E01_VALIDATION_TOOLS
from .workflow_records import (
    expected_comparison_rows,
    split_evidence_slots,
    trusted_workflow_diff_command,
    validation_command,
)

E01_REPORT_GRADE_VALIDATION_PLAN_VERSION = "e01-ex01-report-grade-validation-plan-v1"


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
    expected_artifact_rows = expected_comparison_rows("expected-artifact", expected_artifacts)
    segment_profile = dict(segment_set_profile or {})
    integrity = dict(source_integrity or {})
    preflight = dict(preflight_summary or {})
    tool_rows = [dict(row) for row in tool_preflight or []]
    run_argv = ["rapidtriage", "run", str(source), "--mode", "hacking", "--output-dir", str(output_root / "run"), "--read-only"]
    if expected_partition_start_sector is not None:
        run_argv.extend(["--e01-partition-start-sector", str(expected_partition_start_sector)])
    command_rows = [
        validation_command(
            "source-full-hash",
            ["rapidtriage", "e01-hash", str(source), "--output-dir", str(output_root / "source-hash"), "--json"],
            purpose="Compute full source-image hashes with checkpoint evidence.",
            expected_output=str(output_root / "source-hash" / "e01-streaming-hash.json"),
        ),
        validation_command(
            "dependency-preflight",
            ["rapidtriage", "evidence", str(source), "--output", str(output_root / "rapidtriage-evidence-preflight.json"), "--json"],
            purpose="Record E01 adapter, dependency versions, segment inventory, and blocker guidance.",
            expected_output=str(output_root / "rapidtriage-evidence-preflight.json"),
        ),
        validation_command(
            "trusted-ewfverify",
            ["ewfverify", str(source)],
            purpose="Preserve libewf/acquisition validation transcript for source integrity comparison.",
            expected_output=str(output_root / "ewfverify-transcript.txt"),
            trusted_tool=True,
        ),
        validation_command(
            "workflow-run",
            run_argv,
            purpose="Process the image end to end and keep the extraction, analysis and report outputs.",
            expected_output=str(output_root / "run" / "rapidtriage-run-summary.json"),
        ),
        trusted_workflow_diff_command(
            22,
            rapid_output=output_root / "run" / "rapidtriage-e01.json",
            trusted_output=output_root / "trusted-e01-workflow.csv",
            trusted_tool="ewfverify",
            output=output_root / "e01-trusted-diff.json",
            purpose="Compare RapidForensic source/partition/recovered-file provenance against trusted workflow rows.",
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
            # WHY: a caller-supplied "computed" digest of a split EWF set covers one segment file, not the evidence.
            "status": "available-from-preflight"
            if integrity.get("hash_status") == "computed" and single_complete_segment(segment_profile)
            else "pending-e01-hash-run",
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
    ready_slots, blocker_slots = split_evidence_slots(evidence_slots)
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
            "Run workflow-run, then normalize trusted rows and run trusted-workflow-diff.",
            "Attach this plan, command transcripts, output hashes, and reviewer signoff to the validation package.",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload
