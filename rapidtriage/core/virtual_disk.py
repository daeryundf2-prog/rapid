from __future__ import annotations

import json
import shutil
import struct
import subprocess
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .disk_image import (
    DiskImageExtractionError,
    DiskImageExtractionResult,
    claim_raw_extraction_folder,
    extract_raw_image_to_directory,
    missing_raw_image_tools,
)
from .e01 import (
    TSK_RECOVER_SCOPE_FLAGS,
    build_tsk_recover_recovery_scope,
    collect_tool_preflight,
    command_record,
    default_runner,
    describe_source_integrity,
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_report_grade_assessment,
    image_reportability_decision,
    image_validation_matrix,
    run_sized_command,
    stable_manifest_sha256,
)
from .e01.contract import CommandRunner, ToolResolver
from .e01.workflow_records import (
    artifact_analysis_stage,
    classify_run_outputs,
    expected_comparison_rows,
    recovered_file_count,
    sector_offset_arguments,
    split_evidence_slots,
    table_sector_size,
    trusted_workflow_diff_command,
    validation_command,
)
from .extraction_failures import default_stream_runner
from .failures import missing_tools_error
from .virtual_disk_references import disk_references

VIRTUAL_DISK_SUFFIXES = (".vhd", ".vhdx", ".vmdk", ".vdi", ".xva", ".qcow", ".qcow2")
QEMU_CONVERTIBLE_SUFFIXES = (".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow", ".qcow2")
VIRTUAL_DISK_REQUIRED_TOOLS = ("qemu-img", "mmls", "tsk_recover")
VIRTUAL_DISK_WORKFLOW_MANIFEST_VERSION = "virtual-disk-integrated-workflow-manifest-v1"
VIRTUAL_DISK_REPORT_GRADE_VALIDATION_PLAN_VERSION = "virtual-disk-report-grade-validation-plan-v1"
VIRTUAL_DISK_NATIVE_CAPABILITIES = {
    "qemu_img_raw_conversion": True,
    "source_integrity_preflight": True,
    "converted_raw_integrity_preflight": True,
    "nested_raw_sleuthkit_recovery": True,
    "command_history_capture": True,
    "snapshot_chain_validation": False,
    "differencing_disk_resolution": False,
    "hypervisor_metadata_decode": False,
    "xva_direct_extraction": False,
    "large_known_answer_validation_corpus": False,
}
VIRTUAL_DISK_REPORT_GRADE_BLOCKERS = [
    "snapshot-chain-validation-not-implemented",
    "differencing-disk-resolution-not-implemented",
    "hypervisor-metadata-decoding-not-implemented",
    "xva-direct-extraction-not-implemented",
    "encrypted-compressed-corrupt-vm-disk-validation-required",
    "qemu-img-version-matrix-required",
    "large-virtual-disk-known-answer-corpus-required",
]


class VirtualDiskExtractionError(RuntimeError):
    """Raised when a virtual disk cannot be converted and recovered."""


@dataclass(frozen=True)
class VirtualDiskExtractionResult:
    source_path: Path
    stage_dir: Path
    converted_raw_path: Path
    raw_result: DiskImageExtractionResult
    conversion_tool: str
    source_integrity: dict[str, object] = field(default_factory=dict)
    converted_raw_integrity: dict[str, object] = field(default_factory=dict)
    tool_preflight: tuple[dict[str, object], ...] = ()
    command_history: tuple[dict[str, object], ...] = ()
    warnings: tuple[str, ...] = ()
    virtual_disk_chain_profile: dict[str, object] = field(default_factory=dict)
    qemu_img_info_profile: dict[str, object] = field(default_factory=dict)
    commercial_grade_ready: bool = False

    @property
    def extract_dir(self) -> Path:
        return self.raw_result.extract_dir

    def to_dict(self) -> dict[str, object]:
        raw_extraction = self.raw_result.to_dict()
        command_history = [*self.command_history, *self.raw_result.command_history]
        return {
            "command": "virtual-disk-extract",
            "source_path": str(self.source_path),
            "stage_dir": str(self.stage_dir),
            "converted_raw_path": str(self.converted_raw_path),
            "extract_dir": str(self.extract_dir),
            "conversion_tool": self.conversion_tool,
            "raw_extraction": raw_extraction,
            "tools": list(VIRTUAL_DISK_REQUIRED_TOOLS),
            "source_integrity": self.source_integrity,
            "converted_raw_integrity": self.converted_raw_integrity,
            "tool_preflight": list(self.tool_preflight),
            "command_history": list(self.command_history),
            "warnings": list(self.warnings),
            "virtual_disk_chain_profile": self.virtual_disk_chain_profile,
            "qemu_img_info_profile": self.qemu_img_info_profile,
            "virtual_disk_workflow_manifest": build_virtual_disk_integrated_workflow_manifest(
                source_path=self.source_path,
                converted_raw_path=self.converted_raw_path,
                raw_result=self.raw_result,
                conversion_tool=self.conversion_tool,
                source_integrity=self.source_integrity,
                converted_raw_integrity=self.converted_raw_integrity,
                tool_preflight=self.tool_preflight,
                command_history=self.command_history,
                warnings=self.warnings,
                virtual_disk_chain_profile=self.virtual_disk_chain_profile,
                qemu_img_info_profile=self.qemu_img_info_profile,
                run_outputs=None,
                status_context="extraction-result",
            ),
            "report_grade_validation_plan": build_virtual_disk_report_grade_validation_plan(
                self.source_path,
                converted_raw_path=self.converted_raw_path,
                output_dir=self.stage_dir / "report-grade-validation",
                expected_partition_start_sector=self.raw_result.partition_start_sector,
                source_integrity=self.source_integrity,
                converted_raw_integrity=self.converted_raw_integrity,
                tool_preflight=self.tool_preflight,
                qemu_img_info_profile=self.qemu_img_info_profile,
                virtual_disk_chain_profile=self.virtual_disk_chain_profile,
                command_history=command_history,
                partition_table=self.raw_result.partition_table,
                recovered_root_manifest=self.raw_result.recovered_root_manifest,
                recovery_mode=self.raw_result.recovery_mode,
            ),
            "commercial_grade_ready": self.commercial_grade_ready,
            "commercial_gap_ids": ["#24"],
            "validation_matrix": image_validation_matrix(
                gap_id="#24",
                source_integrity=bool(self.source_integrity),
                tool_preflight=bool(self.tool_preflight),
                partition_table=bool(self.raw_result.partition_table),
                command_history=bool(self.command_history) and bool(self.raw_result.command_history),
                native_complete=False,
            ),
            "core_accuracy_gates": image_core_accuracy_gates(
                24,
                {
                    "source_path": str(self.source_path),
                    "source_integrity": self.source_integrity,
                    "converted_raw_path": str(self.converted_raw_path),
                    "converted_raw_integrity": self.converted_raw_integrity,
                    "tool_preflight": list(self.tool_preflight),
                    "partition_table": list(self.raw_result.partition_table),
                    "command_history": command_history,
                    "raw_extraction": raw_extraction,
                    "warnings": list(self.warnings),
                    "virtual_disk_chain_profile": self.virtual_disk_chain_profile,
                    "qemu_img_info_profile": self.qemu_img_info_profile,
                    "native_capabilities": dict(VIRTUAL_DISK_NATIVE_CAPABILITIES),
                    "limitations": VIRTUAL_DISK_REPORT_GRADE_BLOCKERS,
                },
            ),
            "image_report_grade_assessment": image_report_grade_assessment("#24", VIRTUAL_DISK_REPORT_GRADE_BLOCKERS),
            "commercial_uplift_evidence": image_commercial_uplift_evidence(
                24,
                {
                    "source_path": str(self.source_path),
                    "source_integrity": self.source_integrity,
                    "converted_raw_path": str(self.converted_raw_path),
                    "converted_raw_integrity": self.converted_raw_integrity,
                    "tool_preflight": list(self.tool_preflight),
                    "partition_table": list(self.raw_result.partition_table),
                    "command_history": command_history,
                    "raw_extraction": raw_extraction,
                    "warnings": list(self.warnings),
                    "virtual_disk_chain_profile": self.virtual_disk_chain_profile,
                    "qemu_img_info_profile": self.qemu_img_info_profile,
                    "limitations": VIRTUAL_DISK_REPORT_GRADE_BLOCKERS,
                },
            ),
            "native_capabilities": dict(VIRTUAL_DISK_NATIVE_CAPABILITIES),
            "commercial_grade_blockers": [
                "Virtual disk support depends on qemu-img conversion fidelity and installed Sleuth Kit recovery behavior.",
                "Snapshot chains, differencing disks, encryption, and hypervisor metadata are not fully validated natively.",
                "Large cross-format known-answer and corrupted-image validation is still required before commercial-grade claims.",
            ],
            "safety": {
                "read_only_source": True,
                "writes_to_stage_dir_only": True,
                "conversion_output": str(self.converted_raw_path),
            },
        }


def build_virtual_disk_integrated_workflow_manifest(
    *,
    source_path: Path,
    converted_raw_path: Path,
    raw_result: DiskImageExtractionResult,
    conversion_tool: str,
    source_integrity: dict[str, object] | None,
    converted_raw_integrity: dict[str, object] | None,
    tool_preflight: Sequence[dict[str, object]] | None,
    command_history: Sequence[dict[str, object]] | None,
    warnings: Sequence[str] | None,
    virtual_disk_chain_profile: dict[str, object] | None,
    qemu_img_info_profile: dict[str, object] | None,
    run_outputs: dict[str, object] | None = None,
    status_context: str = "extraction-result",
) -> dict[str, object]:
    tool_rows = [dict(row) for row in tool_preflight or []]
    command_rows = [dict(row) for row in command_history or []]
    chain_profile = dict(virtual_disk_chain_profile or {})
    info_profile = dict(qemu_img_info_profile or {})
    raw_payload = raw_result.to_dict()
    outputs = dict(run_outputs or {})
    output_status, analysis_outputs, report_outputs = classify_run_outputs(outputs, "virtual_disk")
    dependency_complete = bool(tool_rows) and all(row.get("available") for row in tool_rows)
    qemu_info_ok = info_profile.get("command_status") == "ok"
    conversion_complete = converted_raw_path.is_file() or bool(converted_raw_integrity)
    raw_extraction_complete = bool((raw_result.recovered_root_manifest or {}).get("visited_file_count")) or bool(raw_result.command_history)
    blockers = [
        "snapshot-chain-validation-not-implemented",
        "differencing-disk-resolution-not-implemented",
        "hypervisor-metadata-decoding-not-implemented",
        "virtual-disk-trusted-conversion-diff-required",
    ]
    stages = [
        {
            "id": "select-virtual-disk",
            "label": "Virtual disk selection",
            "status": "complete" if source_path.is_file() else "blocked",
            "evidence": {
                "source_path": str(source_path),
                "detected_format": chain_profile.get("detected_format") or source_path.suffix.lower().lstrip("."),
                "source_hash_status": (source_integrity or {}).get("hash_status", "not-recorded"),
            },
        },
        {
            "id": "chain-risk-review",
            "label": "Snapshot/differencing chain risk review",
            "status": "review-required" if chain_profile.get("warnings") or chain_profile.get("suspected_snapshot_or_differencing_member") else "complete",
            "evidence": {
                "chain_validation_status": chain_profile.get("chain_validation_status"),
                "suspected_snapshot_or_differencing_member": chain_profile.get("suspected_snapshot_or_differencing_member"),
                "backing_filename_present": info_profile.get("backing_filename_present"),
                "warnings": list(chain_profile.get("warnings") or []),
            },
        },
        {
            "id": "dependency-preflight",
            "label": "Dependency preflight",
            "status": "complete" if dependency_complete else "blocked",
            "evidence": {
                "required_tools": list(VIRTUAL_DISK_REQUIRED_TOOLS),
                "available_tools": [str(row.get("tool")) for row in tool_rows if row.get("available")],
                "missing_tools": [str(row.get("tool")) for row in tool_rows if not row.get("available")],
            },
        },
        {
            "id": "qemu-img-info",
            "label": "qemu-img metadata capture",
            "status": "complete" if qemu_info_ok else "review-required",
            "evidence": {
                "format": info_profile.get("format"),
                "virtual_size": info_profile.get("virtual_size"),
                "actual_size": info_profile.get("actual_size"),
                "parse_status": info_profile.get("parse_status"),
            },
        },
        {
            "id": "raw-conversion",
            "label": "Read-only raw conversion",
            "status": "complete" if conversion_complete else "blocked",
            "evidence": {
                "conversion_tool": conversion_tool,
                "converted_raw_path": str(converted_raw_path),
                "converted_hash_status": (converted_raw_integrity or {}).get("hash_status", "not-recorded"),
                "command_history_count": len(command_rows),
            },
        },
        {
            "id": "nested-raw-recovery",
            "label": "Nested RAW partition/filesystem recovery",
            "status": "complete" if raw_extraction_complete else "blocked",
            "evidence": {
                "raw_recovery_mode": raw_result.recovery_mode,
                "partition_start_sector": raw_result.partition_start_sector,
                "raw_command_history_count": len(raw_result.command_history),
            },
        },
        artifact_analysis_stage(output_status, analysis_outputs, extraction_complete=raw_extraction_complete),
        {
            "id": "review-report",
            "label": "Review and report export",
            "status": "complete" if report_outputs else ("ready-after-review" if analysis_outputs else "blocked"),
            "evidence": {
                "report_output_keys": sorted(report_outputs),
                "source_viewer_required": True,
                "trusted_conversion_diff_required": True,
            },
        },
    ]
    payload: dict[str, object] = {
        "profile_version": VIRTUAL_DISK_WORKFLOW_MANIFEST_VERSION,
        "item_number": 24,
        "gap_id": "#24",
        "status_context": status_context,
        "workflow_goal": "Virtual disks preserve source/chain risk, qemu-img info, raw conversion provenance, nested RAW recovery, downstream analysis, and report blockers in one contract.",
        "source_ref": {
            "path": str(source_path),
            "sha256": (source_integrity or {}).get("sha256"),
            "hash_status": (source_integrity or {}).get("hash_status"),
        },
        "converted_raw_ref": {
            "path": str(converted_raw_path),
            "sha256": (converted_raw_integrity or {}).get("sha256"),
            "hash_status": (converted_raw_integrity or {}).get("hash_status"),
        },
        "virtual_disk_chain_profile": chain_profile,
        "qemu_img_info_profile": info_profile,
        "raw_extraction_summary": {
            "recovery_mode": raw_result.recovery_mode,
            "partition_start_sector": raw_result.partition_start_sector,
            "partition_table_count": len(raw_result.partition_table),
            "recovered_file_count": (raw_result.recovered_root_manifest or {}).get("visited_file_count", 0),
            "raw_split_workflow_manifest_hash": (raw_payload.get("raw_split_workflow_manifest") or {}).get("manifest_sha256")
            if isinstance(raw_payload.get("raw_split_workflow_manifest"), dict)
            else None,
        },
        "run_output_status": output_status,
        "stages": stages,
        "large_data_controls": {
            "converted_raw_hash_limit_bytes": 128 * 1024 * 1024,
            "qemu_info_captured": bool(info_profile),
            "nested_raw_manifest_linked": bool(raw_payload.get("raw_split_workflow_manifest")),
            "cursor_table_required_for_gui": True,
            "virtualized_table_required_for_gui": True,
        },
        "reportability_decision": image_reportability_decision(
            24,
            blockers=blockers,
            failed_validation_matrix_ids=["#24-native-commercial-parser"],
            details={
                "source_integrity": source_integrity or {},
                "image_trusted_diff": {"status": "not-attached"},
            },
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": blockers,
        "warnings": list(warnings or []),
        "operator_next_steps": [
            "Attach qemu-img info/convert transcripts and trusted conversion diff evidence.",
            "Review backing-file/snapshot/differencing chain risk before reporting.",
            "Validate nested RAW recovery against a trusted virtual-disk workflow.",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload


def build_virtual_disk_report_grade_validation_plan(
    source_path: Path,
    *,
    converted_raw_path: Path | str | None = None,
    output_dir: Path | str | None = None,
    expected_partition_start_sector: int | None = None,
    expected_files: Sequence[str] | None = None,
    source_integrity: dict[str, object] | None = None,
    converted_raw_integrity: dict[str, object] | None = None,
    tool_preflight: Sequence[dict[str, object]] | None = None,
    qemu_img_info_profile: dict[str, object] | None = None,
    virtual_disk_chain_profile: dict[str, object] | None = None,
    command_history: Sequence[dict[str, object]] | None = None,
    partition_table: Sequence[dict[str, object]] | None = None,
    recovered_root_manifest: dict[str, object] | None = None,
    recovery_mode: str | None = None,
) -> dict[str, object]:
    """Create the #24 report-grade validation handoff for qemu-convertible VM disks."""

    source = source_path.expanduser().resolve()
    output_root = Path(output_dir).expanduser().resolve() if output_dir else Path("rapidforensic-virtual-disk-validation")
    converted_raw = (
        Path(converted_raw_path).expanduser().resolve()
        if converted_raw_path
        else output_root / "converted" / f"{source.stem}.raw"
    )
    source_row = dict(source_integrity or {})
    if not source_row and source.is_file():
        source_row = describe_source_integrity(source)
    converted_row = dict(converted_raw_integrity or {})
    if not converted_row and converted_raw.is_file():
        converted_row = describe_source_integrity(converted_raw)
    tool_rows = [dict(row) for row in tool_preflight or []]
    info_profile = dict(qemu_img_info_profile or {})
    chain_profile = dict(virtual_disk_chain_profile or build_virtual_disk_chain_profile(source))
    command_rows = [dict(row) for row in command_history or []]
    partition_rows = [dict(row) for row in partition_table or []]
    recovered_manifest = dict(recovered_root_manifest or {})
    expected_file_rows = expected_comparison_rows("expected-file", expected_files)
    validation_commands = _virtual_disk_validation_commands(
        source,
        converted_raw,
        output_root,
        offset=sector_offset_arguments(expected_partition_start_sector, table_sector_size(partition_rows)),
        converted_hashed=bool(converted_row.get("sha256")),
    )
    evidence_slots = _virtual_disk_evidence_slots(
        source_row=source_row,
        converted_row=converted_row,
        converted_raw=converted_raw,
        info_profile=info_profile,
        chain_profile=chain_profile,
        command_rows=command_rows,
        partition_rows=partition_rows,
        recovered_count=recovered_file_count(recovered_manifest),
        start_sector=expected_partition_start_sector,
    )
    ready_slots, blocker_slots = split_evidence_slots(evidence_slots)
    payload: dict[str, object] = {
        "profile_version": VIRTUAL_DISK_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 24,
        "gap_id": "#24",
        "source_path": str(source),
        "output_root": str(output_root),
        "converted_raw_path": str(converted_raw),
        "status": "report-validation-blocked" if blocker_slots else "ready-for-report-review",
        "commercial_grade_ready": False,
        "recovery_mode": recovery_mode or ("partition-offset" if expected_partition_start_sector is not None else "unknown"),
        "recovery_scope": build_tsk_recover_recovery_scope(),
        "expected_partition_start_sector": expected_partition_start_sector,
        "expected_files": expected_file_rows,
        "source_integrity": source_row,
        "converted_raw_integrity": converted_row,
        "tool_preflight": tool_rows,
        "qemu_img_info_profile": info_profile,
        "virtual_disk_chain_profile": chain_profile,
        "command_history": command_rows,
        "partition_table": partition_rows,
        "recovered_root_manifest": recovered_manifest,
        "validation_commands": validation_commands,
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slots,
        "blocking_slot_ids": blocker_slots,
        "chain_review_policy": {
            "single_base_disk": "qemu-img info must show no backing file and acquisition notes must not indicate snapshots.",
            "snapshot_or_differencing": "preserve all parent/backing files and hypervisor metadata before converting.",
            "manual_override": "allowed only when analyst records missing-parent limitation and trusted tool output.",
        },
        "report_claim_boundary": (
            "This plan can make one qemu-converted VM disk workflow reviewable when report-required slots pass; "
            "commercial-grade VM claims still require snapshot/differencing, hypervisor metadata, encrypted/compressed/corrupt, and large-corpus validation."
        ),
        "commercial_grade_blockers": list(VIRTUAL_DISK_REPORT_GRADE_BLOCKERS),
        "operator_next_steps": [
            "Run source-disk-hash, evidence-preflight, and qemu-img-info-json first.",
            "Preserve qemu-img conversion transcript and converted RAW hash before nested recovery.",
            "Preserve mmls/fsstat and tsk_recover transcripts from the converted RAW.",
            "Run trusted-workflow-diff before citing recovered paths, hashes, timestamps, or chain completeness.",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload


def _virtual_disk_validation_commands(
    source: Path,
    converted_raw: Path,
    output_root: Path,
    *,
    offset: Sequence[str],
    converted_hashed: bool,
) -> list[dict[str, object]]:
    nested_status = "pending-run" if converted_hashed else "pending-conversion"
    return [
        validation_command(
            "source-disk-hash",
            ["rapidtriage", "e01-hash", str(source), "--output-dir", str(output_root / "source-hash"), "--json"],
            purpose="Compute and preserve the original virtual disk source hash.",
            expected_output=str(output_root / "source-hash" / "e01-streaming-hash.json"),
        ),
        validation_command(
            "evidence-preflight",
            ["rapidtriage", "evidence", str(source), "--output", str(output_root / "rapidtriage-evidence-preflight.json"), "--json"],
            purpose="Record adapter readiness, chain-risk warnings, dependency versions, and unlock/recovery guidance.",
            expected_output=str(output_root / "rapidtriage-evidence-preflight.json"),
        ),
        validation_command(
            "qemu-img-info-json",
            ["qemu-img", "info", "--output=json", str(source)],
            purpose="Preserve qemu-img format, size, backing-file, compression/encryption, and chain metadata.",
            expected_output=str(output_root / "qemu-img-info.json"),
            trusted_tool=True,
        ),
        validation_command(
            "qemu-img-raw-conversion",
            ["qemu-img", "convert", "-O", "raw", str(source), str(converted_raw)],
            purpose="Create a read-only derived RAW working copy while preserving original virtual disk evidence.",
            expected_output=str(converted_raw),
            trusted_tool=True,
        ),
        validation_command(
            "converted-raw-hash",
            ["rapidtriage", "e01-hash", str(converted_raw), "--output-dir", str(output_root / "converted-raw-hash"), "--json"],
            purpose="Hash the derived RAW before nested partition/filesystem recovery.",
            expected_output=str(output_root / "converted-raw-hash" / "e01-streaming-hash.json"),
            status=nested_status,
        ),
        validation_command(
            "trusted-partition-enumeration",
            ["mmls", str(converted_raw)],
            purpose="Preserve Sleuth Kit partition transcript from the converted RAW.",
            expected_output=str(output_root / "mmls-converted-raw.txt"),
            trusted_tool=True,
            status=nested_status,
        ),
        validation_command(
            "trusted-filesystem-stats",
            ["fsstat", *offset, str(converted_raw)],
            purpose="Preserve filesystem metadata transcript for the selected converted-RAW partition.",
            expected_output=str(output_root / "fsstat-selected-filesystem.txt"),
            trusted_tool=True,
            status="pending-partition-selection" if not offset else "pending-run",
        ),
        validation_command(
            "read-only-recovery",
            [
                "tsk_recover",
                *TSK_RECOVER_SCOPE_FLAGS,
                *offset,
                str(converted_raw),
                str(output_root / "filesystem"),
            ],
            purpose="Recover supported filesystem content from the converted RAW with deleted-file expectations preserved.",
            expected_output=str(output_root / "filesystem"),
            trusted_tool=True,
            status=nested_status,
        ),
        trusted_workflow_diff_command(
            24,
            rapid_output=output_root / "rapidtriage-virtual-disk.json",
            trusted_output=output_root / "trusted-virtual-disk-workflow.csv",
            trusted_tool="qemu-img",
            output=output_root / "virtual-disk-trusted-diff.json",
            purpose="Compare source hash, qemu conversion provenance, selected partition, and recovered file hashes against trusted rows.",
        ),
    ]


def _virtual_disk_evidence_slots(
    *,
    source_row: dict[str, object],
    converted_row: dict[str, object],
    converted_raw: Path,
    info_profile: dict[str, object],
    chain_profile: dict[str, object],
    command_rows: Sequence[dict[str, object]],
    partition_rows: Sequence[dict[str, object]],
    recovered_count: int,
    start_sector: int | None,
) -> list[dict[str, object]]:
    source_hash_complete = bool(source_row.get("sha256"))
    info_complete = bool(info_profile) and info_profile.get("command_status") in {"ok", None}
    chain_warnings = list(chain_profile.get("warnings") or [])
    chain_review_required = bool(
        chain_warnings
        or chain_profile.get("suspected_snapshot_or_differencing_member")
        or info_profile.get("backing_filename_present")
    )
    conversion_command_seen = any(row.get("purpose") == "qemu-img-raw-conversion" for row in command_rows)
    converted_hash_complete = bool(converted_row.get("sha256"))
    partition_ready = bool(partition_rows and start_sector is not None)
    recovery_command_seen = any(row.get("purpose") == "read-only-filesystem-recovery" for row in command_rows)
    return [
        {
            "id": "source-disk-integrity",
            "label": "Original virtual disk source hash",
            "status": "complete" if source_hash_complete else "pending-source-hash",
            "required_before_report": True,
            "sha256": source_row.get("sha256"),
        },
        {
            "id": "qemu-info-and-format-profile",
            "label": "qemu-img info and virtual format metadata",
            "status": "complete" if info_complete else "pending-qemu-img-info",
            "required_before_report": True,
            "format": info_profile.get("format") or chain_profile.get("detected_format"),
            "virtual_size": info_profile.get("virtual_size"),
            "backing_filename_present": info_profile.get("backing_filename_present"),
        },
        {
            "id": "snapshot-differencing-chain-review",
            "label": "Snapshot/differencing/backing-chain review",
            "status": "review-required" if chain_review_required else "complete",
            "required_before_report": True,
            "warnings": chain_warnings,
            "suspected_snapshot_or_differencing_member": chain_profile.get("suspected_snapshot_or_differencing_member"),
            "backing_filename": info_profile.get("backing_filename"),
        },
        {
            "id": "raw-conversion-provenance",
            "label": "qemu-img raw conversion command provenance",
            "status": "complete" if conversion_command_seen else "pending-qemu-img-convert",
            "required_before_report": True,
            "converted_raw_path": str(converted_raw),
        },
        {
            "id": "converted-raw-integrity",
            "label": "Converted RAW hash evidence",
            "status": "complete" if converted_hash_complete else "pending-converted-raw-hash",
            "required_before_report": True,
            "sha256": converted_row.get("sha256"),
        },
        {
            "id": "nested-partition-and-fsstat",
            "label": "Converted RAW partition selection plus fsstat",
            "status": "complete" if partition_ready else "pending-mmls-fsstat",
            "required_before_report": True,
            "selected_start_sector": start_sector,
            "partition_row_count": len(partition_rows),
        },
        {
            "id": "nested-read-only-recovery",
            "label": "tsk_recover command and recovered-root manifest",
            "status": "complete" if recovery_command_seen and recovered_count else "pending-read-only-recovery",
            "required_before_report": True,
            "recovered_file_count": recovered_count,
        },
        {
            "id": "trusted-conversion-recovery-diff",
            "label": "Trusted qemu/Sleuth Kit conversion and recovery diff",
            "status": "pending-image-workflow-validate",
            "required_before_report": True,
            "required_fields": [
                "source_sha256",
                "converted_raw_sha256",
                "virtual_disk_format",
                "chain_status",
                "selected_start_sector",
                "recovered_file_count",
                "recovered_file_sha256",
            ],
        },
        {
            "id": "snapshot-differencing-chain-corpus",
            "label": "Snapshot/differencing chain known-answer corpus",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["single-base-disk", "vmdk-delta-chain", "vhdx-avhdx-chain", "qcow2-backing-file"],
        },
        {
            "id": "hypervisor-metadata-preservation",
            "label": "Hypervisor/export metadata preservation",
            "status": "external-export-log-required",
            "required_before_commercial_grade": True,
            "accepted_evidence": ["VMX/VBOX/libvirt metadata", "qemu-img info output", "hypervisor export log", "acquisition notes"],
        },
        {
            "id": "encrypted-compressed-corrupt-vm-corpus",
            "label": "Encrypted/compressed/corrupt VM disk corpus",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["encrypted-vmdk", "compressed-qcow2", "corrupt-header", "missing-backing-file"],
        },
    ]


def is_virtual_disk_path(path: Path) -> bool:
    return path.suffix.lower() in VIRTUAL_DISK_SUFFIXES


def can_convert_virtual_disk_suffix(suffix: str) -> bool:
    return suffix.lower() in QEMU_CONVERTIBLE_SUFFIXES


VHD_DISK_TYPES = {2: "fixed", 3: "dynamic", 4: "differencing"}


def vhd_type_and_parent(source_path: Path) -> tuple[str, str]:
    """Disk type and parent file name of a VHD, from its footer or the footer copy at its start."""
    try:
        with source_path.open("rb") as handle:
            size = handle.seek(0, 2)
            for offset in (size - 512, 0):
                handle.seek(max(offset, 0))
                footer = handle.read(512)
                if len(footer) == 512 and footer[:8] == b"conectix":
                    break
            else:
                return "unknown", ""
            kind = VHD_DISK_TYPES.get(int.from_bytes(footer[60:64], "big"), "unknown")
            if kind != "differencing":
                return kind, ""
            handle.seek(int.from_bytes(footer[16:24], "big"))
            header = handle.read(1024)
    except (OSError, OverflowError):
        return "unknown", ""
    name = header[64:576].decode("utf-16-be", errors="replace") if header[:8] == b"cxsparse" else ""
    return kind, name.split("\0", 1)[0]


_VHDX_METADATA_REGION = uuid.UUID("8b7ca206-4790-4b9a-b8fe-575f050f886e").bytes_le
_VHDX_FILE_PARAMETERS = uuid.UUID("caa16737-fa36-4d43-b3b6-33f0aa44e76b").bytes_le
_VHDX_PARENT_LOCATOR = uuid.UUID("a8d35f2d-b30b-454d-abf7-d3d84834ab0c").bytes_le
_VHDX_REGION_TABLES = (0x30000, 0x40000)
_VHDX_TABLE_BYTES = 0x10000
_VHDX_MAX_ITEM_BYTES = 1 << 20
_VHDX_PARENT_PATHS = ("absolute_win32_path", "relative_path", "volume_path")


def _vhdx_rows(table: bytes, first: int, count: int) -> dict[bytes, tuple[int, ...]]:
    """GUID -> the numbers behind it, of the 32-byte rows of a region or metadata table."""
    layout = "<QI" if first == 16 else "<II"
    last = min(first + 32 * count, len(table) - 31)
    return {table[at : at + 16]: struct.unpack_from(layout, table, at + 16) for at in range(first, last, 32)}


def vhdx_type_and_parent(source_path: Path) -> tuple[str, str]:
    """Disk type and parent path of a VHDX, from its file parameters and parent locator ([MS-VHDX] 2.6.2)."""

    def read(offset: int, size: int) -> bytes:
        handle.seek(offset)
        return handle.read(size)

    try:
        with source_path.open("rb") as handle:
            if read(0, 8) != b"vhdxfile":
                return "unknown", ""
            regions = (read(offset, _VHDX_TABLE_BYTES) for offset in _VHDX_REGION_TABLES)
            table = next((data for data in regions if data[:4] == b"regi" and len(data) == _VHDX_TABLE_BYTES), None)
            region = _vhdx_rows(table, 16, int.from_bytes(table[8:12], "little")).get(_VHDX_METADATA_REGION) if table else None
            if region is None:
                return "unknown", ""
            metadata = read(region[0], _VHDX_TABLE_BYTES)
            items = _vhdx_rows(metadata, 32, int.from_bytes(metadata[10:12], "little")) if metadata[:8] == b"metadata" else {}

            def item(identifier: bytes) -> bytes:
                offset, length = items.get(identifier, (0, 0))
                if offset < _VHDX_TABLE_BYTES or length > _VHDX_MAX_ITEM_BYTES or offset + length > region[1]:
                    return b""
                data = read(region[0] + offset, length)
                return data if len(data) == length else b""

            parameters = item(_VHDX_FILE_PARAMETERS)
            if len(parameters) != 8:
                return "unknown", ""
            flags = int.from_bytes(parameters[4:], "little")
            if not flags & 2:
                return ("fixed" if flags & 1 else "dynamic"), ""
            locator = item(_VHDX_PARENT_LOCATOR)
    except (OSError, OverflowError):
        return "unknown", ""
    paths: dict[str, str] = {}
    for at in range(20, min(20 + 12 * int.from_bytes(locator[18:20], "little"), len(locator) - 11), 12):
        key, value, key_length, value_length = struct.unpack_from("<IIHH", locator, at)
        if key + key_length > len(locator) or value + value_length > len(locator) or (key_length | value_length) & 1:
            continue
        name = locator[key : key + key_length].decode("utf-16-le", "replace")
        paths[name] = locator[value : value + value_length].decode("utf-16-le", "replace")
    return "differencing", next((paths[name] for name in _VHDX_PARENT_PATHS if paths.get(name)), "")


def build_virtual_disk_chain_profile(source_path: Path) -> dict[str, object]:
    suffix = source_path.suffix.lower()
    name = source_path.name.lower()
    snapshot_tokens = ("snapshot", "delta", "differencing", "-00000", "-s0", ".avhd", ".avhdx")
    suspected_snapshot = any(token in name for token in snapshot_tokens)
    warnings: list[str] = []
    vhd_fields: dict[str, object] = {}
    if suffix in {".vhd", ".vhdx"}:
        kind, parent = vhd_type_and_parent(source_path) if suffix == ".vhd" else vhdx_type_and_parent(source_path)
        vhd_fields = {"vhd_disk_type": kind, "vhd_parent_name": parent}
        if kind == "differencing":
            # WHY: VHD specification: a sector whose bitmap bit is 0 is only in the parent; one file alone lacks it.
            suspected_snapshot = True
            warnings.append(
                f"This {suffix[1:].upper()} is a differencing disk; its parent {parent or '(name unreadable)'} holds the unchanged "
                "sectors, which a conversion of this file alone cannot give. Merge the chain first."
            )
    if any(token in name for token in snapshot_tokens):
        warnings.append("Virtual disk name suggests a snapshot/differencing member; parent chain validation is required.")
    if suffix == ".xva":
        warnings.append("XVA direct extraction is not implemented; export metadata and produced disks must be preserved.")
    elif suffix in {".vmdk", ".vhdx", ".qcow", ".qcow2"}:
        warnings.append("Parent/snapshot chain metadata is not natively resolved; validate qemu-img info and acquisition notes.")
    return {
        "profile_version": "virtual-disk-chain-v1",
        "source_path": str(source_path.resolve()),
        "detected_format": suffix.lstrip(".") or "virtual-disk",
        "qemu_convertible": can_convert_virtual_disk_suffix(suffix),
        "suspected_snapshot_or_differencing_member": suspected_snapshot,
        **vhd_fields,
        "chain_validation_status": "review-required" if warnings else "not-detected",
        "parent_chain_resolution": "not-implemented",
        "hypervisor_metadata_decode": "not-implemented",
        "warnings": warnings,
        "recommended_validation": [
            "Capture qemu-img info output and compare virtual size, backing file, and format-specific metadata.",
            "Preserve hypervisor/export logs when snapshots, differencing disks, or converted raw output are used.",
        ],
    }


def build_qemu_img_info_profile(result: subprocess.CompletedProcess[str]) -> dict[str, object]:
    stdout = result.stdout.strip()
    stderr = result.stderr.strip()
    parsed: dict[str, object] = {}
    parse_status = "empty-output"
    if stdout:
        try:
            candidate = json.loads(stdout)
            if isinstance(candidate, dict):
                parsed = candidate
                parse_status = "json-parsed"
            else:
                parse_status = "json-non-object"
        except json.JSONDecodeError:
            parse_status = "text-output"
            for line in stdout.splitlines():
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                parsed[key.strip().lower().replace(" ", "_")] = value.strip()
    return {
        "profile_version": "qemu-img-info-profile-v1",
        "command_status": "ok" if result.returncode == 0 else "failed",
        "parse_status": parse_status,
        "returncode": result.returncode,
        "format": parsed.get("format") or parsed.get("file_format") or "",
        "virtual_size": parsed.get("virtual-size") or parsed.get("virtual_size") or "",
        "actual_size": parsed.get("actual-size") or parsed.get("disk_size") or "",
        "backing_filename": parsed.get("backing-filename") or parsed.get("backing_file") or "",
        "backing_filename_present": bool(parsed.get("backing-filename") or parsed.get("backing_file")),
        "parsed": parsed,
        "stderr_preview": stderr[:500],
    }


def missing_virtual_disk_tools(
    suffix: str,
    *,
    tool_resolver: ToolResolver = shutil.which,
) -> list[str]:
    if not can_convert_virtual_disk_suffix(suffix):
        return ["XVA export/mount tooling"]
    missing = []
    if tool_resolver("qemu-img") is None:
        missing.append("qemu-img")
    missing.extend(missing_raw_image_tools(tool_resolver))
    return missing


def extract_virtual_disk_to_directory(
    image_path: Path,
    stage_dir: Path,
    *,
    runner: CommandRunner = default_runner,
    tool_resolver: ToolResolver = shutil.which,
    source_state: str = "",
    partition_start_sector: int | None = None,
) -> VirtualDiskExtractionResult:
    source_path = image_path.expanduser().resolve()
    if not source_path.is_file():
        raise VirtualDiskExtractionError(f"virtual disk not found: {source_path}")
    if not is_virtual_disk_path(source_path):
        raise VirtualDiskExtractionError(f"unsupported virtual disk extension: {source_path.name}")
    if not can_convert_virtual_disk_suffix(source_path.suffix):
        raise VirtualDiskExtractionError(
            "XVA direct extraction is not implemented yet; export or convert the virtual disk first and preserve the export log."
        )
    chain_profile = build_virtual_disk_chain_profile(source_path)

    missing = missing_virtual_disk_tools(source_path.suffix, tool_resolver=tool_resolver)
    tool_preflight = collect_tool_preflight(VIRTUAL_DISK_REQUIRED_TOOLS, runner=runner, tool_resolver=tool_resolver)
    if missing:
        joined = ", ".join(missing)
        error = VirtualDiskExtractionError(
            f"{source_path.suffix.upper().lstrip('.')} direct input requires external tools: {joined}. "
            "Install qemu-img and Sleuth Kit, run `rapidtriage evidence IMAGE --json` for preflight, "
            "or mount/export the virtual disk read-only first."
        )
        raise missing_tools_error(error, missing)

    stage = stage_dir.expanduser().resolve()
    # WHY: qemu-img opens every file an evidence disk names, on this PC or on a network, and puts its bytes into the result.
    references = disk_references(source_path)
    if refusal := references.refusal():
        raise VirtualDiskExtractionError(refusal)
    signed_paths = [source_path, *references.inside]
    convert_dir = stage / "converted"
    converted_raw = convert_dir / f"{source_path.stem}.raw"
    try:
        set_aside = claim_raw_extraction_folder(
            stage / "raw-extract", signed_paths, partition_start_sector=partition_start_sector, former_path=converted_raw, source_state=source_state
        )
    except DiskImageExtractionError as exc:
        raise VirtualDiskExtractionError(str(exc)) from exc
    convert_dir.mkdir(parents=True, exist_ok=True)

    info_command = ["qemu-img", "info", "--output=json", str(source_path)]
    info_result = runner(info_command)
    qemu_img_info_profile = build_qemu_img_info_profile(info_result)

    convert_command = ["qemu-img", "convert", "-O", "raw", str(source_path), str(converted_raw)]
    convert_result = run_sized_command(convert_command, source_path.stat().st_size, runner=runner)
    command_history = [
        command_record("qemu-img-info", info_command, info_result),
        command_record("qemu-img-raw-conversion", convert_command, convert_result),
    ]
    if convert_result.returncode != 0:
        detail = convert_result.stderr.strip() or convert_result.stdout.strip()
        parent_warning = f" {chain_profile['warnings'][0]}" if chain_profile.get("vhd_disk_type") == "differencing" else ""
        raise VirtualDiskExtractionError(f"qemu-img conversion failed: {detail}{parent_warning}")
    if not converted_raw.exists():
        raise VirtualDiskExtractionError(f"qemu-img did not create expected raw image: {converted_raw}")

    try:
        raw_result = extract_raw_image_to_directory(
            converted_raw,
            stage / "raw-extract",
            runner=runner,
            tool_resolver=tool_resolver,
            stream_runner=default_stream_runner if runner is default_runner else None,
            signed_paths=signed_paths,
            source_state=source_state,
            media_note=references.short_note(),
            partition_start_sector=partition_start_sector,
        )
    except DiskImageExtractionError as exc:
        raise VirtualDiskExtractionError(str(exc)) from exc
    return VirtualDiskExtractionResult(
        source_path=source_path,
        stage_dir=stage,
        converted_raw_path=converted_raw,
        raw_result=raw_result,
        conversion_tool="qemu-img",
        source_integrity=describe_source_integrity(source_path),
        converted_raw_integrity=describe_source_integrity(converted_raw),
        tool_preflight=tuple(tool_preflight),
        command_history=tuple(command_history),
        virtual_disk_chain_profile=chain_profile,
        qemu_img_info_profile=qemu_img_info_profile,
        warnings=(
            *set_aside,
            *(chain_profile["warnings"] if chain_profile.get("vhd_disk_type") == "differencing" else ()),
            *([f"이 가상 디스크는 같은 증거 폴더의 다른 파일과 함께 읽었습니다: {', '.join(path.name for path in references.inside)}"] if references.inside else []),
            *(raw_result.recovered_root_manifest.get("extraction_notes_ko") or ()),
            "Virtual disk direct handling converts to raw before Sleuth Kit recovery; validate conversion logs and source chain metadata.",
        ),
    )
