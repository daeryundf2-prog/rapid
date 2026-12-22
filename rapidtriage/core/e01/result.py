"""Result of one E01/Ex01 extraction and its JSON payload."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..e01_native import partition_gap_facts
from ..vsc import build_vsc_image_workflow_handoff
from .contract import (
    E01_NATIVE_CAPABILITIES,
    E01_REPORT_GRADE_BLOCKERS,
    E01_REQUIRED_TOOLS,
    E01_STAGE_CHECKPOINT_NAME,
)
from .partitions import build_e01_partition_browser_contract
from .reportability import (
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_report_grade_assessment,
    image_validation_matrix,
)
from .stage_control import build_image_stage_control_contract
from .tools import e01_preflight_summary
from .workflow import (
    build_e01_ex01_integrated_workflow_manifest,
    build_e01_provenance_profile,
)


@dataclass(frozen=True)
class E01ExtractionResult:
    source_path: Path
    stage_dir: Path
    mount_dir: Path
    raw_image_path: Path
    extract_dir: Path
    partition_start_sector: int
    partition_selection: dict[str, object] = field(default_factory=dict)
    source_integrity: dict[str, object] = field(default_factory=dict)
    tool_preflight: tuple[dict[str, object], ...] = ()
    partition_table: tuple[dict[str, object], ...] = ()
    command_history: tuple[dict[str, object], ...] = ()
    warnings: tuple[str, ...] = ()
    resume_status: dict[str, object] = field(default_factory=dict)
    recovered_root_manifest: dict[str, object] = field(default_factory=dict)
    segment_set_profile: dict[str, object] = field(default_factory=dict)
    recovery_scope: dict[str, object] = field(default_factory=dict)
    mount_strategy: str = "ewfmount-fuse"
    commercial_grade_ready: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "command": "e01-extract",
            "source_path": str(self.source_path),
            "stage_dir": str(self.stage_dir),
            "mount_dir": str(self.mount_dir),
            "raw_image_path": str(self.raw_image_path),
            "extract_dir": str(self.extract_dir),
            "partition_start_sector": self.partition_start_sector,
            "tools": list(E01_REQUIRED_TOOLS),
            "source_integrity": self.source_integrity,
            "tool_preflight": list(self.tool_preflight),
            "preflight_summary": e01_preflight_summary(self.tool_preflight, missing_tools=[]),
            "partition_table": list(self.partition_table),
            "partition_gap_report": partition_gap_facts(self.source_path, self.partition_table),
            "command_history": list(self.command_history),
            "warnings": list(self.warnings),
            "partition_selection": self.partition_selection,
            "mount_strategy": self.mount_strategy,
            "partition_browser": build_e01_partition_browser_contract(
                partition_selection=self.partition_selection,
                partition_table=self.partition_table,
                direct_extract_ready=True,
                blocked_reason="",
            ),
            "vsc_workflow_handoff": build_vsc_image_workflow_handoff(
                current_root=self.extract_dir,
                source_kind="e01-ex01",
                source_path=self.source_path,
                stage_dir=self.stage_dir,
            ),
            "stage_control_contract": build_image_stage_control_contract(
                source_kind="e01-ex01",
                stage_dir=self.stage_dir,
                checkpoint_path=self.stage_dir / E01_STAGE_CHECKPOINT_NAME,
                resume_status=self.resume_status,
                stages=list(
                    (self.resume_status or {}).get("stage_rows")
                    or [
                        {"id": "dependency-preflight", "status": "completed"},
                        {"id": "partition-selection", "status": "completed"},
                        {"id": "filesystem-extraction", "status": "completed"},
                    ]
                ),
                checkpoint_supported=True,
                resume_supported=True,
            ),
            "resume_status": self.resume_status,
            "recovered_root_manifest": self.recovered_root_manifest,
            "segment_set_profile": self.segment_set_profile,
            "recovery_scope": self.recovery_scope,
            "e01_provenance_profile": build_e01_provenance_profile(
                source_path=self.source_path,
                source_integrity=self.source_integrity,
                segment_set_profile=self.segment_set_profile,
                tool_preflight=self.tool_preflight,
                partition_selection=self.partition_selection,
                partition_table=self.partition_table,
                command_history=self.command_history,
                recovered_root_manifest=self.recovered_root_manifest,
                resume_status=self.resume_status,
                run_outputs=None,
            ),
            "e01_ex01_workflow_manifest": build_e01_ex01_integrated_workflow_manifest(
                source_path=self.source_path,
                source_integrity=self.source_integrity,
                segment_set_profile=self.segment_set_profile,
                tool_preflight=self.tool_preflight,
                preflight_summary=e01_preflight_summary(self.tool_preflight, missing_tools=[]),
                partition_selection=self.partition_selection,
                partition_table=self.partition_table,
                command_history=self.command_history,
                recovered_root_manifest=self.recovered_root_manifest,
                resume_status=self.resume_status,
                run_outputs=None,
                status_context="extraction-result",
            ),
            "commercial_grade_ready": self.commercial_grade_ready,
            "commercial_gap_ids": ["#22"],
            "validation_matrix": image_validation_matrix(
                gap_id="#22",
                source_integrity=bool(self.source_integrity),
                tool_preflight=bool(self.tool_preflight),
                partition_table=bool(self.partition_table),
                command_history=bool(self.command_history),
                native_complete=False,
            ),
            "core_accuracy_gates": image_core_accuracy_gates(
                22,
                {
                    "source_path": str(self.source_path),
                    "source_integrity": self.source_integrity,
                    "tool_preflight": list(self.tool_preflight),
                    "partition_table": list(self.partition_table),
                    "partition_start_sector": self.partition_start_sector,
                    "command_history": list(self.command_history),
                    "warnings": list(self.warnings),
                    "segment_set_profile": self.segment_set_profile,
                    "limitations": E01_REPORT_GRADE_BLOCKERS,
                },
            ),
            "image_report_grade_assessment": image_report_grade_assessment("#22", E01_REPORT_GRADE_BLOCKERS),
            "commercial_uplift_evidence": image_commercial_uplift_evidence(
                22,
                {
                    "source_path": str(self.source_path),
                    "source_integrity": self.source_integrity,
                    "tool_preflight": list(self.tool_preflight),
                    "partition_table": list(self.partition_table),
                    "partition_start_sector": self.partition_start_sector,
                    "command_history": list(self.command_history),
                    "warnings": list(self.warnings),
                    "segment_set_profile": self.segment_set_profile,
                    "limitations": E01_REPORT_GRADE_BLOCKERS,
                },
            ),
            "native_capabilities": dict(E01_NATIVE_CAPABILITIES),
            "commercial_grade_blockers": [
                "Requires independent known-answer validation across libewf/Sleuth Kit versions and malformed E01/Ex01 corpora.",
                "Mount/extract workflow depends on external tools and platform FUSE behavior.",
                "Deleted/corrupt filesystem recovery remains delegated to Sleuth Kit and must be validated per case.",
            ],
            "safety": {
                "read_only_source": True,
                "writes_to_stage_dir_only": True,
                "recommended_fallback": "Mount/export with a trusted forensic workflow, preserve that log, then scan the exported folder.",
            },
}
