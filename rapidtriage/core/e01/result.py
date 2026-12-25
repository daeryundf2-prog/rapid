"""Result of one E01/Ex01 extraction and its JSON payload."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..e01_native import partition_gap_facts
from .contract import E01_REQUIRED_TOOLS
from .tools import e01_preflight_summary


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
            "resume_status": self.resume_status,
            "recovered_root_manifest": self.recovered_root_manifest,
            "segment_set_profile": self.segment_set_profile,
            "recovery_scope": self.recovery_scope,
            "safety": {
                "read_only_source": True,
                "writes_to_stage_dir_only": True,
                "recommended_fallback": "Mount/export with a trusted forensic workflow, preserve that log, then scan the exported folder.",
            },
        }
