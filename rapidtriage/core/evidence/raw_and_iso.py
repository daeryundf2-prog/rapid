"""Raw/split and optical/archive image evidence adapters."""

from __future__ import annotations

from pathlib import Path

from ..archive_image import (
    ARCHIVE_IMAGE_SUFFIXES,
    ARCHIVE_IMAGE_TOOLS,
    missing_archive_image_tools,
)
from ..disk_image import (
    RAW_IMAGE_REQUIRED_TOOLS,
    RAW_IMAGE_SUFFIXES,
    build_raw_split_report_grade_validation_plan,
    build_split_set_profile,
    discover_split_image_parts,
    missing_raw_image_tools,
)
from ..e01 import (
    collect_tool_preflight,
    describe_source_integrity,
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_report_grade_assessment,
    image_workflow_analyst_review_profile,
)
from .result import EvidenceAdapterResult, evidence_forensic_review


class RawImageAdapter:
    name = "raw-image"
    supported_suffixes = RAW_IMAGE_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        missing = missing_raw_image_tools()
        ready = supported and not missing
        split_parts = discover_raw_parts_for_guidance(source) if supported and source.is_file() else []
        split_set_profile = build_split_set_profile(split_parts, selected_path=source) if split_parts else None
        report_grade = image_report_grade_assessment(
            "#23",
            [
                "native-partition-filesystem-parser-not-implemented",
                "split-image-gap-and-damaged-set-known-answer-validation-required",
                "encrypted-volume-unlock-workflow-not-implemented",
            ],
        )
        source_integrity = {
            "parts": [describe_source_integrity(path) for path in split_parts],
            "split_part_count": len(split_parts),
        } if split_parts else (describe_source_integrity(source) if source.is_file() else None)
        tool_preflight = collect_tool_preflight(RAW_IMAGE_REQUIRED_TOOLS) if supported else None
        raw_validation_plan = build_raw_split_report_grade_validation_plan(
            source,
            image_paths=split_parts or None,
            source_integrity=source_integrity,
            split_set_profile=split_set_profile,
            tool_preflight=tool_preflight or [],
        ) if supported and source.is_file() else None
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format="raw",
            supported=ready,
            can_mount=False,
            can_extract=ready,
            required_tools=list(RAW_IMAGE_REQUIRED_TOOLS),
            missing_tools=missing,
            message=(
                "Raw/split disk image can be recovered with Sleuth Kit tools and scanned automatically."
                if ready
                else "Raw/split image detected, but Sleuth Kit tools are missing. Mount/recover it first, then scan the folder."
            ),
            support_level="direct-extract" if ready else "tooling-required",
            scan_strategy="auto-extract-then-scan" if ready else "mount-or-recover-first",
            next_actions=(
                ["Run rapidtriage run IMAGE.001 --mode hacking --output-dir OUTPUT."]
                if ready
                else [
                    "Install Sleuth Kit tools (`mmls` and `tsk_recover`) or use a trusted forensic suite to recover files.",
                    "Scan the mounted/exported folder with rapidtriage run.",
                ]
            ),
            warnings=[] if ready else ["Direct raw/split extraction is disabled until Sleuth Kit tools are present."],
            external_validation_required=True,
            source_integrity=source_integrity,
            tool_preflight=tool_preflight,
            commercial_grade_ready=False,
            commercial_gap_ids=["#23"],
            report_grade_assessment=report_grade,
            forensic_review=evidence_forensic_review(
                gap_id="#23",
                artifact_goal="RAW/split image detection, split sequence guidance, partition selection and filesystem recovery workflow",
                primary_evidence=[
                    f"ready={ready}",
                    f"split_part_count={len(split_parts)}",
                    f"missing_tools={','.join(missing)}",
                ],
                report_grade_assessment=report_grade,
                caveats=[
                    "Partition and filesystem recovery are delegated to Sleuth Kit.",
                    "Split set gaps and encrypted volumes require case-specific validation.",
                ],
            ),
            native_capabilities={
                "split_segment_discovery": True,
                "auto_extract_then_scan": ready,
                "native_partition_filesystem_parser": False,
                "encrypted_volume_unlock_workflow": False,
            },
            limitations=[
                "Partition/filesystem recovery is delegated to Sleuth Kit and must be validated for the evidence filesystem.",
                "Split sequence discovery is filename-based and should be cross-checked against acquisition notes.",
            ],
            fallback_guidance=[
                "If direct recovery fails, recover/mount the image read-only with a trusted forensic suite and scan the folder.",
                "Preserve partition offsets, tool versions, and full acquisition hashes in the case record.",
            ],
            safety_notes=["Direct recovery reads source segments and writes recovered files under the output directory only."],
            core_accuracy_gates=image_core_accuracy_gates(
                23,
                {
                    "source_path": str(source),
                    "source_integrity": (source_integrity or {}).get("parts", []) if isinstance(source_integrity, dict) and "parts" in source_integrity else source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "partition_table": [],
                    "split_part_warnings": list((split_set_profile or {}).get("warnings") or []),
                    "split_set_profile": split_set_profile or {},
                    "command_history": [],
                    "warnings": [] if ready else ["Direct raw/split extraction is disabled until Sleuth Kit tools are present."],
                    "native_capabilities": {"encrypted_volume_unlock_workflow": False},
                    "limitations": [
                        "native-partition-filesystem-parser-not-implemented",
                        "encrypted-volume-unlock-workflow-not-implemented",
                    ],
                },
            ),
            commercial_uplift_evidence=image_commercial_uplift_evidence(
                23,
                {
                    "source_path": str(source),
                    "source_integrity": (source_integrity or {}).get("parts", [])
                    if isinstance(source_integrity, dict) and "parts" in source_integrity
                    else source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "partition_table": [],
                    "command_history": [],
                    "split_part_count": len(split_parts) if split_parts else 0,
                    "split_set_profile": split_set_profile or {},
                    "warnings": [] if ready else ["Direct raw/split extraction is disabled until Sleuth Kit tools are present."],
                    "limitations": [
                        "native-partition-filesystem-parser-not-implemented",
                        "split-image-gap-and-damaged-set-known-answer-validation-required",
                        "encrypted-volume-unlock-workflow-not-implemented",
                    ],
                    "image_report_grade_assessment": report_grade,
                    "detected_format": "raw",
                },
            ),
            split_set_profile=split_set_profile,
            raw_split_validation_plan=raw_validation_plan,
            image_analyst_review_profile=image_workflow_analyst_review_profile(
                23,
                {
                    "source_path": str(source),
                    "detected_format": "raw",
                    "support_level": "direct-extract" if ready else "tooling-required",
                    "scan_strategy": "auto-extract-then-scan" if ready else "mount-or-recover-first",
                    "source_integrity": source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "missing_tools": missing,
                    "split_set_profile": split_set_profile or {},
                    "native_capabilities": {
                        "split_segment_discovery": True,
                        "auto_extract_then_scan": ready,
                        "native_partition_filesystem_parser": False,
                        "encrypted_volume_unlock_workflow": False,
                    },
                    "limitations": [
                        "native-partition-filesystem-parser-not-implemented",
                        "split-image-gap-and-damaged-set-known-answer-validation-required",
                        "encrypted-volume-unlock-workflow-not-implemented",
                    ],
                    "image_report_grade_assessment": report_grade,
                },
            ),
        )


class IsoAdapter:
    name = "iso"
    supported_suffixes = ARCHIVE_IMAGE_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        suffix = source.suffix.lower().lstrip(".")
        missing = missing_archive_image_tools(source.suffix.lower())
        ready = supported and not missing
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=suffix or "optical-archive-image",
            supported=ready,
            can_mount=False,
            can_extract=ready,
            required_tools=list(ARCHIVE_IMAGE_TOOLS),
            missing_tools=missing,
            message=(
                f"{suffix.upper()} image can be extracted with available archive tooling and scanned automatically."
                if ready
                else f"{suffix.upper()} image detected, but archive extraction tools are missing. Mount/export it first."
            ),
            support_level="direct-extract" if ready else "tooling-required",
            scan_strategy="auto-extract-then-scan" if ready else "mount-or-extract-first",
            next_actions=(
                [f"Run rapidtriage run IMAGE.{suffix} --mode hacking --output-dir OUTPUT."]
                if ready
                else [
                    "Install 7-Zip/7zz or bsdtar where supported, or mount/export with trusted platform tooling.",
                    "Run RapidTriage against the mounted/exported folder.",
                ]
            ),
            warnings=[] if ready else [f"Direct {suffix.upper()} extraction is disabled until archive tooling is present."],
            external_validation_required=True,
            source_integrity=describe_source_integrity(source) if source.is_file() else None,
            tool_preflight=collect_tool_preflight(ARCHIVE_IMAGE_TOOLS) if supported else None,
            commercial_grade_ready=False,
            limitations=["Archive image extraction relies on external extractors and is not full native forensic image parsing."],
            fallback_guidance=["Mount/export the image read-only with platform or forensic tooling if direct extraction is unsuitable."],
            safety_notes=["Archive extraction writes only into the configured output/stage directory."],
        )


def discover_raw_parts_for_guidance(source: Path) -> list[Path]:
    try:
        return discover_split_image_parts(source)
    except OSError:
        return [source]
