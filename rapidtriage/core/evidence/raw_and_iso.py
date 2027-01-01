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
    is_disc_image_path,
    missing_raw_image_tools,
    native_raw_filesystems,
    raw_image_problem,
    raw_image_refusal,
)
from ..e01 import (
    collect_tool_preflight,
    describe_source_integrity,
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_report_grade_assessment,
    image_workflow_analyst_review_profile,
)
from ..image_parts import raw_image_parts
from .result import EvidenceAdapterResult, evidence_forensic_review

_RAW_BLOCKERS = (
    "native-partition-filesystem-parser-not-implemented",
    "split-image-gap-and-damaged-set-known-answer-validation-required",
    "encrypted-volume-unlock-workflow-not-implemented",
)


class RawImageAdapter:
    name = "raw-image"
    supported_suffixes = RAW_IMAGE_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        missing = missing_raw_image_tools()
        split_parts = discover_raw_parts_for_guidance(source) if supported and source.is_file() else []
        checked_parts = raw_image_parts(split_parts)
        parts_problem, refusal = raw_image_problem(checked_parts), raw_image_refusal(checked_parts)
        native_filesystems = native_raw_filesystems(checked_parts.readable) if missing and checked_parts.readable else []
        ready = supported and not refusal and (not missing or bool(native_filesystems))
        split_set_profile = build_split_set_profile(split_parts, selected_path=source) if split_parts else None
        report_grade = image_report_grade_assessment("#23", _RAW_BLOCKERS)
        part_integrity = [describe_source_integrity(path) for path in split_parts]
        source_integrity = {
            "parts": part_integrity,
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
        support_level = "direct-extract" if ready else "tooling-required"
        scan_strategy = "auto-extract-then-scan" if ready else "mount-or-recover-first"
        if refusal:
            message, warnings = refusal, [refusal]
        elif native_filesystems:
            message = (
                f"Sleuth Kit 없이 내장 판독기로 파일을 추출합니다(읽을 수 있는 파티션: {', '.join(native_filesystems)})."
            )
            warnings = ["내장 판독기로 추출한 결과는 보고에 쓰기 전에 신뢰할 수 있는 다른 도구의 결과와 비교하십시오."]
        elif ready:
            message = "Raw/split disk image can be recovered with Sleuth Kit tools and scanned automatically."
            warnings = []
        else:
            message = "Raw/split image detected, but Sleuth Kit tools are missing. Mount/recover it first, then scan the folder."
            warnings = ["Direct raw/split extraction is disabled until Sleuth Kit tools are present."]
        if not refusal:
            warnings = [*(note for note in (parts_problem, checked_parts.doubt) if note), *warnings]
        native_capabilities = {
            "split_segment_discovery": True,
            "auto_extract_then_scan": ready,
            "builtin_extraction_filesystems": native_filesystems,
            "native_partition_filesystem_parser": False,
            "encrypted_volume_unlock_workflow": False,
        }
        details = {
            "source_path": str(source),
            "detected_format": "raw",
            "support_level": support_level,
            "scan_strategy": scan_strategy,
            "source_integrity": source_integrity,
            "tool_preflight": tool_preflight or [],
            "missing_tools": missing,
            "split_part_count": len(split_parts),
            "split_part_warnings": list((split_set_profile or {}).get("warnings") or []),
            "split_set_profile": split_set_profile or {},
            "warnings": warnings,
            "native_capabilities": native_capabilities,
            "limitations": _RAW_BLOCKERS,
            "image_report_grade_assessment": report_grade,
        }
        # WHY: gates and uplift evidence count each split part; the review card reads the set's own hash record.
        part_details = {**details, "source_integrity": part_integrity or source_integrity}
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format="raw",
            supported=ready,
            can_mount=False,
            can_extract=ready,
            required_tools=list(RAW_IMAGE_REQUIRED_TOOLS),
            missing_tools=missing,
            message=message,
            support_level=support_level,
            scan_strategy=scan_strategy,
            next_actions=(
                ["Run rapidtriage run IMAGE.001 --mode hacking --output-dir OUTPUT."]
                if ready
                else [
                    "Install Sleuth Kit tools (`mmls` and `tsk_recover`) or use a trusted forensic suite to recover files.",
                    "Scan the mounted/exported folder with rapidtriage run.",
                ]
            ),
            warnings=warnings,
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
            native_capabilities=native_capabilities,
            limitations=[
                "Partition/filesystem recovery is delegated to Sleuth Kit and must be validated for the evidence filesystem.",
                "Split sequence discovery is filename-based and should be cross-checked against acquisition notes.",
            ],
            fallback_guidance=[
                "If direct recovery fails, recover/mount the image read-only with a trusted forensic suite and scan the folder.",
                "Preserve partition offsets, tool versions, and full acquisition hashes in the case record.",
            ],
            safety_notes=["Direct recovery reads source segments and writes recovered files under the output directory only."],
            core_accuracy_gates=image_core_accuracy_gates(23, part_details),
            commercial_uplift_evidence=image_commercial_uplift_evidence(23, part_details),
            split_set_profile=split_set_profile,
            raw_split_validation_plan=raw_validation_plan,
            image_analyst_review_profile=image_workflow_analyst_review_profile(23, details),
        )


class IsoAdapter:
    name = "iso"
    supported_suffixes = ARCHIVE_IMAGE_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        suffix = source.suffix.lower().lstrip(".")
        builtin = supported and is_disc_image_path(source)
        missing = [] if builtin else missing_archive_image_tools(source.suffix.lower())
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
                "외부 도구 없이 내장 판독기로 디스크의 파일과 이전 상태에 남은 파일을 추출합니다."
                if builtin
                else f"{suffix.upper()} image can be extracted with available archive tooling and scanned automatically."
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
