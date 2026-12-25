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
    build_split_set_profile,
    discover_split_image_parts,
    is_disc_image_path,
    missing_raw_image_tools,
    native_raw_filesystems,
)
from ..e01 import (
    collect_tool_preflight,
    describe_source_integrity,
)
from .result import EvidenceAdapterResult


class RawImageAdapter:
    name = "raw-image"
    supported_suffixes = RAW_IMAGE_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        missing = missing_raw_image_tools()
        split_parts = discover_raw_parts_for_guidance(source) if supported and source.is_file() else []
        native_filesystems = native_raw_filesystems(split_parts) if missing and split_parts else []
        ready = supported and (not missing or bool(native_filesystems))
        split_set_profile = build_split_set_profile(split_parts, selected_path=source) if split_parts else None
        part_integrity = [describe_source_integrity(path) for path in split_parts]
        source_integrity = {
            "parts": part_integrity,
            "split_part_count": len(split_parts),
        } if split_parts else (describe_source_integrity(source) if source.is_file() else None)
        tool_preflight = collect_tool_preflight(RAW_IMAGE_REQUIRED_TOOLS) if supported else None
        support_level = "direct-extract" if ready else "tooling-required"
        scan_strategy = "auto-extract-then-scan" if ready else "mount-or-recover-first"
        if native_filesystems:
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
            source_integrity=source_integrity,
            tool_preflight=tool_preflight,
            limitations=[
                "Partition/filesystem recovery is delegated to Sleuth Kit and must be validated for the evidence filesystem.",
                "Split sequence discovery is filename-based and should be cross-checked against acquisition notes.",
            ],
            fallback_guidance=[
                "If direct recovery fails, recover/mount the image read-only with a trusted forensic suite and scan the folder.",
                "Preserve partition offsets, tool versions, and full acquisition hashes in the case record.",
            ],
            safety_notes=["Direct recovery reads source segments and writes recovered files under the output directory only."],
            split_set_profile=split_set_profile,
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
            source_integrity=describe_source_integrity(source) if source.is_file() else None,
            tool_preflight=collect_tool_preflight(ARCHIVE_IMAGE_TOOLS) if supported else None,
            limitations=["Archive image extraction relies on external extractors and is not full native forensic image parsing."],
            fallback_guidance=["Mount/export the image read-only with platform or forensic tooling if direct extraction is unsuitable."],
            safety_notes=["Archive extraction writes only into the configured output/stage directory."],
        )


def discover_raw_parts_for_guidance(source: Path) -> list[Path]:
    try:
        return discover_split_image_parts(source)
    except OSError:
        return [source]
