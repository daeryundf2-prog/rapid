"""What a run read: the source record of its summary."""

from __future__ import annotations

from collections.abc import Mapping

from ..archive_image import ArchiveImageExtractionResult
from ..disk_image import DiskImageExtractionResult
from ..e01 import E01ExtractionResult
from ..input_root import InputRoot
from ..virtual_disk import VirtualDiskExtractionResult
from .plan import REASON_FILE_LIMIT, REASON_NO_SPACE

__all__ = [
    "build_run_source_record",
    "extraction_left_out",
]


def _extraction_stats(image_result: object) -> Mapping[str, object]:
    return (getattr(image_result, "recovered_root_manifest", None) or {}).get("native_extraction_stats") or {}


def files_left_out(image_result: object) -> int:
    """Files of the image that are not in its extracted copy, for want of space or over the file limit."""
    stats = _extraction_stats(image_result)
    return int(stats.get("disk_space_skips") or 0) + int(stats.get("truncated") or 0)


def extraction_left_out(image_result: object) -> str | None:
    """Why files of the image are missing from its extracted copy, ``None`` when the copy is whole."""
    stats = _extraction_stats(image_result)
    if stats.get("disk_space_skips"):
        return REASON_NO_SPACE
    return REASON_FILE_LIMIT if stats.get("truncated") else None


def build_run_source_record(
    input_root: InputRoot,
    *,
    image_result: E01ExtractionResult
    | DiskImageExtractionResult
    | ArchiveImageExtractionResult
    | VirtualDiskExtractionResult
    | None,
) -> dict[str, object]:
    if image_result is None:
        return {
            "type": input_root.kind,
            "source_path": input_root.source_path,
            "analysis_root": str(input_root.root_path),
        }
    if isinstance(image_result, DiskImageExtractionResult):
        return {
            "type": "raw-image",
            "source_path": str(image_result.source_path),
            "analysis_root": str(image_result.extract_dir),
            "stage_dir": str(image_result.stage_dir),
            "partition_start_sector": image_result.partition_start_sector,
            "recovery_mode": image_result.recovery_mode,
            "image_paths": [str(path) for path in image_result.image_paths],
            "source_integrity": list(image_result.source_integrity),
            "extraction_left_out": files_left_out(image_result),
            "extraction_notes": list(image_result.recovered_root_manifest.get("extraction_notes_ko") or ()),
            "extraction_reading_notes": list(image_result.recovered_root_manifest.get("extraction_reading_notes_ko") or ()),
        }
    if isinstance(image_result, ArchiveImageExtractionResult):
        return {
            "type": "archive-image",
            "source_path": str(image_result.source_path),
            "analysis_root": str(image_result.extract_dir),
            "stage_dir": str(image_result.stage_dir),
            "tool": image_result.tool,
            "extraction_status": image_result.extraction_status,
            "warnings": list(image_result.warnings),
            "source_integrity": image_result.source_integrity,
        }
    if isinstance(image_result, VirtualDiskExtractionResult):
        return {
            "type": "virtual-disk",
            "source_path": str(image_result.source_path),
            "analysis_root": str(image_result.extract_dir),
            "stage_dir": str(image_result.stage_dir),
            "converted_raw_path": str(image_result.converted_raw_path),
            "conversion_tool": image_result.conversion_tool,
            "partition_start_sector": image_result.raw_result.partition_start_sector,
            "recovery_mode": image_result.raw_result.recovery_mode,
            "extraction_notes": list(image_result.raw_result.recovered_root_manifest.get("extraction_notes_ko") or ()),
            "source_integrity": image_result.source_integrity,
            "converted_raw_integrity": image_result.converted_raw_integrity,
        }
    return {
        "type": "e01",
        "source_path": str(image_result.source_path),
        "analysis_root": str(image_result.extract_dir),
        "stage_dir": str(image_result.stage_dir),
        "partition_start_sector": image_result.partition_start_sector,
        "partition_selection": image_result.partition_selection,
        "tool_preflight_count": len(image_result.tool_preflight),
        "partition_table_count": len(image_result.partition_table),
        "command_history_count": len(image_result.command_history),
        "source_integrity": image_result.source_integrity,
        "extraction_left_out": files_left_out(image_result),
        "extraction_notes": list((image_result.recovered_root_manifest or {}).get("extraction_notes_ko") or ()),
        "extraction_reading_notes": list((image_result.recovered_root_manifest or {}).get("extraction_reading_notes_ko") or ()),
        "recovered_root_manifest": image_result.recovered_root_manifest,
        "resume_status": image_result.resume_status,
    }
