"""RAW and split disk images: discovery, recovery, and workflow records."""

from __future__ import annotations

from .contract import (
    RAW_IMAGE_REQUIRED_TOOLS,
    RAW_IMAGE_SUFFIXES,
    DiskImageExtractionError,
)
from .extraction import (
    DiskImageExtractionResult,
    claim_raw_extraction_folder,
    default_runner,
    extract_raw_image_to_directory,
)
from .native_extraction import (
    is_disc_image_path,
    native_raw_filesystems,
    raw_image_problem,
    raw_image_refusal,
)
from .split_set import (
    build_split_set_profile,
    discover_split_image_parts,
    is_raw_image_path,
    missing_raw_image_tools,
)
from .workflow import (
    build_raw_split_integrated_workflow_manifest,
    build_raw_split_report_grade_validation_plan,
)

__all__ = [
    "RAW_IMAGE_REQUIRED_TOOLS",
    "RAW_IMAGE_SUFFIXES",
    "DiskImageExtractionError",
    "DiskImageExtractionResult",
    "build_raw_split_integrated_workflow_manifest",
    "build_raw_split_report_grade_validation_plan",
    "build_split_set_profile",
    "claim_raw_extraction_folder",
    "default_runner",
    "discover_split_image_parts",
    "extract_raw_image_to_directory",
    "is_disc_image_path",
    "is_raw_image_path",
    "missing_raw_image_tools",
    "native_raw_filesystems",
    "raw_image_problem",
    "raw_image_refusal",
]
