"""Constants, runner types, and the error of the RAW/split image workflow."""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Sequence

RAW_IMAGE_SUFFIXES = (".dd", ".raw", ".img", ".001", ".000", ".0000", ".0001", ".00001", ".ima")
RAW_IMAGE_REQUIRED_TOOLS = ("mmls", "tsk_recover")
RAW_IMAGE_STAGE_CHECKPOINT_NAME = "rapidtriage-raw-image-stage-status.json"
RAW_IMAGE_STAGE_CHECKPOINT_VERSION = "raw-image-stage-checkpoint-v2"
RAW_SPLIT_WORKFLOW_MANIFEST_VERSION = "raw-split-integrated-workflow-manifest-v1"
RAW_SPLIT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "raw-split-report-grade-validation-plan-v1"
RAW_IMAGE_NATIVE_CAPABILITIES = {
    "split_segment_discovery": True,
    "split_gap_warning": True,
    "source_integrity_preflight": True,
    "partition_table_enumeration": True,
    "sleuthkit_filesystem_recovery": True,
    "whole_image_fallback": True,
    "native_partition_filesystem_parser": False,
    "encrypted_volume_unlock_workflow": False,
    "volume_shadow_native_handling": False,
    "large_known_answer_validation_corpus": False,
}
RAW_IMAGE_REPORT_GRADE_BLOCKERS = [
    "native-partition-filesystem-parser-not-implemented",
    "split-image-gap-and-damaged-set-known-answer-validation-required",
    "encrypted-volume-unlock-workflow-not-implemented",
    "volume-shadow-native-handling-not-implemented",
    "large-raw-image-known-answer-corpus-required",
]
CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
ToolResolver = Callable[[str], str | None]


class DiskImageExtractionError(RuntimeError):
    """Raised when a disk image cannot be recovered into a triageable folder."""
