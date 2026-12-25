"""E01/Ex01 evidence images: inspection and extraction."""

from __future__ import annotations

from .checkpoint import (
    build_tsk_recover_recovery_scope,
    resolve_e01_extract_dir,
    tsk_recover_tool_inputs_match,
)
from .contract import (
    DIRECT_IMAGE_HASH_LIMIT_BYTES,
    E01_REQUIRED_TOOLS,
    E01_STAGE_CHECKPOINT_NAME,
    E01_SUFFIXES,
    TSK_RECOVER_SCOPE_FLAGS,
    CommandRunner,
    E01ExtractionError,
    stable_manifest_sha256,
)
from .extraction import E01_ENGINE_ENV_VAR, extract_e01_to_directory
from .partitions import (
    mark_selected_partition,
    mmls_first_filesystem,
    mmls_sector_size_bytes,
    parse_mmls_partitions,
    select_mmls_filesystem,
)
from .recovered_root import (
    build_recovered_root_manifest,
    recovered_inventory_fingerprint,
)
from .result import E01ExtractionResult
from .segments import (
    build_e01_segment_set_profile,
    describe_source_integrity,
    discover_e01_segments,
    ewf_segment_number,
    is_e01_path,
)
from .stage_control import e01_failure_guidance, e01_recommended_commands
from .tools import (
    collect_tool_preflight,
    command_record,
    default_runner,
    e01_preflight_summary,
    missing_e01_tools,
    run_sized_command,
    sleuthkit_direct_e01_probe,
    sleuthkit_direct_fs_probe,
    tsk_recover_timeout_seconds,
)
from .trusted_diff import build_image_workflow_trusted_diff

__all__ = [
    "DIRECT_IMAGE_HASH_LIMIT_BYTES",
    "E01_ENGINE_ENV_VAR",
    "E01_REQUIRED_TOOLS",
    "E01_STAGE_CHECKPOINT_NAME",
    "E01_SUFFIXES",
    "TSK_RECOVER_SCOPE_FLAGS",
    "CommandRunner",
    "E01ExtractionError",
    "E01ExtractionResult",
    "build_e01_segment_set_profile",
    "build_image_workflow_trusted_diff",
    "build_recovered_root_manifest",
    "build_tsk_recover_recovery_scope",
    "collect_tool_preflight",
    "command_record",
    "default_runner",
    "describe_source_integrity",
    "discover_e01_segments",
    "e01_failure_guidance",
    "e01_preflight_summary",
    "e01_recommended_commands",
    "ewf_segment_number",
    "extract_e01_to_directory",
    "is_e01_path",
    "mark_selected_partition",
    "missing_e01_tools",
    "mmls_first_filesystem",
    "mmls_sector_size_bytes",
    "parse_mmls_partitions",
    "recovered_inventory_fingerprint",
    "resolve_e01_extract_dir",
    "run_sized_command",
    "select_mmls_filesystem",
    "sleuthkit_direct_e01_probe",
    "sleuthkit_direct_fs_probe",
    "stable_manifest_sha256",
    "tsk_recover_timeout_seconds",
    "tsk_recover_tool_inputs_match",
]
