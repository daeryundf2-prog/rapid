"""Shared constants, runner types, and the error of the E01/Ex01 workflow."""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Callable, Mapping, Sequence

E01_REQUIRED_TOOLS = ("ewfmount", "mmls", "tsk_recover")
E01_SUFFIXES = (".e01", ".ex01")
RESUME_REFUSED = "이어서 처리할 수 없습니다"
DIRECT_IMAGE_HASH_LIMIT_BYTES = 128 * 1024 * 1024
E01_STAGE_CHECKPOINT_NAME = "rapidtriage-e01-stage-status.json"
E01_STAGE_CHECKPOINT_VERSION = "e01-stage-checkpoint-v2"
TSK_RECOVER_SCOPE_FLAGS = ("-e",)
E01_NATIVE_CAPABILITIES = {
    "ewf_libewf_mount_orchestration": True,
    "source_integrity_preflight": True,
    "partition_table_enumeration": True,
    "sleuthkit_filesystem_recovery": True,
    "command_history_capture": True,
    "native_e01_segment_metadata_decode": False,
    "native_compression_error_recovery": False,
    "encrypted_volume_unlock_workflow": False,
    "large_known_answer_validation_corpus": False,
}
E01_REPORT_GRADE_BLOCKERS = [
    "native-e01-ex01-segment-metadata-decoding-not-implemented",
    "external-tool-fuse-platform-behavior-validation-required",
    "encrypted-volume-unlock-workflow-not-implemented",
    "deleted-corrupt-filesystem-recovery-delegated-to-sleuthkit",
    "large-known-answer-e01-ex01-corpus-required",
]
CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
ToolResolver = Callable[[str], str | None]


class E01ExtractionError(RuntimeError):
    """Raised when an E01 image cannot be exposed as a triageable folder."""


def mapping_or_empty(payload: Mapping[str, object], key: str) -> Mapping[str, object]:
    value = payload.get(key)
    return value if isinstance(value, Mapping) else {}


def stable_manifest_sha256(payload: Mapping[str, object]) -> str:
    redacted = {key: value for key, value in payload.items() if key != "manifest_sha256"}
    encoded = json.dumps(redacted, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "backslashreplace")
    return hashlib.sha256(encoded).hexdigest()
