"""Extraction stage checkpoint, resume decision, and extraction directory layout."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ..audit import compute_sha256
from ..e01_lazy import tree_resume_problem
from ..extraction_failures import E01_EXTRACT_DIR_NAME, E01_LEGACY_EXTRACT_DIR_NAMES
from .contract import (
    E01_STAGE_CHECKPOINT_VERSION,
    TSK_RECOVER_SCOPE_FLAGS,
    mapping_or_empty,
)
from .recovered_root import (
    build_recovered_root_manifest,
    recovered_inventory_fingerprint,
)

NATIVE_PARTITION_TOOL = "native-mbr-gpt"
# WHY: which tool wrote the evidence copies of a folder, as its stage record states it.
BUILT_IN_READER, SLEUTH_KIT, TOOL_UNKNOWN = "built-in", "sleuth-kit", "unknown"
EARLIER_OUTPUT_PENDING = "earlier_output_pending"


def build_tsk_recover_recovery_scope() -> dict[str, object]:
    """Document the explicit tsk_recover recovery scope used by every extraction.

    ``tsk_recover -e`` recovers all files (allocated and unallocated). The
    contradictory ``-a`` flag (allocated files only) is never combined with
    ``-e`` because it would silently drop deleted-file recovery.
    """
    return {
        "profile_version": "tsk-recover-recovery-scope-v1",
        "tool": "tsk_recover",
        "flags": list(TSK_RECOVER_SCOPE_FLAGS),
        "scope": "all-files-allocated-and-unallocated",
        "allocated_files": True,
        "unallocated_files": True,
        "deleted_files_in_scope": True,
        "rejected_flags": ["-a"],
        "note": (
            "tsk_recover -e exports allocated and unallocated entries; the contradictory "
            "-a (allocated-only) flag is never combined with -e because it would silently "
            "narrow recovery away from deleted files."
        ),
    }


def resolve_e01_extract_dir(stage: Path, checkpoint: Mapping[str, object]) -> Path:
    """Return the extraction root for ``stage``.

    New runs use the short ``fs`` name (P14: fewer characters lost to
    ``MAX_PATH``). A completed checkpoint that recorded a legacy ``filesystem``
    root keeps resolving to it so existing runs still resume.
    """
    recorded = str(checkpoint.get("extract_dir") or "")
    if recorded:
        recorded_path = Path(recorded)
        if (
            recorded_path.name in E01_LEGACY_EXTRACT_DIR_NAMES
            and recorded_path.parent == stage
            and recorded_path.is_dir()
        ):
            return recorded_path
    return stage / E01_EXTRACT_DIR_NAME


def e01_extract_dir_layout(extract_dir: Path) -> dict[str, object]:
    return {
        "current_name": E01_EXTRACT_DIR_NAME,
        "legacy_names": list(E01_LEGACY_EXTRACT_DIR_NAMES),
        "resolved_name": extract_dir.name,
        "legacy_alias_in_use": extract_dir.name in E01_LEGACY_EXTRACT_DIR_NAMES,
    }


def load_e01_stage_checkpoint(path: Path) -> dict[str, object]:
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def write_e01_stage_checkpoint(path: Path, payload: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8", errors="backslashreplace")
    temp_path.replace(path)


def set_checkpoint_stage(payload: dict[str, object], name: str, row: Mapping[str, object]) -> None:
    payload["stages"] = {**dict(payload.get("stages") or {}), name: row}


def tsk_recover_tool_inputs_match(tool_inputs: Mapping[str, object]) -> bool:
    recovery_scope = tool_inputs.get("recovery_scope")
    if not isinstance(recovery_scope, Mapping):
        return False
    if list(recovery_scope.get("flags") or []) != list(TSK_RECOVER_SCOPE_FLAGS):
        return False
    return str(tool_inputs.get("recovery_tool") or "") == "tsk_recover"


def recorded_tool(checkpoint: Mapping[str, object]) -> str:
    """The tool ``checkpoint`` names for the files of its folder, ``TOOL_UNKNOWN`` when it names none."""
    pending = checkpoint.get(EARLIER_OUTPUT_PENDING)
    if pending:
        return str(pending)
    tool_inputs = checkpoint.get("tool_inputs")
    if isinstance(tool_inputs, Mapping):
        if tool_inputs.get("partition_tool") == NATIVE_PARTITION_TOOL:
            return BUILT_IN_READER
        if tool_inputs.get("recovery_tool") == "tsk_recover":
            return SLEUTH_KIT
    return TOOL_UNKNOWN


def e01_checkpoint_resume_ready(
    checkpoint: Mapping[str, object],
    *,
    source_signature: Mapping[str, object],
    requested_start_sector: int | None,
    extract_dir: Path,
) -> bool:
    if checkpoint.get("profile_version") != E01_STAGE_CHECKPOINT_VERSION:
        return False
    if not checkpoint.get("completed") or not checkpoint.get("resume_ready"):
        return False
    if checkpoint.get("source_signature") != dict(source_signature):
        return False
    if checkpoint.get("requested_start_sector") != requested_start_sector:
        return False
    partition_selection = checkpoint.get("partition_selection")
    if not isinstance(partition_selection, Mapping):
        return False
    if partition_selection.get("selected_start_sector") in (None, ""):
        return False
    tool_inputs = checkpoint.get("tool_inputs")
    if not isinstance(tool_inputs, Mapping) or not tsk_recover_tool_inputs_match(tool_inputs):
        return False
    expected_fingerprint = checkpoint.get("recovered_inventory_fingerprint")
    if not isinstance(expected_fingerprint, Mapping):
        return False
    if not extract_dir.is_dir():
        return False
    if not any(extract_dir.iterdir()):
        return False
    current_fingerprint = recovered_inventory_fingerprint(build_recovered_root_manifest(extract_dir))
    return current_fingerprint.get("fingerprint_sha256") == expected_fingerprint.get("fingerprint_sha256")


def e01_on_demand_resume_problem(
    checkpoint: Mapping[str, object],
    *,
    source_signature: Mapping[str, object],
    requested_start_sector: int | None,
    extract_dir: Path,
    profile_version: str = E01_STAGE_CHECKPOINT_VERSION,
) -> str:
    """Why the on-demand tree of an earlier run cannot be read again, or an empty text; the tree is served then."""
    if checkpoint.get("profile_version") != profile_version or not checkpoint.get("completed") or not checkpoint.get("resume_ready"):
        return "앞 처리가 이미지 준비를 마치기 전에 멈췄습니다"
    if checkpoint.get("source_signature") != dict(source_signature):
        return "원본 이미지가 앞 처리 때와 다릅니다"
    if checkpoint.get("requested_start_sector") != requested_start_sector:
        return "앞 처리와 다른 파티션을 골랐습니다"
    manifest = mapping_or_empty(checkpoint, "recovered_root_manifest")
    journal = mapping_or_empty(manifest, "usn_journal")
    added = [Path(str(place)) for place in mapping_or_empty(manifest, "system_artifacts").values() if Path(str(place)).is_relative_to(extract_dir)]
    if problem := tree_resume_problem(extract_dir, mapping_or_empty(manifest, "native_extraction_stats").get("files"), added):
        return problem
    if journal.get("sha256") and compute_sha256(Path(str(journal["path"]))) != journal["sha256"]:
        return "앞 처리가 꺼내 둔 파일 변경 기록이 처음과 다릅니다"
    recorded = mapping_or_empty(checkpoint, "recovered_inventory_fingerprint").get("fingerprint_sha256")
    if recovered_inventory_fingerprint(build_recovered_root_manifest(extract_dir)).get("fingerprint_sha256") != recorded:
        return "준비한 파일의 내용이 앞 처리 때와 다릅니다"
    return ""


def build_e01_resume_status(
    checkpoint_path: Path,
    checkpoint: Mapping[str, object],
    *,
    resumed: bool,
) -> dict[str, object]:
    stages = checkpoint.get("stages") if isinstance(checkpoint.get("stages"), Mapping) else {}
    return {
        "profile_version": "e01-resume-status-v1",
        "checkpoint_path": str(checkpoint_path),
        "checkpoint_exists": checkpoint_path.is_file(),
        "resumed_from_checkpoint": resumed,
        "resume_ready": bool(checkpoint.get("resume_ready")),
        "completed": bool(checkpoint.get("completed")),
        "completed_stages": [
            name
            for name, stage in dict(stages).items()
            if isinstance(stage, Mapping) and stage.get("status") == "completed"
        ],
        "failed_stages": [
            name
            for name, stage in dict(stages).items()
            if isinstance(stage, Mapping) and stage.get("status") == "failed"
        ],
        "reuse_reasons": [
            "completed checkpoint was present",
            "source signature matched every discovered image segment",
            "requested partition start sector matched",
            "recovery tool inputs and scope matched",
            "recovered filesystem inventory fingerprint matched current output",
        ]
        if resumed
        else [],
        "resume_warning": (
            "Completed extraction stages were reused; preserve checkpoint JSON and verify source signature before report use."
            if resumed
            else ""
        ),
    }
