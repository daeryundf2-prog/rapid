"""Record builders shared by the E01, RAW/split, virtual disk, and container workflows."""

from __future__ import annotations

import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path

ANALYSIS_OUTPUT_KEYS = frozenset(
    {"manifest", "docs", "docs_index", "files", "timeline", "timeline_report", "indicators"}
)
REPORT_OUTPUT_KEYS = frozenset({"summary", "report"})


def classify_run_outputs(
    outputs: Mapping[str, object], source_key: str
) -> tuple[dict[str, dict[str, object]], list[str], list[str]]:
    """``(status by key, analysis keys, report keys)`` of a run's outputs; ``source_key`` names the image output."""
    expected_keys = {source_key, *ANALYSIS_OUTPUT_KEYS, *REPORT_OUTPUT_KEYS}
    status: dict[str, dict[str, object]] = {
        key: {"path": str(value), "expected": key in expected_keys or key.startswith("artifacts_")}
        for key, value in outputs.items()
    }
    analysis = [key for key in status if key in ANALYSIS_OUTPUT_KEYS or key.startswith("artifacts_")]
    report = [key for key in status if key in REPORT_OUTPUT_KEYS]
    return status, analysis, report


def run_stage_dir(outputs: Mapping[str, object], source_key: str, source_path: Path) -> Path:
    stage_dir = Path(str(outputs.get(source_key) or source_path.parent))
    return stage_dir.parent if stage_dir.suffix else stage_dir


def sector_offset_arguments(start_sector: int | None, sector_size: int = 512) -> list[str]:
    """Sleuth Kit ``-o`` arguments of a partition; none for a whole image.

    ``start_sector`` counts sectors of ``sector_size`` bytes, the unit ``mmls`` states.
    """
    if start_sector is None:
        return []
    # WHY: mmls tries larger sectors for a GPT by itself; the other tools take 512 bytes for a raw image without -b.
    return [*(["-b", str(sector_size)] if sector_size != 512 else []), "-o", str(start_sector)]


def table_sector_size(partition_table: Sequence[Mapping[str, object]]) -> int:
    """Bytes per sector in which ``partition_table`` counts."""
    return int(str(partition_table[0].get("sector_size_bytes") or 512)) if partition_table else 512


def recovered_file_count(manifest: Mapping[str, object]) -> int:
    return int(
        manifest.get("visited_file_count")
        or manifest.get("hashed_file_count")
        or manifest.get("file_count")
        or 0
    )


def recovery_command_succeeded(command_rows: Sequence[Mapping[str, object]]) -> bool:
    return any(row.get("purpose") == "read-only-filesystem-recovery" and row.get("returncode") == 0 for row in command_rows)


def recovered_root_summary(manifest: Mapping[str, object]) -> dict[str, object]:
    return {
        "profile_version": manifest.get("profile_version"),
        "visited_file_count": manifest.get("visited_file_count", 0),
        "hashed_file_count": manifest.get("hashed_file_count", 0),
        "skipped_large_file_count": manifest.get("skipped_large_file_count", 0),
        "truncated": bool(manifest.get("truncated", False)),
    }


def vsc_handoff_stage(handoff: Mapping[str, object], *, ready: bool) -> dict[str, object]:
    commands = handoff["commands"]
    return {
        "id": "vsc-discovery-extraction",
        "label": "Volume Shadow Copy discovery/extraction handoff",
        "status": "ready-after-extraction" if ready else "blocked",
        "evidence": {
            "handoff_profile": handoff["profile_version"],
            "direct_image_level_mount_supported": handoff["direct_image_level_mount_supported"],
            "discover_command_available": bool(commands.get("discover")),
            "extract_command_available": bool(commands.get("extract")),
        },
    }


def artifact_analysis_stage(
    output_status: Mapping[str, object], analysis_outputs: Sequence[str], *, extraction_complete: bool
) -> dict[str, object]:
    return {
        "id": "artifact-analysis",
        "label": "Artifact analysis",
        "status": "complete" if analysis_outputs else ("ready-after-extraction" if extraction_complete else "blocked"),
        "evidence": {
            "analysis_output_keys": sorted(analysis_outputs),
            "artifact_output_count": sum(1 for key in output_status if key.startswith("artifacts_")),
        },
    }


def search_indexing_stage(output_status: Mapping[str, object], analysis_outputs: Sequence[str]) -> dict[str, object]:
    return {
        "id": "unified-search-indexing",
        "label": "Unified search and indexing",
        "status": "complete" if {"docs", "docs_index", "files"}.issubset(output_status) else ("ready-after-analysis" if analysis_outputs else "blocked"),
        "evidence": {
            "docs_output": "docs" in output_status,
            "docs_index_output": "docs_index" in output_status,
            "files_output": "files" in output_status,
        },
    }


def validation_command(
    command_id: str,
    argv: Sequence[str],
    *,
    purpose: str,
    expected_output: str,
    trusted_tool: bool = False,
    status: str = "pending-run",
) -> dict[str, object]:
    clean_argv = [str(item) for item in argv if str(item) != ""]
    return {
        "id": command_id,
        "argv": clean_argv,
        "command": " ".join(shlex.quote(item) for item in clean_argv),
        "purpose": purpose,
        "expected_output": expected_output,
        "status": status,
        "trusted_tool_required": trusted_tool,
    }


def trusted_workflow_diff_command(
    number: int,
    *,
    rapid_output: Path,
    trusted_output: Path,
    trusted_tool: str,
    output: Path,
    purpose: str,
) -> dict[str, object]:
    """The ``image-workflow-validate`` command that compares one workflow with trusted rows."""
    return validation_command(
        "trusted-workflow-diff",
        [
            "rapidtriage",
            "image-workflow-validate",
            "--item-number",
            str(number),
            "--rapid-output",
            str(rapid_output),
            "--trusted-output",
            str(trusted_output),
            "--trusted-tool",
            trusted_tool,
            "--output",
            str(output),
            "--json",
        ],
        purpose=purpose,
        expected_output=str(output),
        trusted_tool=True,
    )


def expected_comparison_rows(id_prefix: str, items: Sequence[str] | None) -> list[dict[str, object]]:
    return [
        {
            "id": f"{id_prefix}-{index + 1:03d}",
            "description": str(item),
            "status": "pending-trusted-comparison",
        }
        for index, item in enumerate(items or [])
        if str(item).strip()
    ]


def split_evidence_slots(evidence_slots: Sequence[Mapping[str, object]]) -> tuple[list[object], list[object]]:
    """``(ready slot ids, ids of report-required slots that are not ready)``."""
    ready: list[object] = []
    blocking: list[object] = []
    for slot in evidence_slots:
        if str(slot.get("status", "")).startswith(("complete", "available")):
            ready.append(slot["id"])
        elif slot.get("required_before_report"):
            blocking.append(slot["id"])
    return ready, blocking
