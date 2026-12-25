"""The summary's processing block: warnings, reuse and limits."""

from __future__ import annotations

from collections.abc import Mapping

from ...collector_errors import merge_reason_counts, reason_next_actions
from ..steps import highest_warning_level


def build_processing_summary(
    steps: list[dict[str, object]],
    *,
    safety: Mapping[str, object],
) -> dict[str, object]:
    warnings: list[dict[str, object]] = []
    for step in steps:
        level = str(step.get("warning_level") or "none")
        messages = step.get("warning_messages", [])
        if level == "none" or not isinstance(messages, list):
            continue
        for message in messages:
            warnings.append(
                {
                    "step": str(step.get("name", "")),
                    "level": level,
                    "message": str(message),
                }
            )

    max_extract_size = int(safety.get("max_extract_size_bytes") or 0)
    max_file_count = int(safety.get("max_file_count") or 0)
    memory_cap_bytes = int(safety.get("memory_cap_bytes") or 0)
    read_only = bool(safety.get("read_only"))
    dry_run = bool(safety.get("dry_run"))
    reused_outputs = [str(item) for item in safety.get("reused_outputs", [])] if isinstance(safety.get("reused_outputs"), list) else []
    # Why the failed collections failed, run-wide: locked files need a shadow
    # copy, permission errors need an elevated re-run, corrupt files need neither.
    parser_error_reasons = merge_reason_counts(step.get("parser_error_reasons") for step in steps)
    parser_error_next_actions = reason_next_actions(parser_error_reasons)
    profile_label = infer_processing_profile_label(
        read_only=read_only,
        dry_run=dry_run,
        max_extract_size_bytes=max_extract_size,
        max_file_count=max_file_count,
        caps_applied=any(step.get("truncated") for step in steps),
    )
    return {
        "profile_label": profile_label,
        "dry_run": dry_run,
        "read_only": read_only,
        "overwrite": bool(safety.get("overwrite")),
        "resume": bool(safety.get("resume")),
        "reused_output_count": len(reused_outputs),
        "reused_outputs": reused_outputs,
        "caps": {
            "max_extract_size_bytes": max_extract_size,
            "max_file_count": max_file_count,
            "memory_cap_bytes": memory_cap_bytes,
        },
        **({"parser_error_reasons": parser_error_reasons} if parser_error_reasons else {}),
        **({"parser_error_next_actions": parser_error_next_actions} if parser_error_next_actions else {}),
        "step_count": len(steps),
        "warning_count": len(warnings),
        "highest_warning_level": highest_warning_level([str(item["level"]) for item in warnings]),
        "warnings": warnings,
    }


def infer_processing_profile_label(
    *,
    read_only: bool,
    dry_run: bool,
    max_extract_size_bytes: int,
    max_file_count: int,
    caps_applied: bool = False,
) -> str:
    if dry_run:
        return "Dry run - no extraction"
    if read_only:
        return "Fast first pass - read-only"
    if max_extract_size_bytes or max_file_count:
        return "Standard - bounded extraction"
    if caps_applied:
        # Parser/stage/row caps were hit: never call such a run "without size
        # limits" (parser-quality r2).
        return "Deep - parser/stage caps applied (disclosed)"
    return "Deep - extraction without size limits"
