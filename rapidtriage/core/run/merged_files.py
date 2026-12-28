"""Whole-population facts of a files delta. Text comparison retains its original scope."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from ..files.duplicate_groups import (
    DEDUPLICATE_CONTENT_GAP_ID,
    build_duplicate_content_groups,
)
from ..files.duplicate_report import (
    bind_fuzzy_comparison_coverage,
    build_duplicate_content_manifest,
    duplicate_detection_assessment,
)
from ..files.output_dirs import EXCLUSION_TOOL_OUTPUT_DIR
from ..models import FileCandidate


def refresh_duplicate_groups(payload: dict, root: Path) -> bool:
    """Use the same size buckets and SHA-256 limits as a fresh scan, including newly paired files."""
    rows = payload["candidates"]
    candidates = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str) or not isinstance(row.get("size"), int):
            return False
        path = Path(row["path"])
        if not path.is_relative_to(root) or not path.resolve().is_relative_to(root):
            return False
        candidates.append(FileCandidate(
            str(path), path.name, path.suffix, row["size"], "", row.get("modified_epoch") or 0, [], {},
        ))
    hashes, stats = {}, {}
    groups = build_duplicate_content_groups(candidates, stats=stats, hashes_by_path=hashes)
    for row in rows:
        if row["path"] in hashes:
            row.update(hashes=hashes[row["path"]], hash_scope="file-content")
    fuzzy = payload.get("fuzzy_text_duplicate_groups", [])
    prior = payload["duplicate_content_manifest"]
    manifest = build_duplicate_content_manifest(groups, fuzzy_text_groups=fuzzy)
    if coverage := prior.get("fuzzy_text_comparison_coverage"):
        manifest = bind_fuzzy_comparison_coverage(manifest, coverage)
    assessment = duplicate_detection_assessment(
        groups, fuzzy_text_groups=fuzzy, duplicate_manifest=manifest,
        trusted_diff=payload["duplicate_detection_assessment"].get("trusted_duplicate_content_diff"),
    )
    payload.update(duplicate_content_groups=groups, duplicate_content_manifest=manifest, duplicate_detection_assessment=assessment)
    payload["core_accuracy_gates"] = [
        *(gate for gate in payload["core_accuracy_gates"] if gate.get("gap_id") != DEDUPLICATE_CONTENT_GAP_ID),
        *assessment["core_accuracy_gates"],
    ]
    payload["summary"].update(
        duplicate_hash_profile=stats, duplicate_groups_truncated=stats["truncated"],
        duplicate_group_count=len(groups), duplicate_file_count=manifest["duplicate_file_count"],
    )
    delta = payload["incremental_delta"]
    delta["scope_limited_fields"] = [name for name in delta["scope_limited_fields"] if name != "duplicate_content_groups"]
    delta["note"] = "Exact duplicate groups cover merged candidates. Text comparisons retain their recorded scope."
    return True


def exclusions_recoverable(payload: dict) -> bool:
    """Only merge totals whose individual paths and reasons are known."""
    reasons = Counter(row.get("inventory_reason") for row in payload.get("inventory", []))
    counted = {
        reason: count for reason, count in payload["summary"].get("exclusion_reason_counts", {}).items()
        if reason != EXCLUSION_TOOL_OUTPUT_DIR  # WHY: counts folders, which have no inventory row and are not in the total.
    }
    return bool(not reasons.get(None) and reasons == counted
                and reasons.total() == payload["summary"].get("excluded_file_count", 0))


def refresh_exclusions(payload: dict, previous: dict) -> None:
    inventory = payload.get("inventory", [])
    reasons = Counter(row["inventory_reason"] for row in inventory)
    categories = Counter(
        name for row in inventory if row["inventory_reason"] == "category-not-selected" for name in row.get("categories", [])
    )
    # A rescan of a narrower folder sees only some of the tool's own output folders.
    if folders := max(run["summary"].get("exclusion_reason_counts", {}).get(EXCLUSION_TOOL_OUTPUT_DIR, 0) for run in (payload, previous)):
        reasons[EXCLUSION_TOOL_OUTPUT_DIR] = folders
    payload["file_exclusions"].update(total=len(inventory), reasons=dict(reasons), category_not_selected=dict(categories))
    payload["summary"].update(
        excluded_file_count=len(inventory), exclusion_reason_counts=dict(reasons), excluded_category_counts=dict(categories),
    )
