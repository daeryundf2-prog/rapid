"""How many files share their content, and which documents were compared for similar text."""

from __future__ import annotations

from collections.abc import Mapping, Sequence


def build_duplicate_content_manifest(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] = (),
    fuzzy_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    manifest: dict[str, object] = {
        "profile_version": "duplicate-content-manifest-v1",
        "group_count": len(groups),
        "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in groups),
        "fuzzy_text_group_count": len(fuzzy_text_groups),
        "fuzzy_text_file_count": sum(int(group.get("file_count") or 0) for group in fuzzy_text_groups),
    }
    if fuzzy_profile is None:
        return manifest
    # WHY: equal comparison coverage must give the same record across engines.
    # The stage profile and run audit retain the engine provenance.
    coverage = {key: value for key, value in fuzzy_profile.items() if not key.startswith("engine")}
    selected = int(coverage["compared_text_file_count"])
    coverage["candidate_pair_count"] = selected * (selected - 1) // 2
    coverage["evaluated_pair_count"] = coverage["candidate_pair_count"] - int(coverage["budget_skipped_pair_count"])
    return {**manifest, "fuzzy_text_comparison_coverage": coverage}
