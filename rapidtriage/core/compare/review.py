"""Compare review queue and source citations."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .policy import COMPARE_GAP_ID, COMPARE_TRUSTED_DIFF_BLOCKER, stable_payload_sha256


def build_compare_review_profile(
    *,
    results: Sequence[Mapping[str, object]],
    mode: str,
    input_records: Sequence[Mapping[str, object]],
    selection_rationale: str = "",
    review_notes: Sequence[str] | None = None,
) -> dict[str, object]:
    normalized_notes = [str(note).strip() for note in (review_notes or []) if str(note).strip()]
    review_queue = []
    status_counts: dict[str, int] = {}
    text_diff_count = 0
    for index, result in enumerate(results):
        status = str(result.get("status") or "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1
        fields = result.get("fields") if isinstance(result.get("fields"), Sequence) else []
        diff = result.get("diff") if isinstance(result.get("diff"), Mapping) else {}
        if diff.get("included"):
            text_diff_count += 1
        left = result.get("left") if isinstance(result.get("left"), Mapping) else {}
        right = result.get("right") if isinstance(result.get("right"), Mapping) else {}
        review_queue.append(
            {
                "comparison_id": str(result.get("comparison_id") or f"compare-{index + 1:04d}"),
                "baseline_label": str(left.get("label") or ""),
                "comparison_label": str(right.get("label") or ""),
                "baseline_path": str(left.get("path") or result.get("left_path") or ""),
                "comparison_path": str(right.get("path") or result.get("right_path") or ""),
                "status": status,
                "different_field_count": sum(
                    1 for field in fields if isinstance(field, Mapping) and field.get("status") == "different"
                ),
                "text_diff_included": bool(diff.get("included")),
                "review_status": "unreviewed",
                "report_decision": "pending",
                "selection_rationale": selection_rationale,
                "review_note": normalized_notes[index] if index < len(normalized_notes) else "",
                "required_actions": [
                    "verify source hashes for both compared files",
                    "record why this comparison matters before report inclusion",
                    "use specialized viewers for binary, image, SQLite, mailbox, or timeline-aware differences",
                ],
            }
        )
    input_inventory = [
        {
            "label": str(record.get("label") or ""),
            "path": str(record.get("path") or ""),
            "size": record.get("size"),
            "sha256": str((record.get("hashes") if isinstance(record.get("hashes"), Mapping) else {}).get("sha256") or ""),
        }
        for record in input_records
    ]
    return {
        "profile_version": "multi-evidence-compare-review-v1",
        "selected_track": "bounded-file-compare-review",
        "mode": mode,
        "input_count": len(input_records),
        "result_count": len(results),
        "status_counts": dict(sorted(status_counts.items())),
        "text_diff_count": text_diff_count,
        "selection_rationale": selection_rationale,
        "selection_rationale_required": True,
        "review_notes": normalized_notes,
        "review_note_count": len(normalized_notes),
        "input_inventory": input_inventory,
        "review_queue": review_queue,
        "review_queue_count": len(review_queue),
        "persistent_compare_notes": False,
        "binary_structure_aware_diff": False,
        "image_visual_diff": False,
        "sqlite_table_aware_diff": False,
        "timeline_aware_compare": False,
        "commercial_release_blocked": True,
        "reporting_status": "compare-review-validation-required",
        "required_before_report": [
            "persist compare notes and analyst selection rationale in the Case DB",
            "attach source-row citations and source hashes for every compared item",
            "run specialized semantic diff viewers for non-text evidence before making report-grade claims",
            "attach a trusted expected-diff manifest before claiming compare output is validated",
        ],
    }


def build_compare_citation_manifest(
    *,
    results: Sequence[Mapping[str, object]],
    mode: str,
    input_records: Sequence[Mapping[str, object]],
    review_profile: Mapping[str, object],
) -> dict[str, object]:
    review_queue = review_profile.get("review_queue") if isinstance(review_profile.get("review_queue"), Sequence) else []
    entries: list[dict[str, object]] = []
    source_viewer_locator_count = 0
    diff_locator_count = 0
    for index, result in enumerate(results[:100]):
        left = result.get("left") if isinstance(result.get("left"), Mapping) else {}
        right = result.get("right") if isinstance(result.get("right"), Mapping) else {}
        diff = result.get("diff") if isinstance(result.get("diff"), Mapping) else {}
        review_row = review_queue[index] if index < len(review_queue) and isinstance(review_queue[index], Mapping) else {}
        left_locator = compare_source_locator(left, side="baseline")
        right_locator = compare_source_locator(right, side="comparison")
        if left_locator.get("path"):
            source_viewer_locator_count += 1
        if right_locator.get("path"):
            source_viewer_locator_count += 1
        diff_locator = {
            "viewer": "compare-diff",
            "comparison_id": str(result.get("comparison_id") or f"compare-{index + 1:04d}"),
            "format": str(diff.get("format") or ""),
            "line_count": int(diff.get("line_count") or 0),
            "included": bool(diff.get("included")),
            "preview_line_limit": len(diff.get("preview") or []) if isinstance(diff.get("preview"), Sequence) else 0,
        }
        if diff_locator["included"]:
            diff_locator_count += 1
        entry_core = {
            "comparison_id": str(result.get("comparison_id") or f"compare-{index + 1:04d}"),
            "status": str(result.get("status") or ""),
            "baseline_locator": left_locator,
            "comparison_locator": right_locator,
            "diff_locator": diff_locator,
            "review_status": str(review_row.get("review_status") or "unreviewed"),
            "report_decision": str(review_row.get("report_decision") or "pending"),
            "selection_rationale": str(review_row.get("selection_rationale") or review_profile.get("selection_rationale") or ""),
            "review_note": str(review_row.get("review_note") or ""),
        }
        entries.append({**entry_core, "entry_hash": stable_payload_sha256(entry_core)})
    manifest_core: dict[str, object] = {
        "manifest_version": "multi-evidence-compare-citation-manifest-v1",
        "item_number": 52,
        "commercial_gap_ids": [COMPARE_GAP_ID],
        "mode": mode,
        "input_count": len(input_records),
        "comparison_count": len(results),
        "bounded_entry_count": len(entries),
        "queue_truncated": len(results) > len(entries),
        "source_viewer_locator_count": source_viewer_locator_count,
        "diff_locator_count": diff_locator_count,
        "selection_rationale_present": bool(review_profile.get("selection_rationale")),
        "review_note_count": int(review_profile.get("review_note_count") or 0),
        "entries": entries,
        "blockers": [
            "persistent-compare-notes-not-yet-implemented",
            "semantic-binary-image-sqlite-mailbox-diff-not-complete",
            COMPARE_TRUSTED_DIFF_BLOCKER,
        ],
        "commercial_claim_allowed": False,
        "operator_warning": (
            "Use this manifest to reopen compared sources and bounded text diffs; semantic artifact-specific "
            "comparison still requires specialized viewers and trusted expected-diff validation."
        ),
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def compare_source_locator(record: Mapping[str, object], *, side: str) -> dict[str, object]:
    hashes = record.get("hashes") if isinstance(record.get("hashes"), Mapping) else {}
    return {
        "viewer": "compare-source",
        "side": side,
        "label": str(record.get("label") or ""),
        "path": str(record.get("path") or ""),
        "name": str(record.get("name") or ""),
        "extension": str(record.get("extension") or ""),
        "size": record.get("size"),
        "sha256": str(hashes.get("sha256") or ""),
        "open_action": "open-source-for-compare-verification",
    }
