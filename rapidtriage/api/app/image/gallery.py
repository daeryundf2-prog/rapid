"""Image gallery page around a source image and its manifest."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.evidence_text import quote_path as quote
from ....core.submission import compute_hashes
from ..constants import IMAGE_GALLERY_MAX_ITEMS, VIEWER_WORKFLOW_GAP_IDS
from ..helpers import is_image_preview_candidate, stable_payload_sha256
from ..viewer_core import viewer_workflow_reportability_decision
from .review_evidence import (
    build_image_gallery_report_grade_validation_plan,
    image_tag_suggestions,
    image_viewer_core_accuracy_gates,
)


def build_image_gallery_page(
    *,
    run_id: str,
    anchor_path: Path,
    offset: int,
    limit: int,
    similarity_bucket: str | None,
) -> dict[str, object]:
    folder = anchor_path.resolve().parent
    # WHY: a linked image in an evidence folder can point outside the run's roots; only files of this folder are read.
    candidates = sorted(
        [
            path
            for path in anchor_path.parent.iterdir()
            if path.is_file() and is_image_preview_candidate(path) and path.resolve().parent == folder
        ],
        key=lambda item: (item.name.lower(), item.name),
    )

    def summarize(path: Path) -> dict[str, object]:
        return image_gallery_item_summary(run_id=run_id, path=path, anchor_path=anchor_path)

    scanned = candidates[:IMAGE_GALLERY_MAX_ITEMS]
    if similarity_bucket:
        scanned = candidates[: IMAGE_GALLERY_MAX_ITEMS * 2]
        items = [item for item in map(summarize, scanned) if item.get("similarity_bucket") == similarity_bucket]
        total = len(items)
        page_items = items[offset : offset + limit]
    else:
        items = [summarize(path) for path in scanned]
        total = len(candidates)
        beyond = candidates[max(offset, len(scanned)) : offset + limit]
        page_items = [*items[offset : offset + limit], *map(summarize, beyond)]
    next_offset = offset + len(page_items)
    bucket_counts: dict[str, int] = {}
    for item in items:
        bucket = str(item.get("similarity_bucket") or "unknown")
        bucket_counts[bucket] = bucket_counts.get(bucket, 0) + 1
    gallery_manifest = build_image_gallery_page_manifest(
        anchor_path=anchor_path,
        items=page_items,
        offset=offset,
        limit=limit,
        total=total,
        similarity_bucket=similarity_bucket,
        bucket_counts=bucket_counts,
    )
    page_controls = {
        "max_page_items": IMAGE_GALLERY_MAX_ITEMS,
        "bounded_folder_scan": True,
        "inline_originals_not_copied": True,
        "thumbnail_metadata_only": True,
        "keyboard_triage": True,
        "persistent_tags": False,
    }
    page_details = image_gallery_page_details_for_validation(page_items)
    validation_plan = build_image_gallery_report_grade_validation_plan(
        context="image-gallery-page",
        source_path=anchor_path,
        details=page_details,
        page_manifest=gallery_manifest,
        page_items=page_items,
        page_controls=page_controls,
    )
    core_accuracy_gates = image_viewer_core_accuracy_gates(
        source_path=anchor_path,
        details=page_details,
        gallery_manifest=gallery_manifest,
        validation_plan=validation_plan,
    )
    return {
        "command": "source-image-gallery",
        "profile_version": "image-gallery-page-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["gallery"]],
        "anchor_path": str(anchor_path),
        "anchor_name": anchor_path.name,
        "offset": offset,
        "limit": limit,
        "returned": len(page_items),
        "total": total,
        "has_next": next_offset < total,
        "next_offset": next_offset if next_offset < total else None,
        "similarity_bucket_filter": similarity_bucket or "",
        "bucket_counts": bucket_counts,
        "image_gallery_page_manifest": gallery_manifest,
        "image_gallery_page_manifest_hash": gallery_manifest["manifest_hash"],
        "image_gallery_report_grade_validation_plan": validation_plan,
        "image_gallery_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "core_accuracy_gates": core_accuracy_gates,
        "items": page_items,
        "large_data_controls": {
            **page_controls,
            "folder_image_count": len(candidates),
            "scanned_image_count": max(len(scanned), min(offset + limit, len(candidates))),
            "scan_truncated": bool(similarity_bucket) and len(candidates) > len(scanned),
            "image_gallery_page_manifest_hash": gallery_manifest["manifest_hash"],
            "image_row_hash_count": gallery_manifest["image_row_hash_count"],
            "image_gallery_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
            "image_gallery_report_grade_ready_slot_count": validation_plan["ready_slot_count"],
            "image_gallery_report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        },
        "keyboard_triage": {
            "suggested_shortcuts": ["left/right: move image", "r: mark relevant", "x: reject", "i: include in report"],
            "state_persistence": "requires-case-review-mark",
        },
        "reportability_decision": viewer_workflow_reportability_decision(
            item_number=56,
            component="image-gallery-page",
            blockers=[
                "trusted-image-gallery-manifest-diff-required-before-court-use",
                "persistent-gallery-tags-not-implemented",
                "ml-similarity-and-sensitive-media-classifier-not-validated",
            ],
            controls={
                "bounded_gallery_page": True,
                "similarity_bucket_filter": bool(similarity_bucket),
                "max_page_items": IMAGE_GALLERY_MAX_ITEMS,
                "persistent_tags": False,
                "image_gallery_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
                "image_gallery_report_grade_ready_slot_count": validation_plan["ready_slot_count"],
                "image_gallery_report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
            },
        ),
    }


def image_gallery_item_summary(*, run_id: str, path: Path, anchor_path: Path) -> dict[str, object]:
    try:
        from ....artifacts.media import build_image_record

        details = build_image_record(path).details
    except Exception as exc:
        details = {"decoded": False, "error": str(exc), "hashes": compute_hashes(path) if path.is_file() else {}}
    thumbnail = details.get("thumbnail_preview") if isinstance(details.get("thumbnail_preview"), Mapping) else {}
    hashes = details.get("hashes") if isinstance(details.get("hashes"), Mapping) else {}
    bucket = str(details.get("similarity_bucket") or "")
    return {
        "path": str(path),
        "name": path.name,
        "is_anchor": path == anchor_path,
        "size": path.stat().st_size if path.exists() else 0,
        "width": details.get("width"),
        "height": details.get("height"),
        "decoded": bool(details.get("decoded")),
        "sha256": str(hashes.get("sha256") or ""),
        "perceptual_hash": str(details.get("perceptual_hash") or ""),
        "similarity_bucket": bucket,
        "thumbnail_available": bool(thumbnail.get("available")),
        "thumbnail_sha256": str(thumbnail.get("sha256") or ""),
        "tag_suggestions": image_tag_suggestions(details),
        "preview_url": f"/api/runs/{run_id}/source-preview?path={quote(str(path))}",
        "source_url": f"/api/runs/{run_id}/source-file?path={quote(str(path))}",
        "copy_safe_citation": (
            f"Source={path.name}; sha256={hashes.get('sha256', '')}; "
            f"dimensions={details.get('width', '')}x{details.get('height', '')}; bucket={bucket}"
        ),
    }


def build_image_gallery_page_manifest(
    *,
    anchor_path: Path,
    items: Sequence[Mapping[str, object]],
    offset: int,
    limit: int,
    total: int,
    similarity_bucket: str | None,
    bucket_counts: Mapping[str, int],
) -> dict[str, object]:
    item_entries: list[dict[str, object]] = []
    for item in items:
        item_core = {
            "path": str(item.get("path") or ""),
            "name": str(item.get("name") or ""),
            "is_anchor": bool(item.get("is_anchor")),
            "size": item.get("size"),
            "width": item.get("width"),
            "height": item.get("height"),
            "sha256": str(item.get("sha256") or ""),
            "perceptual_hash": str(item.get("perceptual_hash") or ""),
            "similarity_bucket": str(item.get("similarity_bucket") or ""),
            "thumbnail_sha256": str(item.get("thumbnail_sha256") or ""),
            "tag_suggestions": list(item.get("tag_suggestions") or []),
        }
        item_entries.append({**item_core, "image_row_hash": stable_payload_sha256(item_core)})
    manifest_core: dict[str, object] = {
        "manifest_version": "image-gallery-page-manifest-v1",
        "item_number": 56,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["gallery"]],
        "anchor_path": str(anchor_path),
        "offset": offset,
        "limit": limit,
        "total": total,
        "returned": len(item_entries),
        "similarity_bucket_filter": similarity_bucket or "",
        "bucket_counts": dict(sorted(bucket_counts.items())),
        "image_row_hash_count": sum(1 for item in item_entries if item.get("image_row_hash")),
        "source_viewer_locator": {
            "viewer": "source-image-gallery-page",
            "path": str(anchor_path),
            "offset": offset,
            "limit": limit,
            "similarity_bucket": similarity_bucket or "",
            "open_action": "open-image-gallery-page",
        },
        "items": item_entries,
        "blockers": [
            "trusted-image-gallery-manifest-diff-required-before-court-use",
            "persistent-gallery-tags-not-implemented",
            "ml-similarity-and-sensitive-media-classifier-not-validated",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def image_gallery_page_details_for_validation(items: Sequence[Mapping[str, object]]) -> dict[str, object]:
    first_hash = next((str(item.get("sha256") or "") for item in items if item.get("sha256")), "")
    first_bucket = next((str(item.get("similarity_bucket") or "") for item in items if item.get("similarity_bucket")), "")
    thumbnail_ready = any(bool(item.get("thumbnail_available")) or item.get("decoded") is not None for item in items)
    return {
        "decoded": any(bool(item.get("decoded")) for item in items) if items else False,
        "width": next((item.get("width") for item in items if item.get("width") is not None), None),
        "height": next((item.get("height") for item in items if item.get("height") is not None), None),
        "hashes": {"sha256": first_hash} if first_hash else {},
        "similarity_bucket": first_bucket,
        "thumbnail_preview": {"available": thumbnail_ready} if items else {},
        "gallery_review_mode": bool(items),
        "tag_suggestions": next((list(item.get("tag_suggestions") or []) for item in items if item.get("tag_suggestions")), []),
    }
