"""Image gallery page around a source image."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ....core.evidence_text import quote_path as quote
from ....core.submission import compute_hashes
from ..constants import IMAGE_GALLERY_MAX_ITEMS
from ..helpers import is_image_preview_candidate


def build_image_gallery_page(
    *,
    run_id: str,
    anchor_path: Path,
    offset: int,
    limit: int,
    similarity_bucket: str | None,
) -> dict[str, object]:
    candidates = sorted(
        [path for path in anchor_path.parent.iterdir() if path.is_file() and is_image_preview_candidate(path)],
        key=lambda item: item.name.lower(),
    )
    items = []
    for path in candidates[: max(IMAGE_GALLERY_MAX_ITEMS * 2, limit + offset)]:
        summary = image_gallery_item_summary(run_id=run_id, path=path, anchor_path=anchor_path)
        if similarity_bucket and summary.get("similarity_bucket") != similarity_bucket:
            continue
        items.append(summary)
        if len(items) >= IMAGE_GALLERY_MAX_ITEMS:
            break
    total = len(items)
    page_items = items[offset : offset + limit]
    next_offset = offset + len(page_items)
    bucket_counts: dict[str, int] = {}
    for item in items:
        bucket = str(item.get("similarity_bucket") or "unknown")
        bucket_counts[bucket] = bucket_counts.get(bucket, 0) + 1
    return {
        "command": "source-image-gallery",
        "profile_version": "image-gallery-page-v1",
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
        "items": page_items,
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


def image_tag_suggestions(details: Mapping[str, object]) -> list[str]:
    tags = ["image"]
    classification = details.get("visual_classification") if isinstance(details.get("visual_classification"), Mapping) else {}
    label = str(classification.get("label") or "")
    if label:
        tags.append(label)
    if details.get("ocr_sidecar"):
        tags.append("ocr-sidecar")
    if details.get("similarity_bucket"):
        tags.append("similarity-bucketed")
    if not details.get("decoded"):
        tags.append("decode-warning")
    return tags
