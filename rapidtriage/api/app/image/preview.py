"""Image source preview and the gallery / OCR route profiles it links to."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ....core.evidence_text import quote_path as quote
from ..constants import (
    IMAGE_GALLERY_DEFAULT_LIMIT,
    IMAGE_GALLERY_MAX_ITEMS,
    SOURCE_OCR_QUEUE_DEFAULT_MAX_ITEMS,
    SOURCE_OCR_TRANSLATION_MAX_CHARS,
    SOURCE_VIEWER_VERSION,
    VIEWER_WORKFLOW_GAP_IDS,
)
from .review_evidence import (
    build_image_gallery_report_grade_validation_plan,
    image_gallery_review_assessment,
    image_tag_suggestions,
    image_viewer_commercial_uplift_evidence,
    image_viewer_core_accuracy_gates,
)


def _image_payload(source_path: Path, run_id: str | None) -> dict[str, object]:
    """The ``image`` block of a preview, from the image record of the media collector."""
    from ....artifacts.media import build_image_record

    artifact = build_image_record(source_path)
    details = artifact.details
    thumbnail = details.get("thumbnail_preview") if isinstance(details.get("thumbnail_preview"), dict) else {}
    gallery_page = image_gallery_page_profile(run_id=run_id, source_path=source_path, details=details)
    ocr_queue_page = source_ocr_queue_profile(run_id=run_id, source_path=source_path)
    translation_review = source_ocr_translation_profile(run_id=run_id, source_path=source_path, details=details)
    gallery_manifest = details.get("image_gallery_manifest") if isinstance(details.get("image_gallery_manifest"), dict) else {}
    validation_plan = build_image_gallery_report_grade_validation_plan(
        context="image-preview",
        source_path=source_path,
        details=details,
        gallery_manifest=gallery_manifest,
        gallery_page_profile=gallery_page,
    )
    core_accuracy_gates = image_viewer_core_accuracy_gates(
        source_path=source_path,
        details=details,
        gallery_manifest=gallery_manifest,
        validation_plan=validation_plan,
    )
    return {
        "decoded": bool(details.get("decoded")),
        # Why there are no pixels (decoder-unavailable = 썸네일 꺼짐(Pillow 없음), not a damaged file).
        "decode_status": str(details.get("decode_status") or ""),
        "decode_reason": str(details.get("decode_reason") or ""),
        "width": details.get("width"),
        "height": details.get("height"),
        "channel_count": details.get("channel_count"),
        "hashes": details.get("hashes") if isinstance(details.get("hashes"), dict) else {},
        "perceptual_hash": str(details.get("perceptual_hash") or ""),
        "similarity_bucket": str(details.get("similarity_bucket") or ""),
        "visual_classification": details.get("visual_classification") if isinstance(details.get("visual_classification"), dict) else {},
        "thumbnail_preview": thumbnail,
        "ocr_plan": details.get("ocr_plan") if isinstance(details.get("ocr_plan"), dict) else {},
        "translation_plan": details.get("translation_plan") if isinstance(details.get("translation_plan"), dict) else {},
        "ocr_sidecar": details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), dict) else {},
        "translation_sidecar": details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), dict) else {},
        "refused_sidecar_links": details.get("refused_sidecar_links") or [],
        "ocr_queue_profile": ocr_queue_page,
        "korean_ocr_translation_profile": translation_review,
        "korean_ocr_translation_report_grade_validation_plan": details.get(
            "korean_ocr_translation_report_grade_validation_plan"
        )
        if isinstance(details.get("korean_ocr_translation_report_grade_validation_plan"), dict)
        else {},
        "korean_ocr_translation_report_grade_validation_plan_hash": str(
            details.get("korean_ocr_translation_report_grade_validation_plan_hash") or ""
        ),
        "gallery_review": {
            "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["gallery"]],
            "tag_suggestions": image_tag_suggestions(details),
            "report_selection_hint": "Use review marks to include the image after verifying source hashes and context.",
            "similarity_bucket_key": str(details.get("similarity_bucket") or ""),
            "compare_ready": bool(details.get("perceptual_hash")),
            "gallery_page_url": gallery_page.get("default_page_url"),
        },
        "gallery_page_profile": gallery_page,
        "image_gallery_manifest": gallery_manifest,
        "image_gallery_manifest_hash": str(gallery_manifest.get("manifest_hash") or ""),
        "gallery_review_assessment": image_gallery_review_assessment(details),
        "image_gallery_report_grade_validation_plan": validation_plan,
        "image_gallery_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": image_viewer_commercial_uplift_evidence(
            source_path=source_path,
            details=details,
            gallery_manifest=gallery_manifest,
            validation_plan=validation_plan,
        ),
        "ocr_queue_assessment": details.get("ocr_queue_assessment") if isinstance(details.get("ocr_queue_assessment"), dict) else {},
        "korean_ocr_translation_workflow": details.get("korean_ocr_translation_workflow") if isinstance(details.get("korean_ocr_translation_workflow"), dict) else {},
    }


def _failed_image_payload(source_path: Path, run_id: str | None, error: str) -> dict[str, object]:
    """The ``image`` block when the image record could not be built."""
    validation_plan = build_image_gallery_report_grade_validation_plan(
        context="image-preview-error",
        source_path=source_path,
        details={},
        gallery_manifest={},
        gallery_page_profile=image_gallery_page_profile(run_id=run_id, source_path=source_path, details={}),
    )
    core_accuracy_gates = image_viewer_core_accuracy_gates(
        source_path=source_path,
        details={},
        validation_plan=validation_plan,
    )
    return {
        "decoded": False,
        "error": error,
        "hashes": {},
        "gallery_review": {
            "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["gallery"]],
            "tag_suggestions": ["image-review-needed"],
            "report_selection_hint": "Open the authoritative image and compute hashes before report use.",
            "similarity_bucket_key": "",
            "compare_ready": False,
        },
        "gallery_page_profile": image_gallery_page_profile(run_id=run_id, source_path=source_path, details={}),
        "image_gallery_manifest": {},
        "image_gallery_manifest_hash": "",
        "ocr_queue_profile": source_ocr_queue_profile(run_id=run_id, source_path=source_path),
        "korean_ocr_translation_profile": source_ocr_translation_profile(run_id=run_id, source_path=source_path, details={}),
        "gallery_review_assessment": image_gallery_review_assessment({}),
        "image_gallery_report_grade_validation_plan": validation_plan,
        "image_gallery_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": image_viewer_commercial_uplift_evidence(
            source_path=source_path,
            details={},
            validation_plan=validation_plan,
        ),
    }


def build_image_preview(source_path: Path, *, image_url: str, run_id: str | None = None) -> dict[str, object]:
    try:
        image_payload = _image_payload(source_path, run_id)
    except Exception as exc:
        image_payload = _failed_image_payload(source_path, run_id, str(exc))
    return {
        "preview_type": "image",
        "image_url": image_url,
        "message": "Image preview and gallery review metadata are available.",
        "viewer_metadata": {
            "source_format": source_path.suffix.lower().lstrip(".") or "image",
            "strategy": "image-gallery-preview",
            "preview_status": "available" if image_payload.get("decoded") else "metadata-only",
            "parser": "rapidtriage.source-viewer.image-gallery",
            "parser_version": SOURCE_VIEWER_VERSION,
            "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["gallery"], VIEWER_WORKFLOW_GAP_IDS["ocr_queue"], VIEWER_WORKFLOW_GAP_IDS["korean_ocr"]],
        },
        "image": image_payload,
    }


def image_gallery_page_profile(*, run_id: str | None, source_path: Path, details: Mapping[str, object]) -> dict[str, object]:
    quoted_path = quote(str(source_path))
    bucket = str(details.get("similarity_bucket") or "")
    default_page_url = (
        f"/api/runs/{run_id}/source-image-gallery?path={quoted_path}&offset=0&limit={IMAGE_GALLERY_DEFAULT_LIMIT}"
        if run_id
        else None
    )
    bucket_page_url = (
        f"{default_page_url}&similarity_bucket={quote(bucket)}"
        if default_page_url and bucket
        else None
    )
    return {
        "profile_version": "image-gallery-page-profile-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["gallery"]],
        "endpoint": "/api/runs/{run_id}/source-image-gallery",
        "default_page_url": default_page_url,
        "bucket_page_url": bucket_page_url,
        "anchor_similarity_bucket": bucket,
        "max_page_items": IMAGE_GALLERY_MAX_ITEMS,
        "default_limit": IMAGE_GALLERY_DEFAULT_LIMIT,
        "supports_folder_gallery_page": True,
        "supports_similarity_bucket_filter": True,
        "supports_keyboard_triage_metadata": True,
        "persistent_tags": False,
        "report_use_warning": "Treat perceptual buckets and tags as triage hints until validated against a trusted image gallery manifest.",
    }


def source_ocr_queue_profile(*, run_id: str | None, source_path: Path) -> dict[str, object]:
    quoted_path = quote(str(source_path))
    queue_url = (
        f"/api/runs/{run_id}/source-ocr-queue?path={quoted_path}&max_items={SOURCE_OCR_QUEUE_DEFAULT_MAX_ITEMS}"
        if run_id
        else None
    )
    return {
        "profile_version": "source-ocr-queue-profile-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["ocr_queue"], VIEWER_WORKFLOW_GAP_IDS["korean_ocr"]],
        "endpoint": "/api/runs/{run_id}/source-ocr-queue",
        "default_queue_url": queue_url,
        "scope": "anchor-image-parent-folder",
        "max_default_items": SOURCE_OCR_QUEUE_DEFAULT_MAX_ITEMS,
        "supports_sidecar_inventory": True,
        "supports_retry_failure_projection": True,
        "case_db_persistence": False,
        "native_ocr_execution": False,
        "report_use_warning": "Queue state coordinates OCR work; attach sidecar hashes and engine logs before report-grade OCR claims.",
    }


def source_ocr_translation_profile(*, run_id: str | None, source_path: Path, details: Mapping[str, object]) -> dict[str, object]:
    quoted_path = quote(str(source_path))
    review_url = (
        f"/api/runs/{run_id}/source-ocr-translation?path={quoted_path}&include_text=true"
        if run_id
        else None
    )
    ocr_sidecar = details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), Mapping) else {}
    translation_sidecar = details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), Mapping) else {}
    workflow = details.get("korean_ocr_translation_workflow") if isinstance(details.get("korean_ocr_translation_workflow"), Mapping) else {}
    return {
        "profile_version": "source-ocr-translation-profile-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["korean_ocr"]],
        "endpoint": "/api/runs/{run_id}/source-ocr-translation",
        "default_review_url": review_url,
        "has_ocr_sidecar": bool(ocr_sidecar),
        "has_translation_sidecar": bool(translation_sidecar),
        "korean_detected_or_expected": bool(workflow.get("korean_detected_or_expected")),
        "supports_side_by_side_review": True,
        "preserves_original_image": True,
        "max_text_chars": SOURCE_OCR_TRANSLATION_MAX_CHARS,
        "native_korean_ocr_execution": False,
        "machine_translation_execution": False,
        "certified_translation": False,
        "report_use_warning": "Use this side-by-side OCR/translation review as triage until Korean OCR calibration and certified translation evidence are attached.",
    }
