"""Image source viewer: preview, gallery page, OCR review and their evidence manifests."""

from __future__ import annotations

from .gallery import (
    build_image_gallery_page,
    build_image_gallery_page_manifest,
    image_gallery_item_summary,
    image_gallery_page_details_for_validation,
)
from .ocr_review import (
    augment_ocr_translation_core_gates,
    build_ocr_translation_review_manifest,
    build_ocr_translation_review_side,
    build_source_ocr_queue,
    build_source_ocr_queue_page_manifest,
    build_source_ocr_translation_package,
)
from .preview import (
    build_image_preview,
    image_gallery_page_profile,
    source_ocr_queue_profile,
    source_ocr_translation_profile,
)
from .review_evidence import (
    build_image_gallery_report_grade_validation_plan,
    image_gallery_review_assessment,
    image_tag_suggestions,
    image_viewer_commercial_uplift_evidence,
    image_viewer_core_accuracy_gates,
)

__all__ = [
    "augment_ocr_translation_core_gates",
    "build_image_gallery_page",
    "build_image_gallery_page_manifest",
    "build_image_gallery_report_grade_validation_plan",
    "build_image_preview",
    "build_ocr_translation_review_manifest",
    "build_ocr_translation_review_side",
    "build_source_ocr_queue",
    "build_source_ocr_queue_page_manifest",
    "build_source_ocr_translation_package",
    "image_gallery_item_summary",
    "image_gallery_page_details_for_validation",
    "image_gallery_page_profile",
    "image_gallery_review_assessment",
    "image_tag_suggestions",
    "image_viewer_commercial_uplift_evidence",
    "image_viewer_core_accuracy_gates",
    "source_ocr_queue_profile",
    "source_ocr_translation_profile",
]
