"""Viewer family of a source file and what each family supports."""

from __future__ import annotations

import mimetypes
from pathlib import Path

from ....core.docs import SUPPORTED_DOC_EXTS
from ....core.evidence_text import quote_path as quote
from ..constants import (
    DOCUMENT_PREVIEW_MAX_BYTES,
    EMAIL_PREVIEW_MAX_BYTES,
    HEX_PREVIEW_MAX_BYTES,
    STRUCTURED_PREVIEW_MAX_BYTES,
)
from ..helpers import is_sqlite_candidate


def source_viewer_family_for_path(source_path: Path) -> str:
    suffix = source_path.suffix.lower()
    mime_type = mimetypes.guess_type(source_path.name)[0] or "application/octet-stream"
    return source_viewer_family(source_path, suffix=suffix, mime_type=mime_type)


def source_viewer_family(source_path: Path, *, suffix: str, mime_type: str) -> str:
    if mime_type.startswith("image/"):
        return "image-gallery-preview"
    if is_sqlite_candidate(source_path, suffix):
        return "sqlite-table-preview"
    if suffix in {".json", ".jsonl", ".ndjson"}:
        return "json-structured-preview"
    if suffix == ".xml":
        return "xml-structured-preview"
    if suffix in {".eml", ".mbox"}:
        return "email-thread-preview"
    if mime_type.startswith(("audio/", "video/")):
        return "media-preview"
    if suffix in SUPPORTED_DOC_EXTS:
        return "document-text-preview"
    return "text-or-hex-preview"


def source_viewer_specialization_profile(
    *,
    run_id: str,
    source_path: Path,
    suffix: str,
    mime_type: str,
    max_chars: int,
) -> dict[str, object]:
    viewer_family = source_viewer_family(source_path, suffix=suffix, mime_type=mime_type)
    quoted_path = quote(str(source_path))
    return {
        "profile_version": "source-viewer-specialization-v1",
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 18,
        "viewer_family": viewer_family,
        "source_path": str(source_path),
        "default_layout": {
            "primary_content_first": True,
            "metadata_collapsed_by_default": True,
            "limitations_visible": True,
            "review_controls_visible": True,
            "compare_pin_visible": True,
        },
        "supported_viewer_features": source_viewer_feature_matrix(viewer_family),
        "citation_contract": {
            "source_path": True,
            "source_name": True,
            "viewer_family": True,
            "search_inside_file_url": f"/api/runs/{run_id}/source-search?path={quoted_path}",
            "metadata_hash_url": f"/api/runs/{run_id}/source-metadata?path={quoted_path}&hash=true",
            "download_url": f"/api/runs/{run_id}/source-file?path={quoted_path}",
        },
        "large_data_controls": {
            "inline_text_limit": max_chars,
            "structured_preview_max_bytes": STRUCTURED_PREVIEW_MAX_BYTES,
            "hex_preview_max_bytes": HEX_PREVIEW_MAX_BYTES,
            "explicit_full_file_open": True,
            "active_content_blocked": True,
        },
        "reportability_decision": {
            "decision": "do-not-report-viewer-rendering-without-source-citation",
            "allowed_use": "source-viewer-verification-and-review",
            "required_before_report": [
                "capture source hash where needed",
                "preserve source-search locator or table/offset citation",
                "record analyst review status and limitation wording",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "browser-e2e-visual-validation-required",
            "large-preview-corpus-required",
            "trusted-viewer-rendering-diff-required",
        ],
    }


def source_viewer_feature_matrix(viewer_family: str) -> dict[str, bool]:
    return {
        "text_preview": viewer_family in {"document-text-preview", "text-or-hex-preview"},
        "hex_preview": viewer_family == "text-or-hex-preview",
        "sqlite_table_preview": viewer_family == "sqlite-table-preview",
        "json_tree_preview": viewer_family == "json-structured-preview",
        "xml_tree_preview": viewer_family == "xml-structured-preview",
        "image_preview": viewer_family == "image-gallery-preview",
        "media_metadata_preview": viewer_family == "media-preview",
        "email_thread_preview": viewer_family == "email-thread-preview",
        "current_file_search": True,
        "source_hash_on_demand": True,
        "metadata_collapsible": True,
        "review_and_compare_actions": True,
    }


def source_viewer_limitations(source_path: Path, *, suffix: str, mime_type: str, max_chars: int) -> list[str]:
    limitations = [
        "Preview is read-only and may be capped to keep large cases responsive.",
        "Use hashes and source download before relying on a preview in a final report.",
    ]
    if mime_type.startswith("image/"):
        limitations.append("Image text requires OCR or OCR sidecar review; the file viewer does not OCR images inline.")
    if is_sqlite_candidate(source_path, suffix):
        limitations.append("SQLite previews show bounded tables/rows; use file search or a dedicated database tool for full table review.")
    if suffix in {".json", ".jsonl", ".ndjson", ".xml"} and source_path.stat().st_size > STRUCTURED_PREVIEW_MAX_BYTES:
        limitations.append("Structured parsing is skipped for very large JSON/XML files; use current-file search or external tooling.")
    if suffix in SUPPORTED_DOC_EXTS and source_path.stat().st_size > DOCUMENT_PREVIEW_MAX_BYTES:
        limitations.append("Document text extraction is bounded for preview; use source search resume or an external parser for full-document validation.")
    if suffix in {".eml", ".mbox"} and source_path.stat().st_size > EMAIL_PREVIEW_MAX_BYTES:
        limitations.append("Email preview is bounded; only the first parse window is shown until mailbox-specific pagination is implemented.")
    if source_path.stat().st_size > max_chars:
        limitations.append(f"Inline text snippets are capped near {max_chars} characters.")
    return limitations
