"""Viewer family of a source file and what each family supports."""

from __future__ import annotations

from pathlib import Path

from ....core.docs import SUPPORTED_DOC_EXTS
from ....core.evidence_text import quote_path as quote
from ....core.pst.msg import MSG_SUFFIXES
from ..constants import (
    DOCUMENT_PREVIEW_MAX_BYTES,
    EMAIL_PREVIEW_MAX_BYTES,
    HEX_PREVIEW_MAX_BYTES,
    STRUCTURED_PREVIEW_MAX_BYTES,
)
from ..helpers import is_sqlite_candidate


def source_viewer_family(source_path: Path, *, suffix: str, mime_type: str) -> str:
    if mime_type.startswith("image/"):
        return "image-gallery-preview"
    if is_sqlite_candidate(source_path, suffix):
        return "sqlite-table-preview"
    if suffix in {".json", ".jsonl", ".ndjson"}:
        return "json-structured-preview"
    if suffix == ".xml":
        return "xml-structured-preview"
    if suffix in {".eml", ".mbox"} | MSG_SUFFIXES:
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
        "미리보기는 읽기 전용이며 큰 파일은 일부만 보여 줍니다.",
        "보고서에 쓰기 전에 해시와 원본 파일로 내용을 확인하세요.",
    ]
    if mime_type.startswith("image/"):
        limitations.append("사진 속 글자는 글자 인식(OCR)을 실행해야 읽을 수 있습니다.")
    if is_sqlite_candidate(source_path, suffix):
        limitations.append("SQLite 미리보기는 표와 행의 일부만 보여 줍니다. 전체는 파일 안 검색이나 데이터베이스 도구로 확인하세요.")
    if suffix in {".json", ".jsonl", ".ndjson", ".xml"} and source_path.stat().st_size > STRUCTURED_PREVIEW_MAX_BYTES:
        limitations.append("아주 큰 JSON·XML 파일은 구조로 보여 주지 않습니다. 파일 안 검색이나 다른 도구로 확인하세요.")
    if suffix in SUPPORTED_DOC_EXTS and source_path.stat().st_size > DOCUMENT_PREVIEW_MAX_BYTES:
        limitations.append("미리보기는 문서 본문의 일부만 읽습니다. 전체는 파일 안 검색이나 원본 프로그램으로 확인하세요.")
    if suffix in {".eml", ".mbox"} and source_path.stat().st_size > EMAIL_PREVIEW_MAX_BYTES:
        limitations.append("메일 파일이 커서 앞부분만 보여 줍니다.")
    if source_path.stat().st_size > max_chars:
        limitations.append(f"본문은 앞에서부터 약 {max_chars:,}자까지만 보여 줍니다.")
    return limitations
