"""OCR work queue and OCR / translation review packages of source images."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from fastapi import HTTPException

from ....core.ocr_queue import OcrQueueError, build_ocr_queue
from ..constants import SOURCE_OCR_TRANSLATION_MAX_CHARS
from ..helpers import stable_source_queue_id


def build_source_ocr_queue(*, run_id: str, anchor_path: Path, max_items: int, retry_failures: bool) -> dict[str, object]:
    try:
        queue = build_ocr_queue(anchor_path.parent, max_items=max_items, retry_failures=retry_failures)
    except OcrQueueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    queue["profile_version"] = "source-ocr-queue-page-v1"
    queue["run_id"] = run_id
    queue["anchor_path"] = str(anchor_path)
    queue["anchor_name"] = anchor_path.name
    queue["anchor_queue_id"] = stable_source_queue_id(anchor_path)
    queue["copy_safe_citation"] = {
        "text": (
            f"OCR queue scope={anchor_path.parent.name}; anchor={anchor_path.name}; "
            f"candidate_count={queue.get('summary', {}).get('candidate_count', 0)}; anchor_queue_id={queue['anchor_queue_id']}"
        ),
        "redacts_full_path": True,
    }
    return queue


def build_source_ocr_translation_package(*, run_id: str, source_path: Path, include_text: bool) -> dict[str, object]:
    try:
        from ....artifacts.media import build_image_record

        details = build_image_record(source_path).details
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"failed to build OCR/translation review: {exc}") from exc
    ocr_sidecar = details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), Mapping) else {}
    translation_sidecar = details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), Mapping) else {}
    workflow = details.get("korean_ocr_translation_workflow") if isinstance(details.get("korean_ocr_translation_workflow"), Mapping) else {}
    ocr_text = str(ocr_sidecar.get("text") or "")
    translation_text = str(translation_sidecar.get("text") or "")
    ocr_text_bounded = ocr_text[:SOURCE_OCR_TRANSLATION_MAX_CHARS]
    translation_text_bounded = translation_text[:SOURCE_OCR_TRANSLATION_MAX_CHARS]
    side_by_side_review = [
        build_ocr_translation_review_side(
            role="ocr-source",
            label="Original OCR text",
            language_hint=str(ocr_sidecar.get("language_hint") or "unknown"),
            sidecar=ocr_sidecar,
            text=ocr_text_bounded,
            include_text=include_text,
            original_length=len(ocr_text),
        ),
        build_ocr_translation_review_side(
            role="translation-target",
            label="Translation sidecar text",
            language_hint=str(translation_sidecar.get("target_language") or "en"),
            sidecar=translation_sidecar,
            text=translation_text_bounded,
            include_text=include_text,
            original_length=len(translation_text),
        ),
    ]
    return {
        "command": "source-ocr-translation",
        "profile_version": "source-ocr-translation-review-v1",
        "run_id": run_id,
        "source_path": str(source_path),
        "source_name": source_path.name,
        "summary": {
            "ocr_sidecar_present": bool(ocr_sidecar),
            "translation_sidecar_present": bool(translation_sidecar),
            "korean_detected_or_expected": bool(workflow.get("korean_detected_or_expected")),
            "translation_required": bool(workflow.get("translation_required")),
            "text_included": include_text,
        },
        "side_by_side_review": side_by_side_review,
        "copy_safe_citation": {
            "text": (
                f"Korean OCR/translation review source={source_path.name}; "
                f"ocr_sha256={ocr_sidecar.get('source_sha256', '')}; "
                f"translation_sha256={translation_sidecar.get('source_sha256', '')}"
            ),
            "redacts_full_path": True,
        },
    }


def build_ocr_translation_review_side(
    *,
    role: str,
    label: str,
    language_hint: str,
    sidecar: Mapping[str, object],
    text: str,
    include_text: bool,
    original_length: int,
) -> dict[str, object]:
    return {
        "role": role,
        "label": label,
        "language_hint": language_hint,
        "sidecar_path": str(sidecar.get("source_path") or ""),
        "sidecar_name": Path(str(sidecar.get("source_path") or "")).name if sidecar.get("source_path") else "",
        "sidecar_sha256": str(sidecar.get("source_sha256") or ""),
        "text_sha256": str(sidecar.get("text_sha256") or ""),
        "character_count": int(sidecar.get("character_count") or original_length),
        "quality_metrics": sidecar.get("quality_metrics") if isinstance(sidecar.get("quality_metrics"), Mapping) else {},
        "truncated": bool(sidecar.get("truncated")) or original_length > SOURCE_OCR_TRANSLATION_MAX_CHARS,
        "text": text if include_text else "",
        "text_included": include_text,
    }
