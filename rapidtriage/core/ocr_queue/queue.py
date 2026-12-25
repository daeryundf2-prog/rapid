"""OCR queue payload built from a completed run's image candidates."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from ...artifacts.media import (
    IMAGE_EXTENSIONS,
    clear_sibling_stems_cache,
    contains_hangul,
    language_hint_for_text,
    ocr_quality_metrics,
)
from ..submission import compute_hashes
from .sidecars import (
    load_ocr_sidecar_with_metadata,
    load_translation_sidecar,
    optional_float,
)

OCR_QUEUE_SCHEMA_VERSION = 1


class OcrQueueError(ValueError):
    """Raised when OCR queue generation cannot be completed."""


def build_ocr_queue(
    root: Path,
    *,
    previous_queue: Path | None = None,
    retry_failures: bool = False,
    max_items: int = 0,
) -> dict[str, object]:
    resolved_root = root.expanduser().resolve()
    if not resolved_root.exists():
        raise OcrQueueError(f"root does not exist: {resolved_root}")
    if not resolved_root.is_dir():
        raise OcrQueueError(f"OCR queue root must be a directory: {resolved_root}")

    clear_sibling_stems_cache()  # folder listings never outlive one queue run
    previous = load_previous_queue(previous_queue) if previous_queue else {}
    previous_by_path = {
        str(item.get("source_path") or ""): item
        for item in previous.get("items", [])
        if isinstance(item, Mapping)
    }
    image_paths = [
        path
        for path in sorted(resolved_root.rglob("*"), key=lambda item: str(item).lower())
        if path.is_file() and path.suffix.lower() in IMAGE_EXTENSIONS
    ]
    if max_items > 0:
        image_paths = image_paths[:max_items]

    options = {
        "previous_queue": str(previous_queue.expanduser().resolve()) if previous_queue else "",
        "retry_failures": retry_failures,
        "max_items": max_items,
    }
    items = [
        build_ocr_queue_item(path, previous_by_path=previous_by_path, retry_failures=retry_failures)
        for path in image_paths
    ]
    status_counts: dict[str, int] = {}
    language_counts: dict[str, int] = {}
    for item in items:
        status = str(item.get("status") or "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1
        language = str(item.get("language_hint") or "unknown")
        language_counts[language] = language_counts.get(language, 0) + 1
    return {
        "command": "ocr-queue",
        "schema_version": OCR_QUEUE_SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(resolved_root),
        "options": options,
        "summary": {
            "candidate_count": len(items),
            "status_counts": status_counts,
            "language_counts": language_counts,
            "sidecar_imported_count": status_counts.get("sidecar-imported", 0),
            "queued_count": status_counts.get("queued", 0),
            "failed_retry_queued_count": status_counts.get("failed-retry-queued", 0),
        },
        "items": items,
        "review_guidance": [
            "Sidecar OCR text is treated as post-acquisition review material; preserve the original sidecar hashes.",
            "Queued items require an external OCR engine run or manual sidecar import before report reliance.",
            "Failed items can be re-queued with --retry-failures after dependency or language-pack remediation.",
        ],
    }


def build_ocr_queue_item(
    path: Path,
    *,
    previous_by_path: Mapping[str, Mapping[str, object]],
    retry_failures: bool,
) -> dict[str, object]:
    resolved = path.resolve()
    previous = previous_by_path.get(str(resolved), {})
    sidecar = load_ocr_sidecar_with_metadata(resolved)
    translation_sidecar = load_translation_sidecar(resolved)
    previous_status = str(previous.get("status") or "")
    if sidecar:
        status = "sidecar-imported"
    elif retry_failures and previous_status in {"failed", "ocr-failed", "dependency-failed"}:
        status = "failed-retry-queued"
    else:
        status = "queued"
    text = str(sidecar.get("text") or "")
    metadata = sidecar.get("metadata") if isinstance(sidecar.get("metadata"), Mapping) else {}
    language_hint = str(metadata.get("language") or sidecar.get("language_hint") or language_hint_for_path_or_text(resolved, text))
    confidence = optional_float(metadata.get("confidence"))
    quality_metrics = ocr_quality_metrics(text) if text else {}
    recommended_languages = recommended_ocr_languages(language_hint)
    translation_status = "sidecar-imported" if translation_sidecar else ("required-not-run" if "ko" in language_hint.lower() else "not-required")
    return {
        "queue_id": stable_queue_id(resolved),
        "source_path": str(resolved),
        "source_name": resolved.name,
        "source_size": resolved.stat().st_size,
        "source_sha256": compute_hashes(resolved)["sha256"] if resolved.stat().st_size <= 128 * 1024 * 1024 else "",
        "status": status,
        "previous_status": previous_status,
        "attempt_count": int(previous.get("attempt_count") or 0) + (1 if status == "failed-retry-queued" else 0),
        "language_hint": language_hint,
        "confidence": confidence,
        "recommended_languages": recommended_languages,
        "sidecar": sidecar,
        "translation_sidecar": translation_sidecar,
        "translation_status": translation_status,
        "quality_metrics": quality_metrics,
        "retryable": status in {"queued", "failed-retry-queued"},
        "validation_status": "review-sidecar-text" if sidecar else "requires-ocr-run",
        "korean_ocr_translation_workflow": {
            "language_hint": language_hint,
            "recommended_languages": recommended_languages,
            "korean_language_pack_required": "kor" in recommended_languages,
            "translation_status": translation_status,
        },
    }


def load_previous_queue(path: Path | None) -> dict[str, object]:
    if path is None:
        return {}
    try:
        payload = json.loads(path.expanduser().resolve().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise OcrQueueError(f"failed to read previous OCR queue: {exc}") from exc
    if not isinstance(payload, dict):
        raise OcrQueueError("previous OCR queue must be a JSON object")
    return payload


def stable_queue_id(path: Path) -> str:
    return hashlib.sha256(str(path).encode("utf-8", errors="replace")).hexdigest()[:16]


def language_hint_for_path_or_text(path: Path, text: str) -> str:
    if text:
        return language_hint_for_text(text)
    return "ko" if contains_hangul(path.name) else "en"


def recommended_ocr_languages(language_hint: str) -> list[str]:
    normalized = language_hint.lower()
    if "ko" in normalized or "kor" in normalized:
        return ["kor", "eng"]
    if normalized in {"unknown", ""}:
        return ["eng"]
    return [normalized]
