"""OCR and translation sidecars and the rule-based class of one image."""

from __future__ import annotations

from pathlib import Path

from .text_sidecars import contains_hangul, load_ocr_sidecar, load_translation_sidecar


def build_ocr_and_classifier_validation(path: Path) -> dict[str, object]:
    sidecar = load_ocr_sidecar(path)
    translation_sidecar = load_translation_sidecar(path)
    filename_has_hangul = contains_hangul(path.name)
    language_hints = ["kor", "eng"] if filename_has_hangul or sidecar.get("contains_hangul") else ["eng"]
    translation_required = bool(filename_has_hangul or sidecar.get("contains_hangul"))
    ocr_plan = {
        "engine": "tesseract",
        "status": "sidecar-imported" if sidecar else "queued-not-run",
        "recommended_languages": language_hints,
        "korean_language_pack_required": "kor" in language_hints,
        "validation_status": "review-sidecar-text" if sidecar else "requires-ocr-run",
    }
    translation_plan = {
        "status": "sidecar-imported" if translation_sidecar else ("required-not-run" if translation_required else "not-required"),
        "source_language_hint": "ko" if translation_required else "unknown",
        "target_language_hint": str(translation_sidecar.get("target_language") or "en"),
        "validation_status": "review-translation-sidecar" if translation_sidecar else "translation-not-run",
    }
    classifier_validation = {
        "status": "rule-based-triage",
        "model": "none",
        "deepfake_detection_status": "not-run",
        "validation_status": "not-a-forensic-media-classifier",
    }
    payload: dict[str, object] = {
        "ocr_plan": ocr_plan,
        "translation_plan": translation_plan,
        "classifier_validation": classifier_validation,
        "korean_ocr_translation_workflow": korean_ocr_translation_workflow(
            language_hints=language_hints,
            translation_required=translation_required,
            translation_sidecar=translation_sidecar,
        ),
    }
    if sidecar:
        payload["ocr_sidecar"] = sidecar
    if translation_sidecar:
        payload["translation_sidecar"] = translation_sidecar
    return payload


def korean_ocr_translation_workflow(
    *,
    language_hints: list[str],
    translation_required: bool,
    translation_sidecar: dict[str, object],
) -> dict[str, object]:
    return {
        "language_hints": language_hints,
        "korean_detected_or_expected": "kor" in language_hints,
        "translation_required": translation_required,
        "translation_status": "sidecar-imported" if translation_sidecar else ("required-not-run" if translation_required else "not-required"),
    }


def classify_image(*, width: int, height: int, channel_count: int) -> dict[str, object]:
    aspect_ratio = round(width / height, 3) if height else 0
    if width >= 700 and height >= 400 and 1.2 <= aspect_ratio <= 2.4:
        label = "screenshot-candidate"
        confidence = 0.62
    elif channel_count == 1 or aspect_ratio < 0.8:
        label = "document-scan-candidate"
        confidence = 0.55
    else:
        label = "photo-or-image-candidate"
        confidence = 0.45
    return {
        "label": label,
        "confidence": confidence,
        "method": "dimension-channel-rule",
        "validation_status": "triage-hint",
    }
