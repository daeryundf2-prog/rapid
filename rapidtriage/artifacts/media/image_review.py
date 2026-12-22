"""Gallery, OCR and translation review workflows of one image."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from .constants import (
    KOREAN_OCR_TRANSLATION_REPORT_GRADE_VALIDATION_BLOCKERS,
    KOREAN_OCR_TRANSLATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MEDIA_TRUSTED_DIFF_BLOCKERS,
)
from .text_sidecars import contains_hangul, load_ocr_sidecar, load_translation_sidecar


def stable_payload_sha256(value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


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
        "commercial_gap_ids": ["#58", "#59"],
    }
    translation_plan = {
        "status": "sidecar-imported" if translation_sidecar else ("required-not-run" if translation_required else "not-required"),
        "source_language_hint": "ko" if translation_required else "unknown",
        "target_language_hint": str(translation_sidecar.get("target_language") or "en"),
        "validation_status": "review-translation-sidecar" if translation_sidecar else "translation-not-run",
        "commercial_gap_ids": ["#59"],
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
        "ocr_queue_assessment": ocr_queue_assessment(sidecar=sidecar),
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


def image_gallery_review_mode(*, perceptual_hash: str, similarity_bucket: str, decoded: bool) -> dict[str, object]:
    return {
        "commercial_gap_ids": ["#56"],
        "status": "implemented-baseline-validation-required",
        "decoded": decoded,
        "perceptual_hash": perceptual_hash,
        "similarity_bucket": similarity_bucket,
        "supports": [
            "thumbnail-preview",
            "similarity-bucket-filtering",
            "tag-suggestions",
            "report-selection-hints",
            "source-hash-verification",
        ],
        "ready_for_court_report": False,
        "blockers": [
            "full-gallery-virtualized-review-board-not-yet-dedicated",
            "visual-similarity-is-hash-bucketed-not-ml-validated",
            "sensitive-media-and-deepfake-classification-not-implemented",
        ],
    }


def ocr_queue_assessment(*, sidecar: dict[str, object]) -> dict[str, object]:
    return {
        "commercial_gap_ids": ["#58"],
        "status": "sidecar-imported" if sidecar else "queued-not-run",
        "ready_for_court_report": False,
        "blockers": [
            "ocr-engine-execution-is-external-to-this-parser",
            "ocr-quality-and-language-pack-validation-required",
            "sidecar-provenance-must-be-preserved-before-reporting",
        ],
    }


def korean_ocr_translation_workflow(
    *,
    language_hints: list[str],
    translation_required: bool,
    translation_sidecar: dict[str, object],
) -> dict[str, object]:
    return {
        "commercial_gap_ids": ["#59"],
        "language_hints": language_hints,
        "korean_detected_or_expected": "kor" in language_hints,
        "translation_required": translation_required,
        "translation_status": "sidecar-imported" if translation_sidecar else ("required-not-run" if translation_required else "not-required"),
        "ready_for_court_report": False,
        "blockers": [
            "korean-ocr-sidecar-or-engine-output-needs-human-validation",
            "translation-is-review-aid-not-certified-translation",
        ],
    }


def build_korean_ocr_translation_report_grade_validation_plan(
    *,
    context: str,
    source_path: Path,
    source_hashes: Mapping[str, object] | None = None,
    workflow: Mapping[str, object] | None = None,
    ocr_sidecar: Mapping[str, object] | None = None,
    translation_sidecar: Mapping[str, object] | None = None,
    review_manifest: Mapping[str, object] | None = None,
    trusted_diffs: Mapping[str, object] | None = None,
) -> dict[str, object]:
    source_hashes = source_hashes if isinstance(source_hashes, Mapping) else {}
    workflow = workflow if isinstance(workflow, Mapping) else {}
    ocr_sidecar = ocr_sidecar if isinstance(ocr_sidecar, Mapping) else {}
    translation_sidecar = translation_sidecar if isinstance(translation_sidecar, Mapping) else {}
    review_manifest = review_manifest if isinstance(review_manifest, Mapping) else {}
    trusted_diffs = trusted_diffs if isinstance(trusted_diffs, Mapping) else {}

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    language_hints = workflow.get("language_hints") if isinstance(workflow.get("language_hints"), list) else []
    ocr_text_hash = str(ocr_sidecar.get("text_sha256") or "")
    ocr_source_hash = str(ocr_sidecar.get("source_sha256") or ocr_sidecar.get("sha256") or "")
    translation_text_hash = str(translation_sidecar.get("text_sha256") or "")
    translation_source_hash = str(translation_sidecar.get("source_sha256") or translation_sidecar.get("sha256") or "")
    quality_metrics = ocr_sidecar.get("quality_metrics") if isinstance(ocr_sidecar.get("quality_metrics"), Mapping) else {}
    metadata = ocr_sidecar.get("metadata") if isinstance(ocr_sidecar.get("metadata"), Mapping) else {}
    trusted_diff_59 = trusted_diffs.get("59") if isinstance(trusted_diffs.get("59"), Mapping) else {}
    validation_slots = [
        slot(
            "korean-ocr-translation-workflow-profile",
            ready=bool(workflow.get("commercial_gap_ids")) or bool(language_hints),
            evidence=f"workflow_gap_ids={workflow.get('commercial_gap_ids', [])} language_hints={language_hints}",
            blocker_id="korean-ocr-translation-workflow-profile-required",
            operator_action="Emit the #59 workflow profile before report review.",
        ),
        slot(
            "korean-language-hint-detection",
            ready=bool(language_hints) or bool(workflow.get("korean_detected_or_expected")),
            evidence=f"language_hints={language_hints} korean_detected_or_expected={workflow.get('korean_detected_or_expected', False)}",
            blocker_id="korean-language-hint-detection-required",
            operator_action="Preserve Korean/English language hints from sidecars or filenames.",
        ),
        slot(
            "ocr-sidecar-text-provenance",
            ready=bool(ocr_text_hash and ocr_source_hash),
            evidence=f"ocr_text_sha256={ocr_text_hash} ocr_source_sha256={ocr_source_hash}",
            blocker_id="ocr-sidecar-text-provenance-required",
            operator_action="Attach OCR sidecar file hash and bounded text hash.",
        ),
        slot(
            "translation-sidecar-text-provenance",
            ready=bool(translation_text_hash and translation_source_hash) or not bool(workflow.get("translation_required")),
            evidence=f"translation_required={workflow.get('translation_required', False)} translation_text_sha256={translation_text_hash} translation_source_sha256={translation_source_hash}",
            blocker_id="translation-sidecar-text-provenance-required",
            operator_action="Attach translation sidecar hash or explicitly record that translation is not required.",
        ),
        slot(
            "ocr-quality-confidence-metadata",
            ready=bool(quality_metrics) or bool(metadata) or ocr_sidecar.get("language_hint"),
            evidence=f"quality_metrics_present={bool(quality_metrics)} metadata_present={bool(metadata)} confidence={ocr_sidecar.get('confidence', '')}",
            blocker_id="ocr-quality-confidence-metadata-required",
            operator_action="Preserve confidence, language, and quality metrics for Korean OCR review.",
        ),
        slot(
            "side-by-side-review-citation",
            ready=bool(review_manifest.get("manifest_hash")) or bool(ocr_sidecar or translation_sidecar),
            evidence=f"review_manifest_hash={review_manifest.get('manifest_hash', '')} sidecars_present={bool(ocr_sidecar or translation_sidecar)}",
            blocker_id="side-by-side-review-citation-required",
            operator_action="Expose a side-by-side source viewer package with row hashes before citing OCR/translation text.",
        ),
        slot(
            "built-in-korean-ocr-engine-execution",
            ready=False,
            evidence="native_korean_ocr_execution=false",
            blocker_id="built-in-korean-ocr-engine-execution-required",
            operator_action="Run a native Korean OCR worker or attach external OCR logs tied to source hashes.",
        ),
        slot(
            "machine-translation-worker",
            ready=False,
            evidence="machine_translation_execution=false",
            blocker_id="machine-translation-worker-required",
            operator_action="Run a translation worker or attach external translation logs tied to OCR text hashes.",
        ),
        slot(
            "ocr-engine-version-and-language-pack-log",
            ready=False,
            evidence="ocr_engine_version_and_language_pack_log=false",
            blocker_id="ocr-engine-version-and-language-pack-log-required",
            operator_action="Capture OCR engine path/version and Korean language-pack versions.",
        ),
        slot(
            "confidence-calibration-corpus",
            ready=False,
            evidence="confidence_calibration_corpus=false",
            blocker_id="confidence-calibration-corpus-required",
            operator_action="Validate OCR language/confidence claims against known-answer Korean OCR fixtures.",
        ),
        slot(
            "certified-translation-or-reviewer-signoff",
            ready=False,
            evidence="certified_translation_or_reviewer_signoff=false",
            blocker_id="certified-translation-or-reviewer-signoff-required",
            operator_action="Attach certified translation evidence or reviewer signoff before report reliance.",
        ),
        slot(
            "trusted-korean-ocr-translation-review-diff",
            ready=trusted_diff_59.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff_59.get('status', 'missing')}",
            blocker_id=MEDIA_TRUSTED_DIFF_BLOCKERS[59],
            operator_action="Compare OCR/translation rows against trusted Korean review manifests.",
        ),
    ]
    blockers = sorted(
        str(slot_row.get("blocker_id"))
        for slot_row in validation_slots
        if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
    )
    ready_slot_count = sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete")
    plan_core: dict[str, object] = {
        "profile_version": KOREAN_OCR_TRANSLATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 59,
        "gap_id": "#59",
        "batch_id": "commercial-uplift-056-060",
        "selected_track": "korean-ocr-translation-report-validation",
        "context": context,
        "source_path": str(source_path),
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "language_hints": list(language_hints),
        "korean_detected_or_expected": bool(workflow.get("korean_detected_or_expected")),
        "translation_required": bool(workflow.get("translation_required")),
        "ocr_text_sha256": ocr_text_hash,
        "translation_text_sha256": translation_text_hash,
        "review_manifest_hash": str(review_manifest.get("manifest_hash") or ""),
        "trusted_diff_status": str(trusted_diff_59.get("status") or "missing"),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": len(blockers),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(KOREAN_OCR_TRANSLATION_REPORT_GRADE_VALIDATION_BLOCKERS),
        "validation_commands": [
            "rapidtriage artifacts <case-root> --kind media-image",
            "GET /api/runs/<run_id>/source-ocr-translation?path=<image-path>&include_text=true",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-051-060-known-answer.json --limit 59 --json",
        ],
        "report_guidance": {
            "allowed_use": "side-by-side-korean-ocr-translation-triage-pivot",
            "forbidden_claim": "native Korean OCR, machine translation, or certified translation completeness",
            "required_disclaimer": (
                "Korean OCR/translation sidecars are review aids until OCR/translation execution logs, engine versions, "
                "confidence calibration, certified translation or reviewer signoff, and trusted Korean review diffs are attached."
            ),
        },
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def build_image_gallery_manifest(*, details: Mapping[str, object], source_path: Path) -> dict[str, object]:
    hashes = details.get("hashes") if isinstance(details.get("hashes"), Mapping) else {}
    thumbnail = details.get("thumbnail_preview") if isinstance(details.get("thumbnail_preview"), Mapping) else {}
    classification = details.get("visual_classification") if isinstance(details.get("visual_classification"), Mapping) else {}
    steganography_profile = (
        details.get("steganography_suspicion_profile") if isinstance(details.get("steganography_suspicion_profile"), Mapping) else {}
    )
    authenticity_profile = details.get("media_authenticity_profile") if isinstance(details.get("media_authenticity_profile"), Mapping) else {}
    exif_gps_profile = details.get("exif_gps_profile") if isinstance(details.get("exif_gps_profile"), Mapping) else {}
    exif_map_review_profile = (
        details.get("exif_map_review_profile") if isinstance(details.get("exif_map_review_profile"), Mapping) else {}
    )
    row_core = {
        "source_path": str(source_path),
        "entry_name": str(details.get("entry_name") or source_path.name),
        "source_format": str(details.get("source_format") or source_path.suffix.lower().lstrip(".")),
        "source_size": details.get("source_size"),
        "decoded": bool(details.get("decoded")),
        "width": details.get("width"),
        "height": details.get("height"),
        "channel_count": details.get("channel_count"),
        "sha256": str(hashes.get("sha256") or ""),
        "perceptual_hash": str(details.get("perceptual_hash") or ""),
        "similarity_bucket": str(details.get("similarity_bucket") or ""),
        "thumbnail_sha256": str(thumbnail.get("sha256") or ""),
        "classification_label": str(classification.get("label") or ""),
        "classification_status": str(classification.get("validation_status") or ""),
        "exif_gps_present": bool(exif_gps_profile.get("has_gps")),
        "exif_gps_latitude": exif_gps_profile.get("latitude"),
        "exif_gps_longitude": exif_gps_profile.get("longitude"),
        "exif_gps_datetime_utc_candidate": str(exif_gps_profile.get("gps_datetime_utc_candidate") or ""),
        "steganography_suspicion_level": str(steganography_profile.get("suspicion_level") or ""),
        "steganography_trailing_data_bytes": str(steganography_profile.get("trailing_data_bytes") or ""),
        "media_authenticity_suspicion_level": str(authenticity_profile.get("suspicion_level") or ""),
    }
    manifest_core: dict[str, object] = {
        "manifest_version": "image-gallery-source-manifest-v1",
        "item_number": 56,
        "commercial_gap_ids": ["#56"],
        "path": str(source_path),
        "source_viewer_locator": {
            "viewer": "source-image-gallery",
            "path": str(source_path),
            "similarity_bucket": row_core["similarity_bucket"],
            "open_action": "open-image-gallery-at-anchor",
        },
        "map_source_viewer_locator": exif_map_review_profile.get("source_viewer_locator", {}),
        "image_row": row_core,
        "image_row_hash": stable_payload_sha256(row_core),
        "tag_suggestions": image_tag_suggestions(details),
        "report_selection_hint": "Verify source hash, thumbnail consistency, and context before report inclusion.",
        "blockers": [
            "trusted-image-gallery-manifest-diff-required-before-court-use",
            "persistent-gallery-tags-not-implemented",
            "ml-similarity-and-sensitive-media-classifier-not-validated",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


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
    exif_gps_profile = details.get("exif_gps_profile") if isinstance(details.get("exif_gps_profile"), Mapping) else {}
    if exif_gps_profile.get("has_gps"):
        tags.append("geotagged")
    if not details.get("decoded"):
        tags.append("decode-warning")
    risk_flags = details.get("risk_flags") if isinstance(details.get("risk_flags"), list) else []
    if "steganography-suspicion-candidate" in risk_flags:
        tags.append("steganography-review")
    if "ai-generation-metadata-candidate" in risk_flags:
        tags.append("ai-generation-review")
    if "editing-tool-metadata-candidate" in risk_flags:
        tags.append("editing-metadata-review")
    return tags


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
