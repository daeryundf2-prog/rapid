"""Accuracy gates, trusted-tool comparison and reportability of image rows."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from ...core.forensic_accuracy import build_accuracy_gate
from .constants import (
    MEDIA_NATIVE_CAPABILITIES,
    MEDIA_REPORT_GRADE_BLOCKERS,
    MEDIA_TRUSTED_DIFF_BLOCKERS,
    MEDIA_TRUSTED_DIFF_CHECKS,
    MEDIA_TRUSTED_TOOLS,
)


def media_report_grade_assessment() -> dict[str, object]:
    return {
        "status": "triage-only-validation-required",
        "commercial_gap_ids": ["#56", "#58", "#59"],
        "ready_for_court_report": False,
        "blockers": list(MEDIA_REPORT_GRADE_BLOCKERS),
        "recommended_validation": [
            "Verify image hashes, thumbnail/source consistency, OCR sidecar provenance, and translation accuracy before report inclusion.",
            "Use validated media/OCR tools for sensitive image classification, full gallery workflows, and certified translation.",
        ],
    }


def media_core_accuracy_gates(*, details: dict[str, object], source_path: Path) -> list[dict[str, object]]:
    evidence_refs = [
        f"source_path:{source_path}",
        f"source_format:{details.get('source_format', '')}",
        f"source_size:{details.get('source_size', '')}",
    ]
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")
    trusted_diffs = details.get("media_trusted_diffs") if isinstance(details.get("media_trusted_diffs"), Mapping) else {}
    for number in (56, 58, 59):
        diff = trusted_diffs.get(str(number)) if isinstance(trusted_diffs.get(str(number)), Mapping) else {}
        evidence_refs.append(f"trusted_diff_{number}_status:{diff.get('status', 'missing')}")
    korean_translation_plan = (
        details.get("korean_ocr_translation_report_grade_validation_plan")
        if isinstance(details.get("korean_ocr_translation_report_grade_validation_plan"), Mapping)
        else {}
    )
    if korean_translation_plan.get("validation_plan_sha256"):
        evidence_refs.append(
            f"korean_ocr_translation_report_grade_validation_plan_sha256:{korean_translation_plan.get('validation_plan_sha256')}"
        )
        evidence_refs.append(
            f"korean_ocr_translation_report_grade_ready_slot_count:{korean_translation_plan.get('ready_slot_count', 0)}"
        )
        evidence_refs.append(
            f"korean_ocr_translation_report_grade_blocking_slot_count:{korean_translation_plan.get('blocking_slot_count', 0)}"
        )

    item56: list[str] = []
    if details.get("hashes") and (details.get("width") is not None or details.get("decoded") is not None):
        item56.append("image metadata and source hashes")
    if details.get("thumbnail_preview") or details.get("decoded") is not None:
        item56.append("thumbnail or preview metadata")
    if details.get("similarity_bucket"):
        item56.append("perceptual similarity bucket")
    if details.get("gallery_review_mode"):
        item56.append("tag/report selection hints")
    gallery_manifest = details.get("image_gallery_manifest") if isinstance(details.get("image_gallery_manifest"), Mapping) else {}
    if gallery_manifest.get("manifest_hash"):
        item56.append("image gallery source manifest")
    if gallery_manifest.get("image_row_hash"):
        item56.append("image gallery row hash")
    if details.get("steganography_suspicion_profile"):
        item56.append("steganography suspicion triage profile")
    if details.get("media_authenticity_profile"):
        item56.append("media authenticity metadata profile")
    exif_gps_profile = details.get("exif_gps_profile") if isinstance(details.get("exif_gps_profile"), Mapping) else {}
    if exif_gps_profile.get("has_gps"):
        item56.append("EXIF GPS map pivot")
        evidence_refs.append(f"exif_gps:{exif_gps_profile.get('latitude')},{exif_gps_profile.get('longitude')}")
    if not MEDIA_NATIVE_CAPABILITIES["deepfake_detection"]:
        item56.append("visual-classifier limitation warning")
    if trusted_media_diff_passed(trusted_diffs, 56):
        item56.append(MEDIA_TRUSTED_DIFF_CHECKS[56])

    ocr_sidecar = details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), dict) else {}
    item58: list[str] = []
    if details.get("ocr_plan"):
        item58.append("queue item generation")
    if (ocr_sidecar.get("sha256") or ocr_sidecar.get("source_sha256")) and ocr_sidecar.get("text_sha256"):
        item58.append("sidecar import and hashes")
    if details.get("ocr_queue_assessment"):
        item58.append("retry state handling")
    if ocr_sidecar.get("metadata") is not None:
        item58.append("engine/metadata preservation")
    if not MEDIA_NATIVE_CAPABILITIES["native_ocr_execution"]:
        item58.append("native OCR limitation warning")
    if trusted_media_diff_passed(trusted_diffs, 58):
        item58.append(MEDIA_TRUSTED_DIFF_CHECKS[58])

    translation_sidecar = details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), dict) else {}
    workflow = details.get("korean_ocr_translation_workflow") if isinstance(details.get("korean_ocr_translation_workflow"), dict) else {}
    item59: list[str] = []
    if workflow.get("language_hints") or details.get("ocr_plan"):
        item59.append("Korean language hinting")
    if ocr_sidecar.get("quality_metrics"):
        item59.append("OCR quality metrics")
    if translation_sidecar:
        item59.append("translation sidecar import")
    if ocr_sidecar.get("metadata") is not None:
        item59.append("confidence/engine metadata")
    if not MEDIA_NATIVE_CAPABILITIES["machine_translation_execution"]:
        item59.append("human translation validation warning")
    if trusted_media_diff_passed(trusted_diffs, 59):
        item59.append(MEDIA_TRUSTED_DIFF_CHECKS[59])
    if korean_translation_plan.get("validation_plan_sha256"):
        item59.append("Korean OCR/translation report-grade validation plan")
    if int(korean_translation_plan.get("ready_slot_count") or 0) >= 6:
        item59.append("Korean OCR/translation ready slots")

    return [
        build_accuracy_gate(56, satisfied_checks=item56, evidence_refs=evidence_refs),
        build_accuracy_gate(58, satisfied_checks=item58, evidence_refs=evidence_refs),
        build_accuracy_gate(59, satisfied_checks=item59, evidence_refs=evidence_refs),
    ]


def media_image_commercial_uplift_evidence(*, details: Mapping[str, object], source_path: Path) -> dict[str, object]:
    gates = details.get("core_accuracy_gates") if isinstance(details.get("core_accuracy_gates"), list) else []
    passed_by_item: dict[str, list[str]] = {}
    for gate in gates:
        if isinstance(gate, Mapping) and gate.get("gap_id") in {"#56", "#58", "#59"}:
            passed_by_item[str(gate["gap_id"])] = list(gate.get("satisfied_checks") or [])
    ocr_sidecar = details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), Mapping) else {}
    translation_sidecar = details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), Mapping) else {}
    trusted_diffs = details.get("media_trusted_diffs") if isinstance(details.get("media_trusted_diffs"), Mapping) else {}
    gallery_manifest = details.get("image_gallery_manifest") if isinstance(details.get("image_gallery_manifest"), Mapping) else {}
    korean_translation_plan = (
        details.get("korean_ocr_translation_report_grade_validation_plan")
        if isinstance(details.get("korean_ocr_translation_report_grade_validation_plan"), Mapping)
        else {}
    )
    exif_gps_profile = details.get("exif_gps_profile") if isinstance(details.get("exif_gps_profile"), Mapping) else {}
    exif_map_review_profile = (
        details.get("exif_map_review_profile") if isinstance(details.get("exif_map_review_profile"), Mapping) else {}
    )
    return {
        "batch_id": "commercial-uplift-056-060",
        "item_numbers": [56, 58, 59],
        "implementation_track": "image-gallery-ocr-review-gates",
        "source_refs": [
            f"source_path:{source_path}",
            f"source_sha256:{details.get('hashes', {}).get('sha256', '') if isinstance(details.get('hashes'), Mapping) else ''}",
            f"image_gallery_manifest_hash:{gallery_manifest.get('manifest_hash', '')}",
            f"exif_gps:{exif_gps_profile.get('latitude')},{exif_gps_profile.get('longitude')}" if exif_gps_profile.get("has_gps") else "exif_gps:not-present",
            f"ocr_sidecar:{ocr_sidecar.get('source_path', '')}",
            f"translation_sidecar:{translation_sidecar.get('source_path', '')}",
            f"korean_ocr_translation_report_grade_validation_plan_sha256:{korean_translation_plan.get('validation_plan_sha256', '')}",
        ],
        "reportability_decision": media_image_reportability_decision(
            failed_by_item={
                "#56": [
                    "dedicated-gallery-grid",
                    "persistent-tags",
                    "ml-visual-similarity",
                    "deepfake-classifier-validation",
                    *([] if trusted_media_diff_passed(trusted_diffs, 56) else [MEDIA_TRUSTED_DIFF_BLOCKERS[56]]),
                ],
                "#58": [
                    "native-ocr-engine-execution",
                    "engine-retry-logs",
                    "case-db-ocr-job-persistence",
                    *([] if trusted_media_diff_passed(trusted_diffs, 58) else [MEDIA_TRUSTED_DIFF_BLOCKERS[58]]),
                ],
                "#59": [
                    "built-in-korean-ocr-execution",
                    "machine-translation-worker",
                    "confidence-calibration-corpus",
                    *([] if trusted_media_diff_passed(trusted_diffs, 59) else [MEDIA_TRUSTED_DIFF_BLOCKERS[59]]),
                ],
            },
            ocr_sidecar=ocr_sidecar,
            translation_sidecar=translation_sidecar,
        ),
        "passed_validation_check_ids_by_item": passed_by_item,
        "failed_validation_check_ids_by_item": {
            "#56": [
                "dedicated-gallery-grid",
                "persistent-tags",
                "ml-visual-similarity",
                "deepfake-classifier-validation",
                *([] if trusted_media_diff_passed(trusted_diffs, 56) else [MEDIA_TRUSTED_DIFF_BLOCKERS[56]]),
            ],
            "#58": [
                "native-ocr-engine-execution",
                "engine-retry-logs",
                "case-db-ocr-job-persistence",
                *([] if trusted_media_diff_passed(trusted_diffs, 58) else [MEDIA_TRUSTED_DIFF_BLOCKERS[58]]),
            ],
            "#59": [
                "built-in-korean-ocr-execution",
                "machine-translation-worker",
                "confidence-calibration-corpus",
                *([] if trusted_media_diff_passed(trusted_diffs, 59) else [MEDIA_TRUSTED_DIFF_BLOCKERS[59]]),
            ],
        },
        "trusted_diffs": dict(trusted_diffs) if trusted_diffs else missing_media_trusted_diffs(),
        "commercial_blockers": list(MEDIA_REPORT_GRADE_BLOCKERS),
        "large_data_controls": {
            "source_size": int(details.get("source_size") or 0),
            "thumbnail_inline_available": bool(
                isinstance(details.get("thumbnail_preview"), Mapping) and details["thumbnail_preview"].get("available")
            ),
            "perceptual_hash_present": bool(details.get("perceptual_hash")),
            "similarity_bucket_present": bool(details.get("similarity_bucket")),
            "image_gallery_manifest_present": bool(gallery_manifest.get("manifest_hash")),
            "image_gallery_manifest_hash": str(gallery_manifest.get("manifest_hash") or ""),
            "image_gallery_row_hash": str(gallery_manifest.get("image_row_hash") or ""),
            "exif_gps_profile_present": bool(exif_gps_profile.get("has_gps")),
            "exif_map_review_status": str(exif_map_review_profile.get("status") or "no-gps-marker"),
            "ocr_sidecar_imported": bool(ocr_sidecar),
            "translation_sidecar_imported": bool(translation_sidecar),
            "korean_ocr_translation_report_grade_validation_plan_present": bool(
                korean_translation_plan.get("validation_plan_sha256")
            ),
            "korean_ocr_translation_report_grade_validation_plan_hash": str(
                korean_translation_plan.get("validation_plan_sha256") or ""
            ),
            "korean_ocr_translation_report_grade_ready_slot_count": int(korean_translation_plan.get("ready_slot_count") or 0),
            "korean_ocr_translation_report_grade_blocking_slot_count": int(korean_translation_plan.get("blocking_slot_count") or 0),
            "native_ocr_execution": False,
            "machine_translation_execution": False,
        },
        "reporting_status": "triage-only-validation-required",
    }


def media_image_reportability_decision(
    *,
    failed_by_item: Mapping[str, Sequence[str]],
    ocr_sidecar: Mapping[str, object],
    translation_sidecar: Mapping[str, object],
) -> dict[str, object]:
    blockers = {f"{item_id}:{check}" for item_id, checks in failed_by_item.items() for check in checks}
    return {
        "profile_version": "media-image-reportability-decision-v1",
        "commercial_gap_ids": ["#56", "#58", "#59"],
        "decision": "do-not-report-media-image-output-as-gallery-ocr-or-translation-complete",
        "allowed_use": "image-gallery-ocr-sidecar-triage-pivot",
        "blockers": sorted(blockers),
        "ocr_sidecar_imported": bool(ocr_sidecar),
        "translation_sidecar_imported": bool(translation_sidecar),
        "ready_for_court_report": False,
        "required_before_report": [
            "validate gallery virtualization, persistent tags, ML similarity, and sensitive/deepfake classifier behavior",
            "run or validate OCR engine execution logs, retry state, confidence calibration, and Case DB queue persistence",
            "attach certified Korean OCR/translation review evidence before reporting translated text",
        ],
    }


def missing_media_trusted_diffs() -> dict[str, dict[str, object]]:
    return {
        str(number): {
            "status": "missing",
            "blocker_id": blocker,
            "required_tools": sorted(MEDIA_TRUSTED_TOOLS),
        }
        for number, blocker in MEDIA_TRUSTED_DIFF_BLOCKERS.items()
    }


def trusted_media_diff_passed(trusted_diffs: Mapping[str, object], number: int) -> bool:
    diff = trusted_diffs.get(str(number)) if isinstance(trusted_diffs.get(str(number)), Mapping) else {}
    return diff.get("status") == "pass"


def build_media_trusted_diff(
    number: int,
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    blocker = MEDIA_TRUSTED_DIFF_BLOCKERS.get(number, "media-trusted-diff-required")
    rapid_index = index_media_trusted_rows(number, rapid_rows)
    trusted_index = index_media_trusted_rows(number, trusted_rows)
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index) & set(trusted_index)):
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({"row_key": key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
    recognized = trusted_tool.strip().lower().replace(" ", "") in {item.replace(" ", "").lower() for item in MEDIA_TRUSTED_TOOLS}
    status = "pass" if recognized and rapid_index and trusted_index and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "media-trusted-diff-v1",
        "gap_id": f"#{number}",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(set(rapid_index) & set(trusted_index)) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-media-output-as-report-grade-finding",
            "blockers": [] if status == "pass" else [blocker],
        },
    }


def index_media_trusted_rows(number: int, rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        path = str(row.get("source_path") or row.get("path") or "")
        key = hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()[:16] if path else str(row.get("entry_name") or row.get("name") or "")
        if not key:
            continue
        if number == 56:
            hashes = row.get("hashes") if isinstance(row.get("hashes"), Mapping) else {}
            indexed[key] = {
                "sha256": str(hashes.get("sha256") or row.get("source_sha256") or ""),
                "width": str(row.get("width") or ""),
                "height": str(row.get("height") or ""),
                "perceptual_hash": str(row.get("perceptual_hash") or ""),
                "similarity_bucket": str(row.get("similarity_bucket") or ""),
            }
        elif number == 58:
            indexed[key] = {
                "source_sha256": str(row.get("source_sha256") or row.get("sha256") or ""),
                "sidecar_sha256": str(row.get("sidecar_sha256") or row.get("sha256") or ""),
                "text_sha256": str(row.get("text_sha256") or ""),
                "engine": str(row.get("engine") or ""),
            }
        else:
            indexed[key] = {
                "language_hint": str(row.get("language_hint") or row.get("source_language") or ""),
                "text_sha256": str(row.get("text_sha256") or ""),
                "translation_sha256": str(row.get("translation_sha256") or row.get("sha256") or ""),
                "review_status": str(row.get("review_status") or row.get("validation_status") or ""),
            }
    return indexed
