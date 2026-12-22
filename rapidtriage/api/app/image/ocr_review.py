"""OCR work queue and OCR / translation review packages of source images."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from fastapi import HTTPException

from ....core.forensic_accuracy import build_accuracy_gate
from ....core.ocr_queue import (
    OcrQueueError,
    build_ocr_queue,
    build_ocr_queue_report_grade_validation_plan,
)
from ....core.submission import compute_hashes
from ..constants import SOURCE_OCR_TRANSLATION_MAX_CHARS, VIEWER_WORKFLOW_GAP_IDS
from ..helpers import (
    optional_int_for_api,
    stable_payload_sha256,
    stable_source_queue_id,
)
from ..viewer_core import viewer_workflow_reportability_decision


def build_source_ocr_queue(*, run_id: str, anchor_path: Path, max_items: int, retry_failures: bool) -> dict[str, object]:
    try:
        queue = build_ocr_queue(anchor_path.parent, max_items=max_items, retry_failures=retry_failures)
    except OcrQueueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    items = queue.get("items") if isinstance(queue.get("items"), list) else []
    anchor_id = hashlib.sha256(str(anchor_path.resolve()).encode("utf-8", errors="replace")).hexdigest()[:16]
    queue["profile_version"] = "source-ocr-queue-page-v1"
    queue["run_id"] = run_id
    queue["anchor_path"] = str(anchor_path)
    queue["anchor_name"] = anchor_path.name
    queue["anchor_queue_id"] = stable_source_queue_id(anchor_path)
    queue["viewer_context"] = {
        "profile_version": "source-ocr-queue-viewer-context-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["ocr_queue"], VIEWER_WORKFLOW_GAP_IDS["korean_ocr"]],
        "anchor_id": anchor_id,
        "scope": "parent-folder",
        "item_count": len(items),
        "retry_failures": retry_failures,
        "case_db_persistence": False,
        "native_ocr_execution": False,
        "work_queue_controls": {
            "max_items": max_items,
            "bounded_folder_scan": True,
            "sidecar_hashes_preserved": True,
            "engine_logs_required_for_report": True,
        },
        "review_actions": [
            "open sidecar text next to source image",
            "run external OCR engine outside RapidTriage and preserve logs",
            "rebuild queue with retry_failures after failed engine runs",
            "mark OCR-derived evidence only after source and sidecar hashes are verified",
        ],
    }
    page_manifest = build_source_ocr_queue_page_manifest(
        run_id=run_id,
        anchor_path=anchor_path,
        queue=queue,
        items=items,
    )
    queue["source_ocr_queue_page_manifest"] = page_manifest
    queue["source_ocr_queue_page_manifest_hash"] = page_manifest["manifest_hash"]
    page_validation_plan = build_ocr_queue_report_grade_validation_plan(
        context="source-ocr-queue-page",
        root=Path(str(queue.get("root") or anchor_path.parent)),
        items=items,
        queue_manifest=queue.get("ocr_queue_manifest") if isinstance(queue.get("ocr_queue_manifest"), Mapping) else {},
        page_manifest=page_manifest,
        trusted_diffs=queue.get("trusted_ocr_queue_diffs") if isinstance(queue.get("trusted_ocr_queue_diffs"), Mapping) else {},
    )
    queue["source_ocr_queue_report_grade_validation_plan"] = page_validation_plan
    queue["source_ocr_queue_report_grade_validation_plan_hash"] = page_validation_plan["validation_plan_sha256"]
    if isinstance(queue.get("commercial_uplift_evidence"), dict):
        controls = queue["commercial_uplift_evidence"]["large_data_controls"]
        controls["source_ocr_queue_page_manifest_hash"] = page_manifest["manifest_hash"]
        controls["source_ocr_queue_report_grade_validation_plan_hash"] = page_validation_plan["validation_plan_sha256"]
        controls["source_ocr_queue_report_grade_ready_slot_count"] = page_validation_plan["ready_slot_count"]
        controls["source_ocr_queue_report_grade_blocking_slot_count"] = page_validation_plan["blocking_slot_count"]
    queue["copy_safe_citation"] = {
        "text": (
            f"OCR queue scope={anchor_path.parent.name}; anchor={anchor_path.name}; "
            f"candidate_count={queue.get('summary', {}).get('candidate_count', 0)}; anchor_queue_id={queue['anchor_queue_id']}"
        ),
        "redacts_full_path": True,
    }
    return queue


def build_source_ocr_queue_page_manifest(
    *,
    run_id: str,
    anchor_path: Path,
    queue: Mapping[str, object],
    items: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    item_rows = []
    for index, item in enumerate(items, start=1):
        item_manifest = item.get("ocr_queue_item_manifest") if isinstance(item.get("ocr_queue_item_manifest"), Mapping) else {}
        row_core = {
            "index": index,
            "queue_id": str(item.get("queue_id") or ""),
            "source_path": str(item.get("source_path") or ""),
            "source_name": str(item.get("source_name") or ""),
            "status": str(item.get("status") or ""),
            "language_hint": str(item.get("language_hint") or ""),
            "source_sha256": str(item.get("source_sha256") or ""),
            "item_manifest_hash": str(item_manifest.get("manifest_hash") or item.get("ocr_queue_item_manifest_hash") or ""),
        }
        item_rows.append({**row_core, "page_row_hash": stable_payload_sha256(row_core)})
    queue_manifest = queue.get("ocr_queue_manifest") if isinstance(queue.get("ocr_queue_manifest"), Mapping) else {}
    manifest_core: dict[str, object] = {
        "manifest_version": "source-ocr-queue-page-manifest-v1",
        "item_numbers": [58, 59],
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["ocr_queue"], VIEWER_WORKFLOW_GAP_IDS["korean_ocr"]],
        "run_id": run_id,
        "anchor_path": str(anchor_path),
        "anchor_name": anchor_path.name,
        "root": str(queue.get("root") or anchor_path.parent),
        "candidate_count": len(item_rows),
        "summary": queue.get("summary") if isinstance(queue.get("summary"), Mapping) else {},
        "ocr_queue_manifest_hash": str(queue_manifest.get("manifest_hash") or queue.get("ocr_queue_manifest_hash") or ""),
        "page_row_hash_count": sum(1 for item in item_rows if item.get("page_row_hash")),
        "source_viewer_locator": {
            "viewer": "source-ocr-queue-page",
            "path": str(anchor_path),
            "run_id": run_id,
            "open_action": "open-source-ocr-queue-page",
        },
        "items": item_rows,
        "blockers": [
            "native-ocr-engine-execution-not-implemented",
            "browser-editable-queue-state-not-persisted",
            "case-db-ocr-job-persistence-not-implemented",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def _korean_ocr_gates(
    source_path: Path,
    details: Mapping[str, object],
    workflow: Mapping[str, object],
    ocr_sidecar: Mapping[str, object],
    translation_sidecar: Mapping[str, object],
) -> list[Mapping[str, object]]:
    """The Korean OCR gates of the image record, or one built from its workflow and sidecars."""
    recorded = [
        gate
        for gate in details.get("core_accuracy_gates", [])
        if isinstance(gate, Mapping) and str(gate.get("gap_id")) == VIEWER_WORKFLOW_GAP_IDS["korean_ocr"]
    ]
    if recorded:
        return recorded
    return [
        build_accuracy_gate(
            59,
            satisfied_checks=[
                "Korean language hinting" if workflow.get("language_hints") else "workflow profile emitted",
                "translation sidecar import" if translation_sidecar else "translation requirement disclosed",
                "human translation validation warning",
            ],
            evidence_refs=[
                f"source_path:{source_path}",
                f"ocr_sidecar:{ocr_sidecar.get('source_path', '')}",
                f"translation_sidecar:{translation_sidecar.get('source_path', '')}",
            ],
        )
    ]


def _uplift_with_validation_plan(recorded: object, validation_plan: Mapping[str, object]) -> dict[str, object]:
    """The image record's uplift evidence with this review's validation plan in its controls."""
    commercial_uplift = dict(recorded) if isinstance(recorded, Mapping) else {}
    if commercial_uplift:
        controls = (
            dict(commercial_uplift.get("large_data_controls"))
            if isinstance(commercial_uplift.get("large_data_controls"), Mapping)
            else {}
        )
        controls["source_ocr_translation_report_grade_validation_plan_hash"] = validation_plan["validation_plan_sha256"]
        controls["source_ocr_translation_report_grade_ready_slot_count"] = validation_plan["ready_slot_count"]
        controls["source_ocr_translation_report_grade_blocking_slot_count"] = validation_plan["blocking_slot_count"]
        commercial_uplift["large_data_controls"] = controls
    return commercial_uplift


def build_source_ocr_translation_package(*, run_id: str, source_path: Path, include_text: bool) -> dict[str, object]:
    try:
        from ....artifacts.media import (
            build_image_record,
            build_korean_ocr_translation_report_grade_validation_plan,
        )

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
    source_hashes = compute_hashes(source_path) if source_path.stat().st_size <= 128 * 1024 * 1024 else {}
    review_manifest = build_ocr_translation_review_manifest(
        run_id=run_id,
        source_path=source_path,
        source_hashes=source_hashes,
        side_by_side_review=side_by_side_review,
        workflow=workflow,
    )
    trusted_diffs = details.get("media_trusted_diffs") if isinstance(details.get("media_trusted_diffs"), Mapping) else {}
    validation_plan = build_korean_ocr_translation_report_grade_validation_plan(
        context="source-ocr-translation-review",
        source_path=source_path,
        source_hashes=source_hashes,
        workflow=workflow,
        ocr_sidecar=ocr_sidecar,
        translation_sidecar=translation_sidecar,
        review_manifest=review_manifest,
        trusted_diffs=trusted_diffs,
    )
    core_gates = _korean_ocr_gates(source_path, details, workflow, ocr_sidecar, translation_sidecar)
    core_gates = augment_ocr_translation_core_gates(core_gates, review_manifest, validation_plan=validation_plan)
    commercial_uplift = _uplift_with_validation_plan(details.get("commercial_uplift_evidence"), validation_plan)
    return {
        "command": "source-ocr-translation",
        "profile_version": "source-ocr-translation-review-v1",
        "run_id": run_id,
        "source_path": str(source_path),
        "source_name": source_path.name,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["korean_ocr"]],
        "summary": {
            "ocr_sidecar_present": bool(ocr_sidecar),
            "translation_sidecar_present": bool(translation_sidecar),
            "korean_detected_or_expected": bool(workflow.get("korean_detected_or_expected")),
            "translation_required": bool(workflow.get("translation_required")),
            "text_included": include_text,
            "ready_for_court_report": False,
        },
        "side_by_side_review": side_by_side_review,
        "source_ocr_translation_review_manifest": review_manifest,
        "source_ocr_translation_review_manifest_hash": review_manifest["manifest_hash"],
        "source_ocr_translation_report_grade_validation_plan": validation_plan,
        "source_ocr_translation_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "review_profile": {
            "status": "side-by-side-review-ready" if ocr_sidecar or translation_sidecar else "ocr-and-translation-sidecars-missing",
            "supports_side_by_side_review": True,
            "preserves_original_image": True,
            "max_text_chars_per_side": SOURCE_OCR_TRANSLATION_MAX_CHARS,
            "native_korean_ocr_execution": False,
            "machine_translation_execution": False,
            "certified_translation": False,
            "required_before_report": [
                "attach OCR engine name/version/language-pack logs",
                "human-review Korean OCR text against the original image",
                "attach certified translation or reviewer signoff before citing translated text",
                "compare against trusted Korean OCR/translation review diff evidence",
            ],
            "report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
            "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
            "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        },
        "workflow": workflow,
        "core_accuracy_gates": core_gates,
        "commercial_uplift_evidence": commercial_uplift,
        "reportability_decision": viewer_workflow_reportability_decision(
            item_number=59,
            component="korean-ocr-translation-review",
            blockers=[
                "built-in-korean-ocr-execution-not-implemented",
                "machine-translation-worker-not-implemented",
                "certified-translation-review-required",
                "trusted-korean-ocr-translation-review-diff-required",
            ],
            controls={
                "side_by_side_review": True,
                "ocr_sidecar_present": bool(ocr_sidecar),
                "translation_sidecar_present": bool(translation_sidecar),
                "native_korean_ocr_execution": False,
                "machine_translation_execution": False,
                "review_manifest_hash": review_manifest["manifest_hash"],
                "report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
                "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
                "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
            },
        ),
        "copy_safe_citation": {
            "text": (
                f"Korean OCR/translation review source={source_path.name}; "
                f"ocr_sha256={ocr_sidecar.get('source_sha256', '')}; "
                f"translation_sha256={translation_sidecar.get('source_sha256', '')}"
            ),
            "redacts_full_path": True,
        },
    }


def augment_ocr_translation_core_gates(
    core_gates: Sequence[Mapping[str, object]],
    review_manifest: Mapping[str, object],
    validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    output: list[dict[str, object]] = []
    for gate in core_gates:
        copied = dict(gate)
        satisfied = list(copied.get("satisfied_checks") or [])
        evidence_refs = list(copied.get("evidence_refs") or [])
        if review_manifest.get("manifest_hash") and "OCR/translation review manifest" not in satisfied:
            satisfied.append("OCR/translation review manifest")
            evidence_refs.append(f"ocr_translation_review_manifest_hash:{review_manifest.get('manifest_hash')}")
        if review_manifest.get("review_side_hash_count") and "side-by-side review row hashes" not in satisfied:
            satisfied.append("side-by-side review row hashes")
        if isinstance(review_manifest.get("source_viewer_locator"), Mapping) and "source viewer locator emitted" not in satisfied:
            satisfied.append("source viewer locator emitted")
        if validation_plan.get("validation_plan_sha256") and "Korean OCR/translation report-grade validation plan" not in satisfied:
            satisfied.append("Korean OCR/translation report-grade validation plan")
            evidence_refs.append(
                f"korean_ocr_translation_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256')}"
            )
        if int(validation_plan.get("ready_slot_count") or 0) >= 6 and "Korean OCR/translation ready slots" not in satisfied:
            satisfied.append("Korean OCR/translation ready slots")
        copied["satisfied_checks"] = satisfied
        copied["evidence_refs"] = evidence_refs
        output.append(copied)
    return output


def build_ocr_translation_review_manifest(
    *,
    run_id: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    side_by_side_review: Sequence[Mapping[str, object]],
    workflow: Mapping[str, object],
) -> dict[str, object]:
    side_entries = []
    for index, side in enumerate(side_by_side_review, start=1):
        side_core = {
            "index": index,
            "role": str(side.get("role") or ""),
            "label": str(side.get("label") or ""),
            "language_hint": str(side.get("language_hint") or ""),
            "sidecar_path": str(side.get("sidecar_path") or ""),
            "sidecar_name": str(side.get("sidecar_name") or ""),
            "sidecar_sha256": str(side.get("sidecar_sha256") or ""),
            "text_sha256": str(side.get("text_sha256") or ""),
            "character_count": optional_int_for_api(side.get("character_count")),
            "text_included": bool(side.get("text_included")),
            "truncated": bool(side.get("truncated")),
        }
        side_entries.append({**side_core, "review_side_hash": stable_payload_sha256(side_core)})
    manifest_core: dict[str, object] = {
        "manifest_version": "source-ocr-translation-review-manifest-v1",
        "item_number": 59,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["korean_ocr"]],
        "run_id": run_id,
        "path": str(source_path),
        "name": source_path.name,
        "source_hashes": dict(source_hashes),
        "workflow_sha256": stable_payload_sha256(dict(workflow)),
        "review_side_count": len(side_entries),
        "review_side_hash_count": sum(1 for item in side_entries if item.get("review_side_hash")),
        "source_viewer_locator": {
            "viewer": "source-ocr-translation-review",
            "path": str(source_path),
            "run_id": run_id,
            "open_action": "open-ocr-translation-side-by-side-review",
        },
        "sides": side_entries,
        "blockers": [
            "trusted-korean-ocr-translation-review-diff-required",
            "built-in-korean-ocr-execution-not-implemented",
            "certified-translation-review-required",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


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
