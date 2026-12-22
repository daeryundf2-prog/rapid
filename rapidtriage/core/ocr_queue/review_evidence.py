"""Queue manifests, validation plan, accuracy gates and the trusted diff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..forensic_accuracy import build_accuracy_gate

OCR_QUEUE_NATIVE_CAPABILITIES = {
    "retryable_queue_manifest": True,
    "sidecar_import": True,
    "metadata_sidecar_import": True,
    "korean_language_hinting": True,
    "translation_sidecar_import": True,
    "native_ocr_engine_execution": False,
    "native_machine_translation": False,
    "human_translation_certification": False,
}
OCR_QUEUE_REPORT_GRADE_BLOCKERS = [
    "ocr-queue-builds-work-items-but-does-not-run-native-ocr",
    "korean-language-pack-and-ocr-engine-output-require-validation",
    "translation-sidecars-are-review-aids-not-certified-translations",
    "sidecar-provenance-and-hashes-must-be-preserved-for-reporting",
]
OCR_QUEUE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "ocr-queue-report-grade-validation-plan-v1"
OCR_QUEUE_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "native-ocr-engine-execution-required",
    "engine-specific-retry-logs-required",
    "ocr-engine-version-capture-required",
    "confidence-calibration-corpus-required",
    "case-db-ocr-job-persistence-required",
    "ocr-queue-trusted-engine-log-diff-required",
]
OCR_QUEUE_TRUSTED_DIFF_BLOCKERS = {
    58: "ocr-queue-trusted-engine-log-diff-required",
    59: "korean-ocr-translation-trusted-review-diff-required",
}
OCR_QUEUE_TRUSTED_DIFF_CHECKS = {
    58: "trusted OCR queue engine/sidecar diff pass",
    59: "trusted Korean OCR/translation review diff pass",
}
OCR_QUEUE_TRUSTED_TOOLS = {
    "ocr-engine-log",
    "ocr-queue-ground-truth",
    "ocr-sidecar-ground-truth",
    "korean-ocr-review",
    "certified-translation-review",
}


def build_ocr_queue_manifest(
    *,
    root: Path,
    items: Sequence[Mapping[str, object]],
    options: Mapping[str, object],
    status_counts: Mapping[str, int],
    language_counts: Mapping[str, int],
) -> dict[str, object]:
    item_rows = []
    for index, item in enumerate(items, start=1):
        sidecar = item.get("sidecar") if isinstance(item.get("sidecar"), Mapping) else {}
        translation = item.get("translation_sidecar") if isinstance(item.get("translation_sidecar"), Mapping) else {}
        row_core = {
            "index": index,
            "queue_id": str(item.get("queue_id") or ""),
            "source_path": str(item.get("source_path") or ""),
            "source_name": str(item.get("source_name") or ""),
            "source_sha256": str(item.get("source_sha256") or ""),
            "status": str(item.get("status") or ""),
            "language_hint": str(item.get("language_hint") or ""),
            "sidecar_sha256": str(sidecar.get("sha256") or ""),
            "sidecar_text_sha256": str(sidecar.get("text_sha256") or ""),
            "translation_sha256": str(translation.get("sha256") or ""),
            "translation_text_sha256": str(translation.get("text_sha256") or ""),
            "attempt_count": int(item.get("attempt_count") or 0),
        }
        item_rows.append({**row_core, "queue_item_row_hash": stable_payload_sha256(row_core)})
    manifest_core: dict[str, object] = {
        "manifest_version": "ocr-queue-source-manifest-v1",
        "item_numbers": [58, 59],
        "commercial_gap_ids": ["#58", "#59"],
        "root": str(root),
        "options": dict(options),
        "candidate_count": len(item_rows),
        "status_counts": dict(sorted(status_counts.items())),
        "language_counts": dict(sorted(language_counts.items())),
        "queue_item_row_hash_count": sum(1 for item in item_rows if item.get("queue_item_row_hash")),
        "source_viewer_locator": {
            "viewer": "source-ocr-queue",
            "root": str(root),
            "open_action": "open-ocr-queue-review",
        },
        "items": item_rows,
        "blockers": [
            "native-ocr-engine-execution-not-implemented",
            "engine-specific-retry-logs-not-attached",
            "case-db-ocr-job-persistence-not-implemented",
            OCR_QUEUE_TRUSTED_DIFF_BLOCKERS[58],
            OCR_QUEUE_TRUSTED_DIFF_BLOCKERS[59],
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def build_ocr_queue_report_grade_validation_plan(
    *,
    context: str,
    root: Path,
    items: Sequence[Mapping[str, object]],
    queue_manifest: Mapping[str, object] | None = None,
    page_manifest: Mapping[str, object] | None = None,
    trusted_diffs: Mapping[str, object] | None = None,
) -> dict[str, object]:
    queue_manifest = queue_manifest if isinstance(queue_manifest, Mapping) else {}
    page_manifest = page_manifest if isinstance(page_manifest, Mapping) else {}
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

    item_count = len(items)
    sidecar_count = sum(1 for item in items if isinstance(item.get("sidecar"), Mapping) and item["sidecar"].get("sha256"))
    queued_count = sum(1 for item in items if str(item.get("status") or "") == "queued")
    retry_count = sum(1 for item in items if str(item.get("status") or "") == "failed-retry-queued" or item.get("previous_status"))
    metadata_count = sum(1 for item in items if isinstance(item.get("sidecar"), Mapping) and item["sidecar"].get("metadata"))
    confidence_count = sum(1 for item in items if item.get("confidence") is not None)
    queue_manifest_hash = str(queue_manifest.get("manifest_hash") or "")
    page_manifest_hash = str(page_manifest.get("manifest_hash") or "")
    queue_item_row_hash_count = int(queue_manifest.get("queue_item_row_hash_count") or 0)
    page_row_hash_count = int(page_manifest.get("page_row_hash_count") or 0)
    trusted_diff_58 = trusted_diffs.get("58") if isinstance(trusted_diffs.get("58"), Mapping) else {}
    validation_slots = [
        slot(
            "ocr-queue-item-generation",
            ready=item_count > 0,
            evidence=f"item_count={item_count}",
            blocker_id="ocr-queue-item-generation-required",
            operator_action="Build at least one OCR queue item from image candidates.",
        ),
        slot(
            "ocr-sidecar-or-queued-state-preservation",
            ready=sidecar_count > 0 or queued_count > 0 or retry_count > 0,
            evidence=f"sidecar_count={sidecar_count} queued_count={queued_count} retry_count={retry_count}",
            blocker_id="ocr-sidecar-or-queued-state-preservation-required",
            operator_action="Preserve sidecar hashes or explicit queued/retry states for every item.",
        ),
        slot(
            "ocr-retry-state-profile",
            ready=bool(queue_manifest.get("options")) or retry_count > 0,
            evidence=f"options_present={bool(queue_manifest.get('options'))} retry_count={retry_count}",
            blocker_id="ocr-retry-state-profile-required",
            operator_action="Record retry options and previous failure state for rerunnable OCR work.",
        ),
        slot(
            "ocr-language-confidence-metadata",
            ready=metadata_count > 0 or confidence_count > 0 or any(item.get("language_hint") for item in items),
            evidence=f"metadata_count={metadata_count} confidence_count={confidence_count}",
            blocker_id="ocr-language-confidence-metadata-required",
            operator_action="Preserve language hints, confidence, and engine metadata when sidecars provide them.",
        ),
        slot(
            "ocr-queue-manifest-hashes",
            ready=bool(queue_manifest_hash) and queue_item_row_hash_count > 0,
            evidence=f"queue_manifest_hash={queue_manifest_hash} queue_item_row_hash_count={queue_item_row_hash_count}",
            blocker_id="ocr-queue-manifest-hashes-required",
            operator_action="Attach OCR queue manifest hashes and queue item row hashes.",
        ),
        slot(
            "ocr-source-viewer-or-page-manifest",
            ready=bool(queue_manifest.get("source_viewer_locator")) or bool(page_manifest_hash),
            evidence=f"source_viewer_locator={bool(queue_manifest.get('source_viewer_locator'))} page_manifest_hash={page_manifest_hash}",
            blocker_id="ocr-source-viewer-or-page-manifest-required",
            operator_action="Expose queue/page source-viewer locators for reviewer navigation.",
        ),
        slot(
            "ocr-native-engine-execution",
            ready=False,
            evidence="native_ocr_engine_execution=false",
            blocker_id="native-ocr-engine-execution-required",
            operator_action="Run a native OCR worker or attach external engine execution logs with source hashes.",
        ),
        slot(
            "ocr-engine-specific-retry-logs",
            ready=False,
            evidence="engine_specific_retry_logs=false",
            blocker_id="engine-specific-retry-logs-required",
            operator_action="Persist per-engine retry/failure logs and language-pack remediation details.",
        ),
        slot(
            "ocr-engine-version-capture",
            ready=False,
            evidence="ocr_engine_version_capture=false",
            blocker_id="ocr-engine-version-capture-required",
            operator_action="Capture OCR engine path/version/language-pack versions for every execution.",
        ),
        slot(
            "ocr-confidence-calibration-corpus",
            ready=False,
            evidence="confidence_calibration_corpus=false",
            blocker_id="confidence-calibration-corpus-required",
            operator_action="Validate confidence and language hints against a known-answer OCR corpus.",
        ),
        slot(
            "ocr-case-db-job-persistence",
            ready=False,
            evidence="case_db_ocr_job_persistence=false",
            blocker_id="case-db-ocr-job-persistence-required",
            operator_action="Persist OCR job state, review marks, retries, and engine outputs in Case DB.",
        ),
        slot(
            "ocr-trusted-engine-sidecar-diff",
            ready=trusted_diff_58.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff_58.get('status', 'missing')}",
            blocker_id=OCR_QUEUE_TRUSTED_DIFF_BLOCKERS[58],
            operator_action="Compare queue rows and sidecar hashes against trusted OCR engine/ground-truth manifests.",
        ),
    ]
    blockers = sorted(
        str(slot_row.get("blocker_id"))
        for slot_row in validation_slots
        if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
    )
    ready_slot_count = sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete")
    plan_core: dict[str, object] = {
        "profile_version": OCR_QUEUE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 58,
        "gap_id": "#58",
        "batch_id": "commercial-uplift-056-060",
        "selected_track": "ocr-queue-manager-report-validation",
        "context": context,
        "root": str(root),
        "item_count": item_count,
        "sidecar_count": sidecar_count,
        "queued_count": queued_count,
        "retry_count": retry_count,
        "metadata_count": metadata_count,
        "confidence_count": confidence_count,
        "queue_manifest_hash": queue_manifest_hash,
        "page_manifest_hash": page_manifest_hash,
        "queue_item_row_hash_count": queue_item_row_hash_count,
        "page_row_hash_count": page_row_hash_count,
        "trusted_diff_status": str(trusted_diff_58.get("status") or "missing"),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": len(blockers),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(OCR_QUEUE_REPORT_GRADE_VALIDATION_BLOCKERS),
        "validation_commands": [
            "rapidtriage ocr-queue <image-folder> --json",
            "GET /api/runs/<run_id>/source-ocr-queue?path=<image-path>&max_items=<n>",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-051-060-known-answer.json --limit 58 --json",
        ],
        "report_guidance": {
            "allowed_use": "ocr-sidecar-and-queue-triage-pivot",
            "forbidden_claim": "native OCR engine, retry-log, or confidence-calibrated complete analysis",
            "required_disclaimer": (
                "OCR queue output is a sidecar/job coordination aid until native or external OCR engine logs, retry "
                "history, engine versions, confidence calibration, Case DB job persistence, and trusted queue/sidecar "
                "diff evidence are attached."
            ),
        },
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def build_ocr_queue_item_manifest(item: Mapping[str, object]) -> dict[str, object]:
    sidecar = item.get("sidecar") if isinstance(item.get("sidecar"), Mapping) else {}
    translation = item.get("translation_sidecar") if isinstance(item.get("translation_sidecar"), Mapping) else {}
    manifest_core: dict[str, object] = {
        "manifest_version": "ocr-queue-item-manifest-v1",
        "item_numbers": [58, 59],
        "commercial_gap_ids": ["#58", "#59"],
        "queue_id": str(item.get("queue_id") or ""),
        "source_path": str(item.get("source_path") or ""),
        "source_name": str(item.get("source_name") or ""),
        "source_sha256": str(item.get("source_sha256") or ""),
        "status": str(item.get("status") or ""),
        "previous_status": str(item.get("previous_status") or ""),
        "attempt_count": int(item.get("attempt_count") or 0),
        "language_hint": str(item.get("language_hint") or ""),
        "confidence": item.get("confidence"),
        "sidecar": {
            "path": str(sidecar.get("path") or ""),
            "name": str(sidecar.get("name") or ""),
            "sha256": str(sidecar.get("sha256") or ""),
            "text_sha256": str(sidecar.get("text_sha256") or ""),
            "metadata": sidecar.get("metadata") if isinstance(sidecar.get("metadata"), Mapping) else {},
        },
        "translation_sidecar": {
            "path": str(translation.get("path") or ""),
            "name": str(translation.get("name") or ""),
            "sha256": str(translation.get("sha256") or ""),
            "text_sha256": str(translation.get("text_sha256") or ""),
            "target_language": str(translation.get("target_language") or ""),
        },
        "source_viewer_locator": {
            "viewer": "source-ocr-queue-item",
            "path": str(item.get("source_path") or ""),
            "queue_id": str(item.get("queue_id") or ""),
            "open_action": "open-ocr-queue-item-review",
        },
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def ocr_queue_core_accuracy_gates(
    *,
    items: list[dict[str, object]],
    root: Path,
    queue_manifest: Mapping[str, object] | None = None,
    trusted_diffs: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    evidence_refs = [f"root:{root}", f"candidate_count:{len(items)}"]
    queue_manifest = queue_manifest if isinstance(queue_manifest, Mapping) else {}
    if queue_manifest.get("manifest_hash"):
        evidence_refs.append(f"ocr_queue_manifest_hash:{queue_manifest.get('manifest_hash')}")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        evidence_refs.append(f"ocr_queue_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256')}")
        evidence_refs.append(f"ocr_queue_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}")
        evidence_refs.append(f"ocr_queue_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}")
    trusted_diffs = trusted_diffs if isinstance(trusted_diffs, Mapping) else {}
    for number in (58, 59):
        diff = trusted_diffs.get(str(number)) if isinstance(trusted_diffs.get(str(number)), Mapping) else {}
        evidence_refs.append(f"trusted_diff_{number}_status:{diff.get('status', 'missing')}")
    for item in items[:5]:
        evidence_refs.append(f"source_path:{item.get('source_path', '')}")
        if isinstance(item.get("sidecar"), Mapping) and item["sidecar"].get("sha256"):
            evidence_refs.append(f"sidecar_sha256:{item['sidecar']['sha256']}")

    item58 = []
    if items:
        item58.append("queue item generation")
    if any(isinstance(item.get("sidecar"), Mapping) and item["sidecar"].get("sha256") for item in items):
        item58.append("sidecar import and hashes")
    if any(str(item.get("status")) == "failed-retry-queued" or item.get("previous_status") for item in items):
        item58.append("retry state handling")
    if any(isinstance(item.get("sidecar"), Mapping) and item["sidecar"].get("metadata") for item in items):
        item58.append("engine/metadata preservation")
    if queue_manifest.get("manifest_hash"):
        item58.append("queue manifest hash emitted")
    if queue_manifest.get("queue_item_row_hash_count"):
        item58.append("queue item row hashes")
    if isinstance(queue_manifest.get("source_viewer_locator"), Mapping):
        item58.append("source viewer locator emitted")
    if not OCR_QUEUE_NATIVE_CAPABILITIES["native_ocr_engine_execution"]:
        item58.append("native OCR limitation warning")
    if trusted_ocr_queue_diff_passed(trusted_diffs, 58):
        item58.append(OCR_QUEUE_TRUSTED_DIFF_CHECKS[58])
    if validation_plan.get("validation_plan_sha256"):
        item58.append("OCR queue report-grade validation plan")
    if int(validation_plan.get("ready_slot_count") or 0) >= 6:
        item58.append("OCR queue report-grade ready slots")

    item59 = []
    if any("ko" in str(item.get("language_hint", "")).lower() or "kor" in str(item.get("language_hint", "")).lower() for item in items):
        item59.append("Korean language hinting")
    if any(item.get("quality_metrics") for item in items):
        item59.append("OCR quality metrics")
    if any(item.get("translation_sidecar") for item in items):
        item59.append("translation sidecar import")
    if any(item.get("confidence") is not None or (isinstance(item.get("sidecar"), Mapping) and item["sidecar"].get("metadata")) for item in items):
        item59.append("confidence/engine metadata")
    if not OCR_QUEUE_NATIVE_CAPABILITIES["human_translation_certification"]:
        item59.append("human translation validation warning")
    if trusted_ocr_queue_diff_passed(trusted_diffs, 59):
        item59.append(OCR_QUEUE_TRUSTED_DIFF_CHECKS[59])

    return [
        build_accuracy_gate(58, satisfied_checks=item58, evidence_refs=evidence_refs),
        build_accuracy_gate(59, satisfied_checks=item59, evidence_refs=evidence_refs),
    ]


def ocr_queue_commercial_uplift_evidence(
    *,
    items: list[dict[str, object]],
    root: Path,
    queue_manifest: Mapping[str, object] | None = None,
    core_accuracy_gates: list[dict[str, object]],
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    passed_by_item = {
        str(gate.get("gap_id")): list(gate.get("satisfied_checks") or [])
        for gate in core_accuracy_gates
        if str(gate.get("gap_id")) in {"#58", "#59"}
    }
    queue_manifest = queue_manifest if isinstance(queue_manifest, Mapping) else {}
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    return {
        "batch_id": "commercial-uplift-056-060",
        "item_numbers": [58, 59],
        "implementation_track": "ocr-queue-korean-translation-gates",
        "source_refs": [
            f"root:{root}",
            f"candidate_count:{len(items)}",
            f"ocr_queue_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '')}",
        ],
        "reportability_decision": ocr_queue_reportability_decision(
            failed_by_item={
                "#58": [
                    "native-ocr-engine-execution",
                    "engine-specific-retry-logs",
                    "case-db-ocr-job-persistence",
                    OCR_QUEUE_TRUSTED_DIFF_BLOCKERS[58],
                ],
                "#59": [
                    "built-in-korean-ocr-execution",
                    "machine-translation-worker",
                    "certified-translation-workflow",
                    OCR_QUEUE_TRUSTED_DIFF_BLOCKERS[59],
                ],
            },
            item_count=len(items),
            sidecar_imported_count=sum(1 for item in items if str(item.get("status")) == "sidecar-imported"),
        ),
        "passed_validation_check_ids_by_item": passed_by_item,
        "failed_validation_check_ids_by_item": {
            "#58": [
                "native-ocr-engine-execution",
                "engine-specific-retry-logs",
                "case-db-ocr-job-persistence",
                OCR_QUEUE_TRUSTED_DIFF_BLOCKERS[58],
            ],
            "#59": [
                "built-in-korean-ocr-execution",
                "machine-translation-worker",
                "certified-translation-workflow",
                OCR_QUEUE_TRUSTED_DIFF_BLOCKERS[59],
            ],
        },
        "trusted_diffs": missing_ocr_queue_trusted_diffs(),
        "commercial_blockers": list(OCR_QUEUE_REPORT_GRADE_BLOCKERS),
        "large_data_controls": {
            "candidate_count": len(items),
            "sidecar_imported_count": sum(1 for item in items if str(item.get("status")) == "sidecar-imported"),
            "queued_count": sum(1 for item in items if str(item.get("status")) == "queued"),
            "failed_retry_queued_count": sum(1 for item in items if str(item.get("status")) == "failed-retry-queued"),
            "ocr_queue_manifest_hash": str(queue_manifest.get("manifest_hash") or ""),
            "queue_item_row_hash_count": int(queue_manifest.get("queue_item_row_hash_count") or 0),
            "ocr_queue_report_grade_validation_plan_present": bool(validation_plan.get("validation_plan_sha256")),
            "ocr_queue_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or ""),
            "ocr_queue_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "ocr_queue_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "native_ocr_engine_execution": False,
            "case_db_job_persistence": False,
        },
        "reporting_status": "queue-ready-validation-required",
    }


def ocr_queue_item_commercial_uplift_evidence(
    *,
    item_context: Mapping[str, object],
    core_accuracy_gates: list[dict[str, object]],
) -> dict[str, object]:
    passed_by_item = {
        str(gate.get("gap_id")): list(gate.get("satisfied_checks") or [])
        for gate in core_accuracy_gates
        if str(gate.get("gap_id")) in {"#58", "#59"}
    }
    sidecar = item_context.get("sidecar") if isinstance(item_context.get("sidecar"), Mapping) else {}
    translation_sidecar = (
        item_context.get("translation_sidecar")
        if isinstance(item_context.get("translation_sidecar"), Mapping)
        else {}
    )
    return {
        "batch_id": "commercial-uplift-056-060",
        "item_numbers": [58, 59],
        "implementation_track": "ocr-queue-item-gate",
        "source_refs": [
            f"source_path:{item_context.get('source_path', '')}",
            f"sidecar:{sidecar.get('path', '')}",
            f"translation_sidecar:{translation_sidecar.get('path', '')}",
        ],
        "reportability_decision": ocr_queue_reportability_decision(
            failed_by_item={
                "#58": ["native-ocr-engine-execution"],
                "#59": ["machine-translation-worker", "human-certified-translation"],
            },
            item_count=1,
            sidecar_imported_count=1 if sidecar else 0,
        ),
        "passed_validation_check_ids_by_item": passed_by_item,
        "failed_validation_check_ids_by_item": {
            "#58": ["native-ocr-engine-execution"],
            "#59": ["machine-translation-worker", "human-certified-translation"],
        },
        "commercial_blockers": list(OCR_QUEUE_REPORT_GRADE_BLOCKERS),
        "large_data_controls": {
            "status": str(item_context.get("status") or ""),
            "sidecar_imported": bool(sidecar),
            "translation_sidecar_imported": bool(translation_sidecar),
            "confidence_present": item_context.get("confidence") is not None,
            "quality_metrics_present": bool(item_context.get("quality_metrics")),
            "native_ocr_engine_execution": False,
        },
        "reporting_status": "sidecar-review-required" if sidecar else "ocr-run-required",
    }


def ocr_queue_reportability_decision(
    *,
    failed_by_item: Mapping[str, Sequence[str]],
    item_count: int,
    sidecar_imported_count: int,
) -> dict[str, object]:
    blockers = {f"{item_id}:{check}" for item_id, checks in failed_by_item.items() for check in checks}
    return {
        "profile_version": "ocr-queue-reportability-decision-v1",
        "commercial_gap_ids": ["#58", "#59"],
        "decision": "do-not-report-ocr-or-translation-as-engine-validated",
        "allowed_use": "ocr-sidecar-and-queue-triage-pivot",
        "blockers": sorted(blockers),
        "item_count": item_count,
        "sidecar_imported_count": sidecar_imported_count,
        "ready_for_court_report": False,
        "required_before_report": [
            "execute or attach OCR engine logs, retry history, version capture, and confidence calibration",
            "attach certified Korean OCR/translation review evidence before reporting translated text",
            "persist queue state in Case DB for multi-reviewer long-running workflows",
        ],
    }


def ocr_queue_item_core_accuracy_gates(*, item_context: Mapping[str, object]) -> list[dict[str, object]]:
    sidecar = item_context.get("sidecar") if isinstance(item_context.get("sidecar"), Mapping) else {}
    translation_sidecar = (
        item_context.get("translation_sidecar")
        if isinstance(item_context.get("translation_sidecar"), Mapping)
        else {}
    )
    quality_metrics = item_context.get("quality_metrics") if isinstance(item_context.get("quality_metrics"), Mapping) else {}
    return ocr_queue_core_accuracy_gates(
        items=[
            {
                "source_path": item_context.get("source_path", ""),
                "status": item_context.get("status", ""),
                "sidecar": sidecar,
                "translation_sidecar": translation_sidecar,
                "language_hint": item_context.get("language_hint", ""),
                "confidence": item_context.get("confidence"),
                "quality_metrics": quality_metrics,
                "previous_status": "",
            }
        ],
        root=Path(str(item_context.get("source_path") or ".")).parent,
        trusted_diffs=missing_ocr_queue_trusted_diffs(),
    )


def stable_payload_sha256(value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def missing_ocr_queue_trusted_diffs() -> dict[str, dict[str, object]]:
    return {
        str(number): {
            "status": "missing",
            "blocker_id": blocker,
            "required_tools": sorted(OCR_QUEUE_TRUSTED_TOOLS),
        }
        for number, blocker in OCR_QUEUE_TRUSTED_DIFF_BLOCKERS.items()
    }


def trusted_ocr_queue_diff_passed(trusted_diffs: Mapping[str, object], number: int) -> bool:
    diff = trusted_diffs.get(str(number)) if isinstance(trusted_diffs.get(str(number)), Mapping) else {}
    return diff.get("status") == "pass"


def build_ocr_queue_trusted_diff(
    number: int,
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    blocker = OCR_QUEUE_TRUSTED_DIFF_BLOCKERS.get(number, "ocr-queue-trusted-diff-required")
    rapid_index = index_ocr_queue_trusted_rows(number, rapid_rows)
    trusted_index = index_ocr_queue_trusted_rows(number, trusted_rows)
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index) & set(trusted_index)):
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({"row_key": key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
    recognized = trusted_tool.strip().lower().replace(" ", "") in {item.replace(" ", "").lower() for item in OCR_QUEUE_TRUSTED_TOOLS}
    status = "pass" if recognized and rapid_index and trusted_index and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "ocr-queue-trusted-diff-v1",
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
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-ocr-output-as-engine-validated-finding",
            "blockers": [] if status == "pass" else [blocker],
        },
    }


def index_ocr_queue_trusted_rows(number: int, rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        key_source = str(row.get("queue_id") or row.get("source_path") or "")
        if not key_source:
            continue
        key = hashlib.sha256(key_source.encode("utf-8", errors="replace")).hexdigest()[:16]
        sidecar = row.get("sidecar") if isinstance(row.get("sidecar"), Mapping) else {}
        translation = row.get("translation_sidecar") if isinstance(row.get("translation_sidecar"), Mapping) else {}
        if number == 58:
            metadata = sidecar.get("metadata") if isinstance(sidecar.get("metadata"), Mapping) else {}
            indexed[key] = {
                "source_sha256": str(row.get("source_sha256") or ""),
                "status": str(row.get("status") or ""),
                "sidecar_sha256": str(sidecar.get("sha256") or ""),
                "text_sha256": str(sidecar.get("text_sha256") or ""),
                "engine": str(metadata.get("engine") or ""),
            }
        else:
            indexed[key] = {
                "language_hint": str(row.get("language_hint") or ""),
                "confidence": str(row.get("confidence") or ""),
                "translation_sha256": str(translation.get("sha256") or ""),
                "translation_text_sha256": str(translation.get("text_sha256") or ""),
            }
    return indexed


def ocr_queue_report_grade_assessment() -> dict[str, object]:
    return {
        "status": "queue-ready-validation-required",
        "commercial_gap_ids": ["#58", "#59"],
        "ready_for_court_report": False,
        "blockers": list(OCR_QUEUE_REPORT_GRADE_BLOCKERS),
        "recommended_validation": [
            "Record OCR engine name/version/language packs and preserve OCR/translation sidecar hashes.",
            "Human-verify Korean OCR and translation output before citing text in a report.",
        ],
    }


def ocr_queue_item_assessment(*, status: str, language_hint: str) -> dict[str, object]:
    return {
        "status": "sidecar-review-required" if status == "sidecar-imported" else "ocr-run-required",
        "commercial_gap_ids": ["#58", "#59"],
        "language_hint": language_hint,
        "ready_for_court_report": False,
        "blockers": list(OCR_QUEUE_REPORT_GRADE_BLOCKERS),
    }
