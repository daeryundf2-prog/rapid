"""Court exhibit index, package manifest, validation plan and trusted diff."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..forensic_accuracy import build_accuracy_gate
from ..submission import compute_hashes
from .constants import (
    COURT_EXHIBIT_EXPORT_GAP_ID,
    COURT_EXHIBIT_REPORT_GRADE_BLOCKERS,
    COURT_EXHIBIT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    COURT_EXHIBIT_TRUSTED_DIFF_BLOCKER_94,
    COURT_EXHIBIT_TRUSTED_TOOLS,
    normalize_trusted_value,
    stable_payload_sha256,
)


def build_court_exhibit_index(
    *,
    manifest: Mapping[str, object],
    selected: Mapping[str, object],
    output_paths: Sequence[tuple[str, Path]],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    items = selected.get("items") if isinstance(selected.get("items"), list) else []
    exhibit_items = []
    for index, item in enumerate(items, start=1):
        if not isinstance(item, Mapping):
            continue
        hashes = item.get("hashes") if isinstance(item.get("hashes"), Mapping) else {}
        reference = item.get("reference") if isinstance(item.get("reference"), Mapping) else {}
        exhibit_row = {
            "exhibit_id": f"EXH-{index:04d}",
            "bookmark_id": str(item.get("bookmark_id") or ""),
            "summary": str(item.get("summary") or ""),
            "path": str(item.get("path") or ""),
            "sha256": str(hashes.get("sha256") or ""),
            "review_status": str((item.get("review") or {}).get("status") if isinstance(item.get("review"), Mapping) else ""),
            "source_reference": dict(reference),
            "hash_status": str(item.get("hash_status") or ""),
        }
        exhibit_row["exhibit_row_hash"] = hashlib.sha256(
            json.dumps(exhibit_row, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        exhibit_items.append(exhibit_row)
    output_hashes = []
    for label, path in output_paths:
        if not path.exists() or not path.is_file():
            continue
        output_hashes.append(
            {
                "label": label,
                "path": str(path),
                "hashes": compute_hashes(path),
                "size_bytes": path.stat().st_size,
            }
        )
    blockers = []
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(COURT_EXHIBIT_TRUSTED_DIFF_BLOCKER_94)
    blockers = sorted({*blockers, *COURT_EXHIBIT_REPORT_GRADE_BLOCKERS[1:]})
    exhibit_manifest = build_court_exhibit_package_manifest(
        case_id=str(manifest.get("case_id") or ""),
        selected=selected,
        exhibits=exhibit_items,
        output_hashes=output_hashes,
        blockers=blockers,
    )
    verification_steps = [
        "Verify archive SHA256 from rapidtriage-bundle-manifest.json.",
        "Verify each generated output hash before handoff.",
        "Cross-check each exhibit path/hash against the authoritative source evidence.",
    ]
    court_exhibit_report_grade_validation_plan = build_court_exhibit_report_grade_validation_plan(
        exhibits=exhibit_items,
        output_hashes=output_hashes,
        exhibit_manifest=exhibit_manifest,
        trusted_diff=trusted_diff,
        verification_steps=verification_steps,
    )
    blockers = sorted({*blockers, *court_exhibit_report_grade_validation_plan["blockers"]})
    return {
        "command": "court-exhibit-index",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "case_id": str(manifest.get("case_id") or ""),
        "commercial_gap_ids": [COURT_EXHIBIT_EXPORT_GAP_ID],
        "summary": {
            "exhibit_item_count": len(exhibit_items),
            "output_hash_count": len(output_hashes),
            "commercial_gap_ids": [COURT_EXHIBIT_EXPORT_GAP_ID],
        },
        "exhibits": exhibit_items,
        "output_hashes": output_hashes,
        "court_exhibit_manifest": exhibit_manifest,
        "court_exhibit_manifest_hash": exhibit_manifest["manifest_hash"],
        "court_exhibit_report_grade_validation_plan": court_exhibit_report_grade_validation_plan,
        "court_exhibit_report_grade_validation_plan_hash": court_exhibit_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "court_exhibit_report_grade_ready_slot_count": court_exhibit_report_grade_validation_plan[
            "ready_slot_count"
        ],
        "court_exhibit_report_grade_blocking_slot_count": court_exhibit_report_grade_validation_plan[
            "blocking_slot_count"
        ],
        "signing_slots": exhibit_manifest["signing_slots"],
        "trusted_court_exhibit_diff": dict(trusted_diff) if trusted_diff else missing_court_exhibit_trusted_diff(),
        "core_accuracy_gates": court_exhibit_core_accuracy_gates(
            exhibits=exhibit_items,
            output_hashes=output_hashes,
            exhibit_manifest=exhibit_manifest,
            trusted_diff=trusted_diff,
            report_grade_validation_plan=court_exhibit_report_grade_validation_plan,
        ),
        "blockers": blockers,
        "custody_note": "This index documents selected report exhibits and generated bundle outputs. It does not include original evidence images.",
        "verification_steps": verification_steps,
    }


def build_court_exhibit_package_manifest(
    *,
    case_id: str,
    selected: Mapping[str, object],
    exhibits: Sequence[Mapping[str, object]],
    output_hashes: Sequence[Mapping[str, object]],
    blockers: Sequence[str],
) -> dict[str, object]:
    selected_manifest_hash = hashlib.sha256(
        json.dumps(selected, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    output_hash_manifest = [
        {
            "label": str(item.get("label") or ""),
            "sha256": str((item.get("hashes") or {}).get("sha256") if isinstance(item.get("hashes"), Mapping) else ""),
            "size_bytes": item.get("size_bytes"),
        }
        for item in output_hashes
    ]
    manifest_core = {
        "profile_version": "court-exhibit-package-manifest-v1",
        "item_number": 94,
        "case_id": case_id,
        "selected_evidence_manifest_hash": selected_manifest_hash,
        "exhibit_count": len(exhibits),
        "exhibit_row_hashes": [str(item.get("exhibit_row_hash") or "") for item in exhibits],
        "output_hash_manifest": output_hash_manifest,
        "signing_slots": {
            "external_signature": {
                "status": "not-attached",
                "expected_material": "detached signature or notarization receipt for the final bundle archive",
            },
            "court_form": {
                "status": "operator-owned",
                "expected_material": "jurisdiction-specific exhibit cover sheet or filing form",
            },
        },
        "blockers": list(blockers),
        "commercial_gap_ids": [COURT_EXHIBIT_EXPORT_GAP_ID],
        "commercial_claim_allowed": False,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def _court_exhibit_ready_slots(
    *,
    exhibits: Sequence[Mapping[str, object]],
    output_hashes: Sequence[Mapping[str, object]],
    exhibit_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
    trusted_status: str,
    verification_steps: Sequence[str],
) -> list[dict[str, object]]:
    signing_slots = (
        exhibit_manifest.get("signing_slots")
        if isinstance(exhibit_manifest.get("signing_slots"), Mapping)
        else {}
    )
    output_hash_manifest = (
        exhibit_manifest.get("output_hash_manifest")
        if isinstance(exhibit_manifest.get("output_hash_manifest"), list)
        else []
    )
    return [
        {
            "slot_id": "exhibit-rows-and-row-hashes",
            "status": "complete",
            "evidence": {
                "exhibit_count": len(exhibits),
                "exhibit_row_hash_count": sum(1 for item in exhibits if item.get("exhibit_row_hash")),
            },
        },
        {
            "slot_id": "selected-evidence-manifest",
            "status": "complete",
            "evidence": {
                "selected_evidence_manifest_hash": str(
                    exhibit_manifest.get("selected_evidence_manifest_hash") or ""
                ),
            },
        },
        {
            "slot_id": "generated-output-hashes",
            "status": "complete",
            "evidence": {
                "output_hash_count": len(output_hashes),
                "output_hash_manifest_count": len(output_hash_manifest),
            },
        },
        {
            "slot_id": "court-exhibit-package-manifest",
            "status": "complete",
            "evidence": {
                "court_exhibit_manifest_hash": str(exhibit_manifest.get("manifest_hash") or ""),
                "package_claim_allowed": bool(exhibit_manifest.get("commercial_claim_allowed")),
            },
        },
        {
            "slot_id": "signing-slots",
            "status": "complete",
            "evidence": {
                "signing_slot_names": sorted(str(name) for name in signing_slots.keys()),
                "external_signature_status": str(
                    (signing_slots.get("external_signature") or {}).get("status")
                    if isinstance(signing_slots.get("external_signature"), Mapping)
                    else ""
                ),
            },
        },
        {
            "slot_id": "verification-steps",
            "status": "complete",
            "evidence": {
                "verification_step_count": len(verification_steps),
                "verification_steps": list(verification_steps),
            },
        },
        {
            "slot_id": "trusted-court-exhibit-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        },
    ]


def _court_exhibit_blocking_slots(
    *,
    exhibits: Sequence[Mapping[str, object]],
    output_hashes: Sequence[Mapping[str, object]],
    exhibit_manifest: Mapping[str, object],
    trusted_status: str,
) -> list[dict[str, object]]:
    blocking_slots: list[dict[str, object]] = []
    if not exhibits:
        blocking_slots.append(
            {
                "slot_id": "selected-exhibits-present",
                "status": "blocked",
                "blocker": "selected-exhibits-required",
                "required_evidence": "at least one selected exhibit row for package export",
            }
        )
    if not output_hashes:
        blocking_slots.append(
            {
                "slot_id": "generated-output-hashes-present",
                "status": "blocked",
                "blocker": "generated-output-hashes-required",
                "required_evidence": "hashes for generated report, reviewer, selected-evidence, and manifest outputs",
            }
        )
    if not exhibit_manifest.get("manifest_hash") or not exhibit_manifest.get("selected_evidence_manifest_hash"):
        blocking_slots.append(
            {
                "slot_id": "court-exhibit-manifest-complete",
                "status": "blocked",
                "blocker": "court-exhibit-manifest-required",
                "required_evidence": "court exhibit manifest hash and selected evidence manifest hash",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-court-exhibit-manifest-diff",
                "status": "external-required",
                "blocker": COURT_EXHIBIT_TRUSTED_DIFF_BLOCKER_94,
                "required_evidence": "trusted court exhibit checklist diff over exhibit rows, output hashes, and manifest hash",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "signed-or-notarized-exhibit-manifest",
                "status": "external-required",
                "blocker": "signed-or-notarized-exhibit-manifest-required",
                "required_evidence": "detached signature, notarization receipt, or lab signing record for the final exhibit index/archive",
            },
            {
                "slot_id": "jurisdiction-specific-court-form",
                "status": "external-required",
                "blocker": "jurisdiction-specific-court-form-required",
                "required_evidence": "operator-provided court exhibit cover sheet or jurisdiction-specific filing form",
            },
            {
                "slot_id": "independent-court-exhibit-package-review",
                "status": "external-required",
                "blocker": "independent-court-exhibit-package-review-required",
                "required_evidence": "independent reviewer signoff for selected evidence, generated outputs, and citation linkage",
            },
            {
                "slot_id": "source-file-copy-bundle",
                "status": "external-required",
                "blocker": "source-file-copy-bundle-required",
                "required_evidence": "controlled copy/export of cited source files or evidence ranges with hashes",
            },
            {
                "slot_id": "final-archive-signature-attestation",
                "status": "external-required",
                "blocker": "final-archive-signature-attestation-required",
                "required_evidence": "final ZIP/archive hash signed after all outputs and exhibit indexes are written",
            },
        ]
    )
    return blocking_slots


def build_court_exhibit_report_grade_validation_plan(
    *,
    exhibits: Sequence[Mapping[str, object]],
    output_hashes: Sequence[Mapping[str, object]],
    exhibit_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
    verification_steps: Sequence[str],
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    ready_slots = _court_exhibit_ready_slots(
        exhibits=exhibits,
        output_hashes=output_hashes,
        exhibit_manifest=exhibit_manifest,
        trusted_diff=trusted_diff,
        trusted_status=trusted_status,
        verification_steps=verification_steps,
    )
    blocking_slots = _court_exhibit_blocking_slots(
        exhibits=exhibits,
        output_hashes=output_hashes,
        exhibit_manifest=exhibit_manifest,
        trusted_status=trusted_status,
    )
    plan_core: dict[str, object] = {
        "profile_version": COURT_EXHIBIT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 94,
        "commercial_gap_ids": [COURT_EXHIBIT_EXPORT_GAP_ID],
        "plan_context": "reviewer-bundle-court-exhibit-index",
        "exhibit_count": len(exhibits),
        "output_hash_count": len(output_hashes),
        "court_exhibit_manifest_hash": str(exhibit_manifest.get("manifest_hash") or ""),
        "selected_evidence_manifest_hash": str(exhibit_manifest.get("selected_evidence_manifest_hash") or ""),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(COURT_EXHIBIT_REPORT_GRADE_BLOCKERS),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes the reviewer bundle exhibit index auditable, but report-defensible claims require trusted manifest review, signed/notarized exhibit manifests, jurisdiction-specific forms, independent package review, controlled source-file copy bundles, and final archive signature attestation.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def court_exhibit_core_accuracy_gates(
    *,
    exhibits: Sequence[Mapping[str, object]],
    output_hashes: Sequence[Mapping[str, object]],
    exhibit_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["verification steps emitted"]
    if exhibits and all(item.get("exhibit_id") for item in exhibits):
        satisfied.append("exhibit IDs assigned")
    if any(item.get("sha256") for item in exhibits):
        satisfied.append("selected evidence hashes preserved")
    if exhibits and all(item.get("exhibit_row_hash") for item in exhibits):
        satisfied.append("exhibit row hashes emitted")
    if output_hashes:
        satisfied.append("generated output hashes captured")
    if any(item.get("source_reference") for item in exhibits):
        satisfied.append("source references preserved")
    if exhibit_manifest and exhibit_manifest.get("selected_evidence_manifest_hash"):
        satisfied.append("selected evidence manifest hash emitted")
    if exhibit_manifest and exhibit_manifest.get("signing_slots"):
        satisfied.append("external signing slot emitted")
    if exhibit_manifest and exhibit_manifest.get("manifest_hash"):
        satisfied.append("court exhibit package manifest hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("court exhibit report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 7:
        satisfied.append("court exhibit report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted court exhibit manifest diff pass")
    return [
        build_accuracy_gate(
            94,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"exhibit_count:{len(exhibits)}",
                f"output_hash_count:{len(output_hashes)}",
                f"court_exhibit_manifest_hash:{(exhibit_manifest or {}).get('manifest_hash', '')}",
                f"court_exhibit_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]


def missing_court_exhibit_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [COURT_EXHIBIT_EXPORT_GAP_ID],
        "blocker": COURT_EXHIBIT_TRUSTED_DIFF_BLOCKER_94,
        "required_trusted_tools": sorted(COURT_EXHIBIT_TRUSTED_TOOLS),
    }


def build_court_exhibit_trusted_diff(
    rapid_index: Mapping[str, object],
    trusted_index: Mapping[str, object],
    *,
    trusted_tool: str = "court-exhibit-checklist",
) -> dict[str, object]:
    mismatches = []
    compared_fields = (
        "exhibits",
        "output_hashes",
        "court_exhibit_manifest_hash",
        "court_exhibit_report_grade_validation_plan_hash",
    )
    for field in compared_fields:
        rapid_value = normalize_trusted_value(rapid_index.get(field))
        trusted_value = normalize_trusted_value(trusted_index.get(field))
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    status = "pass" if not mismatches and trusted_tool in COURT_EXHIBIT_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [COURT_EXHIBIT_EXPORT_GAP_ID],
        "compared_fields": list(compared_fields),
        "mismatches": mismatches,
        "blocker": None if status == "pass" else COURT_EXHIBIT_TRUSTED_DIFF_BLOCKER_94,
    }
