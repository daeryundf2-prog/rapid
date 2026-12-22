"""Hash-chained audit bundle over the generated outputs."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..forensic_accuracy import build_accuracy_gate
from ..submission import compute_hashes
from .constants import (
    TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID,
    TAMPER_EVIDENT_REPORT_GRADE_BLOCKERS,
    TAMPER_EVIDENT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    TAMPER_EVIDENT_TRUSTED_DIFF_BLOCKER_100,
    TAMPER_EVIDENT_TRUSTED_TOOLS,
    normalize_trusted_value,
    stable_payload_sha256,
)


def build_tamper_evident_audit_bundle(
    *,
    output_paths: Sequence[tuple[str, Path]],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    entries = []
    previous_hash = ""
    for label, path in output_paths:
        if not path.exists() or not path.is_file():
            continue
        entry = {
            "label": label,
            "path": str(path),
            "hashes": compute_hashes(path),
            "size_bytes": path.stat().st_size,
            "previous_entry_hash": previous_hash,
        }
        entry_hash = hashlib.sha256(
            json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        entry["entry_hash"] = entry_hash
        previous_hash = entry_hash
        entries.append(entry)
    if trusted_diff is None:
        trusted_diff = missing_tamper_evident_trusted_diff()
    blockers = []
    if trusted_diff.get("status") != "pass":
        blockers.append(TAMPER_EVIDENT_TRUSTED_DIFF_BLOCKER_100)
    tamper_manifest = build_tamper_evident_audit_manifest(
        entries=entries,
        head_hash=previous_hash,
        blockers=blockers,
        trusted_diff=trusted_diff,
    )
    report_grade_validation_plan = build_tamper_evident_report_grade_validation_plan(
        entries=entries,
        head_hash=previous_hash,
        tamper_manifest=tamper_manifest,
        trusted_diff=trusted_diff,
    )
    blockers = sorted({*blockers, *report_grade_validation_plan["blockers"]})
    return {
        "command": "tamper-evident-audit-bundle",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "commercial_gap_ids": [TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID],
        "summary": {
            "entry_count": len(entries),
            "head_hash": previous_hash,
            "tamper_evident_manifest_hash": tamper_manifest["manifest_hash"],
            "tamper_evident_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_sha256"],
            "tamper_evident_report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
            "tamper_evident_report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
            "commercial_gap_ids": [TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID],
        },
        "entries": entries,
        "tamper_evident_manifest": tamper_manifest,
        "tamper_evident_manifest_hash": tamper_manifest["manifest_hash"],
        "verification_matrix_hash": tamper_manifest["verification_matrix_hash"],
        "signing_slots": tamper_manifest["signing_slots"],
        "tamper_evident_report_grade_validation_plan": report_grade_validation_plan,
        "tamper_evident_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_sha256"],
        "tamper_evident_report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "tamper_evident_report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "trusted_tamper_evident_diff": trusted_diff,
        "blockers": blockers,
        "core_accuracy_gates": tamper_evident_bundle_core_accuracy_gates(
            entries=entries,
            head_hash=previous_hash,
            tamper_manifest=tamper_manifest,
            report_grade_validation_plan=report_grade_validation_plan,
            trusted_diff=trusted_diff,
        ),
        "verification_steps": [
            "Recompute each output hash.",
            "Recompute each entry_hash in order using previous_entry_hash.",
            "Compare the final head_hash against this file and the bundle manifest.",
        ],
        "limitation": "This is an export-time hash chain. External signing/notarization is still required for formal immutability.",
    }


def missing_tamper_evident_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID],
        "blocker": TAMPER_EVIDENT_TRUSTED_DIFF_BLOCKER_100,
        "required_trusted_tools": sorted(TAMPER_EVIDENT_TRUSTED_TOOLS),
    }


def build_tamper_evident_audit_manifest(
    *,
    entries: Sequence[Mapping[str, object]],
    head_hash: str,
    blockers: Sequence[str],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    verification_matrix = build_tamper_verification_matrix(entries=entries, head_hash=head_hash)
    manifest_core = {
        "profile_version": "tamper-evident-audit-manifest-v1",
        "item_number": 100,
        "entry_count": len(entries),
        "entry_hashes": [str(item.get("entry_hash") or "") for item in entries],
        "head_hash": head_hash,
        "verification_matrix": verification_matrix,
        "verification_matrix_hash": verification_matrix["matrix_hash"],
        "signing_slots": {
            "external_signature": {
                "status": "not-attached",
                "expected_material": "detached signature, notarization receipt, or repository release attestation",
            }
        },
        "blockers": list(blockers),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "commercial_gap_ids": [TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def _tamper_evident_ready_slots(
    *,
    entries: Sequence[Mapping[str, object]],
    head_hash: str,
    tamper_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
    trusted_status: str,
) -> list[dict[str, object]]:
    verification_matrix = (
        tamper_manifest.get("verification_matrix")
        if isinstance(tamper_manifest.get("verification_matrix"), Mapping)
        else {}
    )
    return [
        {
            "slot_id": "generated-output-entry-hashes",
            "status": "complete",
            "evidence": {
                "entry_count": len(entries),
                "entry_hash_count": sum(1 for item in entries if item.get("entry_hash")),
            },
        },
        {
            "slot_id": "previous-entry-hash-chain",
            "status": "complete",
            "evidence": {
                "head_hash": head_hash,
                "chain_links_valid": bool(verification_matrix.get("chain_links_valid", False)),
            },
        },
        {
            "slot_id": "tamper-evident-audit-manifest",
            "status": "complete",
            "evidence": {"manifest_hash": str(tamper_manifest.get("manifest_hash") or "")},
        },
        {
            "slot_id": "tamper-verification-matrix",
            "status": "complete",
            "evidence": {
                "matrix_hash": str(tamper_manifest.get("verification_matrix_hash") or ""),
                "head_hash_matches_last_entry": bool(verification_matrix.get("head_hash_matches_last_entry", False)),
            },
        },
        {
            "slot_id": "external-signing-slot",
            "status": "complete",
            "evidence": {"signing_slots": dict(tamper_manifest.get("signing_slots") or {})},
        },
        {
            "slot_id": "external-signing-limitation",
            "status": "complete",
            "evidence": {
                "commercial_claim_allowed": bool(tamper_manifest.get("commercial_claim_allowed")),
                "expected_material": str(
                    (
                        (tamper_manifest.get("signing_slots") or {})
                        .get("external_signature", {})
                        .get("expected_material", "")
                    )
                    if isinstance(tamper_manifest.get("signing_slots"), Mapping)
                    else ""
                ),
            },
        },
        {
            "slot_id": "trusted-tamper-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str(trusted_diff.get("trusted_tool") or ""),
            },
        },
    ]


def _tamper_evident_blocking_slots(
    *,
    entries: Sequence[Mapping[str, object]],
    head_hash: str,
    tamper_manifest: Mapping[str, object],
    trusted_status: str,
) -> list[dict[str, object]]:
    blocking_slots: list[dict[str, object]] = []
    if not entries:
        blocking_slots.append(
            {
                "slot_id": "generated-output-entries-present",
                "status": "blocked",
                "blocker": "generated-output-entries-present-required",
                "required_evidence": "at least one generated output file hashed in the tamper-evident bundle",
            }
        )
    if any(not item.get("entry_hash") for item in entries):
        blocking_slots.append(
            {
                "slot_id": "entry-hash-completeness",
                "status": "blocked",
                "blocker": "entry-hash-completeness-required",
                "required_evidence": "entry hash for every generated output row",
            }
        )
    if not head_hash:
        blocking_slots.append(
            {
                "slot_id": "head-hash-present",
                "status": "blocked",
                "blocker": "head-hash-present-required",
                "required_evidence": "final head hash from the generated output hash chain",
            }
        )
    if not tamper_manifest.get("manifest_hash") or not tamper_manifest.get("verification_matrix_hash"):
        blocking_slots.append(
            {
                "slot_id": "tamper-manifest-complete",
                "status": "blocked",
                "blocker": "tamper-manifest-complete-required",
                "required_evidence": "tamper-evident manifest hash and verification matrix hash",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-tamper-signature-attestation-diff",
                "status": "external-required",
                "blocker": TAMPER_EVIDENT_TRUSTED_DIFF_BLOCKER_100,
                "required_evidence": "trusted recompute/signature attestation covering summary, entries, manifest hash, verification matrix, and report-grade plan hash",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "detached-signature",
                "status": "external-required",
                "blocker": "detached-signature-required",
                "required_evidence": "detached signature over the final archive or tamper-evident manifest",
            },
            {
                "slot_id": "notarization-or-release-attestation",
                "status": "external-required",
                "blocker": "notarization-or-release-attestation-required",
                "required_evidence": "notarization receipt, timestamp authority log, or signed release attestation",
            },
            {
                "slot_id": "independent-recompute-log",
                "status": "external-required",
                "blocker": "independent-recompute-log-required",
                "required_evidence": "independent recomputation log proving entry hashes, previous-entry links, and head hash",
            },
            {
                "slot_id": "archive-hash-manifest",
                "status": "external-required",
                "blocker": "archive-hash-manifest-required",
                "required_evidence": "final archive hash manifest tying the ZIP/archive to this tamper-evident bundle",
            },
            {
                "slot_id": "signing-key-custody-record",
                "status": "external-required",
                "blocker": "signing-key-custody-record-required",
                "required_evidence": "signing key custody, identity, timestamp, and revocation-state record",
            },
            {
                "slot_id": "long-term-verification-policy",
                "status": "external-required",
                "blocker": "long-term-verification-policy-required",
                "required_evidence": "policy for future verification of signatures, hashes, timestamp authorities, and retained manifests",
            },
        ]
    )
    return blocking_slots


def build_tamper_evident_report_grade_validation_plan(
    *,
    entries: Sequence[Mapping[str, object]],
    head_hash: str,
    tamper_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing")
    ready_slots = _tamper_evident_ready_slots(
        entries=entries,
        head_hash=head_hash,
        tamper_manifest=tamper_manifest,
        trusted_diff=trusted_diff,
        trusted_status=trusted_status,
    )
    blocking_slots = _tamper_evident_blocking_slots(
        entries=entries,
        head_hash=head_hash,
        tamper_manifest=tamper_manifest,
        trusted_status=trusted_status,
    )
    plan_core: dict[str, object] = {
        "profile_version": TAMPER_EVIDENT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 100,
        "commercial_gap_ids": [TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID],
        "plan_context": "reviewer-bundle-tamper-evident-audit-bundle",
        "entry_count": len(entries),
        "head_hash": head_hash,
        "tamper_evident_manifest_hash": str(tamper_manifest.get("manifest_hash") or ""),
        "verification_matrix_hash": str(tamper_manifest.get("verification_matrix_hash") or ""),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(TAMPER_EVIDENT_REPORT_GRADE_BLOCKERS),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes the export hash chain auditable, but commercial tamper-evidence claims require trusted recompute/signature attestation, detached signing or notarization, archive hash manifests, signing-key custody evidence, and long-term verification policy.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def build_tamper_verification_matrix(*, entries: Sequence[Mapping[str, object]], head_hash: str) -> dict[str, object]:
    rows = []
    previous = ""
    for entry in entries:
        row_core = {
            "label": str(entry.get("label") or ""),
            "path": str(entry.get("path") or ""),
            "sha256": str((entry.get("hashes") or {}).get("sha256") if isinstance(entry.get("hashes"), Mapping) else ""),
            "previous_entry_hash": str(entry.get("previous_entry_hash") or ""),
            "entry_hash": str(entry.get("entry_hash") or ""),
            "previous_hash_matches_chain": str(entry.get("previous_entry_hash") or "") == previous,
        }
        previous = str(entry.get("entry_hash") or "")
        rows.append({**row_core, "row_hash": stable_payload_sha256(row_core)})
    matrix_core = {
        "profile_version": "tamper-verification-matrix-v1",
        "item_number": 100,
        "entry_count": len(entries),
        "rows": rows,
        "head_hash": head_hash,
        "head_hash_matches_last_entry": head_hash == previous,
        "chain_links_valid": all(row.get("previous_hash_matches_chain") for row in rows) if rows else True,
        "commercial_claim_allowed": False,
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}


def build_tamper_evident_trusted_diff(
    rapid_bundle: Mapping[str, object],
    trusted_bundle: Mapping[str, object],
    *,
    trusted_tool: str = "external-signature-attestation",
) -> dict[str, object]:
    compared_fields = [
        "summary",
        "entries",
        "tamper_evident_manifest_hash",
        "verification_matrix_hash",
        "tamper_evident_report_grade_validation_plan_hash",
    ]
    mismatches = []
    for field in compared_fields:
        rapid_value = normalize_trusted_value(rapid_bundle.get(field))
        trusted_value = normalize_trusted_value(trusted_bundle.get(field))
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    status = "pass" if not mismatches and trusted_tool in TAMPER_EVIDENT_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID],
        "compared_fields": compared_fields,
        "mismatches": mismatches,
        "blocker": None if status == "pass" else TAMPER_EVIDENT_TRUSTED_DIFF_BLOCKER_100,
    }


def tamper_evident_bundle_core_accuracy_gates(
    *,
    entries: Sequence[Mapping[str, object]],
    head_hash: str,
    tamper_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["external signing limitation emitted"]
    if entries:
        satisfied.append("generated output hashes captured")
    if all("previous_entry_hash" in item for item in entries):
        satisfied.append("previous-entry hash chain generated")
    if all(item.get("entry_hash") for item in entries):
        satisfied.append("entry hashes emitted")
    if head_hash:
        satisfied.append("head hash recorded")
    if tamper_manifest and tamper_manifest.get("manifest_hash"):
        satisfied.append("tamper-evident manifest hash emitted")
    if tamper_manifest and tamper_manifest.get("verification_matrix_hash"):
        satisfied.append("tamper verification matrix hash emitted")
    if tamper_manifest and tamper_manifest.get("signing_slots"):
        satisfied.append("external signing slot emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("tamper-evident report-grade validation plan")
    if report_grade_validation_plan and report_grade_validation_plan.get("ready_slot_count"):
        satisfied.append("tamper-evident report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted tamper signature attestation diff pass")
    return [
        build_accuracy_gate(
            100,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"entry_count:{len(entries)}",
                f"head_hash:{head_hash}",
                f"tamper_evident_manifest_hash:{(tamper_manifest or {}).get('manifest_hash', '')}",
                f"verification_matrix_hash:{(tamper_manifest or {}).get('verification_matrix_hash', '')}",
                f"tamper_evident_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]
