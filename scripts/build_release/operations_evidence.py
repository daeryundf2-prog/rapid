"""Evidence manifests of the packaged operations documents."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path

from .constants import (
    ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
    ANALYST_QUICKSTART_LAB_GAP_ID,
    DEPENDENCY_VULNERABILITY_MONITORING_GAP_ID,
    LTS_HOTFIX_POLICY_GAP_ID,
    MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS,
    RELEASE_NOTES_CHANGELOG_GAP_ID,
    SECURITY_HARDENING_REVIEW_GAP_ID,
    SUPPORT_SLA_GAP_ID,
    TRAINING_CURRICULUM_GAP_ID,
)
from .hashing import stable_release_sha256


def build_operations_document_evidence_manifests(repo: Path, output_dir: Path) -> dict[str, dict[str, object]]:
    document_specs = {
        112: {
            "profile_version": "release-notes-discipline-evidence-manifest-v1",
            "gap_id": RELEASE_NOTES_CHANGELOG_GAP_ID,
            "documents": ["docs/rapidtriage-release-notes-template.md", "docs/rapidtriage-known-limitations.md"],
            "slots": {
                "ci_changelog_gate": "CI release-note gate proving changes, known limits, validation state, and migration notes are present",
                "release_owner_review": "Release owner review/signoff for changelog completeness",
            },
        },
        113: {
            "profile_version": "lts-hotfix-policy-evidence-manifest-v1",
            "gap_id": LTS_HOTFIX_POLICY_GAP_ID,
            "documents": ["docs/rapidtriage-lts-hotfix-policy.md"],
            "slots": {
                "maintained_branch_proof": "Maintained LTS branch and backport policy proof",
                "hotfix_backport_validation": "Hotfix backport validation transcript",
            },
        },
        114: {
            "profile_version": "support-sla-evidence-manifest-v1",
            "gap_id": SUPPORT_SLA_GAP_ID,
            "documents": ["docs/rapidtriage-support-sla.md"],
            "slots": {
                "staffed_support_attestation": "Staffed support desk attestation and escalation owner list",
                "secure_intake_review": "Secure evidence intake process review",
            },
        },
        115: {
            "profile_version": "training-delivery-evidence-manifest-v1",
            "gap_id": TRAINING_CURRICULUM_GAP_ID,
            "documents": ["docs/rapidtriage-training-curriculum.md"],
            "slots": {
                "training_delivery_log": "Real training delivery log",
                "scoring_rubric_results": "Analyst/admin lab scoring rubric results",
            },
        },
        116: {
            "profile_version": "quickstart-lab-evidence-manifest-v1",
            "gap_id": ANALYST_QUICKSTART_LAB_GAP_ID,
            "documents": [
                "docs/rapidtriage-training-curriculum.md",
                "docs/rapidtriage-windows-quickstart.md",
                "docs/rapidtriage-macos-linux-quickstart.md",
                "docs/rapidtriage-sample-case.md",
            ],
            "slots": {
                "quickstart_lab_run_log": "Analyst quickstart lab run log from ingest through report export",
                "sample_case_expected_outputs": "Sample case expected-output manifest",
            },
        },
        117: {
            "profile_version": "admin-deployment-evidence-manifest-v1",
            "gap_id": ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
            "documents": ["docs/rapidtriage-admin-deployment-guide.md"],
            "slots": {
                "fresh_deployment_proof": "Fresh admin deployment proof with install/update/auth/backup checks",
                "operator_acceptance_signoff": "Operator acceptance signoff for deployment guide",
            },
        },
        118: {
            "profile_version": "security-hardening-evidence-manifest-v1",
            "gap_id": SECURITY_HARDENING_REVIEW_GAP_ID,
            "documents": ["docs/rapidtriage-security-policy.md", "docs/rapidtriage-admin-deployment-guide.md"],
            "slots": {
                "independent_appsec_review": "Independent AppSec review report",
                "threat_model_review": "Threat model/path/auth/export/parser hardening review",
            },
        },
        119: {
            "profile_version": "malicious-evidence-sandbox-evidence-manifest-v1",
            "gap_id": MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
            "documents": ["docs/rapidtriage-admin-deployment-guide.md", "docs/rapidtriage-security-policy.md"],
            "slots": {
                "malicious_corpus_validation": "Trusted malicious evidence corpus validation",
                "os_sandbox_proof": "OS-level parser/preview sandbox proof",
            },
        },
        120: {
            "profile_version": "dependency-monitoring-evidence-manifest-v1",
            "gap_id": DEPENDENCY_VULNERABILITY_MONITORING_GAP_ID,
            "documents": ["scripts/check-dependencies.py", "dependency-inventory.txt"],
            "slots": {
                "scheduled_ci_advisory_scan": "Scheduled CI advisory scan log",
                "sbom_publication": "SBOM publication and release-blocking exception review",
            },
        },
    }
    manifests: dict[str, dict[str, object]] = {}
    for number, spec in document_specs.items():
        document_hashes = []
        for rel_path in spec["documents"]:
            path = repo / rel_path
            if not path.is_file():
                path = output_dir / rel_path
            if path.is_file():
                document_hashes.append({"path": rel_path, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "size_bytes": path.stat().st_size})
            else:
                document_hashes.append({"path": rel_path, "status": "missing"})
        slots = {
            slot: {
                "status": "not-attached",
                "expected_material": expected,
                "required_before_commercial_claim": True,
            }
            for slot, expected in spec["slots"].items()
        }
        document_evidence_matrix = build_operations_document_evidence_matrix(
            number=number,
            document_hashes=document_hashes,
            slots=slots,
        )
        manifest: dict[str, object] = {
            "profile_version": spec["profile_version"],
            "item_number": number,
            "commercial_gap_ids": [spec["gap_id"]],
            "commercial_claim_allowed": False,
            "document_hashes": document_hashes,
            "evidence_slots": slots,
            "document_evidence_matrix": document_evidence_matrix,
            "document_evidence_matrix_hash": document_evidence_matrix["matrix_hash"],
            "blockers": [OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[number]] if number in OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS else [],
        }
        manifest["manifest_hash"] = stable_release_sha256(manifest)
        manifests[str(number)] = manifest
    return manifests


def build_operations_document_evidence_matrix(
    *,
    number: int,
    document_hashes: list[dict[str, object]],
    slots: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    slot_rows = []
    for slot_name, slot in sorted(slots.items()):
        row_core = {
            "slot": slot_name,
            "status": slot.get("status", ""),
            "attached": slot.get("status") not in {"not-attached", "missing", ""},
            "required_before_commercial_claim": bool(slot.get("required_before_commercial_claim")),
            "expected_material_hash": stable_release_sha256(slot.get("expected_material", "")),
        }
        slot_rows.append({**row_core, "row_hash": stable_release_sha256(row_core)})
    document_rows = []
    for document in document_hashes:
        row_core = {
            "path": document.get("path", ""),
            "present": bool(document.get("sha256")),
            "sha256": document.get("sha256", ""),
            "size_bytes": document.get("size_bytes", 0),
        }
        document_rows.append({**row_core, "row_hash": stable_release_sha256(row_core)})
    matrix: dict[str, object] = {
        "profile_version": "operations-document-evidence-matrix-v1",
        "item_number": number,
        "document_count": len(document_rows),
        "present_document_count": sum(1 for row in document_rows if row["present"]),
        "slot_count": len(slot_rows),
        "required_slot_count": sum(1 for row in slot_rows if row["required_before_commercial_claim"]),
        "attached_slot_count": sum(1 for row in slot_rows if row["attached"]),
        "missing_required_slot_count": sum(
            1 for row in slot_rows if row["required_before_commercial_claim"] and not row["attached"]
        ),
        "document_rows": document_rows,
        "slot_rows": slot_rows,
        "commercial_claim_allowed": False,
    }
    matrix["matrix_hash"] = stable_release_sha256(matrix)
    return matrix
