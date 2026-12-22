"""Report-grade plans for training, quickstart lab and admin deployment documents."""

from __future__ import annotations

from .constants import (
    ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
    ADMIN_DEPLOYMENT_REPORT_GRADE_BLOCKERS,
    ADMIN_DEPLOYMENT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    ANALYST_QUICKSTART_LAB_GAP_ID,
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS,
    QUICKSTART_LAB_REPORT_GRADE_BLOCKERS,
    QUICKSTART_LAB_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    TRAINING_CURRICULUM_GAP_ID,
    TRAINING_DELIVERY_REPORT_GRADE_BLOCKERS,
    TRAINING_DELIVERY_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from .hashing import stable_release_sha256


def build_training_delivery_report_grade_validation_plan(
    *,
    evidence_manifest: dict[str, object],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    document_hashes = evidence_manifest.get("document_hashes") if isinstance(evidence_manifest.get("document_hashes"), list) else []
    evidence_slots = evidence_manifest.get("evidence_slots") if isinstance(evidence_manifest.get("evidence_slots"), dict) else {}
    ready_slots = [
        {
            "slot_id": "training-curriculum-document",
            "status": "ready",
            "evidence_ref": "docs/rapidtriage-training-curriculum.md",
            "evidence_hash": stable_release_sha256(document_hashes),
        },
        {
            "slot_id": "training-delivery-evidence-manifest",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_manifest_hashes.115",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "training-document-evidence-matrix",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_matrix_hashes.115",
            "evidence_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "training-delivery-log-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.115.training_delivery_log",
            "evidence_hash": stable_release_sha256(evidence_slots.get("training_delivery_log", {})),
        },
        {
            "slot_id": "scoring-rubric-results-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.115.scoring_rubric_results",
            "evidence_hash": stable_release_sha256(evidence_slots.get("scoring_rubric_results", {})),
        },
        {
            "slot_id": "trusted-training-delivery-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.trusted_operations_document_diffs.115",
            "evidence_hash": stable_release_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-training-delivery-diff",
                "status": "blocking",
                "blocker": OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[115],
                "required_evidence": "trusted training delivery log comparing curriculum, lab execution, rubric results, instructor signoff, and trainee completion records",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "training-delivery-log",
            "training-delivery-log-required",
            "real analyst/admin training delivery log with date, instructor, attendees, curriculum version, and lab version",
        ),
        (
            "scoring-rubric-results",
            "scoring-rubric-results-required",
            "completed scoring rubric results for analyst/admin exercises with pass/fail criteria and remediation notes",
        ),
        (
            "instructor-signoff",
            "instructor-signoff-required",
            "instructor signoff confirming curriculum coverage, lab completion, limitations explained, and evidence handling warnings",
        ),
        (
            "trainee-completion-records",
            "trainee-completion-records-required",
            "trainee completion records or redacted roster tied to the delivered curriculum and lab evidence",
        ),
        (
            "lab-environment-proof",
            "lab-environment-proof-required",
            "lab environment proof with sample data hashes, tool version, platform, and reproducible setup notes",
        ),
        (
            "admin-training-delivery",
            "admin-training-delivery-required",
            "admin training delivery evidence covering install, updates, backup, logging, policy, and security deployment",
        ),
        (
            "validation-exercise-run",
            "validation-exercise-run-required",
            "validation exercise run proving ingest, search, review, report, and export workflow against expected outputs",
        ),
        (
            "independent-training-review",
            "independent-training-review-required",
            "independent reviewer confirmation that training claims match delivered labs and validation evidence",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": TRAINING_DELIVERY_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 115,
        "commercial_gap_ids": [TRAINING_CURRICULUM_GAP_ID],
        "commercial_claim_allowed": False,
        "document_count": len(document_hashes),
        "evidence_slot_count": len(evidence_slots),
        "training_delivery_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "operations_document_evidence_matrix_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(TRAINING_DELIVERY_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": (
            "The training curriculum is packaged; report-grade training claims require delivered training logs, "
            "scoring rubric results, instructor signoff, trainee completion records, lab environment proof, "
            "admin training delivery, validation exercise runs, and independent review."
        ),
    }
    plan["validation_plan_hash"] = stable_release_sha256(plan)
    return plan


def build_quickstart_lab_report_grade_validation_plan(
    *,
    evidence_manifest: dict[str, object],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    document_hashes = evidence_manifest.get("document_hashes") if isinstance(evidence_manifest.get("document_hashes"), list) else []
    evidence_slots = evidence_manifest.get("evidence_slots") if isinstance(evidence_manifest.get("evidence_slots"), dict) else {}
    ready_slots = [
        {
            "slot_id": "quickstart-lab-documents",
            "status": "ready",
            "evidence_ref": "docs/rapidtriage-training-curriculum.md;docs/rapidtriage-windows-quickstart.md;docs/rapidtriage-macos-linux-quickstart.md;docs/rapidtriage-sample-case.md",
            "evidence_hash": stable_release_sha256(document_hashes),
        },
        {
            "slot_id": "quickstart-lab-evidence-manifest",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_manifest_hashes.116",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "quickstart-lab-document-evidence-matrix",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_matrix_hashes.116",
            "evidence_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "quickstart-lab-run-log-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.116.quickstart_lab_run_log",
            "evidence_hash": stable_release_sha256(evidence_slots.get("quickstart_lab_run_log", {})),
        },
        {
            "slot_id": "sample-case-expected-outputs-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.116.sample_case_expected_outputs",
            "evidence_hash": stable_release_sha256(evidence_slots.get("sample_case_expected_outputs", {})),
        },
        {
            "slot_id": "trusted-quickstart-lab-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.trusted_operations_document_diffs.116",
            "evidence_hash": stable_release_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-quickstart-lab-run-diff",
                "status": "blocking",
                "blocker": OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[116],
                "required_evidence": "trusted quickstart lab run log comparing ingest, search, review, report, export, expected outputs, and reviewer bundle hashes",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "quickstart-lab-run-log",
            "quickstart-lab-run-log-required",
            "real analyst quickstart run log from evidence ingest through report/export completion",
        ),
        (
            "sample-case-expected-output-manifest",
            "sample-case-expected-output-manifest-required",
            "expected-output manifest for sample case artifacts, search hits, selected evidence, reports, and bundle hashes",
        ),
        (
            "reviewer-bundle-verification",
            "reviewer-bundle-verification-required",
            "reviewer bundle verification transcript proving manifest, hashes, citations, and selected evidence are reproducible",
        ),
        (
            "analyst-checklist-signoff",
            "analyst-checklist-signoff-required",
            "analyst checklist signoff confirming lab steps, findings, limitations, and export verification were completed",
        ),
        (
            "cross-platform-lab-run",
            "cross-platform-lab-run-required",
            "lab run evidence for supported macOS/Linux/Windows quickstart paths or explicit platform limitation signoff",
        ),
        (
            "report-export-verification",
            "report-export-verification-required",
            "report/export verification proving citations, hashes, evidence selections, and reviewer notes survive export/import",
        ),
        (
            "lab-data-hash-manifest",
            "lab-data-hash-manifest-required",
            "sample lab data hash manifest tying source files, generated case DB, report bundle, and expected outputs together",
        ),
        (
            "independent-quickstart-review",
            "independent-quickstart-review-required",
            "independent reviewer confirmation that quickstart instructions are usable and expected outputs are reproducible",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": QUICKSTART_LAB_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 116,
        "commercial_gap_ids": [ANALYST_QUICKSTART_LAB_GAP_ID],
        "commercial_claim_allowed": False,
        "document_count": len(document_hashes),
        "evidence_slot_count": len(evidence_slots),
        "quickstart_lab_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "operations_document_evidence_matrix_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(QUICKSTART_LAB_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": (
            "The quickstart documents and sample-case guidance are packaged; report-grade quickstart claims "
            "require real lab run logs, expected-output manifests, reviewer bundle verification, analyst signoff, "
            "cross-platform run evidence, report export verification, lab data hashes, and independent review."
        ),
    }
    plan["validation_plan_hash"] = stable_release_sha256(plan)
    return plan


def build_admin_deployment_report_grade_validation_plan(
    *,
    evidence_manifest: dict[str, object],
    admin_guide_coverage_manifest: dict[str, object],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    document_hashes = evidence_manifest.get("document_hashes") if isinstance(evidence_manifest.get("document_hashes"), list) else []
    evidence_slots = evidence_manifest.get("evidence_slots") if isinstance(evidence_manifest.get("evidence_slots"), dict) else {}
    coverage = (
        admin_guide_coverage_manifest.get("coverage")
        if isinstance(admin_guide_coverage_manifest.get("coverage"), dict)
        else {}
    )
    ready_slots = [
        {
            "slot_id": "admin-deployment-guide-document",
            "status": "ready",
            "evidence_ref": "docs/rapidtriage-admin-deployment-guide.md",
            "evidence_hash": stable_release_sha256(document_hashes),
        },
        {
            "slot_id": "admin-deployment-evidence-manifest",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_manifest_hashes.117",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "admin-deployment-document-evidence-matrix",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_matrix_hashes.117",
            "evidence_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "admin-guide-coverage-manifest",
            "status": "ready",
            "evidence_ref": "admin-guide-coverage-manifest.json",
            "evidence_hash": str(admin_guide_coverage_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "install-update-auth-backup-coverage",
            "status": "ready",
            "evidence_ref": "admin-guide-coverage-manifest.coverage",
            "evidence_hash": stable_release_sha256(coverage),
        },
        {
            "slot_id": "fresh-deployment-proof-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.117.fresh_deployment_proof",
            "evidence_hash": stable_release_sha256(evidence_slots.get("fresh_deployment_proof", {})),
        },
        {
            "slot_id": "operator-acceptance-signoff-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.117.operator_acceptance_signoff",
            "evidence_hash": stable_release_sha256(evidence_slots.get("operator_acceptance_signoff", {})),
        },
        {
            "slot_id": "trusted-admin-deployment-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.trusted_operations_document_diffs.117",
            "evidence_hash": stable_release_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-admin-deployment-proof-diff",
                "status": "blocking",
                "blocker": OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[117],
                "required_evidence": "trusted admin deployment proof comparing install, update, auth/network, backup, logging, policy, and security deployment evidence",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "fresh-admin-deployment-proof",
            "fresh-admin-deployment-proof-required",
            "fresh-machine deployment proof with OS, package, config, auth/network, backup, logging, and smoke results",
        ),
        (
            "operator-acceptance-signoff",
            "operator-acceptance-signoff-required",
            "operator acceptance signoff confirming deployment guide usability and environment-specific assumptions",
        ),
        (
            "clean-machine-install-smoke",
            "clean-machine-install-smoke-required",
            "clean-machine install smoke transcript for supported desktop/server targets",
        ),
        (
            "upgrade-rollback-drill",
            "upgrade-rollback-drill-required",
            "upgrade and rollback drill proving config, case database, backups, and logs survive version movement",
        ),
        (
            "auth-network-configuration-proof",
            "auth-network-configuration-proof-required",
            "auth, bind address, firewall, TLS/reverse proxy, and enterprise network deployment proof",
        ),
        (
            "backup-restore-drill",
            "backup-restore-drill-required",
            "admin backup/restore drill tied to case DB, evidence metadata, audit logs, and recovery timing",
        ),
        (
            "logging-policy-proof",
            "logging-policy-proof-required",
            "logging, retention, redaction, and support bundle policy proof for deployed admin environment",
        ),
        (
            "security-hardening-deployment-review",
            "security-hardening-deployment-review-required",
            "security review proving the deployment guide enables least privilege, local-only mode, sandboxing, and safe exports",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": ADMIN_DEPLOYMENT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 117,
        "commercial_gap_ids": [ADMIN_DEPLOYMENT_GUIDE_GAP_ID],
        "commercial_claim_allowed": False,
        "document_count": len(document_hashes),
        "evidence_slot_count": len(evidence_slots),
        "admin_deployment_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "operations_document_evidence_matrix_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        "admin_guide_coverage_manifest_hash": str(admin_guide_coverage_manifest.get("manifest_hash") or ""),
        "coverage_hash": stable_release_sha256(coverage),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(ADMIN_DEPLOYMENT_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": (
            "The admin deployment guide and coverage manifest are packaged; report-grade deployment claims "
            "require fresh deployment proof, operator signoff, clean-machine install smoke, upgrade/rollback "
            "drills, auth/network proof, backup/restore drill, logging policy proof, and security review."
        ),
    }
    plan["validation_plan_hash"] = stable_release_sha256(plan)
    return plan
