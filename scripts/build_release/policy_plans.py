"""Report-grade plans for release notes, LTS/hotfix and support SLA documents."""

from __future__ import annotations

from .constants import (
    LTS_HOTFIX_POLICY_GAP_ID,
    LTS_HOTFIX_REPORT_GRADE_BLOCKERS,
    LTS_HOTFIX_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS,
    RELEASE_NOTES_CHANGELOG_GAP_ID,
    RELEASE_NOTES_REPORT_GRADE_BLOCKERS,
    RELEASE_NOTES_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    SUPPORT_SLA_GAP_ID,
    SUPPORT_SLA_REPORT_GRADE_BLOCKERS,
    SUPPORT_SLA_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from .hashing import stable_release_sha256


def build_release_notes_report_grade_validation_plan(
    *,
    evidence_manifest: dict[str, object],
    release_discipline_manifest: dict[str, object],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    document_hashes = evidence_manifest.get("document_hashes") if isinstance(evidence_manifest.get("document_hashes"), list) else []
    evidence_slots = evidence_manifest.get("evidence_slots") if isinstance(evidence_manifest.get("evidence_slots"), dict) else {}
    section_checks = (
        release_discipline_manifest.get("section_checks")
        if isinstance(release_discipline_manifest.get("section_checks"), dict)
        else {}
    )
    ready_slots = [
        {
            "slot_id": "release-notes-template-document",
            "status": "ready",
            "evidence_ref": "docs/rapidtriage-release-notes-template.md",
            "evidence_hash": stable_release_sha256(
                [item for item in document_hashes if item.get("path") == "docs/rapidtriage-release-notes-template.md"]
            ),
        },
        {
            "slot_id": "known-limitations-document",
            "status": "ready",
            "evidence_ref": "docs/rapidtriage-known-limitations.md",
            "evidence_hash": stable_release_sha256(
                [item for item in document_hashes if item.get("path") == "docs/rapidtriage-known-limitations.md"]
            ),
        },
        {
            "slot_id": "release-notes-evidence-manifest",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_manifest_hashes.112",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "release-notes-document-evidence-matrix",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_matrix_hashes.112",
            "evidence_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "release-discipline-manifest",
            "status": "ready",
            "evidence_ref": "release-discipline-manifest.json",
            "evidence_hash": str(release_discipline_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "required-release-sections",
            "status": "ready",
            "evidence_ref": "release-discipline-manifest.section_checks",
            "evidence_hash": stable_release_sha256(section_checks),
        },
        {
            "slot_id": "checksum-and-manifest-file-status",
            "status": "ready",
            "evidence_ref": "release-discipline-manifest.required_file_statuses",
            "evidence_hash": stable_release_sha256(release_discipline_manifest.get("required_file_statuses", [])),
        },
        {
            "slot_id": "trusted-release-notes-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.trusted_operations_document_diffs.112",
            "evidence_hash": stable_release_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-release-notes-ci-gate-diff",
                "status": "blocking",
                "blocker": OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[112],
                "required_evidence": "trusted CI gate output comparing release notes, known limits, validation state, migration notes, and checksums",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "ci-changelog-gate",
            "ci-changelog-gate-required",
            "CI job proving release notes include changes, known limits, validation state, migration notes, and checksum references",
        ),
        (
            "release-owner-review",
            "release-owner-review-required",
            "release owner signoff for changelog completeness and blocked commercial claims",
        ),
        (
            "migration-note-review",
            "migration-note-review-required",
            "review proving migration notes are accurate for Case DB and artifact schema changes",
        ),
        (
            "validation-state-review",
            "validation-state-review-required",
            "review proving validation status and known limitations match attached release evidence",
        ),
        (
            "checksum-publication-review",
            "checksum-publication-review-required",
            "review proving release manifest and SHA256SUMS are published with the release notes",
        ),
        (
            "release-host-smoke-log",
            "release-host-smoke-log-required",
            "release-host smoke log attached to the release notes before report-grade distribution claims",
        ),
        (
            "independent-release-notes-review",
            "independent-release-notes-review-required",
            "independent reviewer confirmation that release notes do not overclaim validation or commercial parity",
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
        "profile_version": RELEASE_NOTES_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 112,
        "commercial_gap_ids": [RELEASE_NOTES_CHANGELOG_GAP_ID],
        "commercial_claim_allowed": False,
        "document_count": len(document_hashes),
        "evidence_slot_count": len(evidence_slots),
        "section_checks_hash": stable_release_sha256(section_checks),
        "release_notes_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "operations_document_evidence_matrix_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        "release_discipline_manifest_hash": str(release_discipline_manifest.get("manifest_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(RELEASE_NOTES_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": (
            "Release notes templates and packaged evidence are present; report-grade release claims require an "
            "enforced CI changelog gate, owner review, migration/validation state review, checksum publication, "
            "release-host smoke evidence, and independent wording review."
        ),
    }
    plan["validation_plan_hash"] = stable_release_sha256(plan)
    return plan


def build_lts_hotfix_report_grade_validation_plan(
    *,
    evidence_manifest: dict[str, object],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    document_hashes = evidence_manifest.get("document_hashes") if isinstance(evidence_manifest.get("document_hashes"), list) else []
    evidence_slots = evidence_manifest.get("evidence_slots") if isinstance(evidence_manifest.get("evidence_slots"), dict) else {}
    ready_slots = [
        {
            "slot_id": "lts-hotfix-policy-document",
            "status": "ready",
            "evidence_ref": "docs/rapidtriage-lts-hotfix-policy.md",
            "evidence_hash": stable_release_sha256(document_hashes),
        },
        {
            "slot_id": "lts-hotfix-evidence-manifest",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_manifest_hashes.113",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "lts-hotfix-document-evidence-matrix",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_matrix_hashes.113",
            "evidence_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "maintained-branch-proof-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.113.maintained_branch_proof",
            "evidence_hash": stable_release_sha256(evidence_slots.get("maintained_branch_proof", {})),
        },
        {
            "slot_id": "hotfix-backport-validation-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.113.hotfix_backport_validation",
            "evidence_hash": stable_release_sha256(evidence_slots.get("hotfix_backport_validation", {})),
        },
        {
            "slot_id": "trusted-lts-hotfix-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.trusted_operations_document_diffs.113",
            "evidence_hash": stable_release_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-lts-hotfix-policy-diff",
                "status": "blocking",
                "blocker": OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[113],
                "required_evidence": "trusted LTS/hotfix policy review comparing branch policy, backport validation, and release gating",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "maintained-branch-proof",
            "maintained-branch-proof-required",
            "operator-maintained LTS branch proof with branch name, protection status, and supported version window",
        ),
        (
            "hotfix-backport-validation",
            "hotfix-backport-validation-required",
            "hotfix backport validation transcript tying patch, tests, and release notes to affected branches",
        ),
        (
            "emergency-patch-drill",
            "emergency-patch-drill-required",
            "emergency patch drill proving triage, fix, validation, and release timing can meet policy",
        ),
        (
            "release-owner-hotfix-signoff",
            "release-owner-hotfix-signoff-required",
            "release owner signoff for hotfix scope, risk, rollback, and customer notice wording",
        ),
        (
            "lts-branch-policy-review",
            "lts-branch-policy-review-required",
            "review confirming branch rules, support windows, and backport criteria are current for this release",
        ),
        (
            "release-host-hotfix-smoke",
            "release-host-hotfix-smoke-required",
            "release-host smoke log for the hotfix/LTS package path before support claims are made",
        ),
        (
            "independent-lts-policy-review",
            "independent-lts-policy-review-required",
            "independent reviewer confirmation of LTS/hotfix policy operation and evidence completeness",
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
        "profile_version": LTS_HOTFIX_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 113,
        "commercial_gap_ids": [LTS_HOTFIX_POLICY_GAP_ID],
        "commercial_claim_allowed": False,
        "document_count": len(document_hashes),
        "evidence_slot_count": len(evidence_slots),
        "lts_hotfix_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "operations_document_evidence_matrix_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(LTS_HOTFIX_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": (
            "The LTS/hotfix policy document is packaged; commercial support claims require maintained branch "
            "proof, backport validation, emergency patch drills, release-owner signoff, release-host smoke, "
            "and independent review evidence."
        ),
    }
    plan["validation_plan_hash"] = stable_release_sha256(plan)
    return plan


def build_support_sla_report_grade_validation_plan(
    *,
    evidence_manifest: dict[str, object],
    support_process_readiness_manifest: dict[str, object],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    document_hashes = evidence_manifest.get("document_hashes") if isinstance(evidence_manifest.get("document_hashes"), list) else []
    evidence_slots = evidence_manifest.get("evidence_slots") if isinstance(evidence_manifest.get("evidence_slots"), dict) else {}
    readiness_checks = (
        support_process_readiness_manifest.get("readiness_checks")
        if isinstance(support_process_readiness_manifest.get("readiness_checks"), dict)
        else {}
    )
    ready_slots = [
        {
            "slot_id": "support-sla-document",
            "status": "ready",
            "evidence_ref": "docs/rapidtriage-support-sla.md",
            "evidence_hash": stable_release_sha256(document_hashes),
        },
        {
            "slot_id": "support-sla-evidence-manifest",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_manifest_hashes.114",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "support-sla-document-evidence-matrix",
            "status": "ready",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_matrix_hashes.114",
            "evidence_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "support-process-readiness-manifest",
            "status": "ready",
            "evidence_ref": "support-process-readiness-manifest.json",
            "evidence_hash": str(support_process_readiness_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "severity-levels-and-response-targets",
            "status": "ready",
            "evidence_ref": "support-process-readiness-manifest.readiness_checks.severity_levels,response_targets",
            "evidence_hash": stable_release_sha256(
                {
                    "severity_levels": readiness_checks.get("severity_levels", {}),
                    "response_targets": readiness_checks.get("response_targets", {}),
                }
            ),
        },
        {
            "slot_id": "secure-intake-and-escalation",
            "status": "ready",
            "evidence_ref": "support-process-readiness-manifest.readiness_checks.secure_intake,escalation",
            "evidence_hash": stable_release_sha256(
                {
                    "secure_intake": readiness_checks.get("secure_intake", {}),
                    "escalation": readiness_checks.get("escalation", {}),
                }
            ),
        },
        {
            "slot_id": "staffed-support-attestation-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.114.staffed_support_attestation",
            "evidence_hash": stable_release_sha256(evidence_slots.get("staffed_support_attestation", {})),
        },
        {
            "slot_id": "secure-intake-review-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.document_evidence_slots.114.secure_intake_review",
            "evidence_hash": stable_release_sha256(evidence_slots.get("secure_intake_review", {})),
        },
        {
            "slot_id": "trusted-support-sla-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "release-manifest.package_readiness.operations_documents.trusted_operations_document_diffs.114",
            "evidence_hash": stable_release_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-support-desk-sla-diff",
                "status": "blocking",
                "blocker": OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[114],
                "required_evidence": "trusted support desk SLA attestation comparing staffing, response targets, secure intake, escalation, and hotfix delivery records",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "staffed-support-attestation",
            "staffed-support-attestation-required",
            "staffed support desk owner list, coverage window, escalation owners, and on-call acceptance",
        ),
        (
            "contractual-sla-execution",
            "contractual-sla-execution-required",
            "contractual SLA or internal service commitment proving response and patch-delivery targets are operational",
        ),
        (
            "secure-intake-runbook-signoff",
            "secure-intake-runbook-signoff-required",
            "secure evidence intake runbook signoff covering authorization, encryption, custody, and retention",
        ),
        (
            "escalation-rota",
            "escalation-rota-required",
            "support escalation rota tying Sev1-Sev4 triage to forensic, security, and release owners",
        ),
        (
            "emergency-parser-hotfix-drill",
            "emergency-parser-hotfix-drill-required",
            "emergency parser hotfix drill log proving intake, fix, validation, release notes, and rollback timing",
        ),
        (
            "support-ticket-sample",
            "support-ticket-sample-required",
            "redacted support ticket sample showing severity assignment, response target, custody warning, and closure evidence",
        ),
        (
            "release-host-support-flow-smoke",
            "release-host-support-flow-smoke-required",
            "release-host smoke proving support intake links, SLA wording, and evidence-handling warning are present in shipped artifacts",
        ),
        (
            "independent-support-sla-review",
            "independent-support-sla-review-required",
            "independent reviewer confirmation that SLA claims are staffed, enforceable, and do not overclaim commercial support",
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
        "profile_version": SUPPORT_SLA_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 114,
        "commercial_gap_ids": [SUPPORT_SLA_GAP_ID],
        "commercial_claim_allowed": False,
        "document_count": len(document_hashes),
        "evidence_slot_count": len(evidence_slots),
        "support_sla_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "operations_document_evidence_matrix_hash": str(evidence_manifest.get("document_evidence_matrix_hash") or ""),
        "support_process_readiness_manifest_hash": str(support_process_readiness_manifest.get("manifest_hash") or ""),
        "readiness_checks_hash": stable_release_sha256(readiness_checks),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(SUPPORT_SLA_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": (
            "The support SLA template and readiness manifest are packaged; commercial support claims require "
            "staffed desk attestation, contractual SLA execution, secure intake signoff, escalation rota, "
            "emergency hotfix drill evidence, support ticket samples, release-host smoke, and independent review."
        ),
    }
    plan["validation_plan_hash"] = stable_release_sha256(plan)
    return plan
