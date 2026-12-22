"""Package readiness blocks of release-manifest.json."""

from __future__ import annotations

from pathlib import Path

from .constants import (
    ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
    ANALYST_QUICKSTART_LAB_GAP_ID,
    AUTO_UPDATE_CHANNEL_GAP_ID,
    AUTO_UPDATE_TRUSTED_DIFF_BLOCKER_104,
    DEPENDENCY_VULNERABILITY_MONITORING_GAP_ID,
    LINUX_PACKAGE_GAP_ID,
    LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
    LTS_HOTFIX_POLICY_GAP_ID,
    MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
    MACOS_NOTARIZED_PACKAGE_GAP_ID,
    MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS,
    RELEASE_NOTES_CHANGELOG_GAP_ID,
    SECURITY_HARDENING_REVIEW_GAP_ID,
    SUPPORT_SLA_GAP_ID,
    TRAINING_CURRICULUM_GAP_ID,
    WINDOWS_SIGNED_INSTALLER_GAP_ID,
    WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
)
from .linux import (
    build_linux_package_evidence_manifest,
    build_linux_package_report_grade_validation_plan,
    build_linux_package_workflow_manifest,
)
from .macos import (
    build_macos_notarization_evidence_manifest,
    build_macos_notarization_report_grade_validation_plan,
    build_macos_package_workflow_manifest,
)
from .onboarding_plans import (
    build_admin_deployment_report_grade_validation_plan,
    build_quickstart_lab_report_grade_validation_plan,
    build_training_delivery_report_grade_validation_plan,
)
from .operations_evidence import build_operations_document_evidence_manifests
from .operations_gates import (
    missing_operations_document_trusted_diff,
    operations_documents_core_accuracy_gates,
    release_operations_functional_priority_profiles,
)
from .packaging_gates import (
    missing_release_packaging_trusted_diff,
    release_packaging_core_accuracy_gate,
    release_packaging_functional_priority_profile,
)
from .policy_plans import (
    build_lts_hotfix_report_grade_validation_plan,
    build_release_notes_report_grade_validation_plan,
    build_support_sla_report_grade_validation_plan,
)
from .windows import (
    build_windows_installer_workflow_manifest,
    build_windows_signing_evidence_manifest,
    build_windows_signing_report_grade_validation_plan,
)


def windows_signed_installer_readiness(artifacts: list[dict[str, object]]) -> dict[str, object]:
    windows_trusted_diff = missing_release_packaging_trusted_diff(101)
    windows_signing_evidence_manifest = build_windows_signing_evidence_manifest(artifacts, windows_trusted_diff)
    windows_installer_workflow_manifest = build_windows_installer_workflow_manifest(
        artifacts,
        windows_signing_evidence_manifest,
    )
    windows_signing_report_grade_validation_plan = build_windows_signing_report_grade_validation_plan(
        signing_manifest=windows_signing_evidence_manifest,
        workflow_manifest=windows_installer_workflow_manifest,
        artifacts=artifacts,
        trusted_diff=windows_trusted_diff,
    )
    windows_signing_blockers = sorted(
        {
            WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
            *[str(blocker) for blocker in windows_signing_report_grade_validation_plan.get("blockers", [])],
        }
    )
    return {
        "status": "external-required",
        "commercial_gap_ids": [WINDOWS_SIGNED_INSTALLER_GAP_ID],
        "core_accuracy_gates": release_packaging_core_accuracy_gate(
            101,
            evidence_manifest=windows_signing_evidence_manifest,
            report_grade_validation_plan=windows_signing_report_grade_validation_plan,
        ),
        "functional_priority_profile": release_packaging_functional_priority_profile("windows"),
        "required_evidence": ["Authenticode signature", "timestamp authority", "fresh Windows smoke test"],
        "windows_signing_evidence_manifest": windows_signing_evidence_manifest,
        "windows_signing_evidence_manifest_hash": windows_signing_evidence_manifest["manifest_hash"],
        "evidence_slot_matrix_hash": windows_signing_evidence_manifest["evidence_slot_matrix_hash"],
        "windows_installer_workflow_manifest": windows_installer_workflow_manifest,
        "windows_installer_workflow_manifest_hash": windows_installer_workflow_manifest["manifest_hash"],
        "windows_signing_report_grade_validation_plan": windows_signing_report_grade_validation_plan,
        "windows_signing_report_grade_validation_plan_hash": windows_signing_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "windows_signing_report_grade_ready_slot_count": windows_signing_report_grade_validation_plan[
            "ready_slot_count"
        ],
        "windows_signing_report_grade_blocking_slot_count": windows_signing_report_grade_validation_plan[
            "blocking_slot_count"
        ],
        "signing_slots": windows_signing_evidence_manifest["signing_slots"],
        "trusted_windows_signing_diff": windows_trusted_diff,
        "blockers": windows_signing_blockers,
    }


def macos_notarized_package_readiness(artifacts: list[dict[str, object]]) -> dict[str, object]:
    macos_trusted_diff = missing_release_packaging_trusted_diff(102)
    macos_notarization_evidence_manifest = build_macos_notarization_evidence_manifest(artifacts, macos_trusted_diff)
    macos_package_workflow_manifest = build_macos_package_workflow_manifest(
        artifacts,
        macos_notarization_evidence_manifest,
    )
    macos_notarization_report_grade_validation_plan = build_macos_notarization_report_grade_validation_plan(
        notarization_manifest=macos_notarization_evidence_manifest,
        workflow_manifest=macos_package_workflow_manifest,
        artifacts=artifacts,
        trusted_diff=macos_trusted_diff,
    )
    macos_notarization_blockers = sorted(
        {
            MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
            *[str(blocker) for blocker in macos_notarization_report_grade_validation_plan.get("blockers", [])],
        }
    )
    return {
        "status": "external-required",
        "commercial_gap_ids": [MACOS_NOTARIZED_PACKAGE_GAP_ID],
        "core_accuracy_gates": release_packaging_core_accuracy_gate(
            102,
            evidence_manifest=macos_notarization_evidence_manifest,
            report_grade_validation_plan=macos_notarization_report_grade_validation_plan,
        ),
        "functional_priority_profile": release_packaging_functional_priority_profile("macos"),
        "required_evidence": ["codesign verification", "notarization ticket", "Gatekeeper assessment"],
        "macos_notarization_evidence_manifest": macos_notarization_evidence_manifest,
        "macos_notarization_evidence_manifest_hash": macos_notarization_evidence_manifest["manifest_hash"],
        "evidence_slot_matrix_hash": macos_notarization_evidence_manifest["evidence_slot_matrix_hash"],
        "macos_package_workflow_manifest": macos_package_workflow_manifest,
        "macos_package_workflow_manifest_hash": macos_package_workflow_manifest["manifest_hash"],
        "macos_notarization_report_grade_validation_plan": macos_notarization_report_grade_validation_plan,
        "macos_notarization_report_grade_validation_plan_hash": macos_notarization_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "macos_notarization_report_grade_ready_slot_count": macos_notarization_report_grade_validation_plan[
            "ready_slot_count"
        ],
        "macos_notarization_report_grade_blocking_slot_count": macos_notarization_report_grade_validation_plan[
            "blocking_slot_count"
        ],
        "notarization_slots": macos_notarization_evidence_manifest["notarization_slots"],
        "trusted_macos_notarization_diff": macos_trusted_diff,
        "blockers": macos_notarization_blockers,
    }


def linux_package_readiness(artifacts: list[dict[str, object]]) -> dict[str, object]:
    linux_trusted_diff = missing_release_packaging_trusted_diff(103)
    linux_package_evidence_manifest = build_linux_package_evidence_manifest(artifacts, linux_trusted_diff)
    linux_package_workflow_manifest = build_linux_package_workflow_manifest(
        artifacts,
        linux_package_evidence_manifest,
    )
    linux_package_report_grade_validation_plan = build_linux_package_report_grade_validation_plan(
        package_manifest=linux_package_evidence_manifest,
        workflow_manifest=linux_package_workflow_manifest,
        artifacts=artifacts,
        trusted_diff=linux_trusted_diff,
    )
    linux_package_blockers = sorted(
        {
            LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
            *[str(blocker) for blocker in linux_package_report_grade_validation_plan.get("blockers", [])],
        }
    )
    return {
        "status": "packaging-plan-ready",
        "commercial_gap_ids": [LINUX_PACKAGE_GAP_ID],
        "core_accuracy_gates": release_packaging_core_accuracy_gate(
            103,
            evidence_manifest=linux_package_evidence_manifest,
            report_grade_validation_plan=linux_package_report_grade_validation_plan,
        ),
        "functional_priority_profile": release_packaging_functional_priority_profile("linux"),
        "supported_outputs": ["portable zip", "wheel", "sdist"],
        "future_outputs": ["deb", "rpm", "AppImage"],
        "plan": "packaging-plan.json",
        "linux_package_evidence_manifest": linux_package_evidence_manifest,
        "linux_package_evidence_manifest_hash": linux_package_evidence_manifest["manifest_hash"],
        "evidence_slot_matrix_hash": linux_package_evidence_manifest["evidence_slot_matrix_hash"],
        "linux_package_workflow_manifest": linux_package_workflow_manifest,
        "linux_package_workflow_manifest_hash": linux_package_workflow_manifest["manifest_hash"],
        "linux_package_report_grade_validation_plan": linux_package_report_grade_validation_plan,
        "linux_package_report_grade_validation_plan_hash": linux_package_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "linux_package_report_grade_ready_slot_count": linux_package_report_grade_validation_plan[
            "ready_slot_count"
        ],
        "linux_package_report_grade_blocking_slot_count": linux_package_report_grade_validation_plan[
            "blocking_slot_count"
        ],
        "package_evidence_slots": linux_package_evidence_manifest["package_evidence_slots"],
        "trusted_linux_package_diff": linux_trusted_diff,
        "blockers": linux_package_blockers,
    }


def auto_update_channel_readiness(update_manifest_payload: dict[str, object]) -> dict[str, object]:
    return {
        "status": "manifest-generated",
        "commercial_gap_ids": [AUTO_UPDATE_CHANNEL_GAP_ID],
        "core_accuracy_gates": update_manifest_payload.get(
            "core_accuracy_gates",
            release_packaging_core_accuracy_gate(104),
        ),
        "manifest": "update-manifest.json",
        "enterprise_disable_supported": True,
        "auto_update_evidence_manifest_hash": update_manifest_payload.get("auto_update_evidence_manifest_hash"),
        "evidence_slot_matrix_hash": update_manifest_payload.get("evidence_slot_matrix_hash"),
        "auto_update_report_grade_validation_plan": update_manifest_payload.get(
            "auto_update_report_grade_validation_plan"
        ),
        "auto_update_report_grade_validation_plan_hash": update_manifest_payload.get(
            "auto_update_report_grade_validation_plan_hash"
        ),
        "auto_update_report_grade_ready_slot_count": update_manifest_payload.get(
            "auto_update_report_grade_ready_slot_count"
        ),
        "auto_update_report_grade_blocking_slot_count": update_manifest_payload.get(
            "auto_update_report_grade_blocking_slot_count"
        ),
        "update_evidence_slots": update_manifest_payload.get("update_evidence_slots", {}),
        "trusted_auto_update_channel_diff": update_manifest_payload.get(
            "trusted_auto_update_channel_diff",
            missing_release_packaging_trusted_diff(104),
        ),
        "blockers": update_manifest_payload.get("blockers", [AUTO_UPDATE_TRUSTED_DIFF_BLOCKER_104]),
    }


def operations_documents_readiness(
    repo: Path,
    output_dir: Path,
    *,
    admin_guide_coverage_manifest: dict[str, object],
    support_process_readiness_manifest: dict[str, object],
    release_discipline_manifest: dict[str, object],
    external_blocker_ledger_manifest: dict[str, object],
) -> dict[str, object]:
    operations_document_evidence_manifests = build_operations_document_evidence_manifests(repo, output_dir)
    trusted_operations_document_diffs = {
        str(number): missing_operations_document_trusted_diff(number) for number in range(112, 118)
    }
    operations_document_report_grade_validation_plans = {
        "112": build_release_notes_report_grade_validation_plan(
            evidence_manifest=operations_document_evidence_manifests["112"],
            release_discipline_manifest=release_discipline_manifest,
            trusted_diff=trusted_operations_document_diffs["112"],
        ),
        "113": build_lts_hotfix_report_grade_validation_plan(
            evidence_manifest=operations_document_evidence_manifests["113"],
            trusted_diff=trusted_operations_document_diffs["113"],
        ),
        "114": build_support_sla_report_grade_validation_plan(
            evidence_manifest=operations_document_evidence_manifests["114"],
            support_process_readiness_manifest=support_process_readiness_manifest,
            trusted_diff=trusted_operations_document_diffs["114"],
        ),
        "115": build_training_delivery_report_grade_validation_plan(
            evidence_manifest=operations_document_evidence_manifests["115"],
            trusted_diff=trusted_operations_document_diffs["115"],
        ),
        "116": build_quickstart_lab_report_grade_validation_plan(
            evidence_manifest=operations_document_evidence_manifests["116"],
            trusted_diff=trusted_operations_document_diffs["116"],
        ),
        "117": build_admin_deployment_report_grade_validation_plan(
            evidence_manifest=operations_document_evidence_manifests["117"],
            admin_guide_coverage_manifest=admin_guide_coverage_manifest,
            trusted_diff=trusted_operations_document_diffs["117"],
        ),
    }
    operations_documents_blockers = sorted(
        {
            *[OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[number] for number in range(112, 118)],
            *[
                str(blocker)
                for plan in operations_document_report_grade_validation_plans.values()
                for blocker in plan.get("blockers", [])
            ],
        }
    )
    return {
        "status": "packaged",
        "commercial_gap_ids": [
            RELEASE_NOTES_CHANGELOG_GAP_ID,
            LTS_HOTFIX_POLICY_GAP_ID,
            SUPPORT_SLA_GAP_ID,
            TRAINING_CURRICULUM_GAP_ID,
            ANALYST_QUICKSTART_LAB_GAP_ID,
            ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
            SECURITY_HARDENING_REVIEW_GAP_ID,
            MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
            DEPENDENCY_VULNERABILITY_MONITORING_GAP_ID,
        ],
        "core_accuracy_gates": operations_documents_core_accuracy_gates(
            evidence_manifests=operations_document_evidence_manifests,
            report_grade_validation_plans=operations_document_report_grade_validation_plans,
        ),
        "functional_priority_profiles": release_operations_functional_priority_profiles(),
        "document_evidence_manifests": operations_document_evidence_manifests,
        "document_evidence_manifest_hashes": {
            number: manifest["manifest_hash"]
            for number, manifest in operations_document_evidence_manifests.items()
        },
        "document_evidence_matrix_hashes": {
            number: manifest["document_evidence_matrix_hash"]
            for number, manifest in operations_document_evidence_manifests.items()
        },
        "document_report_grade_validation_plans": operations_document_report_grade_validation_plans,
        "document_report_grade_validation_plan_hashes": {
            number: plan["validation_plan_hash"]
            for number, plan in operations_document_report_grade_validation_plans.items()
        },
        "document_report_grade_ready_slot_counts": {
            number: plan["ready_slot_count"]
            for number, plan in operations_document_report_grade_validation_plans.items()
        },
        "document_report_grade_blocking_slot_counts": {
            number: plan["blocking_slot_count"]
            for number, plan in operations_document_report_grade_validation_plans.items()
        },
        "admin_guide_coverage_manifest": admin_guide_coverage_manifest,
        "admin_guide_coverage_manifest_hash": admin_guide_coverage_manifest["manifest_hash"],
        "support_process_readiness_manifest": support_process_readiness_manifest,
        "support_process_readiness_manifest_hash": support_process_readiness_manifest["manifest_hash"],
        "release_discipline_manifest": release_discipline_manifest,
        "release_discipline_manifest_hash": release_discipline_manifest["manifest_hash"],
        "external_blocker_ledger_manifest": external_blocker_ledger_manifest,
        "external_blocker_ledger_manifest_hash": external_blocker_ledger_manifest["manifest_hash"],
        "document_evidence_slots": {
            number: manifest["evidence_slots"]
            for number, manifest in operations_document_evidence_manifests.items()
        },
        "trusted_operations_document_diffs": trusted_operations_document_diffs,
        "blockers": operations_documents_blockers,
        "documents": [
            "docs/rapidtriage-release-notes-template.md",
            "docs/rapidtriage-lts-hotfix-policy.md",
            "docs/rapidtriage-support-sla.md",
            "docs/rapidtriage-training-curriculum.md",
            "docs/rapidtriage-admin-deployment-guide.md",
            "docs/rapidtriage-security-policy.md",
        ],
    }
