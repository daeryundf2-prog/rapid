"""release-manifest.json assembly."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from .constants import (
    ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
    ANALYST_QUICKSTART_LAB_GAP_ID,
    AUTO_UPDATE_CHANNEL_GAP_ID,
    AUTO_UPDATE_TRUSTED_DIFF_BLOCKER_104,
    DEPENDENCY_VULNERABILITY_MONITORING_GAP_ID,
    DEPLOYMENT_READINESS_GAP_IDS,
    DEPLOYMENT_READINESS_MANIFEST_VERSION,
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
from .coverage_manifests import (
    build_admin_guide_coverage_manifest,
    build_external_blocker_ledger_manifest,
    build_release_discipline_manifest,
    build_support_process_readiness_manifest,
)
from .deployment_readiness import build_deployment_readiness_manifest
from .hashing import release_artifact_hash_entry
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


def write_release_manifest(output_dir: Path, repo: Path, commercial_readiness: dict[str, object] | None = None) -> None:
    admin_guide_coverage_manifest = build_admin_guide_coverage_manifest(repo, output_dir)
    (output_dir / "admin-guide-coverage-manifest.json").write_text(
        json.dumps(admin_guide_coverage_manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    support_process_readiness_manifest = build_support_process_readiness_manifest(repo, output_dir)
    (output_dir / "support-process-readiness-manifest.json").write_text(
        json.dumps(support_process_readiness_manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    release_discipline_manifest = build_release_discipline_manifest(repo, output_dir)
    (output_dir / "release-discipline-manifest.json").write_text(
        json.dumps(release_discipline_manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    external_blocker_ledger_manifest = build_external_blocker_ledger_manifest(
        admin_guide_coverage_manifest,
        support_process_readiness_manifest,
        release_discipline_manifest,
    )
    (output_dir / "external-blocker-ledger-manifest.json").write_text(
        json.dumps(external_blocker_ledger_manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    artifacts: list[dict[str, object]] = []
    for path in sorted(output_dir.iterdir()):
        if not path.is_file() or path.name in {"SHA256SUMS", "release-manifest.json"}:
            continue
        artifacts.append(
            {
                "name": path.name,
                "size_bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )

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
    operations_document_evidence_manifests = build_operations_document_evidence_manifests(repo, output_dir)
    trusted_operations_document_diffs = {
        str(number): missing_operations_document_trusted_diff(number) for number in range(112, 118)
    }
    release_notes_report_grade_validation_plan = build_release_notes_report_grade_validation_plan(
        evidence_manifest=operations_document_evidence_manifests["112"],
        release_discipline_manifest=release_discipline_manifest,
        trusted_diff=trusted_operations_document_diffs["112"],
    )
    lts_hotfix_report_grade_validation_plan = build_lts_hotfix_report_grade_validation_plan(
        evidence_manifest=operations_document_evidence_manifests["113"],
        trusted_diff=trusted_operations_document_diffs["113"],
    )
    support_sla_report_grade_validation_plan = build_support_sla_report_grade_validation_plan(
        evidence_manifest=operations_document_evidence_manifests["114"],
        support_process_readiness_manifest=support_process_readiness_manifest,
        trusted_diff=trusted_operations_document_diffs["114"],
    )
    training_delivery_report_grade_validation_plan = build_training_delivery_report_grade_validation_plan(
        evidence_manifest=operations_document_evidence_manifests["115"],
        trusted_diff=trusted_operations_document_diffs["115"],
    )
    quickstart_lab_report_grade_validation_plan = build_quickstart_lab_report_grade_validation_plan(
        evidence_manifest=operations_document_evidence_manifests["116"],
        trusted_diff=trusted_operations_document_diffs["116"],
    )
    admin_deployment_report_grade_validation_plan = build_admin_deployment_report_grade_validation_plan(
        evidence_manifest=operations_document_evidence_manifests["117"],
        admin_guide_coverage_manifest=admin_guide_coverage_manifest,
        trusted_diff=trusted_operations_document_diffs["117"],
    )
    operations_document_report_grade_validation_plans = {
        "112": release_notes_report_grade_validation_plan,
        "113": lts_hotfix_report_grade_validation_plan,
        "114": support_sla_report_grade_validation_plan,
        "115": training_delivery_report_grade_validation_plan,
        "116": quickstart_lab_report_grade_validation_plan,
        "117": admin_deployment_report_grade_validation_plan,
    }
    operations_document_report_grade_validation_plan_hashes = {
        "112": release_notes_report_grade_validation_plan["validation_plan_hash"],
        "113": lts_hotfix_report_grade_validation_plan["validation_plan_hash"],
        "114": support_sla_report_grade_validation_plan["validation_plan_hash"],
        "115": training_delivery_report_grade_validation_plan["validation_plan_hash"],
        "116": quickstart_lab_report_grade_validation_plan["validation_plan_hash"],
        "117": admin_deployment_report_grade_validation_plan["validation_plan_hash"],
    }
    operations_documents_blockers = sorted(
        {
            *[OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[number] for number in range(112, 118)],
            *[str(blocker) for blocker in release_notes_report_grade_validation_plan.get("blockers", [])],
            *[str(blocker) for blocker in lts_hotfix_report_grade_validation_plan.get("blockers", [])],
            *[str(blocker) for blocker in support_sla_report_grade_validation_plan.get("blockers", [])],
            *[str(blocker) for blocker in training_delivery_report_grade_validation_plan.get("blockers", [])],
            *[str(blocker) for blocker in quickstart_lab_report_grade_validation_plan.get("blockers", [])],
            *[str(blocker) for blocker in admin_deployment_report_grade_validation_plan.get("blockers", [])],
        }
    )
    update_manifest_payload: dict[str, object] = {}
    update_manifest_path = output_dir / "update-manifest.json"
    if update_manifest_path.is_file():
        update_manifest_payload = json.loads(update_manifest_path.read_text(encoding="utf-8"))
    manifest = {
        "name": "rapidtriage-release",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": git_value(repo, ["rev-parse", "HEAD"]),
        "git_branch": git_value(repo, ["rev-parse", "--abbrev-ref", "HEAD"]),
        "python": {
            "executable": sys.executable,
            "version": platform.python_version(),
            "platform": platform.platform(),
        },
        "artifacts": artifacts,
        "commercialization_gap_ids": [
            WINDOWS_SIGNED_INSTALLER_GAP_ID,
            MACOS_NOTARIZED_PACKAGE_GAP_ID,
            LINUX_PACKAGE_GAP_ID,
            AUTO_UPDATE_CHANNEL_GAP_ID,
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
        "commercial_readiness": {
            "status": commercial_readiness.get("status") if commercial_readiness else "not-generated",
            "commercial_claim_allowed": commercial_readiness.get("commercial_claim_allowed", False)
            if commercial_readiness
            else False,
            "readiness_score": commercial_readiness.get("readiness_score") if commercial_readiness else None,
            "non_commercial_count": commercial_readiness.get("non_commercial_count") if commercial_readiness else None,
            "report": "rapidtriage-commercial-readiness.json",
            "markdown": "rapidtriage-commercial-readiness.md",
            "release_claim": commercial_readiness.get("release_claim") if commercial_readiness else "",
        },
        "package_readiness": {
            "windows_signed_installer": {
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
            },
            "macos_notarized_package": {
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
            },
            "linux_package": {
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
            },
            "auto_update_channel": {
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
            },
            "operations_documents": {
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
                "document_report_grade_validation_plan_hashes": operations_document_report_grade_validation_plan_hashes,
                "document_report_grade_ready_slot_counts": {
                    "112": release_notes_report_grade_validation_plan["ready_slot_count"],
                    "113": lts_hotfix_report_grade_validation_plan["ready_slot_count"],
                    "114": support_sla_report_grade_validation_plan["ready_slot_count"],
                    "115": training_delivery_report_grade_validation_plan["ready_slot_count"],
                    "116": quickstart_lab_report_grade_validation_plan["ready_slot_count"],
                    "117": admin_deployment_report_grade_validation_plan["ready_slot_count"],
                },
                "document_report_grade_blocking_slot_counts": {
                    "112": release_notes_report_grade_validation_plan["blocking_slot_count"],
                    "113": lts_hotfix_report_grade_validation_plan["blocking_slot_count"],
                    "114": support_sla_report_grade_validation_plan["blocking_slot_count"],
                    "115": training_delivery_report_grade_validation_plan["blocking_slot_count"],
                    "116": quickstart_lab_report_grade_validation_plan["blocking_slot_count"],
                    "117": admin_deployment_report_grade_validation_plan["blocking_slot_count"],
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
            },
        },
        "required_followup_evidence": [
            "Windows smoke output folder",
            "macOS/Linux smoke output folder",
            "Windows Authenticode signature verification when distributing signed binaries",
            "macOS codesign/notarization/Gatekeeper verification when distributing app packages",
        ],
    }
    deployment_readiness_manifest = build_deployment_readiness_manifest(
        repo=repo,
        output_dir=output_dir,
        artifacts=artifacts,
        package_readiness=manifest["package_readiness"],
        update_manifest_payload=update_manifest_payload,
    )
    deployment_readiness_path = output_dir / "deployment-readiness-manifest.json"
    deployment_readiness_path.write_text(
        json.dumps(deployment_readiness_manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    deployment_readiness_artifact = release_artifact_hash_entry(deployment_readiness_path)
    manifest["artifacts"].append(deployment_readiness_artifact)
    manifest["deployment_readiness_manifest"] = {
        "path": "deployment-readiness-manifest.json",
        "profile_version": DEPLOYMENT_READINESS_MANIFEST_VERSION,
        "manifest_hash": deployment_readiness_manifest["manifest_hash"],
        "matrix_hash": deployment_readiness_manifest["matrix_hash"],
        "file_sha256": deployment_readiness_artifact["sha256"],
    }
    manifest["deployment_readiness_manifest_hash"] = deployment_readiness_manifest["manifest_hash"]
    manifest["deployment_readiness_matrix_hash"] = deployment_readiness_manifest["matrix_hash"]
    manifest["package_readiness"]["deployment_readiness"] = {
        "status": "implemented-usable-internal-validated-external-evidence-required",
        "commercial_gap_ids": DEPLOYMENT_READINESS_GAP_IDS,
        "manifest": "deployment-readiness-manifest.json",
        "manifest_hash": deployment_readiness_manifest["manifest_hash"],
        "matrix_hash": deployment_readiness_manifest["matrix_hash"],
        "row_count": deployment_readiness_manifest["matrix"]["row_count"],
        "implemented_count": deployment_readiness_manifest["matrix"]["implemented_count"],
        "usable_count": deployment_readiness_manifest["matrix"]["usable_count"],
        "internal_validated_count": deployment_readiness_manifest["matrix"]["internal_validated_count"],
        "commercial_grade_count": deployment_readiness_manifest["matrix"]["commercial_grade_count"],
        "clean_machine_smoke_profile_hash": deployment_readiness_manifest["matrix"][
            "clean_machine_smoke_profile_hash"
        ],
        "blockers": deployment_readiness_manifest["matrix"]["external_blockers"],
    }
    manifest["required_followup_evidence"].append(
        "deployment-readiness-manifest.json external signing, notarization, hosting, and clean-machine smoke slots"
    )
    manifest_path = output_dir / "release-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def git_value(repo: Path, args: list[str]) -> str | None:
    result = subprocess.run(
        ["git", *args], cwd=repo, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()
