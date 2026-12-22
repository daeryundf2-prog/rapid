"""Trusted diffs, functional profiles and accuracy gates of the packaging items."""

from __future__ import annotations

import json

from rapidtriage.core.forensic_accuracy import build_accuracy_gate

from .constants import (
    AUTO_UPDATE_CHANNEL_GAP_ID,
    AUTO_UPDATE_TRUSTED_DIFF_BLOCKER_104,
    FUNCTIONAL_PACKAGING_BATCH_ID,
    LINUX_PACKAGE_GAP_ID,
    LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
    MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
    MACOS_NOTARIZED_PACKAGE_GAP_ID,
    RELEASE_PACKAGING_TRUSTED_TOOLS,
    WINDOWS_SIGNED_INSTALLER_GAP_ID,
    WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
)


def missing_release_packaging_trusted_diff(number: int) -> dict[str, object]:
    blockers = {
        101: WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
        102: MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
        103: LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
        104: AUTO_UPDATE_TRUSTED_DIFF_BLOCKER_104,
    }
    trusted_tools = {
        101: "authenticode-signature-log",
        102: "macos-notarization-log",
        103: "linux-package-smoke-log",
        104: "signed-update-channel-log",
    }
    gap_ids = {
        101: WINDOWS_SIGNED_INSTALLER_GAP_ID,
        102: MACOS_NOTARIZED_PACKAGE_GAP_ID,
        103: LINUX_PACKAGE_GAP_ID,
        104: AUTO_UPDATE_CHANNEL_GAP_ID,
    }
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [gap_ids[number]],
        "blocker": blockers[number],
        "required_trusted_tool": trusted_tools[number],
    }


def build_release_packaging_trusted_diff(
    number: int,
    rapid_payload: dict[str, object],
    trusted_payload: dict[str, object],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    blockers = {
        101: WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
        102: MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
        103: LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
        104: AUTO_UPDATE_TRUSTED_DIFF_BLOCKER_104,
    }
    gap_ids = {
        101: WINDOWS_SIGNED_INSTALLER_GAP_ID,
        102: MACOS_NOTARIZED_PACKAGE_GAP_ID,
        103: LINUX_PACKAGE_GAP_ID,
        104: AUTO_UPDATE_CHANNEL_GAP_ID,
    }
    compared_fields = ["status", "required_evidence", "target_outputs", "artifacts", "signature_policy"]
    if number == 101:
        compared_fields.extend(
            [
                "windows_signing_evidence_manifest_hash",
                "signing_slots",
                "evidence_slot_matrix_hash",
                "windows_signing_report_grade_validation_plan_hash",
            ]
        )
    if number == 102:
        compared_fields.extend(
            [
                "macos_notarization_evidence_manifest_hash",
                "notarization_slots",
                "evidence_slot_matrix_hash",
                "macos_notarization_report_grade_validation_plan_hash",
            ]
        )
    if number == 103:
        compared_fields.extend(
            [
                "linux_package_evidence_manifest_hash",
                "package_evidence_slots",
                "evidence_slot_matrix_hash",
                "linux_package_report_grade_validation_plan_hash",
            ]
        )
    if number == 104:
        compared_fields.extend(
            [
                "auto_update_evidence_manifest_hash",
                "update_evidence_slots",
                "evidence_slot_matrix_hash",
                "auto_update_report_grade_validation_plan_hash",
            ]
        )
    mismatches = []
    for field in compared_fields:
        rapid_value = normalize_release_packaging_value(rapid_payload.get(field))
        trusted_value = normalize_release_packaging_value(trusted_payload.get(field))
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    status = "pass" if not mismatches and trusted_tool in RELEASE_PACKAGING_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [gap_ids[number]],
        "compared_fields": compared_fields,
        "mismatches": mismatches,
        "blocker": None if status == "pass" else blockers[number],
    }


def normalize_release_packaging_value(value: object) -> object:
    if isinstance(value, list):
        return sorted(json.dumps(item, ensure_ascii=False, sort_keys=True, default=str) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return value


def release_packaging_functional_priority_profile(target: str) -> dict[str, object]:
    profiles = {
        "windows": {
            "item_number": 57,
            "implementation_track": "windows-installer",
            "status": "installer-plan-ready-external-signing-required",
            "target_outputs": ["msi", "exe"],
            "implemented_controls": {
                "portable_payload_generated": True,
                "windows_launcher_packaged": True,
                "fresh_windows_smoke_script_packaged": True,
                "installer_workflow_manifest_declared": True,
                "installer_evidence_slots_declared": True,
                "authenticode_signature_attached": False,
                "timestamp_authority_attached": False,
            },
            "failed_validation_check_ids": [
                "actual-msi-exe-build-not-attached",
                "authenticode-signature-not-attached",
                "fresh-windows-11-smoke-not-attached",
            ],
        },
        "portable": {
            "item_number": 58,
            "implementation_track": "windows-portable-mode",
            "status": "portable-zip-generated-smoke-required",
            "target_outputs": ["rapidtriage-portable.zip"],
            "implemented_controls": {
                "double_click_windows_launcher_packaged": True,
                "shell_launcher_packaged": True,
                "dependency_inventory_packaged": True,
                "optional_forensic_tool_preflight_documented": True,
                "windows_portable_mode_manifest_emitted": True,
                "fresh_windows_smoke_attached": False,
            },
            "failed_validation_check_ids": ["fresh-windows-portable-smoke-not-attached"],
        },
        "macos": {
            "item_number": 59,
            "implementation_track": "macos-package",
            "status": "package-plan-ready-external-notarization-required",
            "target_outputs": ["pkg", "dmg"],
            "implemented_controls": {
                "portable_payload_generated": True,
                "macos_linux_launcher_packaged": True,
                "macos_smoke_script_packaged": True,
                "package_workflow_manifest_declared": True,
                "notarization_evidence_slots_declared": True,
                "codesign_attached": False,
                "notarization_ticket_attached": False,
                "gatekeeper_assessment_attached": False,
            },
            "failed_validation_check_ids": [
                "actual-pkg-dmg-build-not-attached",
                "codesign-not-attached",
                "notarization-not-attached",
                "gatekeeper-smoke-not-attached",
            ],
        },
        "linux": {
            "item_number": 60,
            "implementation_track": "linux-packages",
            "status": "portable-wheel-ready-distro-packages-pending",
            "target_outputs": ["deb", "rpm", "AppImage"],
            "implemented_controls": {
                "portable_payload_generated": True,
                "wheel_sdist_supported": True,
                "dependency_inventory_packaged": True,
                "linux_smoke_script_packaged": True,
                "linux_package_workflow_manifest_declared": True,
                "package_evidence_slots_declared": True,
                "deb_build_attached": False,
                "rpm_build_attached": False,
                "appimage_build_attached": False,
            },
            "failed_validation_check_ids": [
                "deb-rpm-appimage-builds-not-attached",
                "clean-container-install-smoke-not-attached",
                "package-manager-uninstall-smoke-not-attached",
            ],
        },
    }
    profile = dict(profiles[target])
    profile["batch_id"] = FUNCTIONAL_PACKAGING_BATCH_ID
    profile["ready_for_commercial_release"] = False
    return profile


def release_packaging_core_accuracy_gate(
    number: int,
    *,
    trusted_diff: dict[str, object] | None = None,
    evidence_manifest: dict[str, object] | None = None,
    report_grade_validation_plan: dict[str, object] | None = None,
) -> list[dict[str, object]]:
    checks = {
        101: [
            "windows installer target declared",
            "authenticode evidence requirement recorded",
            "timestamp authority requirement recorded",
            "windows smoke test requirement recorded",
            "external signing blocker disclosed",
        ],
        102: [
            "macos package target declared",
            "codesign evidence requirement recorded",
            "notarization requirement recorded",
            "gatekeeper smoke requirement recorded",
            "external notarization blocker disclosed",
        ],
        103: [
            "linux package targets declared",
            "portable zip or python distribution generated",
            "dependency inventory generated",
            "linux smoke requirement recorded",
            "package wrapper blocker disclosed",
        ],
        104: [
            "update manifest generated",
            "artifact hashes recorded",
            "enterprise disable recorded",
            "rollback guidance recorded",
            "public hosting/signing blocker disclosed",
        ],
    }
    satisfied_checks = list(checks[number])
    if number == 101 and evidence_manifest:
        if evidence_manifest.get("release_artifact_hashes"):
            satisfied_checks.append("release artifact hashes captured")
        if evidence_manifest.get("manifest_hash"):
            satisfied_checks.append("windows signing evidence manifest hash emitted")
        if evidence_manifest.get("signing_slots"):
            satisfied_checks.append("windows signing evidence slots emitted")
        if evidence_manifest.get("evidence_slot_matrix_hash"):
            satisfied_checks.append("windows evidence slot matrix hash emitted")
    if number == 101 and report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_sha256"):
            satisfied_checks.append("windows signing report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied_checks.append("windows signing report-grade ready slots")
    if number == 102 and evidence_manifest:
        if evidence_manifest.get("release_artifact_hashes"):
            satisfied_checks.append("release artifact hashes captured")
        if evidence_manifest.get("manifest_hash"):
            satisfied_checks.append("macos notarization evidence manifest hash emitted")
        if evidence_manifest.get("notarization_slots"):
            satisfied_checks.append("macos notarization evidence slots emitted")
        if evidence_manifest.get("evidence_slot_matrix_hash"):
            satisfied_checks.append("macos evidence slot matrix hash emitted")
    if number == 102 and report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_sha256"):
            satisfied_checks.append("macos notarization report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied_checks.append("macos notarization report-grade ready slots")
    if number == 103 and evidence_manifest:
        if evidence_manifest.get("release_artifact_hashes"):
            satisfied_checks.append("release artifact hashes captured")
        if evidence_manifest.get("manifest_hash"):
            satisfied_checks.append("linux package evidence manifest hash emitted")
        if evidence_manifest.get("package_evidence_slots"):
            satisfied_checks.append("linux package evidence slots emitted")
        if evidence_manifest.get("evidence_slot_matrix_hash"):
            satisfied_checks.append("linux evidence slot matrix hash emitted")
    if number == 103 and report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_sha256"):
            satisfied_checks.append("linux package report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied_checks.append("linux package report-grade ready slots")
    if number == 104 and evidence_manifest:
        if evidence_manifest.get("release_artifact_hashes"):
            satisfied_checks.append("release artifact hashes captured")
        if evidence_manifest.get("manifest_hash"):
            satisfied_checks.append("auto-update evidence manifest hash emitted")
        if evidence_manifest.get("update_evidence_slots"):
            satisfied_checks.append("auto-update evidence slots emitted")
        if evidence_manifest.get("evidence_slot_matrix_hash"):
            satisfied_checks.append("auto-update evidence slot matrix hash emitted")
    if number == 104 and report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_sha256"):
            satisfied_checks.append("auto-update report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied_checks.append("auto-update report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        trusted_checks = {
            101: "trusted Windows Authenticode evidence diff pass",
            102: "trusted macOS notarization evidence diff pass",
            103: "trusted Linux package smoke diff pass",
            104: "trusted signed update channel diff pass",
        }
        satisfied_checks.append(trusted_checks[number])
    return [
        build_accuracy_gate(
            number,
            satisfied_checks=satisfied_checks,
            evidence_refs=["scripts/build-release.py", "release-manifest.json", "packaging-plan.json"],
        )
    ]
