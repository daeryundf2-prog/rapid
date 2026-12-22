"""Linux package evidence and workflow manifests."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import (
    LINUX_PACKAGE_GAP_ID,
    LINUX_PACKAGE_REPORT_GRADE_BLOCKERS,
    LINUX_PACKAGE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
)
from .hashing import build_release_evidence_slot_matrix, stable_release_sha256


def build_linux_package_evidence_manifest(
    artifacts: list[dict[str, object]],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    release_artifact_hashes = [
        {
            "name": artifact.get("name"),
            "size_bytes": artifact.get("size_bytes"),
            "sha256": artifact.get("sha256"),
        }
        for artifact in artifacts
        if artifact.get("name")
    ]
    package_evidence_slots = {
        "deb_build_log": {
            "status": "not-attached",
            "expected_material": "Clean-container deb build log and generated package SHA256",
            "required_before_commercial_claim": True,
        },
        "rpm_build_log": {
            "status": "not-attached",
            "expected_material": "Clean-container rpm build log and generated package SHA256",
            "required_before_commercial_claim": True,
        },
        "appimage_build_log": {
            "status": "not-attached",
            "expected_material": "Clean-container AppImage build log and generated package SHA256",
            "required_before_commercial_claim": True,
        },
        "install_uninstall_smoke": {
            "status": "not-attached",
            "expected_material": "Fresh distro install, launch, smoke, and uninstall transcript",
            "required_before_commercial_claim": True,
        },
        "dependency_resolution": {
            "status": "not-attached",
            "expected_material": "Package-manager dependency resolution transcript on target distributions",
            "required_before_commercial_claim": True,
        },
    }
    evidence_slot_matrix = build_release_evidence_slot_matrix(
        item_number=103,
        slots=package_evidence_slots,
        artifact_hashes=release_artifact_hashes,
    )
    manifest: dict[str, object] = {
        "profile_version": "linux-package-evidence-manifest-v1",
        "item_number": 103,
        "commercial_gap_ids": [LINUX_PACKAGE_GAP_ID],
        "commercial_claim_allowed": False,
        "supported_outputs": ["rapidtriage-portable.zip", "wheel", "sdist"],
        "target_outputs": [
            "future rapidtriage.deb",
            "future rapidtriage.rpm",
            "future rapidtriage.AppImage",
        ],
        "release_artifact_hashes": release_artifact_hashes,
        "package_evidence_slots": package_evidence_slots,
        "evidence_slot_matrix": evidence_slot_matrix,
        "evidence_slot_matrix_hash": evidence_slot_matrix["matrix_hash"],
        "trusted_diff_status": trusted_diff.get("status"),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "blockers": [LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_linux_package_workflow_manifest(
    artifacts: list[dict[str, object]],
    package_manifest: dict[str, object],
) -> dict[str, object]:
    payload_hashes = [
        {
            "name": artifact.get("name"),
            "size_bytes": artifact.get("size_bytes"),
            "sha256": artifact.get("sha256"),
        }
        for artifact in artifacts
        if artifact.get("name") == "rapidtriage-portable.zip"
        or str(artifact.get("name") or "").endswith((".whl", ".tar.gz"))
    ]
    manifest: dict[str, object] = {
        "profile_version": "linux-package-workflow-manifest-v1",
        "item_number": 60,
        "commercial_gap_ids": [LINUX_PACKAGE_GAP_ID],
        "commercial_claim_allowed": False,
        "target_outputs": ["rapidtriage.deb", "rapidtriage.rpm", "RapidTriage.AppImage", "rapidtriage-portable.zip"],
        "payload_hashes": payload_hashes,
        "launcher_entries": [
            "scripts/start-rapidtriage.sh",
            "scripts/smoke-test-rapidtriage.sh",
        ],
        "package_workflow_steps": [
            {"step": "assemble portable payload", "status": "implemented", "owner": "build-release.py"},
            {"step": "build wheel/sdist", "status": "implemented-when-build-enabled", "owner": "python -m build"},
            {"step": "build deb", "status": "external-container-required", "owner": "release CI"},
            {"step": "build rpm", "status": "external-container-required", "owner": "release CI"},
            {"step": "build AppImage", "status": "external-container-required", "owner": "release CI"},
            {"step": "run install/uninstall smoke", "status": "external-evidence-required", "owner": "release QA"},
        ],
        "evidence_slots": {
            "deb_build_log": package_manifest.get("package_evidence_slots", {}).get("deb_build_log", {}),
            "rpm_build_log": package_manifest.get("package_evidence_slots", {}).get("rpm_build_log", {}),
            "appimage_build_log": package_manifest.get("package_evidence_slots", {}).get("appimage_build_log", {}),
            "clean_container_smoke": package_manifest.get("package_evidence_slots", {}).get("clean_container_smoke", {}),
            "install_uninstall_log": {
                "status": "not-attached",
                "expected_material": "Install, launch, smoke, and uninstall transcript for each target distribution",
                "required_before_commercial_claim": True,
            },
        },
        "verification_commands": [
            "python scripts/build-release.py --output-dir release --skip-build",
            "python scripts/build-release.py --output-dir release --verify",
            "dpkg -i rapidtriage.deb && rapidtriage --version && dpkg -r rapidtriage",
            "rpm -i rapidtriage.rpm && rapidtriage --version && rpm -e rapidtriage",
            "chmod +x RapidTriage.AppImage && ./RapidTriage.AppImage --version",
        ],
        "blockers": [
            "deb-build-log-not-attached",
            "rpm-build-log-not-attached",
            "appimage-build-log-not-attached",
            "clean-container-install-uninstall-smoke-not-attached",
            LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
        ],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_linux_package_report_grade_validation_plan(
    *,
    package_manifest: dict[str, object],
    workflow_manifest: dict[str, object],
    artifacts: list[dict[str, object]],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    artifact_names = {str(artifact.get("name") or "") for artifact in artifacts if artifact.get("name")}
    release_artifact_hashes = package_manifest.get("release_artifact_hashes")
    package_evidence_slots = (
        package_manifest.get("package_evidence_slots")
        if isinstance(package_manifest.get("package_evidence_slots"), Mapping)
        else {}
    )
    evidence_slot_matrix = (
        package_manifest.get("evidence_slot_matrix")
        if isinstance(package_manifest.get("evidence_slot_matrix"), Mapping)
        else {}
    )
    ready_slots: list[dict[str, object]] = []
    blocking_slots: list[dict[str, object]] = []

    def add_ready(slot_id: str, evidence: str, source: str) -> None:
        ready_slots.append(
            {
                "slot_id": slot_id,
                "status": "ready",
                "evidence": evidence,
                "source": source,
                "commercial_claim_material": False,
            }
        )

    def add_blocking(slot_id: str, blocker: str, required_evidence: str, owner: str = "release CI") -> None:
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "external-evidence-required",
                "blocker": blocker,
                "required_evidence": required_evidence,
                "owner": owner,
                "commercial_claim_material": True,
            }
        )

    if "rapidtriage-portable.zip" in artifact_names:
        add_ready("portable-payload-present", "rapidtriage-portable.zip included in release artifacts", "artifacts")
    else:
        add_blocking("portable-payload-present", "portable-payload-missing", "rapidtriage-portable.zip release artifact")
    if release_artifact_hashes:
        add_ready("release-artifact-hashes", "release artifact SHA256 inventory captured", "linux-package-evidence-manifest")
    else:
        add_blocking("release-artifact-hashes", "release-artifact-hashes-missing", "Release artifact hash inventory")
    if package_manifest.get("manifest_hash"):
        add_ready("linux-package-evidence-manifest", "Linux package evidence manifest hash emitted", "release-manifest")
    else:
        add_blocking(
            "linux-package-evidence-manifest",
            "linux-package-evidence-manifest-hash-missing",
            "linux-package-evidence-manifest-v1 hash",
        )
    if package_manifest.get("evidence_slot_matrix_hash") and evidence_slot_matrix.get("rows"):
        add_ready("linux-package-evidence-slot-matrix", "Evidence slot matrix rows and hash emitted", "release-manifest")
    else:
        add_blocking(
            "linux-package-evidence-slot-matrix",
            "linux-package-evidence-slot-matrix-missing",
            "release-evidence-slot-matrix-v1 rows and hash",
        )
    if workflow_manifest.get("manifest_hash"):
        add_ready("linux-package-workflow-manifest", "Linux package workflow manifest hash emitted", "release-manifest")
    else:
        add_blocking(
            "linux-package-workflow-manifest",
            "linux-package-workflow-manifest-missing",
            "linux-package-workflow-manifest-v1 hash",
        )
    if workflow_manifest.get("launcher_entries"):
        add_ready("linux-launcher-and-smoke-scripts", "Linux launcher and smoke script entries declared", "workflow-manifest")
    else:
        add_blocking(
            "linux-launcher-and-smoke-scripts",
            "linux-launcher-smoke-scripts-missing",
            "Packaged Linux launcher and smoke scripts",
        )
    if workflow_manifest.get("verification_commands"):
        add_ready("linux-verification-commands", "Linux package verification commands declared", "workflow-manifest")
    else:
        add_blocking(
            "linux-verification-commands",
            "linux-verification-commands-missing",
            "deb/rpm/AppImage install, launch, and uninstall verification commands",
        )
    if trusted_diff.get("status"):
        add_ready("trusted-diff-boundary", "Trusted Linux package smoke diff status recorded", "trusted_linux_package_diff")
    if package_evidence_slots:
        add_ready("package-slot-disclosure", "deb, rpm, AppImage, dependency, and smoke slots disclosed", "package_evidence_slots")

    if trusted_diff.get("status") != "pass":
        add_blocking(
            "trusted-linux-package-smoke-diff",
            LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
            "Trusted Linux package build and smoke evidence diff manifest",
        )
    required_external_slots = {
        "deb_build_log": ("deb-build-log-required", "Clean-container deb build log and generated package SHA256"),
        "rpm_build_log": ("rpm-build-log-required", "Clean-container rpm build log and generated package SHA256"),
        "appimage_build_log": (
            "appimage-build-log-required",
            "Clean-container AppImage build log and generated package SHA256",
        ),
        "install_uninstall_smoke": (
            "install-uninstall-smoke-required",
            "Fresh distro install, launch, smoke, and uninstall transcript",
        ),
        "dependency_resolution": (
            "dependency-resolution-proof-required",
            "Package-manager dependency resolution transcript on target distributions",
        ),
    }
    for slot_name, (blocker, required_evidence) in required_external_slots.items():
        slot = package_evidence_slots.get(slot_name) if isinstance(package_evidence_slots, Mapping) else {}
        if not isinstance(slot, Mapping) or slot.get("status") != "attached":
            add_blocking(slot_name, blocker, required_evidence)
    add_blocking(
        "clean-container-build-log",
        "clean-container-build-log-required",
        "Container image digest, build command, and package output hashes for deb/rpm/AppImage builds",
    )
    add_blocking(
        "package-signing-policy",
        "package-signing-policy-required",
        "Distro package signing policy or explicit unsigned-package limitation approved for the release",
        owner="release engineer",
    )

    blockers = sorted({str(slot.get("blocker")) for slot in blocking_slots if slot.get("blocker")})
    plan_core: dict[str, object] = {
        "profile_version": LINUX_PACKAGE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 103,
        "commercial_gap_ids": [LINUX_PACKAGE_GAP_ID],
        "commercial_claim_allowed": False,
        "reporting_boundary": (
            "Internal release artifacts prove portable payload, package evidence slots, and workflow readiness only; "
            "Linux deb/rpm/AppImage distribution claims require the blocking external build and smoke evidence."
        ),
        "supported_outputs": package_manifest.get("supported_outputs", []),
        "target_outputs": package_manifest.get("target_outputs", []),
        "release_artifact_hashes": release_artifact_hashes or [],
        "package_evidence_manifest_hash": package_manifest.get("manifest_hash"),
        "package_workflow_manifest_hash": workflow_manifest.get("manifest_hash"),
        "evidence_slot_matrix_hash": package_manifest.get("evidence_slot_matrix_hash"),
        "trusted_diff_status": trusted_diff.get("status"),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": LINUX_PACKAGE_REPORT_GRADE_BLOCKERS,
        "blockers": blockers,
    }
    plan = dict(plan_core)
    plan["validation_plan_sha256"] = stable_release_sha256(plan_core)
    return plan
