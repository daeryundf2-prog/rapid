"""Windows signing evidence, installer workflow and portable mode manifests."""

from __future__ import annotations

import hashlib
import zipfile
from collections.abc import Mapping
from pathlib import Path

from .constants import (
    FUNCTIONAL_PACKAGING_BATCH_ID,
    WINDOWS_SIGNED_INSTALLER_GAP_ID,
    WINDOWS_SIGNING_REPORT_GRADE_BLOCKERS,
    WINDOWS_SIGNING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
)
from .hashing import build_release_evidence_slot_matrix, stable_release_sha256


def build_windows_signing_evidence_manifest(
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
    signing_slots = {
        "signature_log": {
            "status": "not-attached",
            "expected_material": "Get-AuthenticodeSignature output for each Windows installer artifact",
            "required_before_commercial_claim": True,
        },
        "timestamp_authority": {
            "status": "not-attached",
            "expected_material": "Trusted timestamp authority proof attached to the Authenticode signature",
            "required_before_commercial_claim": True,
        },
        "fresh_windows_smoke": {
            "status": "not-attached",
            "expected_material": "Fresh Windows 11 install/run smoke output folder and summary log",
            "required_before_commercial_claim": True,
        },
    }
    evidence_slot_matrix = build_release_evidence_slot_matrix(
        item_number=101,
        slots=signing_slots,
        artifact_hashes=release_artifact_hashes,
    )
    manifest: dict[str, object] = {
        "profile_version": "windows-signing-evidence-manifest-v1",
        "item_number": 101,
        "commercial_gap_ids": [WINDOWS_SIGNED_INSTALLER_GAP_ID],
        "commercial_claim_allowed": False,
        "target_outputs": [
            "rapidtriage-portable.zip",
            "future rapidtriage-installer.msi",
            "future rapidtriage-setup.exe",
        ],
        "release_artifact_hashes": release_artifact_hashes,
        "signing_slots": signing_slots,
        "evidence_slot_matrix": evidence_slot_matrix,
        "evidence_slot_matrix_hash": evidence_slot_matrix["matrix_hash"],
        "trusted_diff_status": trusted_diff.get("status"),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "blockers": [WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_windows_installer_workflow_manifest(
    artifacts: list[dict[str, object]],
    signing_manifest: dict[str, object],
) -> dict[str, object]:
    payload_hashes = [
        {
            "name": artifact.get("name"),
            "size_bytes": artifact.get("size_bytes"),
            "sha256": artifact.get("sha256"),
        }
        for artifact in artifacts
        if artifact.get("name") in {"rapidtriage-portable.zip", "dependency-inventory.txt", "SHA256SUMS"}
        or str(artifact.get("name") or "").endswith((".whl", ".tar.gz"))
    ]
    manifest: dict[str, object] = {
        "profile_version": "windows-installer-workflow-manifest-v1",
        "item_number": 57,
        "commercial_gap_ids": [WINDOWS_SIGNED_INSTALLER_GAP_ID],
        "commercial_claim_allowed": False,
        "target_outputs": ["rapidtriage-installer.msi", "rapidtriage-setup.exe", "rapidtriage-portable.zip"],
        "payload_hashes": payload_hashes,
        "launcher_entries": [
            "scripts/windows/start-rapidtriage.ps1",
            "scripts/windows/smoke-test-rapidtriage.ps1",
            "scripts/windows/smoke-test-rapidtriage.bat",
        ],
        "installer_workflow_steps": [
            {"step": "assemble portable payload", "status": "implemented", "owner": "build-release.py"},
            {"step": "verify SHA256SUMS", "status": "implemented", "owner": "build-release.py --verify"},
            {"step": "wrap MSI/EXE", "status": "external-tool-required", "owner": "release engineer"},
            {"step": "attach Authenticode signature", "status": "external-evidence-required", "owner": "release engineer"},
            {"step": "attach trusted timestamp", "status": "external-evidence-required", "owner": "release engineer"},
            {"step": "run fresh Windows 11 smoke", "status": "external-evidence-required", "owner": "release QA"},
        ],
        "evidence_slots": {
            "installer_wrapper_log": {
                "status": "not-attached",
                "expected_material": "MSI/EXE wrapper build transcript and installer SHA256 values",
                "required_before_commercial_claim": True,
            },
            "authenticode_signature": signing_manifest.get("signing_slots", {}).get("signature_log", {}),
            "timestamp_authority": signing_manifest.get("signing_slots", {}).get("timestamp_authority", {}),
            "fresh_windows_smoke": signing_manifest.get("signing_slots", {}).get("fresh_windows_smoke", {}),
        },
        "verification_commands": [
            "python scripts/build-release.py --output-dir release --skip-build",
            "python scripts/build-release.py --output-dir release --verify",
            "powershell -ExecutionPolicy Bypass -File scripts/windows/smoke-test-rapidtriage.ps1",
            "Get-AuthenticodeSignature .\\rapidtriage-setup.exe",
        ],
        "blockers": [
            "actual-msi-exe-wrapper-not-attached",
            "authenticode-signature-not-attached",
            "timestamp-authority-not-attached",
            "fresh-windows-11-smoke-not-attached",
            WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
        ],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_windows_signing_report_grade_validation_plan(
    *,
    signing_manifest: dict[str, object],
    workflow_manifest: dict[str, object],
    artifacts: list[dict[str, object]],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    artifact_names = {str(artifact.get("name") or "") for artifact in artifacts if artifact.get("name")}
    release_artifact_hashes = signing_manifest.get("release_artifact_hashes")
    signing_slots = signing_manifest.get("signing_slots") if isinstance(signing_manifest.get("signing_slots"), Mapping) else {}
    evidence_slot_matrix = (
        signing_manifest.get("evidence_slot_matrix")
        if isinstance(signing_manifest.get("evidence_slot_matrix"), Mapping)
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

    def add_blocking(slot_id: str, blocker: str, required_evidence: str, owner: str = "release engineer") -> None:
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
        add_ready("release-artifact-hashes", "release artifact SHA256 inventory captured", "windows-signing-evidence-manifest")
    else:
        add_blocking("release-artifact-hashes", "release-artifact-hashes-missing", "Release artifact hash inventory")
    if signing_manifest.get("manifest_hash"):
        add_ready("windows-signing-evidence-manifest", "Windows signing evidence manifest hash emitted", "release-manifest")
    else:
        add_blocking(
            "windows-signing-evidence-manifest",
            "windows-signing-evidence-manifest-hash-missing",
            "windows-signing-evidence-manifest-v1 hash",
        )
    if signing_manifest.get("evidence_slot_matrix_hash") and evidence_slot_matrix.get("rows"):
        add_ready("windows-signing-evidence-slot-matrix", "Evidence slot matrix rows and hash emitted", "release-manifest")
    else:
        add_blocking(
            "windows-signing-evidence-slot-matrix",
            "windows-signing-evidence-slot-matrix-missing",
            "release-evidence-slot-matrix-v1 rows and hash",
        )
    if workflow_manifest.get("manifest_hash"):
        add_ready("windows-installer-workflow-manifest", "Installer workflow manifest hash emitted", "release-manifest")
    else:
        add_blocking(
            "windows-installer-workflow-manifest",
            "windows-installer-workflow-manifest-missing",
            "windows-installer-workflow-manifest-v1 hash",
        )
    if workflow_manifest.get("launcher_entries"):
        add_ready("windows-launcher-and-smoke-scripts", "Windows launcher and smoke script entries declared", "workflow-manifest")
    else:
        add_blocking(
            "windows-launcher-and-smoke-scripts",
            "windows-launcher-smoke-scripts-missing",
            "Packaged Windows launcher and smoke scripts",
        )
    if workflow_manifest.get("verification_commands"):
        add_ready("windows-verification-commands", "Windows release verification commands declared", "workflow-manifest")
    else:
        add_blocking(
            "windows-verification-commands",
            "windows-verification-commands-missing",
            "Fresh Windows signing and smoke verification commands",
        )
    if trusted_diff.get("status"):
        add_ready("trusted-diff-boundary", "Trusted Windows signing diff status recorded", "trusted_windows_signing_diff")
    if signing_slots:
        add_ready("signing-slot-disclosure", "Authenticode, timestamp, and Windows smoke slots disclosed", "signing_slots")

    if trusted_diff.get("status") != "pass":
        add_blocking(
            "trusted-windows-signing-diff",
            WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
            "Trusted Authenticode signing evidence diff manifest",
        )
    required_external_slots = {
        "signature_log": (
            "authenticode-signature-required",
            "Get-AuthenticodeSignature transcript for every Windows installer artifact",
        ),
        "timestamp_authority": (
            "timestamp-authority-proof-required",
            "Timestamp authority proof bound to each Authenticode signature",
        ),
        "fresh_windows_smoke": (
            "fresh-windows-smoke-required",
            "Fresh Windows 11 install/run smoke summary and logs",
        ),
    }
    for slot_name, (blocker, required_evidence) in required_external_slots.items():
        slot = signing_slots.get(slot_name) if isinstance(signing_slots, Mapping) else {}
        if not isinstance(slot, Mapping) or slot.get("status") != "attached":
            add_blocking(slot_name, blocker, required_evidence)
    workflow_slots = workflow_manifest.get("evidence_slots") if isinstance(workflow_manifest.get("evidence_slots"), Mapping) else {}
    installer_slot = workflow_slots.get("installer_wrapper_log") if isinstance(workflow_slots, Mapping) else {}
    if not isinstance(installer_slot, Mapping) or installer_slot.get("status") != "attached":
        add_blocking(
            "installer-wrapper-log",
            "installer-wrapper-build-log-required",
            "MSI/EXE wrapper build transcript, output hashes, and installer metadata",
        )
    add_blocking(
        "certificate-chain-verification",
        "certificate-chain-verification-required",
        "Certificate chain validation transcript for the Windows signing certificate",
    )
    add_blocking(
        "windows-defender-smartscreen-review",
        "windows-defender-smartscreen-review-required",
        "Windows Defender and SmartScreen reputation/safety review notes for signed artifacts",
        owner="release QA",
    )

    blockers = sorted({str(slot.get("blocker")) for slot in blocking_slots if slot.get("blocker")})
    plan_core: dict[str, object] = {
        "profile_version": WINDOWS_SIGNING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 101,
        "commercial_gap_ids": [WINDOWS_SIGNED_INSTALLER_GAP_ID],
        "commercial_claim_allowed": False,
        "reporting_boundary": (
            "Internal release artifacts prove payload inventory, evidence-slot disclosure, and workflow readiness only; "
            "a signed Windows installer claim requires the blocking external evidence to be attached."
        ),
        "target_outputs": signing_manifest.get("target_outputs", []),
        "release_artifact_hashes": release_artifact_hashes or [],
        "signing_evidence_manifest_hash": signing_manifest.get("manifest_hash"),
        "installer_workflow_manifest_hash": workflow_manifest.get("manifest_hash"),
        "evidence_slot_matrix_hash": signing_manifest.get("evidence_slot_matrix_hash"),
        "trusted_diff_status": trusted_diff.get("status"),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": WINDOWS_SIGNING_REPORT_GRADE_BLOCKERS,
        "blockers": blockers,
    }
    plan = dict(plan_core)
    plan["validation_plan_sha256"] = stable_release_sha256(plan_core)
    return plan


def build_windows_portable_mode_manifest(output_dir: Path) -> dict[str, object]:
    portable_zip = output_dir / "rapidtriage-portable.zip"
    required_zip_entries = [
        "scripts/windows/start-rapidtriage.ps1",
        "scripts/windows/smoke-test-rapidtriage.ps1",
        "scripts/windows/smoke-test-rapidtriage.bat",
        "scripts/check-dependencies.py",
        "scripts/crash-export-smoke.py",
        "scripts/crash-redaction-review.py",
        "scripts/parser-sandbox-smoke.py",
        "scripts/security-hardening-review.py",
        "scripts/external-release-evidence-template.py",
        "scripts/hostile-evidence-containment-template.py",
        "scripts/independent-operations-evidence-template.py",
        "docs/rapidtriage-windows-quickstart.md",
        "docs/rapidtriage-fresh-machine-smoke-test.md",
    ]
    zip_entries: list[str] = []
    if portable_zip.is_file():
        with zipfile.ZipFile(portable_zip) as archive:
            zip_entries = sorted(archive.namelist())
    missing_entries = [entry for entry in required_zip_entries if entry not in zip_entries]
    manifest: dict[str, object] = {
        "profile_version": "windows-portable-mode-manifest-v1",
        "item_number": 58,
        "batch_id": FUNCTIONAL_PACKAGING_BATCH_ID,
        "target_output": "rapidtriage-portable.zip",
        "portable_zip_present": portable_zip.is_file(),
        "portable_zip_sha256": hashlib.sha256(portable_zip.read_bytes()).hexdigest() if portable_zip.is_file() else "",
        "dependency_inventory_present": (output_dir / "dependency-inventory.txt").is_file(),
        "sha256s_present": (output_dir / "SHA256SUMS").is_file(),
        "release_manifest_present": (output_dir / "release-manifest.json").is_file(),
        "required_zip_entries": required_zip_entries,
        "missing_zip_entries": missing_entries,
        "double_click_entrypoints": [
            "scripts/windows/start-rapidtriage.ps1",
            "scripts/windows/smoke-test-rapidtriage.bat",
        ],
        "preflight_commands": [
            "python scripts/check-dependencies.py --json",
            "python scripts/crash-export-smoke.py --output-dir logs/crash-export-smoke --json",
            "python scripts/crash-redaction-review.py logs/crash-export-smoke/crash-export-smoke.json --json",
            "python scripts/parser-sandbox-smoke.py --output logs/parser-sandbox-smoke.json --json",
            "python scripts/security-hardening-review.py --output logs/security-hardening-review.json --json",
            "python scripts/external-release-evidence-template.py --output logs/external-commercial-evidence.json --json",
            "python scripts/hostile-evidence-containment-template.py --output logs/hostile-evidence-containment.json --json",
            "python scripts/independent-operations-evidence-template.py --output logs/independent-operations-evidence.json --json",
            "python scripts/build-release.py --verify",
            "powershell -ExecutionPolicy Bypass -File scripts/windows/smoke-test-rapidtriage.ps1",
        ],
        "large_data_controls": {
            "evidence_storage_inside_zip": False,
            "cases_directory_placeholder": "cases/.gitkeep" in zip_entries,
            "logs_directory_placeholder": "logs/.gitkeep" in zip_entries,
            "tools_directory_placeholder": "tools/.gitkeep" in zip_entries,
            "optional_forensic_tools_preflighted": True,
        },
        "commercial_blockers": [
            "fresh-windows-portable-smoke-not-attached",
            "clean-windows-no-developer-tools-smoke-not-attached",
        ],
        "validation_status": "implemented-usable-external-smoke-required",
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest
