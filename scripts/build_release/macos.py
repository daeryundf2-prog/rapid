"""macOS notarization evidence and package workflow manifests."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import (
    MACOS_NOTARIZATION_REPORT_GRADE_BLOCKERS,
    MACOS_NOTARIZATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
    MACOS_NOTARIZED_PACKAGE_GAP_ID,
)
from .hashing import build_release_evidence_slot_matrix, stable_release_sha256


def build_macos_notarization_evidence_manifest(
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
    notarization_slots = {
        "codesign_verification": {
            "status": "not-attached",
            "expected_material": "codesign --verify --deep --strict output for each macOS package/app artifact",
            "required_before_commercial_claim": True,
        },
        "notarytool_submission": {
            "status": "not-attached",
            "expected_material": "Apple notarytool submission ID, status, and ticket proof",
            "required_before_commercial_claim": True,
        },
        "gatekeeper_assessment": {
            "status": "not-attached",
            "expected_material": "spctl Gatekeeper assessment output on a clean macOS host",
            "required_before_commercial_claim": True,
        },
        "fresh_macos_smoke": {
            "status": "not-attached",
            "expected_material": "Fresh macOS install/run smoke output folder and summary log",
            "required_before_commercial_claim": True,
        },
    }
    evidence_slot_matrix = build_release_evidence_slot_matrix(
        item_number=102,
        slots=notarization_slots,
        artifact_hashes=release_artifact_hashes,
    )
    manifest: dict[str, object] = {
        "profile_version": "macos-notarization-evidence-manifest-v1",
        "item_number": 102,
        "commercial_gap_ids": [MACOS_NOTARIZED_PACKAGE_GAP_ID],
        "commercial_claim_allowed": False,
        "target_outputs": [
            "future rapidtriage.pkg",
            "future rapidtriage.dmg",
        ],
        "release_artifact_hashes": release_artifact_hashes,
        "notarization_slots": notarization_slots,
        "evidence_slot_matrix": evidence_slot_matrix,
        "evidence_slot_matrix_hash": evidence_slot_matrix["matrix_hash"],
        "trusted_diff_status": trusted_diff.get("status"),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "blockers": [MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_macos_package_workflow_manifest(
    artifacts: list[dict[str, object]],
    notarization_manifest: dict[str, object],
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
        "profile_version": "macos-package-workflow-manifest-v1",
        "item_number": 59,
        "commercial_gap_ids": [MACOS_NOTARIZED_PACKAGE_GAP_ID],
        "commercial_claim_allowed": False,
        "target_outputs": ["rapidtriage.pkg", "rapidtriage.dmg", "rapidtriage-portable.zip"],
        "payload_hashes": payload_hashes,
        "launcher_entries": [
            "scripts/start-rapidtriage.sh",
            "scripts/smoke-test-rapidtriage.sh",
        ],
        "package_workflow_steps": [
            {"step": "assemble portable payload", "status": "implemented", "owner": "build-release.py"},
            {"step": "wrap pkg/dmg", "status": "external-tool-required", "owner": "release engineer"},
            {"step": "codesign app/package", "status": "external-evidence-required", "owner": "release engineer"},
            {"step": "submit notarization", "status": "external-evidence-required", "owner": "release engineer"},
            {"step": "run Gatekeeper assessment", "status": "external-evidence-required", "owner": "release QA"},
            {"step": "run fresh macOS smoke", "status": "external-evidence-required", "owner": "release QA"},
        ],
        "evidence_slots": {
            "pkg_dmg_build_log": {
                "status": "not-attached",
                "expected_material": "pkg/dmg wrapper build transcript plus package SHA256 values",
                "required_before_commercial_claim": True,
            },
            "codesign_verification": notarization_manifest.get("notarization_slots", {}).get("codesign_verification", {}),
            "notarization_ticket": notarization_manifest.get("notarization_slots", {}).get("notarization_ticket", {}),
            "gatekeeper_assessment": notarization_manifest.get("notarization_slots", {}).get("gatekeeper_assessment", {}),
        },
        "verification_commands": [
            "python scripts/build-release.py --output-dir release --skip-build",
            "pkgutil --check-signature rapidtriage.pkg",
            "codesign --verify --deep --strict rapidtriage.app",
            "spctl --assess --type open --verbose rapidtriage.dmg",
            "xcrun notarytool history",
        ],
        "blockers": [
            "actual-pkg-dmg-wrapper-not-attached",
            "codesign-verification-not-attached",
            "notarization-ticket-not-attached",
            "gatekeeper-assessment-not-attached",
            MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
        ],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_macos_notarization_report_grade_validation_plan(
    *,
    notarization_manifest: dict[str, object],
    workflow_manifest: dict[str, object],
    artifacts: list[dict[str, object]],
    trusted_diff: dict[str, object],
) -> dict[str, object]:
    artifact_names = {str(artifact.get("name") or "") for artifact in artifacts if artifact.get("name")}
    release_artifact_hashes = notarization_manifest.get("release_artifact_hashes")
    notarization_slots = (
        notarization_manifest.get("notarization_slots")
        if isinstance(notarization_manifest.get("notarization_slots"), Mapping)
        else {}
    )
    evidence_slot_matrix = (
        notarization_manifest.get("evidence_slot_matrix")
        if isinstance(notarization_manifest.get("evidence_slot_matrix"), Mapping)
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
        add_ready(
            "release-artifact-hashes",
            "release artifact SHA256 inventory captured",
            "macos-notarization-evidence-manifest",
        )
    else:
        add_blocking("release-artifact-hashes", "release-artifact-hashes-missing", "Release artifact hash inventory")
    if notarization_manifest.get("manifest_hash"):
        add_ready(
            "macos-notarization-evidence-manifest",
            "macOS notarization evidence manifest hash emitted",
            "release-manifest",
        )
    else:
        add_blocking(
            "macos-notarization-evidence-manifest",
            "macos-notarization-evidence-manifest-hash-missing",
            "macos-notarization-evidence-manifest-v1 hash",
        )
    if notarization_manifest.get("evidence_slot_matrix_hash") and evidence_slot_matrix.get("rows"):
        add_ready("macos-notarization-evidence-slot-matrix", "Evidence slot matrix rows and hash emitted", "release-manifest")
    else:
        add_blocking(
            "macos-notarization-evidence-slot-matrix",
            "macos-notarization-evidence-slot-matrix-missing",
            "release-evidence-slot-matrix-v1 rows and hash",
        )
    if workflow_manifest.get("manifest_hash"):
        add_ready("macos-package-workflow-manifest", "macOS package workflow manifest hash emitted", "release-manifest")
    else:
        add_blocking(
            "macos-package-workflow-manifest",
            "macos-package-workflow-manifest-missing",
            "macos-package-workflow-manifest-v1 hash",
        )
    if workflow_manifest.get("launcher_entries"):
        add_ready("macos-launcher-and-smoke-scripts", "macOS launcher and smoke script entries declared", "workflow-manifest")
    else:
        add_blocking(
            "macos-launcher-and-smoke-scripts",
            "macos-launcher-smoke-scripts-missing",
            "Packaged macOS launcher and smoke scripts",
        )
    if workflow_manifest.get("verification_commands"):
        add_ready("macos-verification-commands", "macOS release verification commands declared", "workflow-manifest")
    else:
        add_blocking(
            "macos-verification-commands",
            "macos-verification-commands-missing",
            "codesign, notarytool, Gatekeeper, and smoke verification commands",
        )
    if trusted_diff.get("status"):
        add_ready("trusted-diff-boundary", "Trusted macOS notarization diff status recorded", "trusted_macos_notarization_diff")
    if notarization_slots:
        add_ready("notarization-slot-disclosure", "codesign, notarytool, Gatekeeper, and smoke slots disclosed", "notarization_slots")

    if trusted_diff.get("status") != "pass":
        add_blocking(
            "trusted-macos-notarization-diff",
            MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
            "Trusted macOS notarization evidence diff manifest",
        )
    required_external_slots = {
        "codesign_verification": (
            "codesign-verification-required",
            "codesign --verify --deep --strict transcript for macOS artifacts",
        ),
        "notarytool_submission": (
            "notarytool-submission-proof-required",
            "Apple notarytool submission ID, status, and log transcript",
        ),
        "gatekeeper_assessment": (
            "gatekeeper-assessment-required",
            "spctl Gatekeeper assessment transcript on a clean macOS host",
        ),
        "fresh_macos_smoke": (
            "fresh-macos-smoke-required",
            "Fresh macOS install/run smoke summary and logs",
        ),
    }
    for slot_name, (blocker, required_evidence) in required_external_slots.items():
        slot = notarization_slots.get(slot_name) if isinstance(notarization_slots, Mapping) else {}
        if not isinstance(slot, Mapping) or slot.get("status") != "attached":
            add_blocking(slot_name, blocker, required_evidence)
    workflow_slots = workflow_manifest.get("evidence_slots") if isinstance(workflow_manifest.get("evidence_slots"), Mapping) else {}
    wrapper_slot = workflow_slots.get("pkg_dmg_build_log") if isinstance(workflow_slots, Mapping) else {}
    if not isinstance(wrapper_slot, Mapping) or wrapper_slot.get("status") != "attached":
        add_blocking(
            "pkg-dmg-wrapper-log",
            "pkg-dmg-wrapper-build-log-required",
            "pkg/dmg wrapper build transcript, output hashes, and package metadata",
        )
    add_blocking(
        "notarization-ticket-staple",
        "notarization-ticket-staple-required",
        "Stapled notarization ticket proof or accepted equivalent release policy",
    )
    add_blocking(
        "apple-developer-id-certificate",
        "apple-developer-id-certificate-required",
        "Apple Developer ID certificate identity and chain verification transcript",
    )

    blockers = sorted({str(slot.get("blocker")) for slot in blocking_slots if slot.get("blocker")})
    plan_core: dict[str, object] = {
        "profile_version": MACOS_NOTARIZATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 102,
        "commercial_gap_ids": [MACOS_NOTARIZED_PACKAGE_GAP_ID],
        "commercial_claim_allowed": False,
        "reporting_boundary": (
            "Internal release artifacts prove payload inventory, evidence-slot disclosure, and workflow readiness only; "
            "a notarized macOS package claim requires the blocking external Apple signing/notarization evidence."
        ),
        "target_outputs": notarization_manifest.get("target_outputs", []),
        "release_artifact_hashes": release_artifact_hashes or [],
        "notarization_evidence_manifest_hash": notarization_manifest.get("manifest_hash"),
        "package_workflow_manifest_hash": workflow_manifest.get("manifest_hash"),
        "evidence_slot_matrix_hash": notarization_manifest.get("evidence_slot_matrix_hash"),
        "trusted_diff_status": trusted_diff.get("status"),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": MACOS_NOTARIZATION_REPORT_GRADE_BLOCKERS,
        "blockers": blockers,
    }
    plan = dict(plan_core)
    plan["validation_plan_sha256"] = stable_release_sha256(plan_core)
    return plan
