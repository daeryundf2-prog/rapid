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
    DEPENDENCY_VULNERABILITY_MONITORING_GAP_ID,
    DEPLOYMENT_READINESS_GAP_IDS,
    DEPLOYMENT_READINESS_MANIFEST_VERSION,
    LINUX_PACKAGE_GAP_ID,
    LTS_HOTFIX_POLICY_GAP_ID,
    MACOS_NOTARIZED_PACKAGE_GAP_ID,
    MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
    RELEASE_NOTES_CHANGELOG_GAP_ID,
    SECURITY_HARDENING_REVIEW_GAP_ID,
    SUPPORT_SLA_GAP_ID,
    TRAINING_CURRICULUM_GAP_ID,
    WINDOWS_SIGNED_INSTALLER_GAP_ID,
)
from .coverage_manifests import (
    build_admin_guide_coverage_manifest,
    build_external_blocker_ledger_manifest,
    build_release_discipline_manifest,
    build_support_process_readiness_manifest,
)
from .deployment_readiness import build_deployment_readiness_manifest
from .hashing import release_artifact_hash_entry
from .package_readiness import (
    auto_update_channel_readiness,
    linux_package_readiness,
    macos_notarized_package_readiness,
    operations_documents_readiness,
    windows_signed_installer_readiness,
)


def write_json(path: Path, payload: dict[str, object]) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_release_manifest(output_dir: Path, repo: Path, commercial_readiness: dict[str, object] | None = None) -> None:
    admin_guide_coverage_manifest = build_admin_guide_coverage_manifest(repo, output_dir)
    write_json(output_dir / "admin-guide-coverage-manifest.json", admin_guide_coverage_manifest)
    support_process_readiness_manifest = build_support_process_readiness_manifest(repo, output_dir)
    write_json(output_dir / "support-process-readiness-manifest.json", support_process_readiness_manifest)
    release_discipline_manifest = build_release_discipline_manifest(repo, output_dir)
    write_json(output_dir / "release-discipline-manifest.json", release_discipline_manifest)
    external_blocker_ledger_manifest = build_external_blocker_ledger_manifest(
        admin_guide_coverage_manifest,
        support_process_readiness_manifest,
        release_discipline_manifest,
    )
    write_json(output_dir / "external-blocker-ledger-manifest.json", external_blocker_ledger_manifest)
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
            "windows_signed_installer": windows_signed_installer_readiness(artifacts),
            "macos_notarized_package": macos_notarized_package_readiness(artifacts),
            "linux_package": linux_package_readiness(artifacts),
            "auto_update_channel": auto_update_channel_readiness(update_manifest_payload),
            "operations_documents": operations_documents_readiness(
                repo,
                output_dir,
                admin_guide_coverage_manifest=admin_guide_coverage_manifest,
                support_process_readiness_manifest=support_process_readiness_manifest,
                release_discipline_manifest=release_discipline_manifest,
                external_blocker_ledger_manifest=external_blocker_ledger_manifest,
            ),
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
    write_json(deployment_readiness_path, deployment_readiness_manifest)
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
    write_json(manifest_path, manifest)


def git_value(repo: Path, args: list[str]) -> str | None:
    result = subprocess.run(
        ["git", *args], cwd=repo, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()
