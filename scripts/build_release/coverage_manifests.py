"""Admin guide, support process, release discipline and external blocker manifests."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .constants import (
    ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
    LINUX_PACKAGE_GAP_ID,
    LTS_HOTFIX_POLICY_GAP_ID,
    MACOS_NOTARIZED_PACKAGE_GAP_ID,
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS,
    RELEASE_NOTES_CHANGELOG_GAP_ID,
    SUPPORT_SLA_GAP_ID,
    WINDOWS_SIGNED_INSTALLER_GAP_ID,
)
from .hashing import stable_release_sha256


def build_admin_guide_coverage_manifest(repo: Path, output_dir: Path) -> dict[str, object]:
    document_paths = [
        "docs/rapidtriage-admin-deployment-guide.md",
        "docs/rapidtriage-security-policy.md",
        "docs/rapidtriage-release-checklist.md",
        "docs/rapidtriage-windows-quickstart.md",
        "docs/rapidtriage-macos-linux-quickstart.md",
    ]
    documents: list[dict[str, object]] = []
    corpus_parts: list[str] = []
    for rel_path in document_paths:
        path = repo / rel_path
        if not path.is_file():
            path = output_dir / rel_path
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            corpus_parts.append(text.lower())
            documents.append(
                {
                    "path": rel_path,
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "size_bytes": path.stat().st_size,
                }
            )
        else:
            documents.append({"path": rel_path, "status": "missing"})
    corpus = "\n".join(corpus_parts)
    coverage_requirements = {
        "install": ["install", "portable", "wheel"],
        "update": ["update", "reinstall", "upgrade"],
        "auth": ["auth-token", "token"],
        "network": ["localhost", "127.0.0.1", "internet"],
        "backup": ["case-backup", "backup"],
        "restore": ["case-restore", "restore"],
        "logging": ["logs", "crash-log-dir", "smoke-summary"],
        "security": ["security", "telemetry", "hardening"],
        "dependency": ["check-dependencies", "dependency", "sbom"],
        "evidence_handling": ["evidence", "hash", "reviewer bundle"],
    }
    coverage = {
        name: {
            "present": all(keyword in corpus for keyword in keywords),
            "required_keywords": keywords,
        }
        for name, keywords in coverage_requirements.items()
    }
    missing_coverage = sorted(name for name, result in coverage.items() if not result["present"])
    manifest: dict[str, object] = {
        "profile_version": "admin-guide-coverage-manifest-v1",
        "item_number": 66,
        "commercial_gap_ids": [ADMIN_DEPLOYMENT_GUIDE_GAP_ID],
        "commercial_claim_allowed": False,
        "documents": documents,
        "coverage": coverage,
        "missing_coverage": missing_coverage,
        "coverage_passed": not missing_coverage and all("sha256" in document for document in documents),
        "release_evidence_file": "admin-guide-coverage-manifest.json",
        "operator_runbook_sections": [
            "Deployment Checklist",
            "Install And Update Runbook",
            "Authentication And Network Boundary",
            "Backup, Restore, And Logging",
            "Security Hardening",
            "Evidence Handling And Handoff",
        ],
        "verification_commands": [
            "python scripts/build-release.py --output-dir release --skip-build",
            "python scripts/build-release.py --output-dir release --verify",
            "python -m unittest tests.test_rapidtriage_ops.RapidTriageOpsTests.test_build_release_script_can_assemble_portable_zip_without_building_wheel",
        ],
        "blockers": [
            "fresh-admin-deployment-proof-not-attached",
            "operator-acceptance-signoff-not-attached",
            OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[117],
        ],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_support_process_readiness_manifest(repo: Path, output_dir: Path) -> dict[str, object]:
    document_paths = [
        "docs/rapidtriage-support-sla.md",
        "docs/rapidtriage-lts-hotfix-policy.md",
        "docs/rapidtriage-security-policy.md",
        "docs/rapidtriage-release-checklist.md",
    ]
    documents: list[dict[str, object]] = []
    corpus_parts: list[str] = []
    for rel_path in document_paths:
        path = repo / rel_path
        if not path.is_file():
            path = output_dir / rel_path
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            corpus_parts.append(text.lower())
            documents.append(
                {
                    "path": rel_path,
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "size_bytes": path.stat().st_size,
                }
            )
        else:
            documents.append({"path": rel_path, "status": "missing"})
    corpus = "\n".join(corpus_parts)
    readiness_checks = {
        "severity_levels": ["sev1", "sev2", "sev3", "sev4"],
        "response_targets": ["4 business hours", "1 business day", "3 business days", "5 business days"],
        "secure_intake": ["secure evidence handling", "written authorization", "encryption", "chain-of-custody"],
        "escalation": ["forensic lead", "security issues", "emergency builds"],
        "hotfix_gates": ["fixture", "known-answer", "rollback guidance", "validation gap"],
        "release_attachments": ["release manifest", "sha256s", "validation package", "smoke test"],
    }
    checks = {
        name: {
            "present": all(keyword in corpus for keyword in keywords),
            "required_keywords": keywords,
        }
        for name, keywords in readiness_checks.items()
    }
    missing_checks = sorted(name for name, result in checks.items() if not result["present"])
    manifest: dict[str, object] = {
        "profile_version": "support-process-readiness-manifest-v1",
        "item_number": 68,
        "commercial_gap_ids": [SUPPORT_SLA_GAP_ID],
        "commercial_claim_allowed": False,
        "documents": documents,
        "readiness_checks": checks,
        "missing_checks": missing_checks,
        "coverage_passed": not missing_checks and all("sha256" in document for document in documents),
        "release_evidence_file": "support-process-readiness-manifest.json",
        "minimum_operator_evidence_before_claim": [
            "staffed support desk owner list",
            "contractual SLA or internal service commitment",
            "secure evidence intake runbook signoff",
            "emergency parser hotfix drill log",
        ],
        "blockers": [
            "staffed-support-desk-not-attached",
            "contractual-sla-evidence-not-attached",
            "secure-intake-runbook-signoff-not-attached",
            OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[114],
        ],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_release_discipline_manifest(repo: Path, output_dir: Path) -> dict[str, object]:
    document_paths = [
        "docs/rapidtriage-release-checklist.md",
        "docs/rapidtriage-release-notes-template.md",
        "docs/rapidtriage-known-limitations.md",
        "docs/rapidtriage-parser-coverage.md",
        "docs/rapidtriage-lts-hotfix-policy.md",
    ]
    documents: list[dict[str, object]] = []
    corpus_parts: list[str] = []
    for rel_path in document_paths:
        path = repo / rel_path
        if not path.is_file():
            path = output_dir / rel_path
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            corpus_parts.append(text.lower())
            documents.append(
                {
                    "path": rel_path,
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "size_bytes": path.stat().st_size,
                }
            )
        else:
            documents.append({"path": rel_path, "status": "missing"})
    corpus = "\n".join(corpus_parts)
    required_release_sections = {
        "supported_inputs_and_limits": ["supported evidence inputs", "limitations"],
        "validation_state": ["validation", "known-answer", "independent"],
        "migration_notes": ["migration notes", "migration"],
        "checksums": ["sha256s", "checksums"],
        "smoke_logs": ["smoke-summary", "smoke test"],
        "signing_status": ["signing", "notarization"],
        "hotfix_policy": ["hotfix", "rollback guidance"],
    }
    section_checks = {
        name: {
            "present": all(keyword in corpus for keyword in keywords),
            "required_keywords": keywords,
        }
        for name, keywords in required_release_sections.items()
    }
    required_files = [
        "rapidtriage-portable.zip",
        "dependency-inventory.txt",
        "packaging-plan.json",
        "packaging-plan.md",
        "rapidtriage-commercial-readiness.json",
        "rapidtriage-commercial-readiness.md",
        "update-manifest.json",
        "release-manifest.json",
        "SHA256SUMS",
    ]
    file_statuses = []
    for name in required_files:
        path = output_dir / name
        if path.is_file():
            file_statuses.append(
                {
                    "name": name,
                    "status": "present",
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "size_bytes": path.stat().st_size,
                }
            )
        elif name in {"release-manifest.json", "SHA256SUMS"}:
            file_statuses.append({"name": name, "status": "generated-after-discipline-manifest"})
        else:
            file_statuses.append({"name": name, "status": "missing"})
    missing_sections = sorted(name for name, result in section_checks.items() if not result["present"])
    missing_files = sorted(item["name"] for item in file_statuses if item["status"] == "missing")
    manifest: dict[str, object] = {
        "profile_version": "release-discipline-manifest-v1",
        "item_number": 69,
        "commercial_gap_ids": [RELEASE_NOTES_CHANGELOG_GAP_ID, LTS_HOTFIX_POLICY_GAP_ID],
        "commercial_claim_allowed": False,
        "documents": documents,
        "section_checks": section_checks,
        "required_file_statuses": file_statuses,
        "missing_sections": missing_sections,
        "missing_files": missing_files,
        "coverage_passed": not missing_sections and not missing_files and all("sha256" in document for document in documents),
        "release_evidence_file": "release-discipline-manifest.json",
        "required_external_evidence_before_claim": [
            "CI release-note gate proving migration, limits, validation state, and smoke logs are present",
            "fresh Windows smoke log",
            "fresh macOS/Linux smoke log",
            "release owner signoff",
        ],
        "blockers": [
            OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[112],
            "required-smoke-logs-not-attached",
            "release-owner-signoff-not-attached",
        ],
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest


def build_external_blocker_ledger_manifest(
    admin_guide_coverage_manifest: dict[str, object],
    support_process_readiness_manifest: dict[str, object],
    release_discipline_manifest: dict[str, object],
) -> dict[str, object]:
    blockers = [
        {
            "blocker_id": "independent-validation-not-attached",
            "category": "validation",
            "required_evidence": "Independent parser validation package, reviewer identity, corpus scope, and signed report hash",
            "owner": "validation lead",
        },
        {
            "blocker_id": "large-hardware-test-evidence-not-attached",
            "category": "performance",
            "required_evidence": "1TB/5TB/10TB benchmark logs, hardware profile, memory/p95 latency, and failure threshold notes",
            "owner": "performance QA",
        },
        {
            "blocker_id": "code-signing-not-attached",
            "category": "windows-release",
            "required_evidence": "Authenticode signature verification, timestamp authority output, and fresh Windows smoke result",
            "owner": "release engineer",
        },
        {
            "blocker_id": "notarization-not-attached",
            "category": "macos-release",
            "required_evidence": "codesign verification, notarization ticket, Gatekeeper assessment, and fresh macOS smoke result",
            "owner": "release engineer",
        },
        {
            "blocker_id": "staffed-support-not-attached",
            "category": "operations",
            "required_evidence": "Staffed support desk owner list, contractual SLA/internal service commitment, and escalation rota",
            "owner": "support lead",
        },
        {
            "blocker_id": "fresh-admin-deployment-proof-not-attached",
            "category": "deployment",
            "required_evidence": "Fresh workstation deployment transcript covering install, update, auth, backup, restore, and smoke",
            "owner": "admin",
        },
        {
            "blocker_id": "required-smoke-logs-not-attached",
            "category": "release-discipline",
            "required_evidence": "Windows and macOS/Linux smoke summaries attached to release evidence",
            "owner": "release QA",
        },
    ]
    for blocker in blockers:
        blocker["commercial_claim_blocker"] = True
    manifest: dict[str, object] = {
        "profile_version": "external-blocker-ledger-manifest-v1",
        "item_number": 70,
        "commercial_gap_ids": [
            "#81-#100",
            WINDOWS_SIGNED_INSTALLER_GAP_ID,
            MACOS_NOTARIZED_PACKAGE_GAP_ID,
            LINUX_PACKAGE_GAP_ID,
            SUPPORT_SLA_GAP_ID,
            ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
        ],
        "commercial_claim_allowed": False,
        "commercial_claim_guard": "Any blocker in this ledger prevents commercial-grade release claims.",
        "source_manifest_hashes": {
            "admin_guide_coverage": admin_guide_coverage_manifest.get("manifest_hash"),
            "support_process_readiness": support_process_readiness_manifest.get("manifest_hash"),
            "release_discipline": release_discipline_manifest.get("manifest_hash"),
        },
        "blocker_count": len(blockers),
        "blockers": blockers,
        "release_evidence_file": "external-blocker-ledger-manifest.json",
    }
    manifest["manifest_hash"] = stable_release_sha256(manifest)
    return manifest
