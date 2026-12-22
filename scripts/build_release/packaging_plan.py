"""packaging-plan.json and its Markdown rendering."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .constants import (
    AUTO_UPDATE_CHANNEL_GAP_ID,
    LINUX_PACKAGE_GAP_ID,
    LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
    MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
    MACOS_NOTARIZED_PACKAGE_GAP_ID,
    WINDOWS_SIGNED_INSTALLER_GAP_ID,
    WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
)
from .hashing import WINDOWS_BUNDLE_NAME
from .packaging_gates import (
    missing_release_packaging_trusted_diff,
    release_packaging_core_accuracy_gate,
    release_packaging_functional_priority_profile,
)
from .windows import build_windows_portable_mode_manifest


def write_packaging_plan(output_dir: Path) -> None:
    windows_portable_mode_manifest = build_windows_portable_mode_manifest(output_dir)
    plan = {
        "name": "rapidtriage-packaging-plan",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commercial_gap_ids": [
            WINDOWS_SIGNED_INSTALLER_GAP_ID,
            MACOS_NOTARIZED_PACKAGE_GAP_ID,
            LINUX_PACKAGE_GAP_ID,
            AUTO_UPDATE_CHANNEL_GAP_ID,
        ],
        "local_outputs": {
            "portable_zip": {
                "path": windows_portable_mode_manifest["portable_zip"] or WINDOWS_BUNDLE_NAME,
                "status": "generated" if windows_portable_mode_manifest["portable_zip_present"] else "not-built",
                "verification": ["SHA256SUMS", "release-manifest.json", "fresh-machine smoke test"],
                "functional_priority_profile": release_packaging_functional_priority_profile("portable"),
                "windows_portable_mode_manifest": windows_portable_mode_manifest,
                "windows_portable_mode_manifest_hash": windows_portable_mode_manifest["manifest_hash"],
            },
            "python_distribution": {
                "status": "generated-when-build-enabled",
                "outputs": ["wheel", "sdist"],
                "verification": ["pip install smoke test", "dependency-inventory.txt"],
            },
            "update_manifest": {
                "path": "update-manifest.json",
                "status": "manual-channel-generated",
                "commercial_gap_ids": [AUTO_UPDATE_CHANNEL_GAP_ID],
                "enterprise_disable": True,
            },
        },
        "platform_packages": {
            "windows": {
                "commercial_gap_ids": [WINDOWS_SIGNED_INSTALLER_GAP_ID],
                "core_accuracy_gates": release_packaging_core_accuracy_gate(101),
                "functional_priority_profile": release_packaging_functional_priority_profile("windows"),
                "target_outputs": ["msi", "exe"],
                "current_status": "external-signing-required",
                "trusted_packaging_diff": missing_release_packaging_trusted_diff(101),
                "blockers": [WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101],
                "build_steps": [
                    "Build the Windows bundle with scripts/build-windows-bundle.py.",
                    "Wrap the bundle with the selected Windows installer tool.",
                    "Sign installer with Authenticode and trusted timestamp authority.",
                    "Run scripts/windows smoke test on a fresh Windows host.",
                ],
                "required_evidence": [
                    "Get-AuthenticodeSignature output",
                    "installer SHA256",
                    "timestamp authority proof",
                    "fresh Windows smoke folder",
                ],
            },
            "macos": {
                "commercial_gap_ids": [MACOS_NOTARIZED_PACKAGE_GAP_ID],
                "core_accuracy_gates": release_packaging_core_accuracy_gate(102),
                "functional_priority_profile": release_packaging_functional_priority_profile("macos"),
                "target_outputs": ["pkg", "dmg"],
                "current_status": "external-codesign-notarization-required",
                "trusted_packaging_diff": missing_release_packaging_trusted_diff(102),
                "blockers": [MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102],
                "build_steps": [
                    "Build wheel/sdist with scripts/build-release.py.",
                    "Wrap launcher and payload into pkg/dmg with hardened runtime settings where applicable.",
                    "Codesign package/app and submit for Apple notarization.",
                    "Run Gatekeeper assessment and macOS smoke test on a fresh host.",
                ],
                "required_evidence": [
                    "codesign --verify output",
                    "notarytool submission status",
                    "spctl Gatekeeper assessment",
                    "fresh macOS smoke folder",
                ],
            },
            "linux": {
                "commercial_gap_ids": [LINUX_PACKAGE_GAP_ID],
                "core_accuracy_gates": release_packaging_core_accuracy_gate(103),
                "functional_priority_profile": release_packaging_functional_priority_profile("linux"),
                "target_outputs": ["deb", "rpm", "AppImage"],
                "current_status": "wheel-ready-package-wrapper-pending",
                "trusted_packaging_diff": missing_release_packaging_trusted_diff(103),
                "blockers": [LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103],
                "build_steps": [
                    "Build wheel/sdist with scripts/build-release.py.",
                    "Generate distro package metadata from pyproject and dependency inventory.",
                    "Build deb/rpm/AppImage in clean containers.",
                    "Run install/uninstall and web smoke tests on target distributions.",
                ],
                "required_evidence": [
                    "package manager install logs",
                    "package SHA256",
                    "dependency resolution log",
                    "fresh Linux smoke folder",
                ],
            },
        },
        "release_gates": [
            "Do not claim signed Windows installer until Authenticode evidence is attached.",
            "Do not claim notarized macOS package until notary and Gatekeeper evidence is attached.",
            "Do not claim Linux package support beyond wheel/sdist until deb/rpm/AppImage smoke evidence is attached.",
            "Do not enable public auto-update until artifacts are hosted, signed, and rollback-tested.",
        ],
    }
    (output_dir / "packaging-plan.json").write_text(json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output_dir / "packaging-plan.md").write_text(render_packaging_plan_markdown(plan), encoding="utf-8")


def render_packaging_plan_markdown(plan: dict[str, object]) -> str:
    lines = [
        "# RapidTriage Packaging Plan",
        "",
        f"- Generated at: `{plan.get('generated_at', '')}`",
        "",
        "## Platform Packages",
        "",
    ]
    platform_packages = plan.get("platform_packages")
    if isinstance(platform_packages, dict):
        for name, payload in platform_packages.items():
            if not isinstance(payload, dict):
                continue
            lines.extend(
                [
                    f"### {name}",
                    "",
                    f"- Status: `{payload.get('current_status', '')}`",
                    f"- Targets: `{', '.join(payload.get('target_outputs', []))}`",
                    "- Required evidence:",
                    *[f"  - {item}" for item in payload.get("required_evidence", [])],
                    "",
                ]
            )
    lines.extend(["## Release Gates", ""])
    lines.extend(f"- {item}" for item in plan.get("release_gates", []))
    return "\n".join(lines) + "\n"
