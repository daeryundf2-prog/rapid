"""Writes the release validation package: checks to attach, known answers, reviewer report and tool versions."""

from __future__ import annotations

import platform
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

from ..audit import compute_sha256
from ..docs import write_result
from .constants import ValidationError, now_iso
from .known_answer import build_known_answer_validation

VALIDATION_JSON_NAME = "rapidtriage-validation-package.json"
VALIDATION_MARKDOWN_NAME = "rapidtriage-validation-report.md"
VALIDATION_ARTIFACTS_NAME = "rapidtriage-validation-artifacts.json"
INDEPENDENT_REPORT_SECTIONS = (
    "scope and datasets",
    "tool version and commit",
    "known-answer pass/fail table",
    "false positive/false negative notes",
    "legal/report wording review",
)
KNOWN_LIMITS = [
    "RapidTriage is a triage and review tool, not a replacement for a full forensic suite.",
    "Acquisition, signed installers and legal validation need processes outside this program.",
    "Some direct image formats are detected but must be mounted or exported before scanning.",
    "OCR, perceptual hashing, APK risk flags, memory imports and cloud imports are analyst triage aids.",
    "Writing this package does not prove that the listed checks were run; attach their output.",
]
EXTERNAL_TOOLS = (
    ("python", (sys.executable, "--version")),
    ("ewfmount", ("ewfmount", "-V")),
    ("mmls", ("mmls", "-V")),
    ("tsk_recover", ("tsk_recover", "-V")),
    ("qemu-img", ("qemu-img", "--version")),
    ("tesseract", ("tesseract", "--version")),
)


def build_validation_package(
    *,
    output_dir: Path,
    overwrite: bool = False,
    known_answer_manifest: Path | None = None,
    independent_report: Path | None = None,
) -> dict[str, object]:
    output_dir = output_dir.expanduser().resolve()
    if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
        raise ValidationError(f"validation output directory is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / VALIDATION_JSON_NAME
    markdown_path = output_dir / VALIDATION_MARKDOWN_NAME
    artifacts_path = output_dir / VALIDATION_ARTIFACTS_NAME
    known_answer = build_known_answer_validation(known_answer_manifest)
    payload: dict[str, object] = {
        "command": "validation",
        "generated_at": now_iso(),
        "platform": platform.platform(),
        "status": package_status(str(known_answer["status"])),
        "commercial_claim_allowed": False,
        "output_dir": str(output_dir),
        "outputs": {
            "json": str(json_path),
            "markdown": str(markdown_path),
            "artifact_manifest": str(artifacts_path),
        },
        "checks": build_validation_checks(),
        "known_answer_validation": known_answer,
        "independent_validation_report": build_independent_validation_report(independent_report),
        "external_tool_versions": build_external_tool_versions(),
        "known_limits": KNOWN_LIMITS,
    }
    write_result(payload, json_path)
    markdown_path.write_text(render_validation_markdown(payload), encoding="utf-8")
    artifacts = [
        {"name": path.name, "path": str(path), "sha256": compute_sha256(path), "size_bytes": path.stat().st_size}
        for path in (json_path, markdown_path)
    ]
    write_result({"artifact_count": len(artifacts), "artifacts": artifacts}, artifacts_path)
    return payload


def package_status(known_answer_status: str) -> str:
    """``release-validation-package-ready`` unless an attached known answer failed or is open.

    The release scripts gate on this value (``scripts/verify-release-evidence.py``). A package
    without a known-answer manifest is still ready; its ``known_answer_validation`` says so.
    """
    if known_answer_status not in {"not-provided", "all-passed"}:
        return "known-answer-results-open"
    return "release-validation-package-ready"


def build_independent_validation_report(report_path: Path | None) -> dict[str, object]:
    """Path, hash and missing sections of the reviewer's report; the report itself is not judged."""
    if report_path is None:
        return {"status": "not-attached", "report_path": "", "sha256": "", "missing_sections": list(INDEPENDENT_REPORT_SECTIONS)}
    resolved = report_path.expanduser().resolve()
    if not resolved.is_file():
        raise ValidationError(f"independent validation report not found: {resolved}")
    text = resolved.read_text(encoding="utf-8", errors="ignore").lower()
    return {
        "status": "attached",
        "report_path": str(resolved),
        "sha256": compute_sha256(resolved),
        "size_bytes": resolved.stat().st_size,
        "missing_sections": [section for section in INDEPENDENT_REPORT_SECTIONS if section not in text],
    }


def build_external_tool_versions() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for name, (executable, *arguments) in EXTERNAL_TOOLS:
        path = shutil.which(executable)
        row: dict[str, object] = {
            "name": name,
            "available": path is not None,
            "path": path or "",
            "command": " ".join([path or executable, *arguments]),
            "return_code": None,
            "version_output": "",
            "capture_error": "" if path else "not-found",
        }
        if path:
            try:
                completed = subprocess.run(
                    [path, *arguments],
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                )
                row["return_code"] = completed.returncode
                row["version_output"] = "\n".join((completed.stdout or "").strip().splitlines()[:3])
            except (OSError, subprocess.SubprocessError) as exc:
                row["capture_error"] = str(exc)
        rows.append(row)
    return rows


def render_validation_markdown(payload: Mapping[str, object]) -> str:
    known_answer = payload["known_answer_validation"]
    independent = payload["independent_validation_report"]
    lines = [
        "# Rapid Release Validation Package",
        "",
        f"- Generated at: `{payload['generated_at']}`",
        f"- Platform: `{payload['platform']}`",
        f"- Status: `{payload['status']}`",
        "",
        "## Checks To Attach",
        "",
        *(
            f"- `{item['id']}` ({'required' if item['required_for_release'] else 'operator-owned'}): {item['evidence']}"
            for item in payload["checks"]
        ),
        "",
        "## Known-Answer Validation",
        "",
        f"- Status: `{known_answer['status']}`",
        f"- Datasets: `{known_answer['dataset_count']}`",
        *(f"- `{item['id']}` ({item['source']}): `{item['status']}`" for item in known_answer["datasets"]),
        *(f"- Open: `{blocker}`" for blocker in known_answer["blockers"]),
        "",
        "## Independent Validation Report",
        "",
        f"- Status: `{independent['status']}`",
    ]
    if independent["report_path"]:
        lines += [f"- Report: `{independent['report_path']}`", f"- SHA256: `{independent['sha256']}`"]
    lines += [
        "",
        "## External Tool Versions",
        "",
        *(
            f"- `{item['name']}`: {'available' if item['available'] else 'missing'}; "
            f"`{item['version_output'] or item['capture_error']}`"
            for item in payload["external_tool_versions"]
        ),
        "",
        "## Known Limits",
        "",
        *(f"- {item}" for item in payload["known_limits"]),
        "",
    ]
    return "\n".join(lines)


def build_validation_checks() -> list[dict[str, object]]:
    return [
        {
            "id": "unit-tests",
            "category": "quality",
            "status": "required",
            "evidence": "Full Python unittest output for the release commit.",
            "required_for_release": True,
        },
        {
            "id": "build-artifacts",
            "category": "packaging",
            "status": "required",
            "evidence": "Wheel/sdist build output and portable ZIP smoke result.",
            "required_for_release": True,
        },
        {
            "id": "windows-code-signing",
            "category": "packaging",
            "status": "operator-owned",
            "evidence": "Authenticode signature verification output for Windows executable/installers, including certificate subject, timestamp, and SHA256.",
            "required_for_release": False,
        },
        {
            "id": "macos-notarization",
            "category": "packaging",
            "status": "operator-owned",
            "evidence": "macOS codesign verification, notarization ticket/staple output, Gatekeeper assessment, and package SHA256.",
            "required_for_release": False,
        },
        {
            "id": "release-checksums-sbom",
            "category": "supply-chain",
            "status": "required",
            "evidence": "Release artifact SHA256SUMS, dependency lock/build metadata, and SBOM or dependency inventory.",
            "required_for_release": True,
        },
        {
            "id": "fresh-machine-smoke",
            "category": "usability",
            "status": "required",
            "evidence": "Windows and macOS checklist run from docs/rapidtriage-fresh-machine-smoke-test.md.",
            "required_for_release": True,
        },
        {
            "id": "sample-case",
            "category": "workflow",
            "status": "required",
            "evidence": "rapidtriage sample --run output with run summary, report, and searchable results.",
            "required_for_release": True,
        },
        {
            "id": "benchmark",
            "category": "performance",
            "status": "required",
            "evidence": "rapidtriage benchmark JSON/Markdown attached to release notes.",
            "required_for_release": True,
        },
        {
            "id": "parser-coverage",
            "category": "forensic-coverage",
            "status": "required",
            "evidence": "docs/rapidtriage-parser-coverage.md and deterministic parser fixture tests.",
            "required_for_release": True,
        },
        {
            "id": "known-limitations",
            "category": "trust",
            "status": "required",
            "evidence": "docs/rapidtriage-known-limitations.md reviewed for the release version.",
            "required_for_release": True,
        },
        {
            "id": "chain-of-custody",
            "category": "evidence",
            "status": "required",
            "evidence": "Submission bundle hash manifest, audit events, source paths, and review decisions.",
            "required_for_release": True,
        },
        {
            "id": "security-posture",
            "category": "security",
            "status": "required",
            "evidence": "Localhost default, remote auth-token requirement, path handling tests, and release notes warning.",
            "required_for_release": True,
        },
        {
            "id": "support-readiness",
            "category": "operations",
            "status": "operator-owned",
            "evidence": "Support contact, triage SLA, training material, escalation process, and emergency parser-fix policy for deployed users.",
            "required_for_release": False,
        },
    ]
