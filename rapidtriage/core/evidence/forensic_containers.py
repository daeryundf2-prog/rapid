"""Proprietary forensic container adapter and its vendor-export validation records."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

from ..audit import compute_sha256
from ..e01 import (
    describe_source_integrity,
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_report_grade_assessment,
    image_reportability_decision,
    image_workflow_analyst_review_profile,
    stable_manifest_sha256,
)
from .result import EvidenceAdapterResult, evidence_forensic_review

FORENSIC_CONTAINER_REPORT_GRADE_VALIDATION_PLAN_VERSION = "forensic-container-report-grade-validation-plan-v1"

FORENSIC_CONTAINER_REPORT_GRADE_BLOCKERS = (
    "proprietary-container-direct-parser-not-implemented",
    "embedded-metadata-compression-deleted-entry-validation-required",
    "vendor-export-log-required",
    "forensic-container-verified-export-manifest-required",
    "encrypted-compressed-proprietary-container-corpus-required",
    "native-parser-version-matrix-required",
)


def build_forensic_container_export_profile(source: Path) -> dict[str, object]:
    suffix = source.suffix.lower().lstrip(".") or "forensic-container"
    required_export_artifacts = [
        "original container hash",
        "vendor tool name and version",
        "export settings/log",
        "derived export root hash or manifest hash",
        "deleted/compressed/encrypted item limitation statement",
    ]
    return {
        "profile_version": "forensic-container-export-first-v1",
        "container_type": suffix,
        "source_path": str(source.resolve()),
        "direct_parser_available": False,
        "workflow": "vendor-export-first",
        "supported_internal_action": "detect-hash-guide",
        "required_export_artifacts": required_export_artifacts,
        "derived_evidence_policy": "Treat mounted/exported files as derived evidence and preserve original container plus vendor logs.",
        "native_parser_blockers": [
            "proprietary-container-direct-parser-not-implemented",
            "embedded-metadata-compression-deleted-entry-validation-required",
            "vendor-export-log-required",
        ],
        "review_status": "external-export-required",
    }


def build_forensic_container_workflow_manifest(
    *,
    source: Path,
    detected_format: str,
    source_integrity: dict[str, object] | None,
    container_export_profile: dict[str, object] | None,
    verified_export_manifest_profile: dict[str, object] | None,
) -> dict[str, object]:
    export_profile = dict(container_export_profile or {})
    manifest_profile = dict(verified_export_manifest_profile or {})
    manifest_present = bool(manifest_profile.get("manifest_present"))
    manifest_linked = manifest_profile.get("validation_status") == "manifest-linked"
    blockers = [
        "proprietary-container-direct-parser-not-implemented",
        "embedded-metadata-compression-deleted-entry-validation-required",
        "vendor-export-log-required",
        "forensic-container-verified-export-manifest-required",
    ]
    stages = [
        {
            "id": "detect-container",
            "label": "Detect proprietary forensic container",
            "status": "complete" if source.is_file() else "blocked",
            "evidence": {
                "source_path": str(source),
                "detected_format": detected_format,
                "hash_status": (source_integrity or {}).get("hash_status", "not-recorded"),
            },
        },
        {
            "id": "source-integrity",
            "label": "Source integrity preflight",
            "status": "complete" if source_integrity else "blocked",
            "evidence": {
                "sha256": (source_integrity or {}).get("sha256"),
                "hash_status": (source_integrity or {}).get("hash_status", "not-recorded"),
            },
        },
        {
            "id": "export-first-guidance",
            "label": "Vendor export-first workflow guidance",
            "status": "complete" if export_profile else "blocked",
            "evidence": {
                "workflow": export_profile.get("workflow"),
                "required_export_artifacts": list(export_profile.get("required_export_artifacts") or []),
                "derived_evidence_policy": export_profile.get("derived_evidence_policy"),
            },
        },
        {
            "id": "verified-export-manifest",
            "label": "Verified vendor export manifest sidecar",
            "status": "complete" if manifest_linked else ("review-required" if manifest_present else "blocked"),
            "evidence": {
                "manifest_present": manifest_present,
                "validation_status": manifest_profile.get("validation_status"),
                "manifest_sha256": manifest_profile.get("manifest_sha256"),
                "vendor_tool": manifest_profile.get("vendor_tool"),
                "source_hash_matches_manifest": manifest_profile.get("source_hash_matches_manifest"),
                "file_count": manifest_profile.get("file_count", 0),
                "hashed_file_count": manifest_profile.get("hashed_file_count", 0),
            },
        },
        {
            "id": "scan-derived-export",
            "label": "Scan mounted/exported derived evidence",
            "status": "ready-after-export" if manifest_linked else "blocked",
            "evidence": {
                "next_action": "Run RapidTriage against the verified vendor export folder and keep this manifest with the case.",
                "requires_original_container_retention": True,
            },
        },
        {
            "id": "report-limitations",
            "label": "Report limitation disclosure",
            "status": "complete",
            "evidence": {
                "allowed_use": "vendor-export-container-triage-pivot",
                "native_parser_complete": False,
                "direct_parser_available": bool(export_profile.get("direct_parser_available")),
            },
        },
    ]
    payload: dict[str, object] = {
        "profile_version": "forensic-container-export-workflow-manifest-v1",
        "item_number": 25,
        "gap_id": "#25",
        "workflow_goal": "Detect proprietary AD1/L01/Lx01/AFF/AFF4 containers, preserve source integrity, require vendor export evidence, link a verified export manifest when present, and block native-parser overclaims.",
        "source_ref": {
            "path": str(source),
            "detected_format": detected_format,
            "sha256": (source_integrity or {}).get("sha256"),
            "hash_status": (source_integrity or {}).get("hash_status"),
        },
        "container_export_profile": export_profile,
        "verified_export_manifest_profile": manifest_profile,
        "stages": stages,
        "large_data_controls": {
            "bounded_file_samples": len(manifest_profile.get("sample_files") or []),
            "export_manifest_file_count": manifest_profile.get("file_count", 0),
            "export_manifest_hashed_file_count": manifest_profile.get("hashed_file_count", 0),
            "scan_derived_export_with_cursor_tables": True,
            "retain_original_container": True,
        },
        "reportability_decision": image_reportability_decision(
            25,
            blockers=blockers,
            failed_validation_matrix_ids=["#25-native-commercial-parser"],
            details={
                "source_integrity": source_integrity or {},
                "image_trusted_diff": {"status": "not-attached"},
            },
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": blockers,
        "operator_next_steps": [
            "Export or mount the container with the vendor/acquisition tool and preserve logs.",
            "Place a JSON export manifest sidecar next to the container with source/export hashes and file samples.",
            "Scan the exported folder and cite both original container and derived export provenance.",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload


def build_forensic_container_report_grade_validation_plan(
    source: Path,
    *,
    detected_format: str | None = None,
    output_dir: Path | str | None = None,
    expected_export_entries: list[str] | None = None,
    source_integrity: dict[str, object] | None = None,
    container_export_profile: dict[str, object] | None = None,
    verified_export_manifest_profile: dict[str, object] | None = None,
) -> dict[str, object]:
    """Create the #25 report-grade validation handoff for export-first containers."""

    source_path = source.expanduser().resolve()
    output_root = (
        Path(output_dir).expanduser().resolve() if output_dir else Path("rapidforensic-container-validation")
    )
    container_type = detected_format or source.suffix.lower().lstrip(".") or "forensic-container"
    source_row = dict(source_integrity or {})
    if not source_row and source.is_file():
        source_row = describe_source_integrity(source)
    export_profile = dict(container_export_profile or build_forensic_container_export_profile(source_path))
    manifest_profile = dict(
        verified_export_manifest_profile
        or build_verified_export_manifest_profile(
            source_path,
            discover_forensic_container_export_manifest(source_path),
            source_integrity=source_row,
        )
    )
    manifest_present = bool(manifest_profile.get("manifest_present"))
    manifest_linked = manifest_profile.get("validation_status") == "manifest-linked"
    vendor_logged = bool(manifest_profile.get("vendor_tool") and manifest_profile.get("vendor_tool_version"))
    export_root_hashed = bool(manifest_profile.get("export_root_sha256"))
    hashed_file_count = int(manifest_profile.get("hashed_file_count") or 0)
    expected_rows = [
        {
            "id": f"expected-export-entry-{index + 1:03d}",
            "description": str(item),
            "status": "pending-trusted-comparison",
        }
        for index, item in enumerate(expected_export_entries or [])
        if str(item).strip()
    ]
    validation_commands = [
        _forensic_container_validation_command(
            "source-container-hash",
            ["rapidtriage", "e01-hash", str(source_path), "--output-dir", str(output_root / "source-hash"), "--json"],
            purpose="Compute and preserve the original proprietary container hash.",
            expected_output=str(output_root / "source-hash" / "e01-streaming-hash.json"),
        ),
        _forensic_container_validation_command(
            "evidence-preflight",
            [
                "rapidtriage",
                "evidence",
                str(source_path),
                "--output",
                str(output_root / "rapidtriage-evidence-preflight.json"),
                "--json",
            ],
            purpose="Record adapter detection, source integrity, export-first blockers, and sidecar manifest status.",
            expected_output=str(output_root / "rapidtriage-evidence-preflight.json"),
        ),
        _forensic_container_validation_command(
            "vendor-export",
            [
                "<trusted-vendor-tool>",
                "export-or-mount-read-only",
                str(source_path),
                str(output_root / "vendor-export"),
            ],
            purpose="Export or mount the proprietary container read-only with the acquisition/vendor tool and preserve the transcript.",
            expected_output=str(output_root / "vendor-export"),
            trusted_tool=True,
            status="operator-action-required",
        ),
        _forensic_container_validation_command(
            "export-manifest-author",
            [
                "<analyst>",
                "create-export-manifest-json",
                str(source_path.with_suffix(source_path.suffix + ".export-manifest.json")),
            ],
            purpose="Create the vendor export manifest sidecar with source hash, vendor version, export root hash, and exported-file hashes.",
            expected_output=str(source_path.with_suffix(source_path.suffix + ".export-manifest.json")),
            trusted_tool=True,
            status="complete" if manifest_linked else "operator-action-required",
        ),
        _forensic_container_validation_command(
            "scan-derived-export",
            [
                "rapidtriage",
                "run",
                str(output_root / "vendor-export"),
                "--mode",
                "hacking",
                "--output-dir",
                str(output_root / "derived-run"),
                "--read-only",
            ],
            purpose="Scan the vendor export as derived evidence while retaining the original container and export logs.",
            expected_output=str(output_root / "derived-run" / "rapidtriage-run.json"),
            status="ready-after-verified-export" if manifest_linked else "pending-verified-export-manifest",
        ),
        _forensic_container_validation_command(
            "trusted-workflow-diff",
            [
                "rapidtriage",
                "image-workflow-validate",
                "--item-number",
                "25",
                "--rapid-output",
                str(output_root / "rapidtriage-evidence-preflight.json"),
                "--trusted-output",
                str(output_root / "trusted-container-export.csv"),
                "--trusted-tool",
                "vendor-export-manifest",
                "--output",
                str(output_root / "container-trusted-diff.json"),
                "--json",
            ],
            purpose="Compare source hash, container type, manifest hash, and exported-file rows against trusted vendor/export references.",
            expected_output=str(output_root / "container-trusted-diff.json"),
            trusted_tool=True,
        ),
    ]
    source_hash_complete = bool(source_row.get("sha256"))
    evidence_slots = [
        {
            "id": "source-container-integrity",
            "label": "Original proprietary container hash",
            "status": "complete" if source_hash_complete else "pending-source-hash",
            "required_before_report": True,
            "sha256": source_row.get("sha256"),
        },
        {
            "id": "container-type-and-export-policy",
            "label": "Container type plus export-first policy disclosure",
            "status": "complete" if container_type and export_profile else "pending-detection",
            "required_before_report": True,
            "container_type": container_type,
            "workflow": export_profile.get("workflow"),
            "direct_parser_available": export_profile.get("direct_parser_available"),
        },
        {
            "id": "vendor-tool-version-log",
            "label": "Vendor tool name, version, and export transcript",
            "status": "complete" if vendor_logged and manifest_linked else "pending-vendor-export-log",
            "required_before_report": True,
            "vendor_tool": manifest_profile.get("vendor_tool"),
            "vendor_tool_version": manifest_profile.get("vendor_tool_version"),
        },
        {
            "id": "verified-export-manifest",
            "label": "Verified vendor export manifest sidecar",
            "status": "complete" if manifest_linked else ("review-required" if manifest_present else "missing"),
            "required_before_report": True,
            "manifest_sha256": manifest_profile.get("manifest_sha256"),
            "validation_status": manifest_profile.get("validation_status"),
            "source_hash_matches_manifest": manifest_profile.get("source_hash_matches_manifest"),
        },
        {
            "id": "derived-export-root-integrity",
            "label": "Derived export root hash",
            "status": "complete" if manifest_linked and export_root_hashed else "pending-export-root-hash",
            "required_before_report": True,
            "export_root": manifest_profile.get("export_root"),
            "export_root_sha256": manifest_profile.get("export_root_sha256"),
        },
        {
            "id": "exported-file-hash-inventory",
            "label": "Exported file hash inventory",
            "status": "complete" if manifest_linked and hashed_file_count > 0 else "pending-file-hash-inventory",
            "required_before_report": True,
            "file_count": manifest_profile.get("file_count", 0),
            "hashed_file_count": hashed_file_count,
            "sample_count": len(manifest_profile.get("sample_files") or []),
        },
        {
            "id": "trusted-vendor-export-diff",
            "label": "Trusted vendor export manifest diff",
            "status": "pending-image-workflow-validate",
            "required_before_report": True,
            "required_fields": [
                "source_sha256",
                "container_format",
                "vendor_tool",
                "vendor_tool_version",
                "export_manifest_sha256",
                "exported_file_sha256",
            ],
        },
        {
            "id": "metadata-deleted-entry-validation",
            "label": "Embedded metadata and deleted-entry validation corpus",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["live-files", "deleted-files", "compressed-items", "embedded-metadata", "vendor-log"],
        },
        {
            "id": "encrypted-compressed-container-corpus",
            "label": "Encrypted/compressed proprietary container corpus",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["plain-ad1", "encrypted-ad1", "l01-lx01", "aff-aff4", "corrupt-or-partial"],
        },
        {
            "id": "native-parser-research-track",
            "label": "Native parser/library research and version matrix",
            "status": "native-parser-required-for-commercial-grade",
            "required_before_commercial_grade": True,
            "formats": ["AD1", "L01", "Lx01", "AFF", "AFF4", "XVA"],
        },
    ]
    ready_slots = [slot["id"] for slot in evidence_slots if str(slot.get("status", "")).startswith("complete")]
    blocker_slots = [
        slot["id"]
        for slot in evidence_slots
        if slot.get("required_before_report") and not str(slot.get("status", "")).startswith("complete")
    ]
    payload: dict[str, object] = {
        "profile_version": FORENSIC_CONTAINER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 25,
        "gap_id": "#25",
        "source_path": str(source_path),
        "detected_format": container_type,
        "output_root": str(output_root),
        "status": "report-validation-blocked" if blocker_slots else "ready-for-report-review",
        "commercial_grade_ready": False,
        "expected_export_entries": expected_rows,
        "source_integrity": source_row,
        "container_export_profile": export_profile,
        "verified_export_manifest_profile": manifest_profile,
        "validation_commands": validation_commands,
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slots,
        "blocking_slot_ids": blocker_slots,
        "export_manifest_policy": {
            "sidecar_names": [
                source_path.with_suffix(source_path.suffix + ".export-manifest.json").name,
                source_path.with_suffix(source_path.suffix + ".manifest.json").name,
            ],
            "required_fields": ["vendor_tool", "vendor_tool_version", "source_sha256", "export_root_sha256", "files"],
            "sample_bound": 25,
            "treat_export_as_derived_evidence": True,
        },
        "report_claim_boundary": (
            "This plan can make one proprietary-container export workflow reviewable when all report-required slots pass; "
            "commercial-grade native AD1/L01/Lx01/AFF/AFF4/XVA claims still require native parser validation, "
            "deleted-entry/metadata corpora, encrypted/compressed corpus, and independent signoff."
        ),
        "commercial_grade_blockers": list(FORENSIC_CONTAINER_REPORT_GRADE_BLOCKERS),
        "operator_next_steps": [
            "Hash the original proprietary container and run evidence-preflight.",
            "Export or mount the container read-only with the trusted vendor/acquisition tool and preserve logs.",
            "Attach a JSON export manifest sidecar with source/export hashes, vendor version, and bounded file samples.",
            "Scan the derived export folder, then run trusted-workflow-diff before citing exported paths or hashes.",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload


def _forensic_container_validation_command(
    command_id: str,
    argv: list[str],
    *,
    purpose: str,
    expected_output: str,
    trusted_tool: bool = False,
    status: str = "pending-run",
) -> dict[str, object]:
    clean_argv = [str(item) for item in argv if str(item) != ""]
    return {
        "id": command_id,
        "argv": clean_argv,
        "command": " ".join(shlex.quote(item) for item in clean_argv),
        "purpose": purpose,
        "expected_output": expected_output,
        "status": status,
        "trusted_tool_required": trusted_tool,
    }


def discover_forensic_container_export_manifest(source: Path) -> Path | None:
    candidates = [
        source.with_suffix(source.suffix + ".export-manifest.json"),
        source.with_suffix(source.suffix + ".manifest.json"),
        source.with_name(source.name + ".export-manifest.json"),
        source.with_name(source.stem + "-export-manifest.json"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def build_verified_export_manifest_profile(
    source: Path,
    manifest_path: Path | None,
    *,
    source_integrity: dict[str, object] | None = None,
) -> dict[str, object]:
    if manifest_path is None:
        return {
            "profile_version": "forensic-container-verified-export-manifest-v1",
            "manifest_present": False,
            "validation_status": "missing",
            "required_sidecar_names": [
                source.with_suffix(source.suffix + ".export-manifest.json").name,
                source.with_suffix(source.suffix + ".manifest.json").name,
            ],
            "warnings": ["No vendor export manifest sidecar was found next to the proprietary container."],
        }
    profile: dict[str, object] = {
        "profile_version": "forensic-container-verified-export-manifest-v1",
        "manifest_present": True,
        "manifest_path": str(manifest_path.resolve()),
        "manifest_sha256": compute_sha256(manifest_path),
        "validation_status": "review-required",
        "warnings": [],
    }
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        profile.update(
            {
                "parse_status": "failed",
                "error": str(exc),
                "warnings": ["Vendor export manifest exists but could not be parsed as JSON."],
            }
        )
        return profile
    if not isinstance(payload, dict):
        profile.update({"parse_status": "failed", "warnings": ["Vendor export manifest root must be a JSON object."]})
        return profile
    files = payload.get("files") if isinstance(payload.get("files"), list) else []
    source_sha256 = str((source_integrity or {}).get("sha256") or "")
    manifest_source_sha256 = str(payload.get("source_sha256") or payload.get("original_container_sha256") or "")
    required_fields = ["vendor_tool", "vendor_tool_version", "export_root_sha256", "files"]
    missing_required = [field for field in required_fields if not payload.get(field)]
    source_hash_matches = bool(source_sha256 and manifest_source_sha256 and source_sha256.lower() == manifest_source_sha256.lower())
    profile.update(
        {
            "parse_status": "json-parsed",
            "vendor_tool": str(payload.get("vendor_tool") or ""),
            "vendor_tool_version": str(payload.get("vendor_tool_version") or ""),
            "export_root": str(payload.get("export_root") or ""),
            "export_root_sha256": str(payload.get("export_root_sha256") or ""),
            "source_sha256": manifest_source_sha256,
            "source_hash_matches_manifest": source_hash_matches,
            "file_count": len(files),
            "hashed_file_count": sum(1 for item in files if isinstance(item, dict) and item.get("sha256")),
            "missing_required_fields": missing_required,
            "validation_status": "manifest-linked" if not missing_required and source_hash_matches else "review-required",
            "sample_files": [
                {
                    "path": str(item.get("path") or item.get("relative_path") or ""),
                    "sha256": str(item.get("sha256") or ""),
                    "size": item.get("size"),
                }
                for item in files[:25]
                if isinstance(item, dict)
            ],
        }
    )
    if missing_required:
        profile["warnings"].append(f"Vendor export manifest is missing required fields: {', '.join(missing_required)}")
    if manifest_source_sha256 and not source_hash_matches:
        profile["warnings"].append("Vendor export manifest source hash does not match the detected container hash.")
    return profile


class ForensicContainerAdapter:
    name = "forensic-container"
    supported_suffixes = (".ad1", ".l01", ".lx01", ".aff", ".aff4", ".aff4-l")

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        suffix = source.suffix.lower().lstrip(".")
        report_grade = image_report_grade_assessment(
            "#25",
            [
                "proprietary-container-direct-parser-not-implemented",
                "embedded-metadata-compression-deleted-entry-validation-required",
                "vendor-export-log-required",
            ],
        )
        source_integrity = describe_source_integrity(source) if source.is_file() else None
        container_export_profile = build_forensic_container_export_profile(source) if source.is_file() and supported else None
        verified_export_manifest_profile = (
            build_verified_export_manifest_profile(
                source,
                discover_forensic_container_export_manifest(source),
                source_integrity=source_integrity,
            )
            if source.is_file() and supported
            else None
        )
        forensic_container_workflow_manifest = (
            build_forensic_container_workflow_manifest(
                source=source,
                detected_format=suffix or "forensic-container",
                source_integrity=source_integrity,
                container_export_profile=container_export_profile,
                verified_export_manifest_profile=verified_export_manifest_profile,
            )
            if source.is_file() and supported
            else None
        )
        forensic_container_validation_plan = (
            build_forensic_container_report_grade_validation_plan(
                source,
                detected_format=suffix or "forensic-container",
                source_integrity=source_integrity,
                container_export_profile=container_export_profile,
                verified_export_manifest_profile=verified_export_manifest_profile,
            )
            if source.is_file() and supported
            else None
        )
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=suffix or "forensic-container",
            supported=supported,
            can_mount=False,
            can_extract=False,
            required_tools=[],
            missing_tools=[],
            message=(
                f"{suffix.upper()} forensic container detected. Direct parsing is not implemented yet; "
                "export or mount it with the acquisition vendor/tool, then scan the resulting folder."
            ),
            support_level="detected-only",
            scan_strategy="vendor-export-first",
            next_actions=[
                f"Open the {suffix.upper()} container in its acquisition/vendor tool.",
                "Export a filesystem folder, selected logical files, or parser CSV/JSON outputs.",
                "Run RapidTriage against the exported folder and preserve the vendor export log.",
            ],
            warnings=[f"Direct {suffix.upper()} container parsing is not implemented yet."],
            external_validation_required=True,
            source_integrity=source_integrity,
            commercial_grade_ready=False,
            commercial_gap_ids=["#25"],
            report_grade_assessment=report_grade,
            forensic_review=evidence_forensic_review(
                gap_id="#25",
                artifact_goal="AD1/L01/Lx01/AFF/AFF4 container detection and verified export workflow",
                primary_evidence=[f"detected_format={suffix}", f"source={source.name}", "direct_parser=False"],
                report_grade_assessment=report_grade,
                caveats=[
                    "Direct proprietary container parsing is not implemented.",
                    "Treat vendor export output as derived evidence and retain original container hashes/logs.",
                ],
            ),
            native_capabilities={
                "container_format_detection": True,
                "source_integrity_preflight": bool(source.is_file()),
                "vendor_export_guidance": True,
                "direct_ad1_l01_lx01_aff_aff4_parser": False,
                "deleted_entry_recovery": False,
            },
            limitations=[
                f"{suffix.upper()} is adapter-detected only; direct proprietary container parsing is not implemented.",
                "RapidTriage cannot independently validate embedded metadata, compression, deleted entries, or encryption for this format.",
            ],
            fallback_guidance=[
                f"Export or mount the {suffix.upper()} with the acquisition/vendor tool in a read-only workflow.",
                "Hash the original container and exported payload, preserve vendor logs, then scan the exported folder.",
            ],
            safety_notes=["Treat vendor export output as derived evidence and retain the original container unchanged."],
            core_accuracy_gates=image_core_accuracy_gates(
                25,
                {
                    "source_path": str(source),
                    "source_integrity": source_integrity,
                    "detected_format": suffix or "forensic-container",
                    "scan_strategy": "vendor-export-first",
                    "native_vs_export_workflow": container_export_profile or {},
                    "verified_export_manifest_profile": verified_export_manifest_profile or {},
                    "fallback_guidance": [
                        f"Export or mount the {suffix.upper()} with the acquisition/vendor tool in a read-only workflow.",
                        "Hash the original container and exported payload, preserve vendor logs, then scan the exported folder.",
                    ],
                    "native_capabilities": {
                        "deleted_entry_recovery": False,
                    },
                    "warnings": [f"Direct {suffix.upper()} container parsing is not implemented yet."],
                    "limitations": [
                        "proprietary-container-direct-parser-not-implemented",
                        "embedded-metadata-compression-deleted-entry-validation-required",
                    ],
                },
            ),
            commercial_uplift_evidence=image_commercial_uplift_evidence(
                25,
                {
                    "source_path": str(source),
                    "source_integrity": source_integrity,
                    "tool_preflight": [],
                    "partition_table": [],
                    "command_history": [],
                    "warnings": [f"Direct {suffix.upper()} container parsing is not implemented yet."],
                    "limitations": [
                        "proprietary-container-direct-parser-not-implemented",
                        "embedded-metadata-compression-deleted-entry-validation-required",
                        "vendor-export-log-required",
                    ],
                    "image_report_grade_assessment": report_grade,
                    "detected_format": suffix or "forensic-container",
                    "export_manifest_sha256": (verified_export_manifest_profile or {}).get("manifest_sha256", ""),
                    "report_grade_validation_plan_sha256": (forensic_container_validation_plan or {}).get(
                        "manifest_sha256", ""
                    ),
                    "native_vs_export_workflow": container_export_profile or {},
                    "verified_export_manifest_profile": verified_export_manifest_profile or {},
                },
            ),
            container_export_profile=container_export_profile,
            verified_export_manifest_profile=verified_export_manifest_profile,
            forensic_container_workflow_manifest=forensic_container_workflow_manifest,
            forensic_container_validation_plan=forensic_container_validation_plan,
            image_analyst_review_profile=image_workflow_analyst_review_profile(
                25,
                {
                    "source_path": str(source),
                    "detected_format": suffix or "forensic-container",
                    "support_level": "detected-only",
                    "scan_strategy": "vendor-export-first",
                    "source_integrity": source_integrity,
                    "workflow_manifest": forensic_container_workflow_manifest or {},
                    "native_vs_export_workflow": container_export_profile or {},
                    "verified_export_manifest_profile": verified_export_manifest_profile or {},
                    "native_capabilities": {
                        "container_format_detection": True,
                        "source_integrity_preflight": bool(source.is_file()),
                        "vendor_export_guidance": True,
                        "direct_ad1_l01_lx01_aff_aff4_parser": False,
                        "deleted_entry_recovery": False,
                    },
                    "limitations": [
                        "proprietary-container-direct-parser-not-implemented",
                        "embedded-metadata-compression-deleted-entry-validation-required",
                        "vendor-export-log-required",
                    ],
                    "image_report_grade_assessment": report_grade,
                    "export_manifest_sha256": (verified_export_manifest_profile or {}).get("manifest_sha256", ""),
                },
            ),
        )
