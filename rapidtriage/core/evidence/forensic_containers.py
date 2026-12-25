"""Proprietary forensic container adapter and its vendor-export manifest."""

from __future__ import annotations

import json
from pathlib import Path

from ..audit import compute_sha256
from ..e01 import describe_source_integrity
from .result import EvidenceAdapterResult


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
        "workflow": "vendor-export-first",
        "required_export_artifacts": required_export_artifacts,
        "derived_evidence_policy": "Treat mounted/exported files as derived evidence and preserve original container plus vendor logs.",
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
        detected_format = suffix or "forensic-container"
        source_integrity = describe_source_integrity(source) if source.is_file() else None
        container_export_profile = None
        verified_export_manifest_profile = None
        if source.is_file() and supported:
            container_export_profile = build_forensic_container_export_profile(source)
            verified_export_manifest_profile = build_verified_export_manifest_profile(
                source,
                discover_forensic_container_export_manifest(source),
                source_integrity=source_integrity,
            )
        warnings = [f"Direct {suffix.upper()} container parsing is not implemented yet."]
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=detected_format,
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
            warnings=warnings,
            source_integrity=source_integrity,
            limitations=[
                f"{suffix.upper()} is adapter-detected only; direct proprietary container parsing is not implemented.",
                "RapidTriage cannot independently validate embedded metadata, compression, deleted entries, or encryption for this format.",
            ],
            fallback_guidance=[
                f"Export or mount the {suffix.upper()} with the acquisition/vendor tool in a read-only workflow.",
                "Hash the original container and exported payload, preserve vendor logs, then scan the exported folder.",
            ],
            safety_notes=["Treat vendor export output as derived evidence and retain the original container unchanged."],
            container_export_profile=container_export_profile,
            verified_export_manifest_profile=verified_export_manifest_profile,
        )
