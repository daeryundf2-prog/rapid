"""Evidence records of one APK and one app-data file."""

from __future__ import annotations

import zipfile
from pathlib import Path

from ...core import collection_index
from ...core.models import ArtifactRecord
from ...core.submission import compute_hashes
from .._shared import (
    SnapshotScratchError,
    changed_source_record,
    hashed_snapshot,
    unreadable_source_record,
)
from .apk_archive import parse_apk_zip
from .app_data_profile import (
    android_app_data_category,
    android_app_data_risk_flags,
    build_android_app_data_profile,
)
from .constants import PARSER_VERSION, PROVIDER_NAME


def build_apk_record(path: Path) -> ArtifactRecord:
    resolved = path.resolve()
    try:
        try:
            with hashed_snapshot(resolved) as snapshot:
                try:
                    with snapshot.open() as stream, zipfile.ZipFile(stream) as archive:
                        parsed: dict[str, object] | None = parse_apk_zip(archive)
                # WHY: opening a ZIP raises NotImplementedError for an entry version and ValueError for a name its format flags do not allow.
                except (OSError, RuntimeError, ValueError, zipfile.BadZipFile):
                    parsed = None
        except SnapshotScratchError:
            # WHY: with no private copy for a large APK, the evidence bytes are still hashed (not parsed) so one file never ends the provider.
            with hashed_snapshot(resolved, retain=0) as snapshot:
                parsed = None
    except collection_index.ChangedDuringCollectionError:
        return changed_source_record(PROVIDER_NAME, resolved)
    except OSError as exc:
        # WHY: an unreadable APK becomes a refusal row (no digest) so the other evidence files are still collected.
        return unreadable_source_record(PROVIDER_NAME, resolved, exc)
    details: dict[str, object] = {
        "parser": "android-apk",
        "parser_version": PARSER_VERSION,
        "source_path": str(resolved),
        "source_format": "apk",
        "source_size": snapshot.size,
        "entry_name": resolved.name,
        "hashes": snapshot.hashes,
        "legal_warning": "APK triage is inventory/risk scoring only. Confirm malware or app-behavior conclusions with validated mobile/malware tooling.",
    }
    if parsed is not None:
        details.update(parsed)
    else:
        details.update(
            {
                "valid_zip": False,
                "manifest_format": "unreadable",
                "risk_flags": ["apk-not-readable"],
                "risk_score": 25,
                "validation_checks": {"valid_zip": False, "manifest_decoded": False},
            }
        )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="android-apk",
        path=str(resolved),
        supported=True,
        details=details,
    )


def build_android_app_data_record(path: Path, package: str) -> ArtifactRecord:
    resolved = path.resolve()
    stat_result = resolved.stat()
    category = android_app_data_category(path)
    app_data_profile = build_android_app_data_profile(path, package, category)
    details = {
        "parser": "android-app-data-export",
        "parser_version": PARSER_VERSION,
        "source_path": str(resolved),
        "source_format": "android-export-file",
        "source_size": stat_result.st_size,
        "source_mtime": stat_result.st_mtime,
        "hashes": compute_hashes(resolved),
        "package": package,
        "data_category": category,
        "risk_flags": android_app_data_risk_flags(path, category),
        "android_app_data_profile": app_data_profile,
        "validation_checks": {
            "package_inferred_from_path": True,
            "file_payload_parsed": False,
            "secret_values_extracted": False,
            "source_hash_present": True,
            "app_specific_schema_version_tracked": True,
            "sqlite_schema_inventory_present": bool(app_data_profile.get("sqlite_schema_inventory", {}).get("opened_readonly")),
            "sample_values_redacted": True,
            "android_artifact_matrix_present": True,
            "backup_or_filesystem_layout_classified": bool(app_data_profile.get("source_layout_profile")),
        },
        "app_schema_profile": {
            "package": package,
            "data_category": category,
            "known_schema_validated": False,
            "schema_version": "unknown-exported-file",
            "candidate_store_family": app_data_profile["candidate_store_family"],
            "sqlite_table_count": app_data_profile.get("sqlite_schema_inventory", {}).get("table_count", 0),
            "artifact_family_hints": app_data_profile.get("artifact_family_matrix", {}),
        },
        "legal_warning": "Inventory only. Do not infer app message/account contents from this row without authorized, validated app-specific parsing.",
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="android-app-data",
        path=str(resolved),
        supported=True,
        details=details,
    )
