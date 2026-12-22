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
from .apk_archive import apk_blockers, parse_apk_zip
from .apk_manifests import (
    build_android_apk_deep_analysis_manifest,
    build_android_apk_report_grade_validation_plan,
)
from .app_data_manifests import (
    build_android_app_data_deep_parser_manifest,
    build_android_app_data_report_grade_validation_plan,
)
from .app_data_profile import (
    android_app_data_category,
    android_app_data_risk_flags,
    build_android_app_data_profile,
)
from .constants import ANDROID_NATIVE_CAPABILITIES, PARSER_VERSION, PROVIDER_NAME
from .parser_manifest import build_android_parser_manifest
from .reporting import (
    android_commercial_uplift_evidence,
    android_core_accuracy_gates,
    android_forensic_review,
    android_report_grade_assessment,
    android_validation_matrix,
    build_android_analyst_review_profile,
)


def build_apk_record(path: Path) -> ArtifactRecord:
    resolved = path.resolve()
    try:
        try:
            with hashed_snapshot(resolved) as snapshot:
                try:
                    with snapshot.open() as stream, zipfile.ZipFile(stream) as archive:
                        parsed: dict[str, object] | None = parse_apk_zip(archive)
                except (OSError, zipfile.BadZipFile):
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
        "commercial_grade_ready": False,
        "commercial_gap_ids": ["#30"],
        "android_native_capabilities": dict(ANDROID_NATIVE_CAPABILITIES),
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
                "validation_checks": {"valid_zip": False, "manifest_decoded": False, "commercial_validation_corpus": False},
                "android_validation_matrix": android_validation_matrix(
                    {"valid_zip": False, "manifest_decoded": False, "commercial_validation_corpus": False}
                ),
                "android_report_grade_assessment": android_report_grade_assessment(["#30"]),
                "commercial_grade_blockers": apk_blockers(),
                "core_accuracy_gates": android_core_accuracy_gates(30, details),
                "forensic_review": android_forensic_review(
                    gap_ids=["#30"],
                    artifact_goal="Android APK ZIP/manifest/permission/component/string-pivot triage",
                    primary_evidence=[
                        f"package={details.get('package', '')}",
                        f"entry_name={resolved.name}",
                        "valid_zip=False",
                    ],
                ),
            }
        )
    details["android_apk_deep_analysis_manifest"] = build_android_apk_deep_analysis_manifest(details)
    details["android_apk_deep_analysis_manifest_hash"] = details["android_apk_deep_analysis_manifest"][
        "manifest_sha256"
    ]
    details["android_parser_manifest"] = build_android_parser_manifest(details)
    details["android_parser_manifest_hash"] = details["android_parser_manifest"]["manifest_sha256"]
    details["android_apk_report_grade_validation_plan"] = build_android_apk_report_grade_validation_plan(details)
    details["android_apk_report_grade_validation_plan_hash"] = details["android_apk_report_grade_validation_plan"][
        "manifest_sha256"
    ]
    details["core_accuracy_gates"] = android_core_accuracy_gates(30, details)
    details.setdefault(
        "forensic_review",
        android_forensic_review(
            gap_ids=["#30"],
            artifact_goal="Android APK ZIP/manifest/permission/component/string-pivot triage",
            primary_evidence=[
                f"package={details.get('package', '')}",
                f"entry_name={resolved.name}",
                f"dex_count={details.get('dex_count', 0)}",
                f"dangerous_permissions={len(details.get('dangerous_permissions', [])) if isinstance(details.get('dangerous_permissions'), list) else 0}",
            ],
        ),
    )
    details["commercial_uplift_evidence"] = android_commercial_uplift_evidence(details, gap_ids=[30])
    details["android_analyst_review_profile"] = build_android_analyst_review_profile(details, gap_ids=["#30"])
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
        "android_validation_matrix": android_validation_matrix(
            {
                "valid_zip": True,
                "manifest_decoded": False,
                "package_inferred_from_path": True,
                "source_hash_present": True,
                "app_specific_database_decoded": False,
                "commercial_validation_corpus": False,
            }
        ),
        "android_report_grade_assessment": android_report_grade_assessment(["#29", "#30"]),
        "android_native_capabilities": dict(ANDROID_NATIVE_CAPABILITIES),
        "forensic_review": android_forensic_review(
            gap_ids=["#29", "#30"],
            artifact_goal="Android backup/export app-data file inventory and package attribution",
            primary_evidence=[
                f"package={package}",
                f"category={category}",
                f"entry_name={resolved.name}",
                f"source_size={stat_result.st_size}",
            ],
        ),
        "commercial_grade_ready": False,
        "commercial_gap_ids": ["#29", "#30"],
        "commercial_grade_blockers": [
            "Android app data is inventoried from exported files only; app-specific database schemas are not decoded here.",
            "Encrypted stores, deleted records, and credential/cookie contents are intentionally not extracted.",
            "Package/path attribution must be verified against acquisition logs and original filesystem metadata.",
        ],
        "legal_warning": "Inventory only. Do not infer app message/account contents from this row without authorized, validated app-specific parsing.",
    }
    details["android_app_data_deep_parser_manifest"] = build_android_app_data_deep_parser_manifest(details)
    details["android_app_data_deep_parser_manifest_hash"] = details["android_app_data_deep_parser_manifest"][
        "manifest_sha256"
    ]
    details["android_parser_manifest"] = build_android_parser_manifest(details)
    details["android_parser_manifest_hash"] = details["android_parser_manifest"]["manifest_sha256"]
    details["android_app_data_report_grade_validation_plan"] = build_android_app_data_report_grade_validation_plan(
        details
    )
    details["android_app_data_report_grade_validation_plan_hash"] = details[
        "android_app_data_report_grade_validation_plan"
    ]["manifest_sha256"]
    details["core_accuracy_gates"] = [
        *android_core_accuracy_gates(29, details),
        *android_core_accuracy_gates(30, details),
    ]
    details["commercial_uplift_evidence"] = android_commercial_uplift_evidence(details, gap_ids=[29, 30])
    details["android_analyst_review_profile"] = build_android_analyst_review_profile(details, gap_ids=["#29", "#30"])
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="android-app-data",
        path=str(resolved),
        supported=True,
        details=details,
    )
