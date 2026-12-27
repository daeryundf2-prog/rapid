"""ActivitiesCache, notification database and UWP package artifacts."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.collection_scope import image_copy
from ....core.extraction_failures import is_extracted_copy
from ....core.extraction_failures.existing_listing import folder_times
from ....core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_damaged_start
from ..._shared import mapping_field
from ..._walk import iter_evidence_paths
from ..common import isoformat_from_timestamp
from .constants import PARSER_VERSION, PROVIDER_NAME
from .profile_attribution import ProfileAttributions, windows_user_profile_attribution
from .sqlite_inventory import TIMELINE_ROW_LIMIT, sqlite_schema_inventory
from .values import safe_child_names, source_details, unique_preserve_order

INVENTORY_SAMPLE_LIMIT = 10


def collect_activity_notification_uwp_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    attributions = ProfileAttributions(root)
    for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
        name = path.name.lower()
        if path.is_file() and name == "activitiescache.db":
            yield from build_activity_style_records(path, "activities-cache-db", "connected-devices-activities", root)
        elif path.is_file() and name in {"wpndatabase.db", "notifications.db"}:
            yield from build_activity_style_records(path, "notification-database", "windows-notifications", root)
        elif path.is_dir() and path.parent.name.lower() == "packages" and "appdata" in str(path).lower():
            # WHY: a folder taken out of an image got its times from this program, not from the evidence.
            copied = image_copy.get() or is_extracted_copy(path)
            modified_at = folder_times(root, path)[1] if copied else isoformat_from_timestamp(path.stat().st_mtime)
            child_names = safe_child_names(path)
            profile_attribution = attributions.of(path)
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="uwp-package",
                path=str(path.resolve()),
                supported=True,
                details={
                    "parser": "windows-system-artifacts",
                    "parser_version": PARSER_VERSION,
                    "source_path": str(path.resolve()),
                    "source_format": "uwp-package-directory",
                    "package_name": path.name,
                    "package_identity": uwp_package_identity(path.name),
                    "profile_attribution": profile_attribution,
                    "child_names": child_names,
                    "modified_at": modified_at,
                    "timestamp": modified_at,
                    "timestamp_kind": "folder-modified",
                    **({} if modified_at else {"modified_at_status": "이미지에서 확인하지 못함"}),
                    "coverage_status": "package-directory-inventory",
                    "reportability": "triage",
                    "parser_confidence": "medium",
                    "validation_required": True,
                    "validation_guidance": (
                        "UWP package directory is inventoried for app-activity pivots. App-specific schema parsing, "
                        "ActivitiesCache correlation, and notification DB row decoding are required before report-grade claims."
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "uwp-app-specific-schema-parsers-required",
                        "activities-notifications-correlation-required",
                    ],
                },
            )


def build_activity_style_records(
    path: Path, artifact_type: str, source_format: str, root: Path
) -> Iterable[ArtifactRecord]:
    """The inventory row of the database, with the first rows of each table, then one row per activity or notification."""
    record = build_activity_style_record(path, artifact_type, source_format, root)
    rows = list(build_activity_style_row_records(record))
    for table in mapping_field(record.details, "sqlite_schema_inventory").get("tables") or []:
        table["normalized_timeline_samples"] = table["normalized_timeline_samples"][:INVENTORY_SAMPLE_LIMIT]
    yield record
    yield from rows


def build_activity_style_record(path: Path, artifact_type: str, source_format: str, root: Path) -> ArtifactRecord:
    stat_result = path.stat()
    schema_inventory = sqlite_schema_inventory(path)
    if schema_inventory.get("open_status") == "not-sqlite-header":
        note_damaged_start(path)
    profile_attribution = windows_user_profile_attribution(path, root=root)
    package_index = uwp_package_index(root)
    apply_profile_attribution_to_schema_inventory(schema_inventory, profile_attribution)
    apply_uwp_package_correlation_to_schema_inventory(schema_inventory, package_index)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details={
            **source_details(path, source_format),
            "source_hashes": {"sha256": compute_sha256(path)},
            "profile_attribution": profile_attribution,
            "uwp_package_index_count": len(package_index),
            "sqlite_schema_inventory": schema_inventory,
            "table_count": schema_inventory.get("table_count", 0),
            "total_row_count": schema_inventory.get("total_row_count", 0),
            "size": stat_result.st_size,
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
            "coverage_status": "sqlite-schema-inventory" if schema_inventory.get("opened_readonly") else "database-file-inventory",
            "reportability": "triage",
            "parser_confidence": "medium",
            "validation_required": True,
            "validation_guidance": (
                "Database file is inventoried. Full table/schema decoding, account attribution, and timeline "
                "correlation are required before report-grade Activities/Notifications conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "activities-notifications-native-table-parser-required",
                "known-answer-activities-notifications-corpus-required",
            ],
        },
    )


def build_activity_style_row_records(parent: ArtifactRecord) -> Iterable[ArtifactRecord]:
    details = parent.details
    schema_inventory = details.get("sqlite_schema_inventory")
    if not isinstance(schema_inventory, Mapping) or not schema_inventory.get("opened_readonly"):
        return
    row_artifact_type = activity_style_row_artifact_type(parent.artifact_type)
    if not row_artifact_type:
        return
    source_path = Path(parent.path)
    source_hashes = mapping_field(details, "source_hashes")
    tables = schema_inventory.get("tables")
    if not isinstance(tables, list):
        return
    emitted = 0
    for table in tables:
        if not isinstance(table, Mapping):
            continue
        samples = table.get("normalized_timeline_samples")
        if not isinstance(samples, list):
            continue
        for sample in samples:
            if emitted >= TIMELINE_ROW_LIMIT:
                return
            if not isinstance(sample, Mapping):
                continue
            emitted += 1
            row_details = activity_style_row_details(
                parent,
                source_path,
                source_hashes,
                table,
                sample,
                row_index=emitted - 1,
            )
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type=row_artifact_type,
                path=parent.path,
                supported=True,
                details=row_details,
            )


def activity_style_row_artifact_type(parent_artifact_type: str) -> str:
    if parent_artifact_type == "activities-cache-db":
        return "activities-cache-row-candidate"
    if parent_artifact_type == "notification-database":
        return "notification-row-candidate"
    if parent_artifact_type == "windows-search-db":
        return "windows-search-row-candidate"
    return ""


def activity_style_row_details(
    parent: ArtifactRecord,
    source_path: Path,
    source_hashes: Mapping[str, object],
    table: Mapping[str, object],
    sample: Mapping[str, object],
    *,
    row_index: int,
) -> dict[str, object]:
    timeline_type = str(sample.get("timeline_type") or "generic-system-sqlite")
    decoded_text_hint = mapping_field(sample, "decoded_text_hint")
    source_locator = dict(mapping_field(sample, "source_locator"))
    snapshot = mapping_field(mapping_field(parent.details, "sqlite_schema_inventory"), "source_snapshot")
    source_locator.update(
        {
            "source_path": str(source_path.resolve()),
            "source_sha256": source_hashes.get("sha256", ""),
            "source_snapshot_id": snapshot.get("snapshot_id", ""),
            "source_snapshot_files": list(snapshot.get("files") or []),
            "parent_artifact_type": parent.artifact_type,
        }
    )
    review_profile = {
        "profile_version": "windows-activity-row-review-profile-v1",
        "row_index": row_index,
        "timeline_type": timeline_type,
        "has_normalized_time": bool(sample.get("normalized_time")),
        "has_decoded_text_hint": bool(decoded_text_hint.get("preview")),
        "has_app_hint": bool(mapping_field(sample, "app_preview").get("preview")),
        "uwp_package_status": (sample.get("uwp_package_correlation") or {}).get("status")
        if isinstance(sample.get("uwp_package_correlation"), Mapping)
        else "",
        "profile_attribution_status": (sample.get("profile_attribution") or {}).get("sid_correlation_status")
        if isinstance(sample.get("profile_attribution"), Mapping)
        else "",
        "source_viewer": "sqlite",
        "review_questions": [
            "Does the app/package match the user action being asserted?",
            "Does EVTX, LNK/JumpList, browser history, MFT/USN, or notification state corroborate this row?",
            "Is the timestamp parse status acceptable for the report wording?",
        ],
        "reportability_warning": "Activity/notification rows are schema-guided candidates until validated against the exact Windows build and source table semantics.",
    }
    risk_flags = ["windows-activity-row-candidate", f"{timeline_type}-timeline-candidate"]
    if sample.get("normalized_time"):
        risk_flags.append("normalized-time-present")
    if decoded_text_hint.get("preview"):
        risk_flags.append("decoded-text-hint-present")
    if review_profile["uwp_package_status"] == "matched":
        risk_flags.append("uwp-package-correlated")
    return {
        "parser": "windows-system-activity-row",
        "parser_version": PARSER_VERSION,
        "source_path": str(source_path.resolve()),
        "source_format": f"{parent.details.get('source_format', 'windows-system-sqlite')}-row",
        "source_hashes": dict(source_hashes),
        "parent_artifact_type": parent.artifact_type,
        "table": str(table.get("name") or sample.get("table") or ""),
        "rowid": sample.get("rowid"),
        "source_snapshot_id": snapshot.get("snapshot_id", ""),
        "source_snapshot_files": list(snapshot.get("files") or []),
        "row_hash": sample.get("row_hash", ""),
        "timeline_type": timeline_type,
        "normalized_time": sample.get("normalized_time"),
        "timestamp": sample.get("normalized_time"),
        # WHY: evidence text without an offset stays the wall clock it is; without this label a reader takes it for UTC.
        **({"timestamp_timezone": UNDECLARED_WALL_CLOCK_TIMEZONE} if sample.get("time_parse_status") == "iso8601-naive" else {}),
        "timestamp_source": sample.get("time_column") or "sqlite_timeline_candidate",
        "time_parse_status": sample.get("time_parse_status"),
        "secondary_times": dict(mapping_field(sample, "secondary_times")),
        "app_preview": sample.get("app_preview", {}),
        "text_preview": sample.get("text_preview", {}),
        "decoded_text_hint": decoded_text_hint,
        "id_preview": sample.get("id_preview", {}),
        "profile_attribution": sample.get("profile_attribution", {}),
        "uwp_package_correlation": sample.get("uwp_package_correlation", {}),
        "source_locator": source_locator,
        "activity_row_review_profile": review_profile,
        "coverage_status": "sqlite-timeline-row-candidate",
        "reportability": "triage",
        "parser_confidence": "medium",
        "risk_flags": unique_preserve_order(risk_flags),
        "validation_required": True,
        "validation_guidance": (
            "Row is promoted from a schema-guided Activities/Notifications SQLite timeline sample. Validate table "
            "schema, timestamp semantics, app attribution, and correlated activity before report-grade use."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "activities-notifications-native-table-parser-required",
            "windows-build-specific-schema-validation-required",
            "correlated-activity-validation-required",
        ],
    }


def uwp_package_identity(package_name: str) -> dict[str, object]:
    if "_" not in package_name:
        return {"name": package_name, "publisher_id": "", "parse_status": "no-publisher-suffix"}
    name, publisher_id = package_name.rsplit("_", 1)
    return {
        "name": name,
        "publisher_id": publisher_id,
        "parse_status": "name-publisher-split",
    }


def uwp_package_index(root: Path) -> list[dict[str, object]]:
    packages: list[dict[str, object]] = []
    for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
        if not path.is_dir() or path.parent.name.lower() != "packages" or "appdata" not in str(path).lower():
            continue
        identity = uwp_package_identity(path.name)
        packages.append(
            {
                "package_name": path.name,
                "identity": identity,
                "source_path": str(path.resolve()),
                "package_name_sha256": hashlib.sha256(path.name.encode("utf-8", errors="replace")).hexdigest(),
            }
        )
    return packages


def apply_profile_attribution_to_schema_inventory(
    schema_inventory: dict[str, object],
    profile_attribution: Mapping[str, object],
) -> None:
    tables = schema_inventory.get("tables")
    if not isinstance(tables, list):
        return
    for table in tables:
        if not isinstance(table, dict):
            continue
        samples = table.get("normalized_timeline_samples")
        if not isinstance(samples, list):
            continue
        for sample in samples:
            if isinstance(sample, dict):
                sample["profile_attribution"] = dict(profile_attribution)


def apply_uwp_package_correlation_to_schema_inventory(
    schema_inventory: dict[str, object],
    package_index: Sequence[Mapping[str, object]],
) -> None:
    tables = schema_inventory.get("tables")
    if not isinstance(tables, list):
        return
    match_count = 0
    for table in tables:
        if not isinstance(table, dict):
            continue
        samples = table.get("normalized_timeline_samples")
        if not isinstance(samples, list):
            continue
        for sample in samples:
            if not isinstance(sample, dict):
                continue
            correlation = correlate_app_preview_to_uwp_package(sample, package_index)
            sample["uwp_package_correlation"] = correlation
            if correlation.get("status") == "matched":
                match_count += 1
    schema_inventory["uwp_package_correlation_summary"] = {
        "profile_version": "uwp-package-correlation-summary-v1",
        "package_index_count": len(package_index),
        "matched_timeline_sample_count": match_count,
        "correlation_status": "matched" if match_count else ("no-matches" if package_index else "no-package-index"),
        "validation_required": True,
    }


def correlate_app_preview_to_uwp_package(
    sample: Mapping[str, object],
    package_index: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    preview = str(mapping_field(sample, "app_preview").get("preview") or "").lower()
    if not preview or not package_index:
        return {
            "status": "not-evaluated" if not preview else "no-package-index",
            "matched_package": "",
            "match_basis": "",
            "validation_required": True,
        }
    for package in package_index:
        package_name = str(package.get("package_name") or "")
        identity_name = str(mapping_field(package, "identity").get("name") or "")
        candidates = [package_name.lower(), identity_name.lower()]
        if any(candidate and candidate in preview for candidate in candidates):
            return {
                "status": "matched",
                "matched_package": package_name,
                "matched_identity_name": identity_name,
                "matched_package_sha256": package.get("package_name_sha256", ""),
                "source_path": package.get("source_path", ""),
                "match_basis": "app-preview-contains-package-identity",
                "validation_required": True,
            }
    return {
        "status": "unmatched",
        "matched_package": "",
        "match_basis": "no-package-identity-in-app-preview",
        "validation_required": True,
    }
