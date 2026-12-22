"""Mobile export collection: vendor exports, iOS backups, messenger databases and adb backups."""

from __future__ import annotations

from ....core.models import ArtifactRecord
from ....core.submission import compute_hashes
from ..._walk import sorted_evidence_files
from ..constants import MAX_ROWS_PER_SOURCE
from ..correlation import build_mobile_correlation_summary
from ..detect import detect_artifact_type, detect_source_tool
from ..gates import build_mobile_export_source_profile
from ..helpers import (
    mobile_export_blockers,
    normalize_keys,
    source_format_for,
    source_record_id,
    source_validation_checks,
)
from ..loaders import load_rows
from ..normalize import normalize_mobile_row
from ..vendor import (
    build_mobile_vendor_export_report_grade_validation_plan,
    build_mobile_vendor_schema_mapper_manifest,
    build_vendor_export_manifest_profile,
)
from .chat_database import collect_chat_app_database_inventory
from .exports import collect_mobile_export
from .ios_sources import (
    collect_ios_backup_metadata,
    collect_ios_keychain_inventory,
    collect_ios_manifest_db,
    collect_ios_plist_metadata,
)
from .provider import MobileExportProvider
from .records import build_record
from .snapshot import _SourcePath

__all__ = [
    "MAX_ROWS_PER_SOURCE",
    "ArtifactRecord",
    "MobileExportProvider",
    "_SourcePath",
    "build_mobile_correlation_summary",
    "build_mobile_export_source_profile",
    "build_mobile_vendor_export_report_grade_validation_plan",
    "build_mobile_vendor_schema_mapper_manifest",
    "build_record",
    "build_vendor_export_manifest_profile",
    "collect_chat_app_database_inventory",
    "collect_ios_backup_metadata",
    "collect_ios_keychain_inventory",
    "collect_ios_manifest_db",
    "collect_ios_plist_metadata",
    "collect_mobile_export",
    "compute_hashes",
    "detect_artifact_type",
    "detect_source_tool",
    "load_rows",
    "mobile_export_blockers",
    "normalize_keys",
    "normalize_mobile_row",
    "sorted_evidence_files",
    "source_format_for",
    "source_record_id",
    "source_validation_checks",
]
