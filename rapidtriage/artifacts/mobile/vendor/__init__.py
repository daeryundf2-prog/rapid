"""Vendor export manifests and mobile schema compatibility and version evidence."""

from __future__ import annotations

from ..._shared import optional_text
from ..constants import CHAT_APP_PROFILES, VENDOR_SCHEMA_REGISTRY
from ..detect import service_family
from ..helpers import (
    _gap_item_numbers,
    _matrix_item_numbers,
    _mobile_matrix_status,
    chat_app_blockers,
    chat_app_gap_ids,
    stable_mobile_sha256,
)
from ..messengers import chat_app_profile
from .export_manifest import (
    build_mobile_vendor_export_report_grade_validation_plan,
    build_mobile_vendor_import_manifest,
    build_mobile_vendor_schema_mapper_manifest,
    build_vendor_export_manifest_profile,
    build_vendor_schema_registry_profile,
)
from .schema_matrix import build_mobile_schema_compatibility_matrix
from .schema_version import (
    build_mobile_schema_compatibility_profile,
    build_mobile_schema_report_grade_validation_plan,
    build_mobile_schema_version_manifest,
    build_schema_version_registry,
)

__all__ = [
    "CHAT_APP_PROFILES",
    "VENDOR_SCHEMA_REGISTRY",
    "_gap_item_numbers",
    "_matrix_item_numbers",
    "_mobile_matrix_status",
    "build_mobile_schema_compatibility_matrix",
    "build_mobile_schema_compatibility_profile",
    "build_mobile_schema_report_grade_validation_plan",
    "build_mobile_schema_version_manifest",
    "build_mobile_vendor_export_report_grade_validation_plan",
    "build_mobile_vendor_import_manifest",
    "build_mobile_vendor_schema_mapper_manifest",
    "build_schema_version_registry",
    "build_vendor_export_manifest_profile",
    "build_vendor_schema_registry_profile",
    "chat_app_blockers",
    "chat_app_gap_ids",
    "chat_app_profile",
    "optional_text",
    "service_family",
    "stable_mobile_sha256",
]
