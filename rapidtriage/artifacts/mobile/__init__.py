"""Mobile evidence: vendor exports, iOS backups, adb backups and messenger databases."""

from __future__ import annotations

from .collector import MobileExportProvider, collect_mobile_export
from .correlation import (
    build_mobile_correlation_trusted_diff,
    mobile_correlation_core_accuracy_gates,
)
from .detect import detect_artifact_type, detect_chat_service
from .gates import build_mobile_trusted_diff, mobile_core_accuracy_gates
from .messengers import build_chat_app_trusted_diff, chat_app_core_accuracy_gates
from .vendor import build_vendor_export_manifest_profile

__all__ = [
    "MobileExportProvider",
    "build_chat_app_trusted_diff",
    "build_mobile_correlation_trusted_diff",
    "build_mobile_trusted_diff",
    "build_vendor_export_manifest_profile",
    "chat_app_core_accuracy_gates",
    "collect_mobile_export",
    "detect_artifact_type",
    "detect_chat_service",
    "mobile_core_accuracy_gates",
    "mobile_correlation_core_accuracy_gates",
]
