"""Android APK and exported app-data evidence."""

from __future__ import annotations

from .apk_archive import add_pivot, scan_apk_string_pivots, valid_ipv4
from .app_data_profile import (
    android_app_data_category,
    android_app_data_risk_flags,
    build_android_sqlite_schema_inventory,
)
from .constants import APK_STRING_SCAN_LIMIT, APK_SUSPICIOUS_STRING_TERMS, IP_RE, URL_RE
from .provider import AndroidApkProvider
from .records import build_android_app_data_record, build_apk_record
from .reporting import android_core_accuracy_gates
from .trusted_diff import build_android_trusted_diff

__all__ = [
    "APK_STRING_SCAN_LIMIT",
    "APK_SUSPICIOUS_STRING_TERMS",
    "IP_RE",
    "URL_RE",
    "AndroidApkProvider",
    "add_pivot",
    "android_app_data_category",
    "android_app_data_risk_flags",
    "android_core_accuracy_gates",
    "build_android_app_data_record",
    "build_android_sqlite_schema_inventory",
    "build_android_trusted_diff",
    "build_apk_record",
    "scan_apk_string_pivots",
    "valid_ipv4",
]
