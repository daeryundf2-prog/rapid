"""Android parser identity, limits, permission and string terms."""

from __future__ import annotations

import re

PARSER_VERSION = "android-apk-v5"
PROVIDER_NAME = "android-apk-artifacts"
ANDROID_NAMESPACE = "{http://schemas.android.com/apk/res/android}"
APK_STRING_SCAN_LIMIT = 1024 * 1024
APK_STRING_SCAN_MAX_ENTRIES = 50
APK_STRING_PIVOT_LIMIT = 50
APK_ENTRY_HASH_LIMIT = 1024 * 1024 * 1024
MAX_APP_DATA_FILES = 25_000
MAX_ANDROID_SQLITE_TABLES = 80
MAX_ANDROID_SQLITE_COLUMNS = 80
APK_SUSPICIOUS_STRING_TERMS = (
    "DexClassLoader",
    "PathClassLoader",
    "Runtime.getRuntime",
    "ProcessBuilder",
    "su",
    "chmod",
    "pm install",
    "content://sms",
    "content://contacts",
    "AccessibilityService",
    "BIND_ACCESSIBILITY_SERVICE",
)
URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,300}")
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DANGEROUS_PERMISSION_KEYWORDS = (
    "ACCESS_FINE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "READ_SMS",
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_CALL_LOG",
    "WRITE_CALL_LOG",
    "READ_PHONE_STATE",
    "RECORD_AUDIO",
    "CAMERA",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "MANAGE_EXTERNAL_STORAGE",
    "QUERY_ALL_PACKAGES",
    "REQUEST_INSTALL_PACKAGES",
    "SYSTEM_ALERT_WINDOW",
    "BIND_ACCESSIBILITY_SERVICE",
    "RECEIVE_BOOT_COMPLETED",
)
