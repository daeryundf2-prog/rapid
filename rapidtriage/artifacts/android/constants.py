"""Android parser identity, limits, permission and string terms, and validation blockers."""

from __future__ import annotations

import re

PARSER_VERSION = "android-apk-v4"
PROVIDER_NAME = "android-apk-artifacts"
FUNCTIONAL_EXPANSION_BATCH_ID = "commercial-uplift-051-055"
ANDROID_NAMESPACE = "{http://schemas.android.com/apk/res/android}"
APK_STRING_SCAN_LIMIT = 1024 * 1024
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
ANDROID_NATIVE_CAPABILITIES = {
    "apk_zip_inventory": True,
    "text_manifest_decode": True,
    "permission_component_inventory": True,
    "dex_native_library_string_pivots": True,
    "android_app_data_path_inventory": True,
    "source_hashing": True,
    "binary_manifest_decode": False,
    "dex_control_flow_analysis": False,
    "signature_chain_validation": False,
    "app_specific_database_decode": False,
    "encrypted_store_decryption": False,
    "deleted_record_recovery": False,
    "known_answer_android_corpus": False,
}
ANDROID_REPORT_GRADE_BLOCKERS = [
    "binary-android-manifest-decoding-not-implemented",
    "signature-chain-validation-not-implemented",
    "dex-control-flow-and-malware-behavior-analysis-not-implemented",
    "app-specific-database-schema-decoding-not-implemented",
    "encrypted-store-and-deleted-record-recovery-not-implemented",
    "known-answer-android-corpus-required",
]
ANDROID_TRUSTED_TOOLS = {
    "aleapp",
    "aapt",
    "apkanalyzer",
    "jadx",
    "mobsf",
    "androguard",
    "android studio",
    "vendor export",
}
ANDROID_TRUSTED_DIFF_BLOCKERS = {
    29: "android-artifact-export-trusted-diff-required",
    30: "apk-tool-analysis-trusted-diff-required",
}
ANDROID_APP_DATA_REPORT_GRADE_VALIDATION_PLAN_VERSION = "android-app-data-report-grade-validation-plan-v1"
ANDROID_APP_DATA_REPORT_GRADE_BLOCKERS = [
    "trusted-android-app-data-export-diff-required",
    "android-acquisition-manifest-package-attribution-required",
    "android-backup-payload-decoder-known-answer-required",
    "app-specific-schema-version-fixture-required",
    "encrypted-store-and-deleted-record-validation-required",
    "independent-android-app-data-review-required",
]
ANDROID_APK_REPORT_GRADE_VALIDATION_PLAN_VERSION = "android-apk-report-grade-validation-plan-v1"
ANDROID_APK_REPORT_GRADE_BLOCKERS = [
    "trusted-aapt-apkanalyzer-mobsf-diff-required",
    "binary-android-manifest-decoder-required",
    "signature-chain-and-lineage-validation-required",
    "dex-control-flow-and-malware-behavior-known-answer-required",
    "independent-android-apk-review-required",
]
ANDROID_QC_PREP_ITEM_NUMBER = 47
ANDROID_QC_PREP_GOAL = (
    "Deepen Android artifact parser for SMS, call log, contacts, browser, media, app DBs, packages, signatures, and permissions."
)
ANDROID_QC_PREP_CONTRACT = {
    "item_number": ANDROID_QC_PREP_ITEM_NUMBER,
    "goal": ANDROID_QC_PREP_GOAL,
    "implemented_outputs": [
        "APK ZIP inventory, manifest text metadata, permissions, components, DEX/native pivots, and signing-entry inventory",
        "Android app-data path/package attribution with SQLite table and artifact-family matrix",
        "SMS/browser/media/app DB candidate detection with secret-value redaction and source viewer locators",
    ],
    "commercial_blockers": [
        "binary AndroidManifest decoder and signature-chain validation",
        "native Android backup payload decoding",
        "app-specific schema fixtures and deleted-record validation",
        "trusted Android export/APK tool diff and known-answer corpus",
    ],
}
