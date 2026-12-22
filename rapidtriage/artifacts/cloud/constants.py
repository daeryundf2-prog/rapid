"""Cloud export parser limits, provider profiles and validation wording."""

from __future__ import annotations

import re

PROVIDER_NAME = "cloud-export-artifacts"
PARSER_VERSION = "cloud-export-v3"
FUNCTIONAL_EXPANSION_BATCH_ID = "commercial-uplift-051-055"
CLOUD_JSON_SUFFIXES = {".json"}
CLOUD_CSV_SUFFIXES = {".csv"}
CLOUD_ARCHIVE_SUFFIXES = {".zip"}
CLOUD_ARCHIVE_ENTRY_LIMIT = 1000
CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT = 50_000
CLOUD_ARCHIVE_JSON_MAX_BYTES = 64 * 1024 * 1024
CLOUD_ROW_LIMIT = 200_000
CLOUD_ARCHIVE_RATIO_FREE_BYTES = 64 * 1024 * 1024
CLOUD_ARCHIVE_MAX_RATIO = 200
CLOUD_ARCHIVE_TOTAL_FREE_BYTES = 1024 * 1024 * 1024
CLOUD_ARCHIVE_PARSED_SUFFIXES = {".mbox", ".json", ".csv"}
CLOUD_ARCHIVE_UNPARSED_MAIL_SUFFIXES = {".pst", ".ost", ".msg", ".eml", ".emlx", ".ics"}
CloudGap = tuple[list[str], str]
CLOUD_NATIVE_CAPABILITIES = {
    "google_takeout_location_activity_import": True,
    "gmail_json_export_import": True,
    "icloud_account_file_export_import": True,
    "microsoft_365_onedrive_teams_audit_import": True,
    "provider_archive_manifest_inventory": True,
    "source_hashing": True,
    "provider_api_native_acquisition": False,
    "provider_export_scope_verification": False,
    "deleted_cloud_object_recovery": False,
    "tenant_wide_permission_graph": False,
    "known_answer_cloud_corpus": False,
}
CLOUD_REPORT_GRADE_BLOCKERS = [
    "provider-export-scope-and-settings-not-verified",
    "provider-native-api-acquisition-not-complete",
    "deleted-cloud-object-recovery-not-implemented",
    "tenant-permission-sharing-graph-not-complete",
    "known-answer-cloud-export-corpus-required",
]
CLOUD_TRUSTED_DIFF_BLOCKERS = {
    37: "google-takeout-provider-diff-required",
    38: "icloud-provider-export-diff-required",
    39: "m365-ediscovery-provider-diff-required",
}
CLOUD_TRUSTED_DIFF_CHECKS = {
    37: "trusted Google Takeout/provider diff pass",
    38: "trusted iCloud/provider export diff pass",
    39: "trusted M365/eDiscovery export diff pass",
}
CLOUD_TRUSTED_DIFF_TOOLS = {
    37: {
        "google-takeout-native",
        "google-admin-export",
        "google-provider-api",
        "gmail-native-export",
        "provider-known-answer",
    },
    38: {
        "apple-privacy-export",
        "icloud-web-export",
        "apple-native-export",
        "provider-known-answer",
    },
    39: {
        "microsoft-purview-ediscovery",
        "microsoft-graph-api",
        "exchange-ediscovery-export",
        "teams-admin-export",
        "provider-known-answer",
    },
}
CLOUD_PROVIDER_EXPORTS = {
    "google": "google_takeout",
    "apple-icloud": "icloud_export",
    "microsoft-365": "m365_export",
}
CLOUD_MANIFEST_REFS = (
    ("cloud_export_import_manifest", "cloud_export_manifest_sha256"),
    ("google_takeout_parser_manifest", "google_takeout_parser_manifest_sha256"),
    ("google_takeout_report_grade_validation_plan", "google_takeout_report_grade_validation_plan_sha256"),
    ("icloud_export_parser_manifest", "icloud_export_parser_manifest_sha256"),
    ("icloud_export_report_grade_validation_plan", "icloud_export_report_grade_validation_plan_sha256"),
    ("m365_export_parser_manifest", "m365_export_parser_manifest_sha256"),
    ("m365_export_report_grade_validation_plan", "m365_export_report_grade_validation_plan_sha256"),
    ("cloud_archive_manifest", "cloud_archive_manifest_sha256"),
)
GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "google-takeout-report-grade-validation-plan-v1"
GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "google-takeout-selected-products-manifest-required",
    "original-takeout-archive-completeness-required",
    "provider-native-google-row-diff-required",
    "gmail-duplicate-thread-timezone-corpus-required",
    "drive-photos-sidecar-exif-merge-validation-required",
    "deleted-retention-sharing-semantics-required",
    "google-provider-schema-version-tracking-required",
    "independent-google-export-review-required",
]
ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "icloud-export-report-grade-validation-plan-v1"
ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "apple-export-scope-and-account-proof-required",
    "original-apple-export-hash-required",
    "adp-shared-album-third-party-container-validation-required",
    "icloud-photo-sidecar-exif-merge-required",
    "icloud-album-share-comments-likes-validation-required",
    "icloud-device-inventory-association-required",
    "icloud-provider-native-diff-required",
    "apple-provider-schema-version-tracking-required",
    "independent-icloud-export-review-required",
]
M365_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "m365-export-report-grade-validation-plan-v1"
M365_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "m365-purview-ediscovery-export-scope-required",
    "m365-tenant-custodian-query-original-package-hash-required",
    "m365-graph-scope-pagination-validation-required",
    "teams-exchange-compliance-record-reconciliation-required",
    "teams-attachment-reaction-provider-diff-required",
    "sharepoint-onedrive-permission-graph-required",
    "retention-hold-deleted-version-history-validation-required",
    "m365-audit-retention-completeness-validation-required",
    "m365-provider-native-diff-required",
    "microsoft-provider-schema-version-tracking-required",
    "independent-m365-export-review-required",
]
CLOUD_QC_PREP_ITEMS = {
    "google": 43,
    "apple-icloud": 44,
    "microsoft-365": 45,
}
CLOUD_QC_PREP_GOALS = {
    43: "Add Google Takeout product matrix for Gmail, Drive, Photos, Activity, Location, account, and device attribution.",
    44: "Add iCloud export parser for Photos, albums, shares, devices, EXIF, and account context.",
    45: "Add M365/Teams/OneDrive/eDiscovery parser for permissions, reactions, attachments, SharePoint, and audit exports.",
}
CLOUD_QC_PREP_CONTRACTS = {
    43: {
        "item_number": 43,
        "goal": CLOUD_QC_PREP_GOALS[43],
        "implemented_outputs": [
            "Google Takeout/Gmail/Drive/Photos/Activity/Location row normalization",
            "bounded ZIP provider archive manifest inventory with original archive hash",
            "product-family review profile, row pivots, parser manifest, and source viewer locator",
            "selected-products, sidecar, timezone, and provider-diff blockers",
        ],
        "commercial_blockers": [
            "selected Takeout product manifest and original archive hash",
            "Drive/Photos/Gmail sidecar and timezone validation",
            "provider-native/API or known-answer diff",
            "deleted/retention/sharing scope validation",
        ],
    },
    44: {
        "item_number": 44,
        "goal": CLOUD_QC_PREP_GOALS[44],
        "implemented_outputs": [
            "iCloud account, file, photo, and mail export row normalization",
            "bounded ZIP provider archive manifest inventory with original archive hash",
            "ADP/shared-album/container review profile, parser manifest, and source viewer locator",
            "Photos sidecar/EXIF/album/share blocker metadata",
        ],
        "commercial_blockers": [
            "Apple export scope and original archive hash",
            "Advanced Data Protection and shared album validation",
            "photo sidecar/EXIF merge validation",
            "Apple/iCloud provider-native diff",
        ],
    },
    45: {
        "item_number": 45,
        "goal": CLOUD_QC_PREP_GOALS[45],
        "implemented_outputs": [
            "M365/Teams/OneDrive/SharePoint/eDiscovery/audit row normalization",
            "bounded ZIP provider archive manifest inventory with original archive hash",
            "workload review profile, parser manifest, source viewer locator, and row pivots",
            "Teams, SharePoint permission, retention, deleted/version-state blocker metadata",
        ],
        "commercial_blockers": [
            "Purview/eDiscovery export manifest, tenant/custodian/query scope, and package hash",
            "Graph API scope/pagination/throttling validation",
            "Teams compliance record and SharePoint permission graph reconciliation",
            "retention/deleted/version history validation and provider diff",
        ],
    },
}
CLOUD_PROVIDER_PROFILES = {
    "iaas-cloud": {
        "services": ("aws-cloudtrail", "azure-activity-log", "gcp-audit-log"),
        "collection_modes": ("provider audit export", "SIEM export", "cloud API collector"),
        "known_gaps": (
            "organization-or-subscription-scope-not-verified",
            "retention-window-and-log-integrity-not-attached",
            "cross-account-resource-graph-not-complete",
            "provider-native-console-diff-required",
        ),
    },
    "google": {
        "services": ("google-takeout", "gmail-takeout", "google-drive", "google-photos", "google-activity"),
        "collection_modes": ("Takeout archive", "provider API", "admin export"),
        "known_gaps": (
            "selected-products-and-export-time-window",
            "archive-splitting-expiration",
            "photos-json-sidecar-exif-merge",
            "location-timeline-on-device-vs-cloud-drift",
        ),
    },
    "apple-icloud": {
        "services": ("apple-export", "apple-icloud-export", "icloud-drive", "icloud-photos", "icloud-mail"),
        "collection_modes": ("privacy export", "iCloud.com copy", "device/mac synchronized cache"),
        "known_gaps": (
            "advanced-data-protection-limits",
            "shared-album-resolution-comments-likes-loss",
            "third-party-icloud-container-visibility",
            "mail-calendar-contact-client-export-differences",
        ),
    },
    "microsoft-365": {
        "services": ("microsoft-365", "microsoft-teams", "microsoft-onedrive", "exchange-online", "sharepoint"),
        "collection_modes": ("Purview eDiscovery export", "Graph API", "audit log export"),
        "known_gaps": (
            "teams-cosmosdb-vs-exchange-compliance-records",
            "pst-packaging-and-items-csv-source-mapping",
            "retention-hold-policy-and-audit-retention",
            "sharepoint-onedrive-permission-graph",
        ),
    },
    "collaboration-saas": {
        "services": ("slack", "dropbox", "box", "zoom", "notion", "atlassian", "github"),
        "collection_modes": ("workspace export", "admin API", "custodian export"),
        "known_gaps": (
            "workspace-plan-dependent-export-scope",
            "threads-reactions-edits-deletes",
            "file-version-and-sharing-state",
            "legal-hold-and-admin-audit-scope",
        ),
    },
}


CLOUD_NO_EXPORT_ROOT_NOTICE = "클라우드 내보내기 루트 없음"
# Browser profiles, extension trees and application caches are never a
# provider export, whatever their JSON keys look like.
CLOUD_EXCLUDED_SEGMENTS = {"appdata", "user data"}
CLOUD_ZIP_DOS_TIMEZONE = "local-unknown"
CLOUD_SIGNATURE_HEAD_BYTES = 64 * 1024
CLOUD_DIRECTORY_SIGNATURE_NAMES = {"archive_browser.html", "manifest.xml", "users.json", "channels.json"}
TAKEOUT_SPLIT_ARCHIVE_RE = re.compile(r"^takeout-\d{8}t\d{6}z-\d+\.zip$", re.IGNORECASE)
ICLOUD_EXPORT_SEGMENT_RE = re.compile(
    r"^(icloud photos part \d+ of \d+|apple id account and device information"
    r"|icloud (contacts|calendars and reminders|notes|drive|mail)( part \d+ of \d+)?)$",
    re.IGNORECASE,
)
CLOUD_COLLECT_PROVIDER_FAMILY = {
    "google": ("google", "google-takeout"),
    "gmail": ("google", "gmail-takeout"),
    "microsoft": ("microsoft-365", "microsoft-365"),
    "m365": ("microsoft-365", "microsoft-365"),
    "microsoft-365": ("microsoft-365", "microsoft-365"),
    "apple": ("apple-icloud", "apple-icloud-export"),
    "icloud": ("apple-icloud", "apple-icloud-export"),
    "slack": ("collaboration-saas", "slack"),
    "dropbox": ("collaboration-saas", "dropbox"),
}
