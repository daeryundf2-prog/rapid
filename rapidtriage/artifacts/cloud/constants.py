"""Cloud export parser limits and provider names."""

from __future__ import annotations

import re

PROVIDER_NAME = "cloud-export-artifacts"
PARSER_VERSION = "cloud-export-v5"
EXPORT_NOT_CHECKED = (
    "Deleted state, retention or eDiscovery holds and the completeness of the provider's export were not checked."
)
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
CLOUD_ARCHIVE_UNPARSED_MAIL_SUFFIXES = {".ics"}
CLOUD_PROVIDER_EXPORTS = {
    "google": "google_takeout",
    "apple-icloud": "icloud_export",
    "microsoft-365": "m365_export",
}
CLOUD_NO_EXPORT_ROOT_NOTICE = "클라우드 내보내기 루트 없음"
# Browser profiles, extension trees and application caches are never a
# provider export, whatever their JSON keys look like.
CLOUD_EXCLUDED_SEGMENTS = {"appdata", "user data"}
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
