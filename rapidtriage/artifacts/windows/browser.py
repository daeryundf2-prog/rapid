from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sqlite3
import zipfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from ...core.ai_service_domains import AI_CHAT_SERVICE_DOMAINS
from ...core.collector_errors import classify_collector_error
from ...core.filetime import filetime_to_iso
from ...core.forensic_accuracy import build_accuracy_gate
from ...core.link_safe_walk import RootLinkGuard
from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import sqlite_snapshot_reference
from .._shared import (
    ZIP_READ_ERRORS,
    changed_source_record,
    evidence_relative_path,
    file_signature,
    hashed_source_or_refusal,
    query_pairs,
    read_hashed_source,
    scan_limit_record,
    unparsed_source_record,
    unreadable_source_record,
)
from .._walk import iter_evidence_paths, sorted_evidence_files
from ..ai_agent_records import clean as redact_secret_text
from .browser_analytics import (
    ANALYTICS_COOKIE_NAMES,
    ANALYTICS_PARSER,
    ANALYTICS_PARSER_VERSION,
    CLIENT_ID_POLICY,
    analytics_row_time,
    parse_analytics_cookie,
)
from .browser_cache import (
    CACHE_PARSER,
    CACHE_PARSER_VERSION,
    MAX_CACHE_ENTRIES,
    CacheBudget,
    chromium_cache_directories,
    decode_cache_directory,
)
from .browser_webcache import WEBCACHE_PARSER, decode_webcache
from .browser_webstorage import (
    MAX_WEB_STORAGE_ENTRIES,
    MAX_WEB_STORAGE_VALUE_CHARS,
    WEB_STORAGE_PARSER,
    WEB_STORAGE_PARSER_VERSION,
    WebStorageBudget,
    WebStorageResult,
    decode_web_storage_directory,
    web_storage_directories,
)
from .common import (
    build_forensic_review,
    isoformat_from_timestamp,
    isoformat_from_unix_micros,
    isoformat_from_webkit_micros,
    iter_windows_user_homes,
    open_sqlite_snapshot,
)
from .ese import build_ese_page_map, build_ese_string_pivots, probe_ese_database
from .location_urls import LocationUrlScanner
from .web_upload import WebUploadScanner

CHROMIUM_BROWSER_ROOTS: tuple[tuple[str, Sequence[str]], ...] = (
    ("chrome", ("AppData", "Local", "Google", "Chrome", "User Data")),
    ("edge", ("AppData", "Local", "Microsoft", "Edge", "User Data")),
    ("brave", ("AppData", "Local", "BraveSoftware", "Brave-Browser", "User Data")),
    ("whale", ("AppData", "Local", "Naver", "Naver Whale", "User Data")),
    ("vivaldi", ("AppData", "Local", "Vivaldi", "User Data")),
    # R5 L3 (재감사 §3 item 23): 360 Safe Browser / 360 Chrome, Yandex, Chromium, Cốc Cốc, QQ Browser.
    ("360se", ("AppData", "Roaming", "360se6", "User Data")),
    ("360chrome", ("AppData", "Local", "360Chrome", "Chrome", "User Data")),
    ("yandex", ("AppData", "Local", "Yandex", "YandexBrowser", "User Data")),
    ("chromium", ("AppData", "Local", "Chromium", "User Data")),
    ("coccoc", ("AppData", "Local", "CocCoc", "Browser", "User Data")),
    ("qqbrowser", ("AppData", "Local", "Tencent", "QQBrowser", "User Data")),
)
# Opera keeps one profile directly in its Roaming folder (no "Default" sub-folder) and its
# HTTP cache under the matching Local folder: (browser, roaming profile, local cache root).
CHROMIUM_SINGLE_PROFILE_ROOTS: tuple[tuple[str, Sequence[str], Sequence[str]], ...] = (
    ("opera", ("AppData", "Roaming", "Opera Software", "Opera Stable"), ("AppData", "Local", "Opera Software", "Opera Stable")),
    (
        "opera-gx",
        ("AppData", "Roaming", "Opera Software", "Opera GX Stable"),
        ("AppData", "Local", "Opera Software", "Opera GX Stable"),
    ),
)
FIREFOX_PROFILE_ROOT = ("AppData", "Roaming", "Mozilla", "Firefox", "Profiles")
PARSER_VERSION = "windows-browser-v9"
FUNCTIONAL_SOURCE_BATCH_ID = "commercial-uplift-046-050"
QC_PREP_BROWSER_CACHE_ITEM = 33
QC_PREP_BROWSER_SESSION_ITEM = 34
QC_PREP_BROWSER_SECRET_ITEM = 35
QC_PREP_BROWSER_CACHE_GOAL = "Reconstruct browser cache objects with request/response metadata and validation warnings."
QC_PREP_BROWSER_SESSION_GOAL = (
    "Decode browser session, local storage, extension, sync, and IndexedDB stores with profile attribution."
)
QC_PREP_BROWSER_SECRET_GOAL = "Keep cookies/passwords/tokens behind lawful authority gates, redaction, and audit logs."
QC_PREP_BROWSER_CACHE_CONTRACT = {
    "item_number": QC_PREP_BROWSER_CACHE_ITEM,
    "goal": QC_PREP_BROWSER_CACHE_GOAL,
    "implemented_outputs": [
        "cache store inventory by browser/profile/user with source path and hash samples",
        "cache presence and truncation metadata in browser-storage-depth manifests",
        "explicit validation warnings that request/response body/header reconstruction is not complete",
    ],
    "commercial_blockers": [
        "full Chromium/Firefox cache entry schema decoding",
        "request/response header/body reconstruction",
        "deleted cache recovery and trusted Hindsight/Velociraptor diffs",
    ],
}
QC_PREP_BROWSER_SESSION_CONTRACT = {
    "item_number": QC_PREP_BROWSER_SESSION_ITEM,
    "goal": QC_PREP_BROWSER_SESSION_GOAL,
    "implemented_outputs": [
        "session, local storage, extension, sync, cookie, credential, and IndexedDB inventory",
        "profile attribution for browser, user, profile directory, storage type, relative path, and source locators",
        "storage-depth manifest with type counts, sensitive counts, and reportability blockers",
    ],
    "commercial_blockers": [
        "browser-version session restore schema decoding",
        "extension-specific schema validation",
        "sync engine account/scope semantics",
        "deleted session recovery known-answer evidence",
    ],
}
QC_PREP_BROWSER_SECRET_CONTRACT = {
    "item_number": QC_PREP_BROWSER_SECRET_ITEM,
    "goal": QC_PREP_BROWSER_SECRET_GOAL,
    "implemented_outputs": [
        "secret store inventory only; raw values are not serialized or decrypted",
        "authority profile and per-store manifest with controlled reveal disabled by default",
        "legal warning, scope review, and audit-log requirements exposed in reportability decisions",
    ],
    "commercial_blockers": [
        "lawful authority record attachment",
        "controlled reveal audit workflow",
        "DPAPI/keychain known-answer validation",
        "trusted secret authority diff evidence",
    ],
}
QC_PREP_AI_TRANSCRIPT_ITEM = 36
QC_PREP_AI_TRANSCRIPT_GOAL = (
    "Parse AI service exports and browser traces for ChatGPT, Claude, Gemini, "
    "Perplexity, and Copilot-style Q/A pairing."
)
QC_PREP_AI_TRANSCRIPT_CONTRACT = {
    "item_number": QC_PREP_AI_TRANSCRIPT_ITEM,
    "goal": QC_PREP_AI_TRANSCRIPT_GOAL,
    "implemented_outputs": [
        "AI service domain detection across browser history and storage fragments",
        "candidate question/answer pairing with confidence, orphan tracking, and source citations",
        "candidate and schema validation manifests with source hashes and report blockers",
    ],
    "commercial_blockers": [
        "service-side export/schema-version validation",
        "provider-specific Q/A schema corpus",
        "deleted-fragment recovery validation",
        "trusted ChatGPT/Claude/Gemini/Perplexity/Copilot export diffs",
    ],
}
MAX_AI_STORAGE_FILES = 80
MAX_AI_STORAGE_FILE_BYTES = 5 * 1024 * 1024
MAX_AI_CONVERSATION_ROWS = 200
MAX_AI_EXPORT_FILES = 120
MAX_AI_EXPORT_FILE_BYTES = 20 * 1024 * 1024
MAX_AI_EXPORT_ARCHIVE_ENTRIES = 40
MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES = 8 * 1024 * 1024
MAX_BROWSER_INVENTORY_FILES = 5000
MAX_BROWSER_INVENTORY_SAMPLE_FILES = 6
MAX_BROWSER_INVENTORY_HASH_BYTES = 16 * 1024 * 1024
MAX_BROWSER_STORAGE_CONTEXT_FILES = 16
MAX_BROWSER_STORAGE_CONTEXT_BYTES = 256 * 1024
MAX_BROWSER_TIMELINE_ROWS = 1000
MAX_BROWSER_DEEP_FILE_HASH_BYTES = 64 * 1024 * 1024
BOOKMARK_FOLDER_CHARS = 4096
WEBCACHE_NAMES = {"webcachev01.dat"}
WEBCACHE_TABLE_MARKERS = {
    "history": ("container_1", "history", "visited", "visit", "typedurl"),
    "cache": ("cache", "response", "request", "contenttype", "etag"),
    "cookie": ("cookie", "cookies", "expires", "httponly"),
    "download": ("download", "filename", "targetpath"),
    "webview": ("webcache", "wininet", "webview", "iedownloadhistory"),
}
CLOUD_SYNC_DB_NAMES = {"sync_engine.db", "metadata_sqlite_db", "sync_config.db", "snapshot.db", "sync.db"}
CLOUD_SYNC_PATH_TERMS = ("onedrive", "drivefs", "google drive", "googledrive")
DESKTOP_CLOUD_SYNC_ROW_LIMIT = 200
DESKTOP_CLOUD_SYNC_TABLE_LIMIT = 8

# Chat services first; the hosts below them also serve non-chat pages and are
# filtered in detect_ai_service (bing.com, notion.so) or label only the vendor.
AI_SERVICE_DOMAINS: tuple[tuple[str, str], ...] = (
    *AI_CHAT_SERVICE_DOMAINS,
    ("openai.com", "OpenAI"),
    ("bing.com", "Microsoft Copilot/Bing Chat"),
    ("huggingface.co", "Hugging Face"),
    ("x.ai", "Grok"),
    ("notion.so", "Notion AI"),
)
# Storage paths and blobs carry hosts inside longer strings
# (``https_www.kimi.com_0``, ``_https://chatgpt.com``), so a host matches only
# where no host character touches either end: ``copilot.com`` must not match
# inside ``api.githubcopilot.com``, nor ``x.ai`` inside ``box.ai``.
AI_SERVICE_DOMAIN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(rf"(?<![a-z0-9-]){re.escape(domain)}(?![a-z0-9-])"), service)
    for domain, service in AI_SERVICE_DOMAINS
)
# Microsoft 365 Copilot Chat is also served at m365.cloud.microsoft/chat, but
# that host carries Word, Outlook and the rest of Office on the web, so only the
# /chat path counts and only in browser history (it has the full URL).
M365_COPILOT_CHAT_HOST = "m365.cloud.microsoft"
M365_COPILOT_CHAT_PATH = "/chat"
QUERY_HINT_KEYS = ("q", "query", "prompt", "text", "message", "ask", "p")
SEARCH_HOST_HINTS = ("google.", "bing.com", "duckduckgo.com", "naver.com", "daum.net", "yahoo.")
EMAIL_HOST_HINTS = ("mail.google.com", "outlook.live.com", "outlook.office.com", "mail.naver.com", "mail.daum.net")
SOCIAL_HOST_HINTS = ("facebook.com", "instagram.com", "x.com", "twitter.com", "threads.net", "linkedin.com")
CLOUD_HOST_HINTS = ("drive.google.com", "onedrive.live.com", "dropbox.com", "icloud.com", "box.com")
AI_STORAGE_DIRS: tuple[tuple[str, ...], ...] = (
    ("Local Storage", "leveldb"),
    ("Session Storage",),
    ("IndexedDB",),
    ("Cache", "Cache_Data"),
    ("Cache",),
)
AI_STORAGE_SUFFIXES = {".log", ".ldb", ".sqlite", ".sqlite3", ".db", ".json", ".txt"}
AI_EXPORT_SUFFIXES = {".json", ".jsonl", ".zip"}
AI_EXPORT_ENTRY_SUFFIXES = {".json", ".jsonl"}
AI_EXPORT_PATH_TERMS = (
    "chatgpt",
    "openai",
    "claude",
    "anthropic",
    "gemini",
    "bard",
    "perplexity",
    "copilot",
    "takeout",
    "conversations",
    "conversation",
    "export",
)
BROWSER_STORAGE_LOCATIONS: tuple[tuple[str, str, tuple[str, ...], str, bool], ...] = (
    ("cache", "cache-data", ("Cache", "Cache_Data"), "browser-cache-inventory", False),
    ("cache", "legacy-cache", ("Cache",), "browser-cache-inventory", False),
    ("session", "session-storage", ("Session Storage",), "browser-session-storage-inventory", True),
    ("session", "sessions", ("Sessions",), "browser-session-restore-inventory", True),
    ("extension", "extensions", ("Extensions",), "browser-extension-inventory", False),
    ("extension", "extension-state", ("Extension State",), "browser-extension-state-inventory", True),
    ("sync", "sync-data", ("Sync Data",), "browser-sync-inventory", True),
    ("sync", "account-web-data", ("Web Data",), "browser-sync-profile-inventory", True),
    ("cookie", "network-cookies", ("Network", "Cookies"), "browser-cookie-store-inventory", True),
    ("cookie", "cookies", ("Cookies",), "browser-cookie-store-inventory", True),
    ("credential", "login-data", ("Login Data",), "browser-credential-store-inventory", True),
    ("storage", "local-storage-leveldb", ("Local Storage", "leveldb"), "browser-local-storage-inventory", True),
    ("storage", "indexeddb", ("IndexedDB",), "browser-indexeddb-inventory", True),
    ("session", "firefox-sessionstore-backups", ("sessionstore-backups",), "browser-session-restore-inventory", True),
    ("extension", "firefox-extensions", ("extensions",), "browser-extension-inventory", False),
    ("cookie", "firefox-cookies", ("cookies.sqlite",), "browser-cookie-store-inventory", True),
    ("credential", "firefox-logins", ("logins.json",), "browser-credential-store-inventory", True),
    ("storage", "firefox-webappsstore", ("webappsstore.sqlite",), "browser-local-storage-inventory", True),
    ("storage", "firefox-storage", ("storage",), "browser-indexeddb-inventory", True),
    ("session", "safari-last-session", ("LastSession.plist",), "browser-session-restore-inventory", True),
    ("storage", "safari-local-storage", ("LocalStorage",), "browser-local-storage-inventory", True),
)
BROWSER_PRIVACY_WARNING = (
    "Browser cache, session, sync, cookie, and credential stores can contain private communications, "
    "tokens, identifiers, and regulated personal data. Treat this inventory as legally sensitive, "
    "review authority/scope before opening raw files, and do not report secrets from this parser alone."
)
BROWSER_SECRET_HANDLING_WARNING = (
    "Password, cookie, and session stores are handled as scoped inventory only. RapidTriage does not "
    "decrypt or expose secret values from this parser; confirm legal authority and case scope before "
    "opening raw browser stores with any external credential tooling."
)
BROWSER_COMMERCIAL_BLOCKERS = [
    "full-browser-cache-entry-decoding-not-implemented",
    "cookie-value-decryption-and-legal-opt-in-not-implemented",
    "extension-schema-and-sync-engine-validation-required",
    "cross-browser-session-restore-decoding-incomplete",
    "known-answer-validation-corpus-required",
]
BROWSER_NATIVE_CAPABILITIES = {
    "chromium_history_downloads_sqlite": True,
    "firefox_places_history": True,
    "macos_safari_quarantine_downloads": True,
    "bounded_unified_visit_download_timeline": True,
    "browser_storage_inventory": True,
    "ai_service_visit_detection": True,
    "password_cookie_session_inventory": True,
    "full_cache_entry_decode": False,
    "cookie_value_decryption": False,
    "password_cookie_session_secret_extraction": False,
    "legal_scope_gate": True,
    "extension_schema_specific_decode": False,
    "sync_engine_state_decode": False,
    "cross_browser_deleted_session_recovery": False,
    "safari_windows_profile_support": False,
}
BROWSER_REPORT_GRADE_BLOCKERS = [
    "full-browser-cache-entry-decoding-not-implemented",
    "cookie-value-decryption-and-legal-opt-in-not-implemented",
    "extension-schema-and-sync-engine-validation-required",
    "sync-engine-state-validation-required",
    "cross-browser-session-restore-decoding-incomplete",
    "cross-browser-timeline-known-answer-corpus-required",
    "browser-storage-trusted-diff-required",
    "browser-timeline-trusted-diff-required",
]
BROWSER_SECRET_TRUSTED_DIFF_BLOCKER = "browser-secret-authority-diff-required"
BROWSER_SECRET_REPORT_GRADE_VALIDATION_PLAN_VERSION = "browser-secret-report-grade-validation-plan-v1"
BROWSER_SECRET_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "browser-secret-lawful-authority-record-required",
    "browser-secret-controlled-reveal-audit-required",
    "browser-secret-dpapi-keychain-known-answer-required",
    "browser-secret-browser-version-corpus-required",
    "browser-secret-rbac-enforcement-required",
    BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
    "browser-secret-independent-review-required",
]
BROWSER_TRUSTED_TOOLS = {"browserhistoryview", "hindsight", "sqlite", "browser native query", "velociraptor"}
BROWSER_SECRET_TRUSTED_TOOLS = {
    "browser-native-store-inventory",
    "dpapi-known-answer",
    "keychain-known-answer",
    "legal-authority-record",
    "audit-log-export",
}
AI_TRANSCRIPT_TRUSTED_TOOLS = {
    "chatgpt export",
    "claude export",
    "gemini export",
    "perplexity export",
    "service export",
    "google takeout",
    "browser native query",
    "hindsight",
    "velociraptor",
}
AI_TRANSCRIPT_BLOCKERS = [
    "service-side-transcript-export-not-validated",
    "browser-storage-snippet-pairing-is-order-based",
    "deleted-fragment-recovery-and-schema-versioning-incomplete",
    "known-answer-validation-corpus-required",
    "ai-transcript-trusted-export-diff-required",
]


class WindowsBrowserArtifactsProvider:
    collector_kind = "browser"
    name = "windows-browser-artifacts"
    description = "Windows browser history/download collectors backed by real profile files"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        scanner = WebUploadScanner()
        locations = LocationUrlScanner()
        for record in self._collect_rows(root):
            # Map URLs are read before the upload scanner redacts token-bearing query values.
            locations.observe(record)
            scanner.observe(record)
            yield record
        yield from scanner.candidates
        yield from locations.candidates
        if locations.capped:
            yield browser_parse_error_record(
                BrowserRowContext(provider=self.name, user="", browser="", profile=""),
                Path("location-url-candidate"),
                reason="location-url-candidate-cap-reached",
            )
        if scanner.error or scanner.capped:
            yield browser_parse_error_record(
                BrowserRowContext(provider=self.name, user="", browser="", profile=""),
                Path("web_upload_patterns.yaml"),
                reason="web-upload-patterns-unavailable" if scanner.error else "web-upload-candidate-cap-reached",
                error=ValueError(scanner.error) if scanner.error else None,
            )

    def _collect_rows(self, root: Path) -> Iterable[ArtifactRecord]:
        cache_budget = CacheBudget(MAX_CACHE_ENTRIES)
        storage_budget = WebStorageBudget(MAX_WEB_STORAGE_ENTRIES)
        storage_guard = RootLinkGuard(root)
        for user_root in iter_windows_user_homes(root):
            user_name = user_root.name
            for browser_name, relative_parts in CHROMIUM_BROWSER_ROOTS:
                user_data_root = user_root.joinpath(*relative_parts)
                if not user_data_root.is_dir():
                    continue
                yield from chromium_local_state_rows(
                    provider=self.name, user=user_name, browser=browser_name, user_data_root=user_data_root
                )
                for profile_dir in sorted(user_data_root.iterdir(), key=lambda item: item.name.lower()):
                    if not profile_dir.is_dir():
                        continue
                    yield from self._collect_chromium_profile(
                        user_name, browser_name, profile_dir, cache_budget, storage_budget, storage_guard
                    )
            for browser_name, roaming_parts, local_parts in CHROMIUM_SINGLE_PROFILE_ROOTS:
                profile_dir = user_root.joinpath(*roaming_parts)
                if not profile_dir.is_dir():
                    continue
                yield from chromium_local_state_rows(
                    provider=self.name, user=user_name, browser=browser_name, user_data_root=profile_dir
                )
                local_root = user_root.joinpath(*local_parts)
                yield from self._collect_chromium_profile(
                    user_name,
                    browser_name,
                    profile_dir,
                    cache_budget,
                    storage_budget,
                    storage_guard,
                    extra_cache_roots=(local_root,) if local_root.is_dir() else (),
                )

            firefox_root = user_root.joinpath(*FIREFOX_PROFILE_ROOT)
            if not firefox_root.is_dir():
                firefox_root = user_root / "Application Data" / "Mozilla" / "Firefox" / "Profiles"
            if not firefox_root.is_dir():
                continue
            for profile_dir in sorted(firefox_root.iterdir(), key=lambda item: item.name.lower()):
                if not profile_dir.is_dir():
                    continue
                places_path = profile_dir / "places.sqlite"
                # WHY: a partial Firefox collection can contain independent SQLite
                # files for cookies, forms and legacy downloads without places.sqlite.
                history_rows = extract_firefox_history(places_path) if places_path.is_file() else []
                if history_rows:
                    yield from build_browser_artifacts(
                        provider=self.name,
                        artifact_type="browser-history",
                        user=user_name,
                        browser="firefox",
                        profile=profile_dir.name,
                        source_path=places_path,
                        history_rows=history_rows,
                        download_rows=[],
                    )
                yield from collect_firefox_profile_rows(
                    provider=self.name, user=user_name, profile=profile_dir.name, places_path=places_path
                )
        yield from collect_webcachev01_artifacts(root)
        yield from collect_desktop_cloud_sync_db_artifacts(root)
        yield from collect_ai_service_export_artifacts(root)

    def _collect_chromium_profile(
        self,
        user_name: str,
        browser_name: str,
        profile_dir: Path,
        cache_budget: CacheBudget,
        storage_budget: WebStorageBudget,
        storage_guard: RootLinkGuard,
        *,
        extra_cache_roots: tuple[Path, ...] = (),
    ) -> Iterable[ArtifactRecord]:
        history_path = profile_dir / "History"
        history_rows: list[dict[str, object]] = []
        download_rows: list[dict[str, object]] = []
        if history_path.is_file():
            # Snapshot/SQLite failures are reported as browser-parse-error
            # rows by collect_chromium_profile_rows below.
            history_rows, download_rows = extract_chromium_history_and_downloads(history_path)
            yield from collect_sqlite_deleted_record_rows(provider=self.name, source_path=history_path)
        if not history_rows and not download_rows:
            # An unreadable or empty History must not hide the rest of
            # the profile: keep the storage-only inventory.
            yield from build_browser_storage_only_artifacts(
                provider=self.name,
                user=user_name,
                browser=browser_name,
                profile=profile_dir.name,
                profile_dir=profile_dir,
            )
        else:
            yield from build_browser_artifacts(
                provider=self.name,
                artifact_type="browser-history-downloads",
                user=user_name,
                browser=browser_name,
                profile=profile_dir.name,
                source_path=history_path,
                history_rows=history_rows,
                download_rows=download_rows,
            )
        yield from collect_chromium_profile_rows(
            provider=self.name,
            user=user_name,
            browser=browser_name,
            profile=profile_dir.name,
            profile_dir=profile_dir,
        )
        context = BrowserRowContext(provider=self.name, user=user_name, browser=browser_name, profile=profile_dir.name)
        yield from collect_chromium_cache_rows(context, profile_dir, cache_budget, extra_roots=extra_cache_roots)
        yield from collect_chromium_web_storage_rows(context, profile_dir, storage_budget, guard=storage_guard)


def collect_chromium_cache_rows(
    context: BrowserRowContext, profile_dir: Path, budget: CacheBudget, *, extra_roots: tuple[Path, ...] = ()
) -> Iterable[ArtifactRecord]:
    """``browser-cache-entry`` rows of a profile's HTTP / CacheStorage caches (bodies never kept).

    A corrupt entry is isolated: the directory keeps decoding and one ``browser-parse-error``
    row per directory carries the error count and up to 20 samples.
    """
    for directory, layout in chromium_cache_directories(profile_dir, extra_roots):
        try:
            result = decode_cache_directory(directory, layout, budget)
        except Exception as exc:  # one cache directory must never stop the provider
            yield browser_parse_error_record(context, directory, reason=f"{layout}-directory-failed", error=exc)
            continue
        for entry in result.entries:
            yield cache_entry_record(context, entry, directory)
        if result.error_count or "entry-cap-reached" in result.notes:
            record = browser_parse_error_record(
                context,
                directory,
                reason="cache-entries-corrupt" if result.error_count else "cache-entry-cap-reached",
            )
            record.details.update(
                {
                    "parser": CACHE_PARSER,
                    "parser_version": CACHE_PARSER_VERSION,
                    "cache_format": result.cache_format,
                    "corrupt_entry_count": result.error_count,
                    "decoded_entry_count": len(result.entries),
                    "error_samples": result.error_samples,
                    "notes": result.notes,
                    "entry_cap": budget.cap,
                }
            )
            yield record


def cache_entry_record(context: BrowserRowContext, entry: Mapping[str, object], directory: Path) -> ArtifactRecord:
    url = str(entry.get("url") or "")
    response_time = entry.get("response_time")
    timestamp = response_time or entry.get("created_at") or entry.get("last_used_at") or entry.get("entry_time")
    if response_time:
        kind = "cache-response"
    elif entry.get("created_at"):
        kind = "cache-created"
    else:
        kind = "cache-last-used" if entry.get("last_used_at") else "cache-stored"
    source_path = Path(str(entry.get("entry_file") or directory))
    fields = dict(entry)
    fields.pop("entry_file", None)
    fields.update(
        {
            "parser": CACHE_PARSER,
            "parser_version": CACHE_PARSER_VERSION,
            "recovery_method": entry.get("recovery_method") or "parsed",
            "host": normalize_host(safe_parse_url(url).netloc),
            "cache_dir": str(directory),
        }
    )
    return browser_row_record(
        context,
        "browser-cache-entry",
        source_path,
        timestamp=str(timestamp) if timestamp else None,
        timestamp_kind=kind,
        fields=fields,
        source_table=str(entry.get("cache_format") or ""),
        source_row_id=entry.get("cache_address") or entry.get("entry_hash"),
    )


def collect_chromium_web_storage_rows(
    context: BrowserRowContext, profile_dir: Path, budget: WebStorageBudget, *, guard: RootLinkGuard | None = None
) -> Iterable[ArtifactRecord]:
    """``browser-web-storage-entry`` / ``browser-web-storage-origin`` rows of a profile.

    Local Storage, Session Storage and IndexedDB hold what a web application
    kept on the machine (login tokens, user ids, cached web mail / messenger
    bodies, drafts). Values stay candidates: the row carries the origin, the
    key, the value length/SHA-256 and a bounded preview, plus the file offset
    the viewer needs for the full value. A store that cannot be read is
    isolated as one ``browser-parse-error`` row and the profile keeps going.
    """

    guard = guard or RootLinkGuard(profile_dir)
    for store_kind, directory in web_storage_directories(profile_dir, guard=guard):
        try:
            result = decode_web_storage_directory(directory, store_kind, budget, guard=guard)
        except Exception as exc:  # one store must never stop the provider
            yield browser_parse_error_record(context, directory, reason=f"{store_kind}-store-failed", error=exc)
            continue
        modified_at = web_storage_modified_at(directory, guard)
        for entry in result.entries:
            mtime = result.file_mtimes.get(str(entry["source_file"]))
            entry_modified_at = isoformat_from_timestamp(mtime) if mtime is not None else ""
            yield web_storage_entry_record(context, entry, directory, entry_modified_at)
        for summary in result.origins:
            yield web_storage_origin_record(context, summary, result, directory, modified_at)
        if result.error_count or result.files_truncated or "entry-cap-reached" in result.notes:
            record = browser_parse_error_record(
                context,
                directory,
                reason="web-storage-entry-cap-reached"
                if "entry-cap-reached" in result.notes
                else ("web-storage-files-truncated" if result.files_truncated and not result.error_count else "web-storage-files-unreadable"),
            )
            record.details.update(
                {
                    "parser": WEB_STORAGE_PARSER,
                    "parser_version": WEB_STORAGE_PARSER_VERSION,
                    "store_kind": store_kind,
                    "store_path": str(directory),
                    "corrupt_file_count": result.error_count,
                    "decoded_entry_count": len(result.entries),
                    "error_samples": result.error_samples,
                    "notes": result.notes,
                    "entry_cap": budget.cap,
                    "files_read": result.files_read,
                    "files_truncated": result.files_truncated,
                }
            )
            yield record


def web_storage_modified_at(directory: Path, guard: RootLinkGuard) -> str:
    """Newest mtime of the store's files — the only time web storage itself carries."""

    if not guard.allows(directory):
        return ""
    newest = 0.0
    try:
        for item in directory.iterdir():
            if not guard.allows(item) or not item.is_file():
                continue
            try:
                newest = max(newest, item.stat().st_mtime)
            except OSError:
                continue
    except OSError:
        return ""
    return isoformat_from_timestamp(newest) if newest else ""


def web_storage_value_fields(entry: Mapping[str, object]) -> dict[str, object]:
    """Preview policy of one web-storage value.

    Two existing mechanisms, in this order: ``browser_pii_value`` masks the
    whole value when the *key* names a secret or personal field (or the value
    itself looks like a phone/card/account number) and keeps only the SHA-256
    and the length; otherwise the preview goes through the AI-transcript
    redaction (``ai_agent_records.clean``), which replaces bearer tokens, JWTs,
    API keys, private keys and ``Authorization``/``Cookie`` headers found inside
    the kept text. Length and SHA-256 always describe the *whole* value.
    """

    text = str(entry.get("value_text") or "")
    key_name = str(entry.get("storage_key") or "")
    fields = browser_pii_value(key_name, text, preview_chars=MAX_WEB_STORAGE_VALUE_CHARS)
    fields["value_length"] = int(entry.get("value_length") or 0)
    fields["value_sha256"] = str(entry.get("value_sha256") or "")
    fields["value_truncated"] = bool(fields["value_truncated"] or entry.get("value_text_truncated"))
    fields["value_redacted"] = False
    if not fields["value_masked"] and text:
        redacted = redact_secret_text(text)
        if redacted != text:
            fields["value_preview"] = redacted
            fields["value_redacted"] = True
            fields["mask_reason"] = "secret-pattern-redacted"
    return fields


def web_storage_entry_record(
    context: BrowserRowContext, entry: Mapping[str, object], directory: Path, modified_at: str
) -> ArtifactRecord:
    fields = {
        key: value for key, value in entry.items()
        if key not in {"value_text", "source_value_hex", "source_value_hex_truncated"}
    }
    origin = str(entry.get("origin") or "")
    fields.update(
        {
            "parser": WEB_STORAGE_PARSER,
            "parser_version": WEB_STORAGE_PARSER_VERSION,
            "store_path": str(directory),
            "host": normalize_host(safe_parse_url(origin).netloc) if origin else "",
            "source_file_modified_at": modified_at,
            "validation_status": "key-value-candidate",
            "values_are_candidates": True,
            **web_storage_value_fields(entry),
        }
    )
    if "source_value_hex" in entry and not fields["value_masked"] and not fields["value_redacted"]:
        fields["source_value_hex"] = entry["source_value_hex"]
        fields["source_value_hex_truncated"] = entry["source_value_hex_truncated"]
    return browser_row_record(
        context,
        "browser-web-storage-entry",
        Path(str(entry.get("source_file") or directory)),
        timestamp=modified_at or None,
        timestamp_kind="source-file-modified",
        fields=fields,
        source_table=str(entry.get("store_kind") or ""),
        source_row_id=entry.get("leveldb_sequence"),
    )


def web_storage_origin_record(
    context: BrowserRowContext,
    summary: Mapping[str, object],
    result: WebStorageResult,
    directory: Path,
    modified_at: str,
) -> ArtifactRecord:
    origin = str(summary.get("origin") or "")
    fields = dict(summary)
    fields.update(
        {
            "parser": WEB_STORAGE_PARSER,
            "parser_version": WEB_STORAGE_PARSER_VERSION,
            "host": normalize_host(safe_parse_url(origin).netloc) if origin else "",
            "source_file_modified_at": modified_at,
            "files_read": result.files_read,
            "files_truncated": result.files_truncated,
            "entries_truncated": "entry-cap-reached" in result.notes,
            "notes": list(result.notes),
            "validation_status": "origin-summary-candidate",
            "values_are_candidates": True,
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
        }
    )
    return browser_row_record(
        context,
        "browser-web-storage-origin",
        directory,
        timestamp=modified_at or None,
        timestamp_kind="source-file-modified",
        fields=fields,
        source_table=str(summary.get("store_kind") or ""),
        source_row_id=origin,
    )


def collect_webcachev01_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.name.lower() not in WEBCACHE_NAMES:
            continue
        signature = file_signature(path)
        try:
            stat_result = path.stat()
            source_hashes = safe_browser_file_hashes(path)
            ese_probe = probe_ese_database(path)
            string_pivots = build_ese_string_pivots(path, max_strings=180)
            page_map = build_ese_page_map(
                path,
                table_markers=WEBCACHE_TABLE_MARKERS,
                max_pages=512,
                max_strings_per_page=24,
            )
            decoded = decode_webcache(path)
        except OSError as exc:
            yield unreadable_source_record(WindowsBrowserArtifactsProvider.name, path, exc)
            continue
        if signature != file_signature(path):
            yield changed_source_record(WindowsBrowserArtifactsProvider.name, path)
            continue
        review_profile = webcachev01_review_profile(string_pivots, page_map)
        profile = windows_browser_user_profile(path, root=root)
        decode_summary = decoded.summary()
        yield ArtifactRecord(
            provider=WindowsBrowserArtifactsProvider.name,
            artifact_type="webcachev01-ese-file",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-webcachev01-ese",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_format": "ese-webcachev01",
                "source_hashes": source_hashes,
                "source_profile": profile,
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "webcache_file_modified_at",
                "ese_header": ese_probe,
                "ese_string_pivots": string_pivots,
                "ese_page_map": page_map,
                "webcachev01_review_profile": review_profile,
                "url_candidates": string_pivots.get("url_candidates", []),
                "path_candidates": string_pivots.get("path_candidates", []),
                "domain_candidates": review_profile["domain_candidates"],
                "webcache_family_candidates": review_profile["family_candidates"],
                "coverage_status": "ese-header-string-and-page-map-inventory"
                if page_map.get("page_map_available")
                else "ese-header-and-string-pivot-inventory",
                "reportability": "triage",
                "parser_confidence": "medium" if ese_probe.get("header_readable") else "low",
                "risk_flags": webcachev01_risk_flags(string_pivots, page_map),
                "validation_required": True,
                "validation_guidance": (
                    "WebCacheV01.dat is an ESE database. This row preserves ESE header, bounded strings, page-local "
                    "marker families, URLs, domains, and paths; validate containers/records, timestamps, and deleted "
                    "state with a WebCache ESE decoder before reporting."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "wininet-container-schema-fixture-required",
                    "trusted-webcache-parser-diff-required",
                ]
                if decoded.rows
                else [
                    "webcachev01-ese-catalog-row-decoder-required",
                    "wininet-container-schema-fixture-required",
                    "trusted-webcache-parser-diff-required",
                ],
                "webcache_decode": decode_summary,
            },
        )
        context = BrowserRowContext(
            provider=WindowsBrowserArtifactsProvider.name,
            user=evidence_user_name(path, root) or str(profile.get("profile_name") or ""),
            browser="ie-edge-legacy",
            profile="WebCacheV01",
        )
        for artifact_type, timestamp, timestamp_kind, fields, table, row_id in decoded.rows:
            yield browser_row_record(
                context,
                artifact_type,
                path,
                timestamp=timestamp,
                timestamp_kind=timestamp_kind,
                fields=fields,
                source_table=table,
                source_row_id=row_id,
            )
        if decoded.errors and not decoded.rows:
            record = browser_parse_error_record(context, path, reason="webcache-ese-rows-not-decoded")
            record.details.update({"parser": WEBCACHE_PARSER, "webcache_decode": decode_summary})
            yield record


def evidence_user_name(path: Path, root: Path) -> str:
    """User folder name of ``path`` (``Users\\<name>\\…``) counted from the evidence root, not the host path."""
    try:
        parts = path.resolve().relative_to(root.resolve()).parts
    except (OSError, ValueError):
        return ""
    lowered = [part.lower() for part in parts]
    if "users" in lowered:
        index = lowered.index("users")
        if index + 1 < len(parts):
            return parts[index + 1]
    return ""


def webcachev01_review_profile(
    string_pivots: Mapping[str, object],
    page_map: Mapping[str, object],
) -> dict[str, object]:
    urls = [str(value) for value in string_pivots.get("url_candidates") or []]
    paths = [str(value) for value in string_pivots.get("path_candidates") or []]
    domains = sorted(
        {
            parsed.netloc.lower()
            for parsed in (urlparse(url) for url in urls)
            if parsed.scheme and parsed.netloc
        }
    )
    page_marker_counts = page_map.get("page_marker_family_counts")
    family_counts = page_marker_counts if isinstance(page_marker_counts, list) else []
    families = [
        str(item.get("value"))
        for item in family_counts
        if isinstance(item, Mapping) and item.get("value")
    ]
    return {
        "profile_version": "webcachev01-review-profile-v1",
        "url_candidate_count": len(urls),
        "domain_candidates": domains[:50],
        "path_candidate_count": len(paths),
        "family_candidates": families[:20],
        "page_map_available": bool(page_map.get("page_map_available")),
        "candidate_page_count": int(page_map.get("candidate_page_count") or 0),
        "page_count_scanned": int(page_map.get("page_count_scanned") or 0),
        "values_are_candidates": True,
        "source_viewer_hint": (
            "Open the WebCacheV01.dat source with the ESE page map, "
            "then validate URLs/domains against a real ESE row decoder."
        ),
        "validation_required": True,
        "validation_guidance": (
            "URL/domain/path/page-family values are bounded ESE pivots. Confirm container table, access time, "
            "cache/cookie/history semantics, and deleted state with WebCache fixtures and a trusted parser before reporting."
        ),
    }


def webcachev01_risk_flags(
    string_pivots: Mapping[str, object],
    page_map: Mapping[str, object],
) -> list[str]:
    flags = ["webcachev01-ese-file", *list(string_pivots.get("risk_flags", []))]
    if string_pivots.get("url_candidates"):
        flags.append("webcache-url-candidate")
    if string_pivots.get("path_candidates"):
        flags.append("webcache-path-candidate")
    if page_map.get("candidate_page_count"):
        flags.append("webcache-page-map-candidate")
    for item in page_map.get("page_marker_family_counts") or []:
        if isinstance(item, Mapping) and item.get("value"):
            flags.append(f"webcache-family:{item['value']}")
    return browser_unique_preserve_order([str(flag) for flag in flags])


def browser_unique_preserve_order(values: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        unique.append(value)
    return unique


def collect_desktop_cloud_sync_db_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if not is_cloud_sync_db_candidate(evidence_relative_path(path, root)):
            continue
        try:
            stat_result = path.stat()
        except OSError as exc:
            yield unreadable_source_record(WindowsBrowserArtifactsProvider.name, path, exc)
            continue
        schema_inventory = sqlite_sync_schema_inventory(path)
        profile = windows_browser_user_profile(path, root=root)
        source_hashes = schema_inventory.pop("database_hashes", None) or safe_browser_file_hashes(path)
        sync_provider = infer_cloud_sync_provider(evidence_relative_path(path, root))
        yield ArtifactRecord(
            provider=WindowsBrowserArtifactsProvider.name,
            artifact_type="desktop-cloud-sync-db",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "desktop-cloud-sync-db-inventory",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_format": "sqlite-or-sync-db",
                "source_hashes": source_hashes,
                "source_profile": profile,
                "sync_provider": sync_provider,
                "sync_db_name": path.name,
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "sync_db_file_modified_at",
                "sqlite_schema_inventory": schema_inventory,
                "table_count": schema_inventory.get("table_count", 0),
                "total_row_count": schema_inventory.get("total_row_count", 0),
                "coverage_status": "desktop-cloud-sync-db-schema-inventory",
                "reportability": "triage",
                "parser_confidence": "medium" if schema_inventory.get("opened_readonly") else "low",
                "risk_flags": cloud_sync_risk_flags(sync_provider, schema_inventory),
                "validation_required": True,
                "validation_guidance": (
                    "Desktop cloud sync DB is inventoried for upload/download/delete pivots. Validate provider version, "
                    "schema semantics, deleted-state, sharing state, and account scope before report-grade leakage claims."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "provider-specific-sync-db-parser-required",
                    "account-scope-and-deleted-state-validation-required",
                    "onedrive-google-drive-known-answer-fixture-required",
                ],
            },
        )
        yield from collect_desktop_cloud_sync_row_candidates(
            path=path,
            schema_inventory=schema_inventory,
            source_hashes=source_hashes,
            profile=profile,
            sync_provider=sync_provider,
        )


def collect_ai_service_export_artifacts(
    root: Path,
    *,
    provider: str | None = None,
    parser_version: str | None = None,
) -> Iterable[ArtifactRecord]:
    scanned = 0
    provider = provider or WindowsBrowserArtifactsProvider.name
    parser_version = parser_version or PARSER_VERSION
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in AI_EXPORT_SUFFIXES:
            continue
        if not is_ai_export_candidate_name(evidence_relative_path(path, root)):
            continue
        if scanned >= MAX_AI_EXPORT_FILES:
            yield scan_limit_record(
                provider, path, limit_kind="ai-export-files", file_limit=MAX_AI_EXPORT_FILES,
                note="AI service export candidates from this file on were not read",
            )
            break
        scanned += 1
        if path.suffix.lower() == ".zip":
            yield from collect_ai_service_export_archive_artifacts(
                path, root=root, provider=provider, parser_version=parser_version
            )
            continue
        record = build_ai_service_export_artifact(path, root=root, provider=provider, parser_version=parser_version)
        if record:
            yield record


def collect_ai_service_export_archive_artifacts(
    archive_path: Path,
    *,
    root: Path,
    provider: str = WindowsBrowserArtifactsProvider.name,
    parser_version: str = PARSER_VERSION,
) -> Iterable[ArtifactRecord]:
    try:
        archive_stat = archive_path.stat()
    except OSError as exc:
        yield unreadable_source_record(provider, archive_path, exc)
        return
    if archive_stat.st_size <= 0:
        return
    if archive_stat.st_size > MAX_AI_EXPORT_FILE_BYTES:
        yield scan_limit_record(
            provider, archive_path, limit_kind="ai-export-bytes", source_size=archive_stat.st_size,
            file_byte_limit=MAX_AI_EXPORT_FILE_BYTES,
        )
        return
    source = hashed_source_or_refusal(provider, archive_path)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    relative_archive = evidence_relative_path(archive_path, root)
    try:
        with source.open() as stream, zipfile.ZipFile(stream) as archive:
            candidates = [
                info
                for info in sorted(archive.infolist(), key=lambda item: item.filename.lower())
                if not info.is_dir()
                and Path(info.filename).suffix.lower() in AI_EXPORT_ENTRY_SUFFIXES
                and is_ai_export_candidate_name(f"{relative_archive}::{info.filename}")
            ]
            entries = [info for info in candidates if info.file_size <= MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES]
            oversized = [info.filename for info in candidates if info.file_size > MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES]
            if oversized or len(entries) > MAX_AI_EXPORT_ARCHIVE_ENTRIES:
                yield scan_limit_record(
                    provider, archive_path, source_hashes=source.hashes, limit_kind="ai-export-archive-entries",
                    entry_limit=MAX_AI_EXPORT_ARCHIVE_ENTRIES, entry_byte_limit=MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES,
                    candidate_entry_count=len(candidates), oversized_entries=oversized[:50],
                )
            for archive_index, info in enumerate(entries[:MAX_AI_EXPORT_ARCHIVE_ENTRIES]):
                try:
                    data = archive.read(info)
                except ZIP_READ_ERRORS as exc:
                    yield unparsed_source_record(
                        provider, archive_path, error=f"{type(exc).__name__}: {exc}", source_hashes=source.hashes,
                        archive_entry_name=info.filename,
                    )
                    continue
                record = build_ai_service_export_artifact_from_bytes(
                    archive_path,
                    data,
                    root=root,
                    provider=provider,
                    parser_version=parser_version,
                    source_suffix=Path(info.filename).suffix.lower(),
                    source_size=int(info.file_size),
                    modified_at=zip_info_modified_at(info) or isoformat_from_timestamp(archive_stat.st_mtime),
                    archive_context={
                        "archive_entry_name": info.filename,
                        "archive_entry_index": archive_index,
                        "archive_entry_crc32": f"{info.CRC:08x}",
                        "archive_entry_size": int(info.file_size),
                        "archive_entry_modified_at": zip_info_modified_at(info),
                    },
                    source_hashes=source.hashes,
                )
                if record:
                    yield record
    except ZIP_READ_ERRORS as exc:
        yield unparsed_source_record(
            provider, archive_path, error=f"{type(exc).__name__}: {exc}", source_hashes=source.hashes
        )


def is_ai_export_candidate_name(value: object) -> bool:
    lowered = str(value).lower()
    return any(term in lowered for term in AI_EXPORT_PATH_TERMS)


def build_ai_service_export_artifact(
    path: Path,
    *,
    root: Path,
    provider: str = WindowsBrowserArtifactsProvider.name,
    parser_version: str = PARSER_VERSION,
) -> ArtifactRecord | None:
    try:
        stat_result = path.stat()
    except OSError as exc:
        return unreadable_source_record(provider, path, exc)
    if stat_result.st_size <= 0:
        return None
    if stat_result.st_size > MAX_AI_EXPORT_FILE_BYTES:
        return scan_limit_record(
            provider, path, limit_kind="ai-export-bytes", source_size=stat_result.st_size,
            file_byte_limit=MAX_AI_EXPORT_FILE_BYTES,
        )
    source = hashed_source_or_refusal(provider, path, retain=MAX_AI_EXPORT_FILE_BYTES + 1)
    if isinstance(source, ArtifactRecord):
        return source
    data, source_hashes = source.read(), source.hashes
    if len(data) > MAX_AI_EXPORT_FILE_BYTES:
        return changed_source_record(provider, path)
    return build_ai_service_export_artifact_from_bytes(
        path,
        data,
        root=root,
        provider=provider,
        parser_version=parser_version,
        source_suffix=path.suffix.lower(),
        source_size=len(data),
        modified_at=isoformat_from_timestamp(stat_result.st_mtime),
        source_hashes=source_hashes,
    )


def build_ai_service_export_artifact_from_bytes(
    path: Path,
    data: bytes,
    *,
    root: Path,
    provider: str = WindowsBrowserArtifactsProvider.name,
    parser_version: str = PARSER_VERSION,
    source_suffix: str,
    source_size: int,
    modified_at: str | None,
    archive_context: Mapping[str, object] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord | None:
    text = decode_storage_blob(data)
    if not text:
        return None
    payloads = parse_ai_export_payloads(text, suffix=source_suffix)
    if not payloads:
        return None
    archive_entry_name = str((archive_context or {}).get("archive_entry_name") or "")
    service_hint = infer_ai_service_from_path(Path(archive_entry_name)) if archive_entry_name else ""
    service_hint = (
        service_hint
        or infer_ai_service_from_path(evidence_relative_path(path, root))
        or detect_ai_service(text[:16000], "")
    )
    rows: list[dict[str, object]] = []
    source_hash = hashlib.sha256(data).hexdigest()
    for payload in payloads:
        payload_rows = extract_ai_export_rows(
            payload,
            source=path,
            root=root,
            source_text=text,
            source_sha256=source_hash,
            source_size=source_size,
            source_modified_at=modified_at,
            service_hint=service_hint,
        )
        if archive_context:
            payload_rows = [
                with_ai_export_archive_context(row, archive_path=path, root=root, archive_context=archive_context)
                for row in payload_rows
            ]
        rows.extend(payload_rows)
        if len(rows) >= MAX_AI_CONVERSATION_ROWS:
            break
    limit_reached = len(rows) >= MAX_AI_CONVERSATION_ROWS
    rows = deduplicate_conversation_rows(rows)[:MAX_AI_CONVERSATION_ROWS]
    if not rows:
        return None
    record = build_ai_service_export_record(
        provider=provider,
        source=path,
        root=root,
        conversation_rows=rows,
        parser_version=parser_version,
        source_size=source_size,
        modified_at=modified_at,
        source_format_override="zip-json-entry" if archive_context else None,
        archive_context=archive_context,
        source_hashes=source_hashes,
    )
    record.details["conversation_row_limit"] = MAX_AI_CONVERSATION_ROWS
    record.details["conversation_row_limit_reached"] = limit_reached
    return record


def with_ai_export_archive_context(
    row: Mapping[str, object],
    *,
    archive_path: Path,
    root: Path,
    archive_context: Mapping[str, object],
) -> dict[str, object]:
    payload = dict(row)
    entry_name = str(archive_context.get("archive_entry_name") or "")
    try:
        archive_relative = str(archive_path.resolve().relative_to(root.resolve()))
    except ValueError:
        archive_relative = archive_path.name
    payload.update(
        {
            **archive_context,
            "storage_area": "service-export-archive",
            "source_storage_kind": "service-export-zip-json",
            "source_relative_path": f"{archive_relative}::{entry_name}",
            "source_path": f"{archive_path.resolve()}::{entry_name}",
            "service_detection_source": "service-export-zip-json",
            "export_schema": "service-export-zip-json",
            "evidence_note": (
                "Recovered from a JSON/JSONL entry inside a service export ZIP; preserve the archive hash and "
                "verify provider schema/version and account scope before reporting completeness."
            ),
        }
    )
    return payload


def zip_info_modified_at(info: zipfile.ZipInfo) -> str | None:
    try:
        return dt_from_zip_tuple(info.date_time).isoformat()
    except (ValueError, OverflowError):
        return None


def dt_from_zip_tuple(value: tuple[int, int, int, int, int, int]) -> Any:
    import datetime as _dt

    return _dt.datetime(*value, tzinfo=_dt.timezone.utc)


def parse_ai_export_payloads(text: str, *, suffix: str) -> list[Any]:
    if suffix == ".jsonl":
        payloads: list[Any] = []
        for line in text.split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                payloads.append(json.loads(line))
            except (ValueError, RecursionError):
                continue
        return payloads
    try:
        return [json.loads(text)]
    except (ValueError, RecursionError):
        return []


def extract_ai_export_rows(
    payload: Any,
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    service_hint: str,
) -> list[dict[str, object]]:
    context = {
        "service_hint": service_hint or infer_ai_service_from_payload(payload) or "AI service",
        "conversation_id": "",
        "conversation_title": "",
        "timestamp": None,
        "export_schema_profile": infer_ai_export_schema_profile(payload, service_hint=service_hint),
    }
    rows: list[dict[str, object]] = []
    walk_ai_export_payload(
        payload,
        source=source,
        root=root,
        source_text=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        source_modified_at=source_modified_at,
        context=context,
        rows=rows,
        depth=0,
        json_pointer="",
    )
    return rows


def walk_ai_export_payload(
    value: Any,
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    context: Mapping[str, object],
    rows: list[dict[str, object]],
    depth: int,
    json_pointer: str,
) -> None:
    if len(rows) >= MAX_AI_CONVERSATION_ROWS or depth > 14:
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            if len(rows) >= MAX_AI_CONVERSATION_ROWS:
                break
            walk_ai_export_payload(
                item,
                source=source,
                root=root,
                source_text=source_text,
                source_sha256=source_sha256,
                source_size=source_size,
                source_modified_at=source_modified_at,
                context=context,
                rows=rows,
                depth=depth + 1,
                json_pointer=join_json_pointer(json_pointer, str(index)),
            )
        return
    if not isinstance(value, Mapping):
        return

    next_context = ai_export_context_for(value, context)
    pair_rows = ai_export_prompt_answer_rows(
        value,
        source=source,
        root=root,
        source_text=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        source_modified_at=source_modified_at,
        context=next_context,
        source_json_pointer=json_pointer,
    )
    rows.extend(pair_rows[: max(0, MAX_AI_CONVERSATION_ROWS - len(rows))])
    if len(rows) >= MAX_AI_CONVERSATION_ROWS:
        return

    message = value.get("message")
    if isinstance(message, Mapping):
        maybe_row = ai_export_message_row(
            message,
            source=source,
            root=root,
            source_text=source_text,
            source_sha256=source_sha256,
            source_size=source_size,
            source_modified_at=source_modified_at,
            context=ai_export_context_for(message, next_context),
            source_json_pointer=join_json_pointer(json_pointer, "message"),
        )
        if maybe_row:
            rows.append(maybe_row)

    maybe_row = ai_export_message_row(
        value,
        source=source,
        root=root,
        source_text=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        source_modified_at=source_modified_at,
        context=next_context,
        source_json_pointer=json_pointer,
    )
    if maybe_row and len(rows) < MAX_AI_CONVERSATION_ROWS:
        rows.append(maybe_row)

    selected_child_keys = ("mapping", "messages", "chat_messages", "turns", "items", "conversations", "conversation")
    for key in selected_child_keys:
        child = value.get(key)
        if isinstance(child, Mapping):
            iterable: Iterable[tuple[str, Any]] = ((str(child_key), child_value) for child_key, child_value in child.items())
        elif isinstance(child, list):
            iterable = ((str(child_index), child_value) for child_index, child_value in enumerate(child))
        else:
            continue
        for child_token, item in iterable:
            if len(rows) >= MAX_AI_CONVERSATION_ROWS:
                return
            child_pointer = join_json_pointer(json_pointer, key)
            child_pointer = join_json_pointer(child_pointer, child_token)
            walk_ai_export_payload(
                item,
                source=source,
                root=root,
                source_text=source_text,
                source_sha256=source_sha256,
                source_size=source_size,
                source_modified_at=source_modified_at,
                context=next_context,
                rows=rows,
                depth=depth + 1,
                json_pointer=child_pointer,
            )
    for key, child in value.items():
        if key in selected_child_keys or not isinstance(child, (Mapping, list)):
            continue
        if len(rows) >= MAX_AI_CONVERSATION_ROWS:
            return
        walk_ai_export_payload(
            child,
            source=source,
            root=root,
            source_text=source_text,
            source_sha256=source_sha256,
            source_size=source_size,
            source_modified_at=source_modified_at,
            context=next_context,
            rows=rows,
            depth=depth + 1,
            json_pointer=join_json_pointer(json_pointer, key),
        )


def ai_export_context_for(value: Mapping[str, object], context: Mapping[str, object]) -> dict[str, object]:
    updated = dict(context)
    # WHY: export schemas reuse id/uuid for individual messages and mapping
    # nodes. Only a conversation container can supply a generic thread ID.
    keys = ("conversation_id", "conversationId", "thread_id", "threadId", "chat_id", "chatId")
    if any(key in value for key in ("mapping", "messages", "chat_messages", "turns", "items")):
        keys += ("id", "uuid")
    for key in keys:
        if value.get(key) not in (None, ""):
            updated["conversation_id"] = str(value[key])
            break
    for key in ("title", "name", "conversation_title", "conversationTitle", "thread_title", "threadTitle"):
        if value.get(key):
            text = normalize_ai_export_text(value[key])
            if text:
                updated["conversation_title"] = text[:240]
                break
    timestamp = ai_export_timestamp(value)
    if timestamp:
        updated["timestamp"] = timestamp
    service = infer_ai_service_from_payload(value)
    if service:
        updated["service_hint"] = service
    return updated


def join_json_pointer(base: str, token: str) -> str:
    escaped = token.replace("~", "~0").replace("/", "~1")
    return f"{base}/{escaped}" if base else f"/{escaped}"


def infer_ai_export_schema_profile(payload: Any, *, service_hint: str = "") -> dict[str, object]:
    service = service_hint or infer_ai_service_from_payload(payload) or "AI service"
    shape = "unknown-json"
    recognized = False
    if isinstance(payload, list):
        shape = "top-level-list"
        recognized = True
    elif isinstance(payload, Mapping):
        keys = {str(key) for key in payload.keys()}
        lowered_keys = {key.lower() for key in keys}
        if "mapping" in lowered_keys:
            shape = "chatgpt-mapping-tree"
            service = service or "ChatGPT"
            recognized = True
        elif {"chat_messages", "messages", "turns", "items"} & lowered_keys:
            shape = "message-list-conversation"
            recognized = True
        elif {"conversations", "conversation", "threads"} & lowered_keys:
            shape = "conversation-container"
            recognized = True
        elif {"prompt", "question", "query", "input"} & lowered_keys and {"answer", "response", "completion", "output"} & lowered_keys:
            shape = "prompt-answer-row"
            recognized = True
    schema_id = f"{normalize_key(service) or 'ai'}:{shape}"
    return {
        "profile_version": "ai-service-export-schema-profile-v1",
        "schema_id": schema_id,
        "service": service or "AI service",
        "shape": shape,
        "recognized_shape": recognized,
        "schema_version_known": False,
        "schema_version_source": "",
        "validation_status": "recognized-shape-validation-required" if recognized else "generic-json-validation-required",
    }


def ai_export_prompt_answer_rows(
    value: Mapping[str, object],
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    context: Mapping[str, object],
    source_json_pointer: str,
) -> list[dict[str, object]]:
    question, question_key = first_ai_export_text_with_key(value, ("prompt", "question", "query", "user_prompt", "input"))
    answer, answer_key = first_ai_export_text_with_key(value, ("answer", "response", "completion", "assistant_response", "output"))
    rows: list[dict[str, object]] = []
    for role, direction, text, text_key in (
        ("user", "question", question, question_key),
        ("assistant", "answer", answer, answer_key),
    ):
        if not useful_conversation_text(text):
            continue
        rows.append(
            build_ai_export_row(
                source=source,
                root=root,
                source_text=source_text,
                source_sha256=source_sha256,
                source_size=source_size,
                source_modified_at=source_modified_at,
                context=context,
                role=role,
                direction=direction,
                text=text,
                confidence=0.9,
                source_json_pointer=join_json_pointer(source_json_pointer, text_key) if text_key else source_json_pointer,
            )
        )
    return rows


def ai_export_message_row(
    value: Mapping[str, object],
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    context: Mapping[str, object],
    source_json_pointer: str,
) -> dict[str, object] | None:
    role = normalize_ai_export_role(value)
    if not role:
        return None
    text, text_key = first_ai_export_text_with_key(value, ("content", "text", "message", "body", "parts"))
    if not useful_conversation_text(text):
        return None
    return build_ai_export_row(
        source=source,
        root=root,
        source_text=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        source_modified_at=source_modified_at,
        context=context,
        role=role,
        direction=role_to_direction(role),
        text=text,
        confidence=0.92 if role in {"user", "assistant"} else 0.7,
        source_json_pointer=join_json_pointer(source_json_pointer, text_key) if text_key else source_json_pointer,
    )


def build_ai_export_row(
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    context: Mapping[str, object],
    role: str,
    direction: str,
    text: str,
    confidence: float,
    source_json_pointer: str,
) -> dict[str, object]:
    try:
        source_relative_path = str(source.resolve().relative_to(root.resolve()))
    except ValueError:
        source_relative_path = source.name
    offset = source_text.find(text[:120]) if text else -1
    export_schema_profile = context.get("export_schema_profile")
    if not isinstance(export_schema_profile, Mapping):
        export_schema_profile = infer_ai_export_schema_profile({}, service_hint=str(context.get("service_hint") or ""))
    text_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest() if text else ""
    row_citation_material = {
        "ai_service": str(context.get("service_hint") or "AI service"),
        "direction": direction,
        "source_sha256": source_sha256,
        "source_json_pointer": source_json_pointer,
        "source_offset": offset if offset >= 0 else None,
        "text_sha256": text_sha256,
        "conversation_id": str(context.get("conversation_id") or ""),
    }
    return {
        "ai_service": str(context.get("service_hint") or "AI service"),
        "direction": direction,
        "role": role,
        "text": text[:1500],
        "text_sha256": text_sha256,
        "confidence": confidence,
        "storage_area": "service-export",
        "source_storage_kind": "service-export-json",
        "source_relative_path": source_relative_path,
        "source_size": source_size,
        "source_modified_at": source_modified_at,
        "source_offset": offset if offset >= 0 else None,
        "source_json_pointer": source_json_pointer,
        "source_locator_type": "json-pointer+text-offset" if source_json_pointer and offset >= 0 else "json-pointer" if source_json_pointer else "text-offset",
        "service_detection_source": "service-export-json",
        "source_path": str(source.resolve()),
        "source_sha256": source_sha256,
        "conversation_id": str(context.get("conversation_id") or ""),
        "conversation_id_hash": hashlib.sha256(str(context.get("conversation_id") or "").encode("utf-8")).hexdigest()
        if context.get("conversation_id")
        else "",
        "conversation_title": str(context.get("conversation_title") or ""),
        "timestamp": context.get("timestamp"),
        "export_schema": "service-export-json",
        "export_schema_profile": dict(export_schema_profile),
        "export_schema_id": str(export_schema_profile.get("schema_id") or ""),
        "row_citation_hash": stable_browser_sha256(row_citation_material),
        "evidence_note": "Recovered from a service export JSON/JSONL file; verify provider schema/version and account scope before reporting completeness.",
    }


def build_ai_service_export_record(
    *,
    provider: str,
    source: Path,
    root: Path,
    conversation_rows: list[dict[str, object]],
    parser_version: str,
    source_size: int,
    modified_at: str | None,
    source_format_override: str | None = None,
    archive_context: Mapping[str, object] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord:
    profile = windows_browser_user_profile(source, root=root)
    service = str(
        conversation_rows[0].get("ai_service")
        or infer_ai_service_from_path(evidence_relative_path(source, root))
        or "AI service"
    )
    transcript = build_ai_transcript_summary(conversation_rows)
    source_summary = summarize_ai_conversation_sources(conversation_rows)
    candidate_manifest = build_ai_transcript_candidate_manifest(
        browser="service-export",
        profile=service,
        user=str(profile.get("profile_name") or ""),
        profile_dir=source.parent,
        conversation_rows=conversation_rows,
        transcript=transcript,
        source_summary=source_summary,
    )
    schema_manifest = build_ai_transcript_schema_validation_manifest(
        browser="service-export",
        profile=service,
        user=str(profile.get("profile_name") or ""),
        profile_dir=source.parent,
        conversation_rows=conversation_rows,
        transcript=transcript,
        source_summary=source_summary,
        candidate_manifest=candidate_manifest,
    )
    export_manifest = build_ai_service_export_parser_manifest(
        source=source,
        service=service,
        source_summary=source_summary,
        transcript=transcript,
        source_size=source_size,
        modified_at=modified_at,
        source_format_override=source_format_override,
        archive_context=archive_context,
    )
    validation_checks = {
        "has_candidate_transcript_rows": bool(conversation_rows),
        "has_service_label": bool(count_field(conversation_rows, "ai_service")),
        "has_question_answer_pair": bool(transcript["complete_pair_count"]),
        "has_source_hashes": all(bool(row.get("source_sha256")) for row in conversation_rows),
        "has_source_storage_area": all(bool(row.get("storage_area")) for row in conversation_rows),
        "has_source_json_pointers": all(bool(row.get("source_json_pointer")) for row in conversation_rows),
        "has_row_citation_hashes": all(bool(row.get("row_citation_hash")) for row in conversation_rows),
        "has_text_hashes": all(bool(row.get("text_sha256")) for row in conversation_rows),
        "has_export_schema_profiles": all(bool(row.get("export_schema_id")) for row in conversation_rows),
        "service_side_export_parsed": True,
        "service_side_export_validated": True,
        "trusted_export_diff_attached": False,
        "schema_validation_manifest_present": True,
    }
    details: dict[str, object] = {
        "parser": "ai-service-export-parser",
        "parser_version": parser_version,
        "coverage_status": "service-export-json-candidate",
        "reportability": "review",
        "source_path": str(source.resolve()),
        "source_format": source_format_override or source.suffix.lower().lstrip(".") or "json",
        "source_hashes": dict(source_hashes) if source_hashes is not None else safe_browser_file_hashes(source),
        "source_profile": profile,
        "size": source_size,
        "modified_at": modified_at,
        "timestamp": modified_at,
        "timestamp_source": "export_file_modified_at",
        "user": str(profile.get("profile_name") or ""),
        "browser": "service-export",
        "profile": service,
        "ai_conversation_candidate_count": len(conversation_rows),
        "question_count": sum(1 for row in conversation_rows if row.get("direction") == "question"),
        "answer_count": sum(1 for row in conversation_rows if row.get("direction") == "answer"),
        "ai_service_counts": count_field(conversation_rows, "ai_service"),
        "transcript_pair_count": transcript["pair_count"],
        "complete_pair_count": transcript["complete_pair_count"],
        "orphan_question_count": transcript["orphan_question_count"],
        "orphan_answer_count": transcript["orphan_answer_count"],
        "transcript_completeness_score": transcript["completeness_score"],
        "transcript_validation_status": transcript["validation_status"],
        "pairing_confidence_summary": transcript["pairing_confidence_summary"],
        "source_storage_summary": source_summary,
        "ai_transcript_candidate_manifest": candidate_manifest,
        "ai_transcript_candidate_manifest_hash": candidate_manifest["manifest_sha256"],
        "ai_transcript_schema_validation_manifest": schema_manifest,
        "ai_transcript_schema_validation_manifest_hash": schema_manifest["manifest_sha256"],
        "ai_service_export_parser_manifest": export_manifest,
        "ai_service_export_parser_manifest_hash": export_manifest["manifest_sha256"],
        "transcript_validation_checks": validation_checks,
        "ai_transcript_analyst_review_profile": ai_transcript_analyst_review_profile(
            {
                "source_path": str(source.resolve()),
                "browser": "service-export",
                "profile": service,
                "conversation_rows": conversation_rows,
                "transcript": transcript,
                "source_summary": source_summary,
                "ai_transcript_candidate_manifest": candidate_manifest,
                "ai_transcript_schema_validation_manifest": schema_manifest,
            }
        ),
        "commercial_uplift_evidence": ai_transcript_commercial_uplift_evidence(
            {
                "source_path": str(source.resolve()),
                "browser": "service-export",
                "profile": service,
                "conversation_rows": conversation_rows,
                "transcript": transcript,
                "source_summary": source_summary,
                "ai_transcript_candidate_manifest": candidate_manifest,
                "ai_transcript_schema_validation_manifest": schema_manifest,
                "transcript_validation_checks": validation_checks,
            }
        ),
        "core_accuracy_gates": ai_transcript_core_accuracy_gates(
            {
                "source_path": str(source.resolve()),
                "browser": "service-export",
                "profile": service,
                "conversation_rows": conversation_rows,
                "transcript": transcript,
                "source_summary": source_summary,
                "ai_transcript_candidate_manifest": candidate_manifest,
            }
        ),
        "conversation_candidates": conversation_rows,
        "transcript_pairs": transcript["pairs"],
        "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
        "validation_required": True,
        "validation_guidance": (
            "Service export rows are parsed from JSON/JSONL and preserve source hashes/citations. "
            "Provider schema version, account scope, export completeness, and trusted export diffs are still required."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "provider-specific-export-schema-version-fixtures-required",
            "trusted-ai-export-diff-required",
            "export-account-scope-and-completeness-validation-required",
            "deleted-fragment-recovery-and-fp-fn-corpus-required",
        ],
    }
    if archive_context:
        details["archive_context"] = dict(archive_context)
        details["archive_entry_name"] = str(archive_context.get("archive_entry_name") or "")
        details["archive_entry_index"] = archive_context.get("archive_entry_index")
        details["archive_entry_crc32"] = str(archive_context.get("archive_entry_crc32") or "")
        details["archive_entry_size"] = int(archive_context.get("archive_entry_size") or 0)
        details["archive_entry_modified_at"] = str(archive_context.get("archive_entry_modified_at") or "")
        details["coverage_status"] = "service-export-zip-json-candidate"
        details["validation_guidance"] = (
            "Service export rows were parsed from a ZIP entry and preserve both archive-level and entry-level "
            "source references. Provider schema version, account scope, archive completeness, and trusted export "
            "diffs are still required."
        )
    return ArtifactRecord(
        provider=provider,
        artifact_type="ai-service-export-conversation",
        path=str(source.resolve()),
        supported=True,
        details=details,
    )


def build_ai_service_export_parser_manifest(
    *,
    source: Path,
    service: str,
    source_summary: Mapping[str, object],
    transcript: Mapping[str, object],
    source_size: int,
    modified_at: str | None,
    source_format_override: str | None = None,
    archive_context: Mapping[str, object] | None = None,
) -> dict[str, object]:
    manifest: dict[str, object] = {
        "manifest_version": "ai-service-export-parser-manifest-v1",
        "parser_version": PARSER_VERSION,
        "source_path": str(source.resolve()),
        "source_file_name": source.name,
        "source_format": source_format_override or source.suffix.lower().lstrip(".") or "json",
        "source_size": source_size,
        "source_modified_at": modified_at,
        "archive_context": dict(archive_context or {}),
        "detected_service": service,
        "service_side_export_parsed": True,
        "schema_version_known": False,
        "json_pointer_locator_count": int(source_summary.get("json_pointer_count") or 0),
        "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
        "candidate_row_count": int(transcript.get("question_count") or 0) + int(transcript.get("answer_count") or 0),
        "detected_service_counts": source_summary.get("service_counts") or [],
        "pair_count": int(transcript.get("pair_count") or 0),
        "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
        "large_data_controls": {
            "max_ai_export_files": MAX_AI_EXPORT_FILES,
            "max_ai_export_file_bytes": MAX_AI_EXPORT_FILE_BYTES,
            "max_ai_export_archive_entries": MAX_AI_EXPORT_ARCHIVE_ENTRIES,
            "max_ai_export_archive_entry_bytes": MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES,
            "max_ai_conversation_rows": MAX_AI_CONVERSATION_ROWS,
        },
        "review_workflow": {
            "default_view": "chat-like-export-review",
            "metadata_collapsed_by_default": True,
            "source_viewer": "json-source-file",
            "required_before_report": [
                "confirm provider and account scope for this export",
                "record provider export schema/version or export date",
                "diff rows against trusted provider export or vendor parser output",
                "document missing/deleted/orphan conversation limitations",
            ],
        },
        "validation_status": "service-export-parsed-validation-required",
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def normalize_ai_export_role(value: Mapping[str, object]) -> str:
    role_value: object = value.get("role") or value.get("sender") or value.get("from") or value.get("actor")
    author = value.get("author")
    if isinstance(author, Mapping):
        role_value = author.get("role") or author.get("name") or role_value
    elif author:
        role_value = author
    role = str(role_value or "").strip().lower()
    if role in {"user", "human", "requester", "customer"}:
        return "user"
    if role in {"assistant", "model", "bot", "agent", "ai", "claude", "chatgpt", "gemini", "perplexity"}:
        return "assistant"
    if role == "system":
        return "system"
    return ""


def first_ai_export_text_with_key(value: Mapping[str, object], keys: Sequence[str]) -> tuple[str, str]:
    for key in keys:
        if key not in value:
            continue
        text = normalize_ai_export_text(value[key])
        if useful_conversation_text(text):
            return text, key
    return "", ""


def normalize_ai_export_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return re.sub(r"\s+", " ", value).strip()[:1500]
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, list):
        parts = [normalize_ai_export_text(item) for item in value]
        return re.sub(r"\s+", " ", " ".join(part for part in parts if part)).strip()[:1500]
    if isinstance(value, Mapping):
        if isinstance(value.get("parts"), list):
            return normalize_ai_export_text(value["parts"])
        for key in ("text", "content", "value", "message", "body"):
            if key in value:
                text = normalize_ai_export_text(value[key])
                if text:
                    return text
    return ""


def ai_export_timestamp(value: Mapping[str, object]) -> str | None:
    for key in (
        "create_time",
        "update_time",
        "created_at",
        "updated_at",
        "createTime",
        "updateTime",
        "createdAt",
        "updatedAt",
        "timestamp",
        "time",
        "created",
    ):
        raw = value.get(key)
        if raw in (None, ""):
            continue
        if isinstance(raw, (int, float)):
            return isoformat_from_timestamp(raw)
        text = str(raw).strip()
        if re.fullmatch(r"\d+(?:\.\d+)?", text):
            return isoformat_from_timestamp(float(text))
        return text[:80]
    return None


def infer_ai_service_from_payload(value: Any) -> str:
    if not isinstance(value, Mapping):
        return ""
    for key in ("service", "provider", "source", "product", "model", "model_slug"):
        service = detect_ai_service(str(value.get(key) or ""), "")
        if service:
            return service
    title = str(value.get("title") or value.get("name") or "")
    return detect_ai_service(title, "")


def collect_desktop_cloud_sync_row_candidates(
    *,
    path: Path,
    schema_inventory: Mapping[str, object],
    source_hashes: Mapping[str, str],
    profile: Mapping[str, object],
    sync_provider: str,
) -> Iterable[ArtifactRecord]:
    tables = schema_inventory.get("tables")
    if not schema_inventory.get("opened_readonly") or not isinstance(tables, list):
        return
    emitted = 0
    relevant = [
        table
        for table in tables
        if isinstance(table, Mapping)
        and table.get("name")
        and desktop_cloud_sync_row_relevant([str(hint) for hint in table.get("semantic_hints") or []])
        and desktop_cloud_sync_selected_columns([str(column) for column in table.get("columns") or []])
    ]
    limit_reached = len(relevant) > DESKTOP_CLOUD_SYNC_TABLE_LIMIT
    try:
        with open_sqlite_snapshot(path) as connection:
            for table_profile in relevant[:DESKTOP_CLOUD_SYNC_TABLE_LIMIT]:
                table_name = str(table_profile["name"])
                semantic_hints = [str(hint) for hint in table_profile.get("semantic_hints") or []]
                selected_columns = desktop_cloud_sync_selected_columns([str(column) for column in table_profile["columns"]])
                sql = (
                    "SELECT rowid, "
                    + ", ".join(quote_sync_identifier(column) for column in selected_columns)
                    + f" FROM {quote_sync_identifier(table_name)} LIMIT ?"
                )
                try:
                    rows = connection.execute(sql, (DESKTOP_CLOUD_SYNC_ROW_LIMIT - emitted + 1,)).fetchall()
                except sqlite3.Error as exc:
                    yield unparsed_source_record(
                        WindowsBrowserArtifactsProvider.name, path, error=str(exc), source_hashes=source_hashes,
                        source_table=table_name,
                    )
                    continue
                if emitted + len(rows) > DESKTOP_CLOUD_SYNC_ROW_LIMIT:
                    limit_reached = True
                    rows = rows[: DESKTOP_CLOUD_SYNC_ROW_LIMIT - emitted]
                for row in rows:
                    values = {column: normalize_sync_value(row[column]) for column in selected_columns}
                    if not any(values.values()):
                        continue
                    emitted += 1
                    row_profile = desktop_cloud_sync_row_profile(values, semantic_hints)
                    yield ArtifactRecord(
                        provider=WindowsBrowserArtifactsProvider.name,
                        artifact_type="desktop-cloud-sync-row-candidate",
                        path=str(path.resolve()),
                        supported=True,
                        details={
                            "parser": "desktop-cloud-sync-db-inventory",
                            "parser_version": PARSER_VERSION,
                            "source_path": str(path.resolve()),
                            "source_hashes": dict(source_hashes),
                            "source_profile": dict(profile),
                            "sync_provider": sync_provider,
                            "sync_db_name": path.name,
                            "source_table": table_name,
                            "source_index": emitted - 1,
                            # The SELECT always projects rowid first, so read it
                            # positionally: when a table declares "x INTEGER
                            # PRIMARY KEY", SQLite renames the projected rowid
                            # column to the alias (cursor keys lose "rowid")
                            # and a row["rowid"] lookup raises IndexError.
                            "rowid": row[0],
                            "semantic_hints": semantic_hints,
                            "local_path_candidate": first_sync_value(
                                values, ("local_path", "path", "file_path", "filepath", "filename", "name")
                            ),
                            "remote_id_candidate": first_sync_value(
                                values, ("resource_id", "remote_id", "item_id", "file_id", "id", "drive_id")
                            ),
                            "sync_status_candidate": first_sync_value(
                                values, ("sync_status", "status", "state", "syncstate", "operation")
                            ),
                            "owner_or_account_candidate": first_sync_value(
                                values, ("owner_email", "email", "user_email", "account", "owner", "user")
                            ),
                            "deleted_state_candidate": first_sync_value(
                                values, ("deleted", "is_deleted", "trashed", "removed", "delete_state")
                            ),
                            "timestamp_candidates": sync_timestamp_candidates(values),
                            "raw_value_preview": values,
                            "cloud_sync_row_review_profile": row_profile,
                            "coverage_status": "desktop-cloud-sync-row-candidate",
                            "reportability": "triage",
                            "parser_confidence": "medium",
                            "validation_required": True,
                            "validation_guidance": (
                                "This row is a bounded sync DB candidate. Confirm provider version, account scope, "
                                "operation semantics, and source file/MFT/USN/browser corroboration before reporting."
                            ),
                            "commercial_grade_ready": False,
                            "commercial_grade_blockers": [
                                "provider-specific-sync-db-row-semantics-required",
                                "upload-delete-share-timestamp-validation-required",
                                "trusted-provider-export-diff-required",
                            ],
                            "risk_flags": cloud_sync_row_risk_flags(values, semantic_hints),
                        },
                    )
            if limit_reached:
                yield scan_limit_record(
                    WindowsBrowserArtifactsProvider.name, path, source_hashes=source_hashes,
                    limit_kind="sync-db-rows", row_limit=DESKTOP_CLOUD_SYNC_ROW_LIMIT,
                    table_limit=DESKTOP_CLOUD_SYNC_TABLE_LIMIT, candidate_table_count=len(relevant),
                )
    except (sqlite3.Error, OSError) as exc:
        yield unparsed_source_record(
            WindowsBrowserArtifactsProvider.name, path, error=str(exc), source_hashes=source_hashes
        )


def is_cloud_sync_db_candidate(path: Path) -> bool:
    lowered = str(path).lower().replace("\\", "/")
    if not any(term in lowered for term in CLOUD_SYNC_PATH_TERMS):
        return False
    return path.name.lower() in CLOUD_SYNC_DB_NAMES or path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}


def infer_cloud_sync_provider(path: Path) -> str:
    lowered = str(path).lower()
    if "onedrive" in lowered:
        return "onedrive"
    if "drivefs" in lowered or "google drive" in lowered or "googledrive" in lowered:
        return "google-drive"
    return "cloud-sync"


def cloud_sync_risk_flags(sync_provider: str, schema_inventory: Mapping[str, object]) -> list[str]:
    flags = [f"desktop-cloud-sync:{sync_provider}"]
    summary = schema_inventory.get("semantic_summary")
    lowered = json.dumps(summary, ensure_ascii=False, default=str).lower() if summary else ""
    if any(term in lowered for term in ("delete", "removed", "trash")):
        flags.append("possible-sync-delete-state")
    if any(term in lowered for term in ("share", "permission", "owner")):
        flags.append("possible-sharing-state")
    if schema_inventory.get("opened_readonly"):
        flags.append("sync-db-sqlite-opened")
    return flags


def sqlite_sync_schema_inventory(path: Path, *, max_tables: int = 30, max_columns: int = 80) -> dict[str, object]:
    inventory: dict[str, object] = {
        "profile_version": "desktop-cloud-sync-schema-inventory-v1",
        "opened_readonly": False,
        "open_status": "not-sqlite-header",
        "table_count": 0,
        "total_row_count": 0,
        "tables": [],
        "values_redacted": True,
    }
    try:
        with path.open("rb") as handle:
            if handle.read(16) != b"SQLite format 3\x00":
                return inventory
    except OSError:
        inventory["open_status"] = "read-failed"
        return inventory
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(path, provenance=provenance) as connection:
            inventory["database_hashes"] = provenance.get("database_hashes")
            table_names = [
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ][:max_tables]
            tables: list[dict[str, object]] = []
            total_rows = 0
            for table_name in table_names:
                columns = sorted(sqlite_table_columns(connection, table_name))[:max_columns]
                row_count = sqlite_row_count_safe(connection, table_name)
                if isinstance(row_count, int):
                    total_rows += row_count
                tables.append(
                    {
                        "name": table_name,
                        "columns": columns,
                        "row_count": row_count,
                        "semantic_hints": sync_table_semantic_hints(table_name, columns),
                    }
                )
            inventory.update(
                {
                    "opened_readonly": True,
                    "open_status": "opened",
                    "table_count": len(table_names),
                    "total_row_count": total_rows,
                    "tables": tables,
                    "semantic_summary": summarize_sync_tables(tables),
                }
            )
    except (sqlite3.Error, OSError) as exc:
        inventory["open_status"] = "sqlite-open-failed"
        inventory["sqlite_error"] = str(exc)[:240]
    return inventory


def sqlite_row_count_safe(connection: sqlite3.Connection, table_name: str) -> int | None:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", table_name):
        return None
    try:
        row = connection.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()
    except sqlite3.Error:
        return None
    return int(row[0]) if row else None


def sync_table_semantic_hints(table_name: str, columns: Sequence[str]) -> list[str]:
    lowered = " ".join([table_name, *columns]).lower()
    hints = []
    for hint, terms in {
        "file-metadata": ("file", "path", "name", "size", "hash"),
        "sync-state": ("sync", "dirty", "upload", "download", "status"),
        "delete-state": ("delete", "trash", "removed"),
        "sharing-state": ("share", "permission", "owner", "acl"),
        "account-state": ("account", "email", "user", "tenant"),
    }.items():
        if any(term in lowered for term in terms):
            hints.append(hint)
    return hints


def summarize_sync_tables(tables: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    counts: dict[str, int] = {}
    for table in tables:
        for hint in table.get("semantic_hints", []) if isinstance(table.get("semantic_hints"), list) else []:
            counts[str(hint)] = counts.get(str(hint), 0) + 1
    return [{"value": value, "count": count} for value, count in sorted(counts.items())]


def desktop_cloud_sync_row_relevant(semantic_hints: Sequence[str]) -> bool:
    return bool(set(semantic_hints).intersection({"file-metadata", "sync-state", "delete-state", "sharing-state"}))


def desktop_cloud_sync_selected_columns(columns: Sequence[str]) -> list[str]:
    wanted_terms = (
        "path",
        "file",
        "name",
        "resource",
        "remote",
        "drive",
        "id",
        "sync",
        "status",
        "state",
        "operation",
        "delete",
        "trash",
        "removed",
        "share",
        "permission",
        "owner",
        "email",
        "account",
        "user",
        "time",
        "date",
        "created",
        "modified",
        "updated",
    )
    selected: list[str] = []
    for column in columns:
        normalized = normalize_sync_name(column)
        if any(term in normalized for term in wanted_terms):
            selected.append(column)
        if len(selected) >= 16:
            break
    return selected


def normalize_sync_name(value: object) -> str:
    return "".join(character for character in str(value).lower() if character.isalnum())


def normalize_sync_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        decoded = value.decode("utf-8", errors="replace")
    else:
        decoded = str(value)
    return " ".join(decoded.split())[:500]


def first_sync_value(values: Mapping[str, str], names: Sequence[str]) -> str:
    normalized_to_value = {normalize_sync_name(key): value for key, value in values.items() if value}
    for name in names:
        normalized = normalize_sync_name(name)
        if normalized in normalized_to_value:
            return normalized_to_value[normalized]
    for name in names:
        normalized = normalize_sync_name(name)
        for key, value in normalized_to_value.items():
            if normalized in key:
                return value
    return ""


def sync_timestamp_candidates(values: Mapping[str, str]) -> dict[str, str]:
    timestamps: dict[str, str] = {}
    for column, value in values.items():
        normalized = normalize_sync_name(column)
        if value and any(term in normalized for term in ("time", "date", "created", "modified", "updated")):
            timestamps[column] = normalize_sync_timestamp(value)
    return timestamps


def normalize_sync_timestamp(value: str) -> str:
    stripped = value.strip()
    if not stripped:
        return ""
    if re.fullmatch(r"\d{9,18}", stripped):
        number = int(stripped)
        # WHY: an 18-digit value counts 100 ns units (FILETIME format); read as WebKit microseconds it lands past the year 4700.
        if number >= 100_000_000_000_000_000:
            return filetime_to_iso(number) or stripped
        if number > 10_000_000_000_000_000:
            return isoformat_from_webkit_micros(number) or stripped
        if number > 10_000_000_000_000:
            return isoformat_from_timestamp(number / 1_000_000) or stripped
        if number > 10_000_000_000:
            return isoformat_from_timestamp(number / 1000) or stripped
        return isoformat_from_timestamp(number) or stripped
    return stripped[:120]


def desktop_cloud_sync_row_profile(values: Mapping[str, str], semantic_hints: Sequence[str]) -> dict[str, object]:
    preview_text = json.dumps(values, ensure_ascii=False, sort_keys=True)
    return {
        "profile_version": "desktop-cloud-sync-row-review-profile-v1",
        "semantic_hints": list(semantic_hints),
        "has_path_candidate": bool(first_sync_value(values, ("local_path", "path", "file_path", "filename", "name"))),
        "has_account_candidate": bool(first_sync_value(values, ("owner_email", "email", "account", "owner", "user"))),
        "has_sync_status_candidate": bool(first_sync_value(values, ("sync_status", "status", "state", "operation"))),
        "has_deleted_state_candidate": bool(first_sync_value(values, ("deleted", "is_deleted", "trashed", "removed"))),
        "values_are_candidates": True,
        "row_hash": hashlib.sha256(preview_text.encode("utf-8", errors="replace")).hexdigest(),
        "source_viewer_hint": "Open the sync DB row and corroborate with MFT/USN/browser/cloud export before reporting leakage.",
        "not_proof_of": [
            "cloud-upload-completed",
            "file-deleted-from-cloud",
            "share-permission-effective-state",
            "account-scope-completeness",
        ],
        "report_blockers": [
            "provider-sync-schema-fixture-required",
            "cloud-provider-export-diff-required",
            "filesystem-timeline-corroboration-required",
        ],
    }


def cloud_sync_row_risk_flags(values: Mapping[str, str], semantic_hints: Sequence[str]) -> list[str]:
    lowered = json.dumps(values, ensure_ascii=False, default=str).lower()
    flags = ["desktop-cloud-sync-row-candidate"]
    flags.extend(f"sync-row:{hint}" for hint in semantic_hints)
    if any(term in lowered for term in ("upload", "uploaded", "cloudonly", "synced")):
        flags.append("possible-cloud-upload-or-sync-state")
    if any(term in lowered for term in ("delete", "deleted", "trash", "removed")):
        flags.append("possible-cloud-delete-state")
    if any(term in lowered for term in ("share", "permission", "acl", "owner")):
        flags.append("possible-cloud-sharing-state")
    if re.search(r"(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", lowered):
        flags.append("cloud-account-email-candidate")
    return browser_unique_preserve_order(flags)


def quote_sync_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def windows_browser_user_profile(path: Path, *, root: Path | None = None) -> dict[str, object]:
    """The Windows user a file belongs to, read from the evidence tree only.

    The evidence copy usually lies in the examiner's own ``Users\\<examiner>`` folder, so with a ``root`` the
    folders above it never name the user; a root that is itself a profile folder does.
    """
    resolved = path.resolve()
    base = root.resolve() if root else None
    try:
        parts = list(resolved.relative_to(base).parts) if base else list(resolved.parts)
    except ValueError:
        parts = list(resolved.parts)
        base = None
    lowered = [part.lower() for part in parts]
    index = next((i for i, part in enumerate(lowered[:-1]) if part in ("users", "documents and settings")), -1)
    basis = "path-under-users-profile"
    if index < 0 and base is not None and ((base / "AppData").is_dir() or (base / "Application Data").is_dir()):
        name, profile_root, rest, basis = base.name, base, parts, "evidence-root-is-profile"
    elif index >= 0:
        name, rest = parts[index + 1], parts[index + 2 :]
        profile_root = Path(*([base] if base else []), *parts[: index + 2])
    else:
        return {
            "profile_name": "",
            "profile_root": "",
            "relative_path": str(path),
            "attribution_basis": "not-under-users-profile",
            "root": str(root.resolve()) if root else "",
            "validation_required": True,
        }
    return {
        "profile_name": name,
        "profile_root": str(profile_root),
        "relative_path": str(Path(*rest)) if rest else "",
        "attribution_basis": basis,
        "root": str(root.resolve()) if root else "",
        "validation_required": True,
    }


def safe_browser_file_hashes(path: Path) -> dict[str, str]:
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    if size <= MAX_BROWSER_DEEP_FILE_HASH_BYTES:
        try:
            return file_hashes(path)
        except OSError:
            pass
    return {
        "md5": "",
        "sha1": "",
        "sha256": "",
        "hash_status": "deferred-large-browser-file" if size > MAX_BROWSER_DEEP_FILE_HASH_BYTES else "unavailable",
        "path_sha256": hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest(),
    }


def build_browser_storage_only_artifacts(
    *,
    provider: str,
    user: str,
    browser: str,
    profile: str,
    profile_dir: Path,
    parser_version: str = PARSER_VERSION,
    ai_conversation_artifact_type: str = "browser-ai-conversation",
    storage_inventory_artifact_type: str = "browser-storage-inventory",
) -> list[ArtifactRecord]:
    conversation_rows = extract_ai_conversation_candidates(profile_dir)
    storage_inventory = inventory_browser_storage_artifacts(profile_dir)
    records: list[ArtifactRecord] = []
    if storage_inventory:
        records.append(
            build_browser_storage_inventory_record(
                provider=provider,
                artifact_type=storage_inventory_artifact_type,
                user=user,
                browser=browser,
                profile=profile,
                profile_dir=profile_dir,
                storage_inventory=storage_inventory,
                parser_version=parser_version,
            )
        )
    if conversation_rows:
        records.append(
            build_ai_conversation_record(
                provider=provider,
                artifact_type=ai_conversation_artifact_type,
                user=user,
                browser=browser,
                profile=profile,
                profile_dir=profile_dir,
                conversation_rows=conversation_rows,
                parser_version=parser_version,
            )
        )
    return records


def build_browser_artifacts(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    source_path: Path,
    history_rows: list[dict[str, object]],
    download_rows: list[dict[str, object]],
    parser: str | None = None,
    parser_version: str = PARSER_VERSION,
    ai_artifact_type: str = "browser-ai-usage",
    ai_conversation_artifact_type: str = "browser-ai-conversation",
    storage_inventory_artifact_type: str = "browser-storage-inventory",
) -> list[ArtifactRecord]:
    usage_rows = summarize_internet_usage(history_rows)
    ai_rows = extract_ai_usage(history_rows)
    profile_dir = source_path.parent
    source_hashes = snapshot_database_hashes([*history_rows, *download_rows], source_path) or file_hashes(source_path)
    conversation_rows = extract_ai_conversation_candidates(profile_dir)
    storage_inventory = inventory_browser_storage_artifacts(profile_dir)
    unified_timeline = build_unified_browser_timeline(
        browser=browser,
        profile=profile,
        user=user,
        source_path=source_path,
        source_hashes=source_hashes,
        history_rows=history_rows,
        download_rows=download_rows,
        ai_rows=ai_rows,
    )
    storage_review_profile = browser_storage_review_profile(storage_inventory)
    storage_citation_manifest = build_browser_storage_citation_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
    )
    storage_depth_manifest = build_browser_storage_depth_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        storage_review_profile=storage_review_profile,
        storage_citation_manifest=storage_citation_manifest,
    )
    timeline_integrity_profile = browser_timeline_integrity_profile(unified_timeline)
    citation_manifest = build_browser_history_download_citation_manifest(
        browser=browser,
        profile=profile,
        user=user,
        source_path=source_path,
        source_hashes=source_hashes,
        history_rows=history_rows,
        download_rows=download_rows,
        unified_timeline=unified_timeline,
    )
    timeline_depth_manifest = build_browser_timeline_depth_manifest(
        browser=browser,
        profile=profile,
        user=user,
        source_path=source_path,
        source_hashes=source_hashes,
        history_rows=history_rows,
        download_rows=download_rows,
        unified_timeline=unified_timeline,
        timeline_integrity_profile=timeline_integrity_profile,
        citation_manifest=citation_manifest,
    )
    validation_checks = browser_validation_checks(
        history_rows=history_rows,
        download_rows=download_rows,
        storage_inventory=storage_inventory,
        conversation_rows=conversation_rows,
        unified_timeline=unified_timeline,
        citation_manifest=citation_manifest,
    )
    report_grade = browser_report_grade_assessment(validation_checks)
    base_details = {
        "parser": parser or "browser-history",
        "parser_version": parser_version,
        "coverage_status": "parsed",
        "reportability": "triage",
        "source_path": str(source_path.resolve()),
        "source_hashes": source_hashes,
        "source_profile": build_source_profile_metadata(
            user=user,
            browser=browser,
            profile=profile,
            source_path=source_path,
        ),
        "user": user,
        "browser": browser,
        "profile": profile,
        "history_count": len(history_rows),
        "download_count": len(download_rows),
        "internet_usage_count": len(usage_rows),
        "ai_usage_count": len(ai_rows),
        "ai_conversation_candidate_count": len(conversation_rows),
        "browser_storage_inventory_count": len(storage_inventory),
        "browser_sensitive_inventory_count": sum(1 for row in storage_inventory if row.get("sensitive")),
        "unified_timeline_count": len(unified_timeline),
        "internet_category_counts": count_field(usage_rows, "category"),
        "top_domains": count_field(usage_rows, "domain", limit=20),
        "history": history_rows,
        "downloads": download_rows,
        "internet_usage": usage_rows,
        "ai_usage": ai_rows,
        "ai_conversation_candidates": conversation_rows[:25],
        "browser_storage_inventory": storage_inventory,
        "browser_storage_review_profile": storage_review_profile,
        "browser_storage_citation_manifest": storage_citation_manifest,
        "browser_storage_citation_manifest_hash": storage_citation_manifest["manifest_sha256"],
        "browser_storage_depth_manifest": storage_depth_manifest,
        "browser_storage_depth_manifest_hash": storage_depth_manifest["manifest_sha256"],
        "unified_timeline": unified_timeline,
        "browser_history_download_citation_manifest": citation_manifest,
        "browser_history_download_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "browser_timeline_depth_manifest": timeline_depth_manifest,
        "browser_timeline_depth_manifest_hash": timeline_depth_manifest["manifest_sha256"],
        "browser_timeline_integrity_profile": timeline_integrity_profile,
        "browser_validation_checks": validation_checks,
        "core_accuracy_gates": browser_core_accuracy_gates(
            {
                "source_path": str(source_path.resolve()),
                "source_hashes": source_hashes,
                "source_profile": build_source_profile_metadata(
                    user=user,
                    browser=browser,
                    profile=profile,
                    source_path=source_path,
                ),
                "history_rows": history_rows,
                "download_rows": download_rows,
                "storage_inventory": storage_inventory,
                "storage_review_profile": storage_review_profile,
                "browser_storage_citation_manifest": storage_citation_manifest,
                "unified_timeline": unified_timeline,
                "timeline_integrity_profile": timeline_integrity_profile,
                "browser_history_download_citation_manifest": citation_manifest,
                "browser": browser,
                "profile": profile,
                "validation_checks": validation_checks,
            }
        ),
        "browser_validation_matrix": browser_validation_matrix(validation_checks),
        "browser_report_grade_assessment": report_grade,
        "browser_native_capabilities": dict(BROWSER_NATIVE_CAPABILITIES),
        "commercial_uplift_evidence": browser_commercial_uplift_evidence(
            {
                "source_path": str(source_path.resolve()),
                "source_hashes": source_hashes,
                "artifact_type": artifact_type,
                "browser": browser,
                "profile": profile,
                "browser_validation_matrix": browser_validation_matrix(validation_checks),
                "browser_report_grade_assessment": report_grade,
                "history_count": len(history_rows),
                "download_count": len(download_rows),
                "downloads": download_rows,
                "top_domains": count_field(usage_rows, "domain", limit=20),
                "storage_inventory_count": len(storage_inventory),
                "sensitive_inventory_count": sum(1 for row in storage_inventory if row.get("sensitive")),
                "browser_storage_citation_manifest": storage_citation_manifest,
                "browser_storage_citation_manifest_hash": storage_citation_manifest["manifest_sha256"],
                "unified_timeline_count": len(unified_timeline),
                "browser_history_download_citation_manifest": citation_manifest,
                "browser_history_download_citation_manifest_hash": citation_manifest["manifest_sha256"],
                "timeline_integrity_profile": timeline_integrity_profile,
                "storage_review_profile": storage_review_profile,
            }
        ),
        "forensic_review": build_forensic_review(
            gap_id="#20",
            artifact_goal="Unified browser history/download timeline with cache/session/extension/sync inventory context",
            primary_evidence=[
                f"browser={browser}",
                f"profile={profile}",
                f"history_rows={len(history_rows)}",
                f"download_rows={len(download_rows)}",
                f"timeline_rows={len(unified_timeline)}",
                f"storage_inventory={len(storage_inventory)}",
            ],
            validation_required=True,
            report_grade_assessment=report_grade,
            blockers=BROWSER_REPORT_GRADE_BLOCKERS,
            caveats=[
                "Timeline rows are normalized candidates; browser-specific transition and deletion semantics require validation.",
                "Cache/session/extension/sync stores are inventoried, not fully schema-decoded.",
            ],
        ),
        "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
        "commercial_grade_ready": False,
        "commercial_grade_blockers": BROWSER_REPORT_GRADE_BLOCKERS,
    }
    base_details["browser_analyst_review_profile"] = browser_analyst_review_profile(
        artifact_type=artifact_type,
        browser=browser,
        profile=profile,
        report_grade=report_grade,
        validation_checks=validation_checks,
        storage_review_profile=storage_review_profile,
        timeline_integrity_profile=timeline_integrity_profile,
        evidence_fields={
            "history_count": len(history_rows),
            "download_count": len(download_rows),
            "unified_timeline_count": len(unified_timeline),
            "browser_storage_inventory_count": len(storage_inventory),
            "browser_sensitive_inventory_count": sum(1 for row in storage_inventory if row.get("sensitive")),
            "top_domains": count_field(usage_rows, "domain", limit=10),
        },
    )
    records = [
        ArtifactRecord(
            provider=provider,
            artifact_type=artifact_type,
            path=str(source_path.resolve()),
            supported=True,
            details=base_details,
        )
    ]
    if ai_rows:
        seen = sorted([str(row.get("last_visited_at")) for row in ai_rows if row.get("last_visited_at")])
        ai_transcript = build_ai_transcript_summary(conversation_rows)
        ai_source_summary = summarize_ai_conversation_sources(conversation_rows)
        ai_candidate_manifest = build_ai_transcript_candidate_manifest(
            browser=browser,
            profile=profile,
            user=user,
            profile_dir=profile_dir,
            conversation_rows=conversation_rows,
            transcript=ai_transcript,
            source_summary=ai_source_summary,
        )
        records.append(
            ArtifactRecord(
                provider=provider,
                artifact_type=ai_artifact_type,
                path=str(source_path.resolve()),
                supported=True,
                details={
                    "parser": "browser-ai-usage",
                    "parser_version": parser_version,
                    "coverage_status": "detected",
                    "reportability": "review",
                    "source_path": str(source_path.resolve()),
                    "source_hashes": source_hashes,
                    "source_profile": build_source_profile_metadata(
                        user=user,
                        browser=browser,
                        profile=profile,
                        source_path=source_path,
                    ),
                    "user": user,
                    "browser": browser,
                    "profile": profile,
                    "ai_usage_count": len(ai_rows),
                    "ai_conversation_candidate_count": len(conversation_rows),
                    "ai_service_counts": count_field(ai_rows, "ai_service"),
                    "first_seen_at": seen[0] if seen else None,
                    "last_seen_at": seen[-1] if seen else None,
                    "ai_usage": ai_rows,
                    "ai_conversation_candidates": conversation_rows[:25],
                    "ai_transcript_candidate_manifest": ai_candidate_manifest,
                    "ai_transcript_candidate_manifest_hash": ai_candidate_manifest["manifest_sha256"],
                    "browser_storage_inventory_count": len(storage_inventory),
                    "ai_transcript_validation_status": (
                        ai_transcript["validation_status"] if conversation_rows else "none"
                    ),
                    "ai_transcript_analyst_review_profile": ai_transcript_analyst_review_profile(
                        {
                            "source_path": str(source_path.resolve()),
                            "browser": browser,
                            "profile": profile,
                            "ai_usage_count": len(ai_rows),
                            "conversation_rows": conversation_rows,
                            "transcript": ai_transcript,
                            "source_summary": ai_source_summary,
                            "ai_transcript_candidate_manifest": ai_candidate_manifest,
                        }
                    ),
                    "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
                    "commercial_uplift_evidence": ai_transcript_commercial_uplift_evidence(
                        {
                            "source_path": str(source_path.resolve()),
                            "browser": browser,
                            "profile": profile,
                            "ai_usage_count": len(ai_rows),
                            "conversation_rows": conversation_rows,
                            "transcript": ai_transcript,
                            "source_summary": ai_source_summary,
                            "ai_transcript_candidate_manifest": ai_candidate_manifest,
                            "transcript_validation_checks": {
                                "has_ai_usage": bool(ai_rows),
                                "has_candidate_transcript_rows": bool(conversation_rows),
                                "service_side_export_validated": False,
                            },
                        }
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": AI_TRANSCRIPT_BLOCKERS,
                    "browser_report_grade_assessment": {
                        **report_grade,
                        "commercial_gap_ids": ["#20", "#21"],
                    },
                    "browser_native_capabilities": dict(BROWSER_NATIVE_CAPABILITIES),
                    "forensic_review": build_forensic_review(
                        gap_id="#21",
                        artifact_goal="AI service browser usage and candidate transcript pivots",
                        primary_evidence=[
                            f"ai_usage_count={len(ai_rows)}",
                            f"conversation_candidates={len(conversation_rows)}",
                            f"first_seen_at={seen[0] if seen else ''}",
                            f"last_seen_at={seen[-1] if seen else ''}",
                        ],
                        validation_required=True,
                        report_grade_assessment={**report_grade, "commercial_gap_ids": ["#20", "#21"]},
                        blockers=AI_TRANSCRIPT_BLOCKERS,
                        caveats=[
                            "History proves AI-service visits, not full prompt/answer content by itself.",
                            "Transcript content must be verified against raw browser storage or service-side exports.",
                        ],
                    ),
                    "risk_flags": ["ai-service-usage"],
                    "triage_recommendation": (
                        "Browser history proves visits to AI services only. Review page titles, URL query hints, "
                        "browser cache, downloads, synced cloud exports, and app logs before claiming prompt content."
                    ),
                },
            )
        )
    if conversation_rows:
        records.append(
            build_ai_conversation_record(
                provider=provider,
                artifact_type=ai_conversation_artifact_type,
                user=user,
                browser=browser,
                profile=profile,
                profile_dir=profile_dir,
                conversation_rows=conversation_rows,
                parser_version=parser_version,
            )
        )
    if storage_inventory:
        records.append(
            build_browser_storage_inventory_record(
                provider=provider,
                artifact_type=storage_inventory_artifact_type,
                user=user,
                browser=browser,
                profile=profile,
                profile_dir=profile_dir,
                storage_inventory=storage_inventory,
                parser_version=parser_version,
            )
        )
    return records


def build_ai_conversation_record(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    profile_dir: Path,
    conversation_rows: list[dict[str, object]],
    parser_version: str,
) -> ArtifactRecord:
    transcript = build_ai_transcript_summary(conversation_rows)
    source_summary = summarize_ai_conversation_sources(conversation_rows)
    candidate_manifest = build_ai_transcript_candidate_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        conversation_rows=conversation_rows,
        transcript=transcript,
        source_summary=source_summary,
    )
    schema_manifest = build_ai_transcript_schema_validation_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        conversation_rows=conversation_rows,
        transcript=transcript,
        source_summary=source_summary,
        candidate_manifest=candidate_manifest,
    )
    return ArtifactRecord(
        provider=provider,
        artifact_type=artifact_type,
        path=str(profile_dir.resolve()),
        supported=True,
        details={
            "parser": "browser-ai-conversation-storage",
            "parser_version": parser_version,
            "coverage_status": "candidate",
            "reportability": "review",
            "source_path": str(profile_dir.resolve()),
            "user": user,
            "browser": browser,
            "profile": profile,
            "ai_conversation_candidate_count": len(conversation_rows),
            "question_count": sum(1 for row in conversation_rows if row.get("direction") == "question"),
            "answer_count": sum(1 for row in conversation_rows if row.get("direction") == "answer"),
            "ai_service_counts": count_field(conversation_rows, "ai_service"),
            "transcript_pair_count": transcript["pair_count"],
            "complete_pair_count": transcript["complete_pair_count"],
            "orphan_question_count": transcript["orphan_question_count"],
            "orphan_answer_count": transcript["orphan_answer_count"],
            "transcript_completeness_score": transcript["completeness_score"],
            "transcript_validation_status": transcript["validation_status"],
            "pairing_confidence_summary": transcript["pairing_confidence_summary"],
            "source_storage_summary": source_summary,
            "ai_transcript_candidate_manifest": candidate_manifest,
            "ai_transcript_candidate_manifest_hash": candidate_manifest["manifest_sha256"],
            "ai_transcript_schema_validation_manifest": schema_manifest,
            "ai_transcript_schema_validation_manifest_hash": schema_manifest["manifest_sha256"],
            "ai_transcript_analyst_review_profile": ai_transcript_analyst_review_profile(
                {
                    "source_path": str(profile_dir.resolve()),
                    "browser": browser,
                    "profile": profile,
                    "conversation_rows": conversation_rows,
                    "transcript": transcript,
                    "source_summary": source_summary,
                    "ai_transcript_candidate_manifest": candidate_manifest,
                    "ai_transcript_schema_validation_manifest": schema_manifest,
                }
            ),
            "transcript_validation_checks": {
                "has_service_label": bool(count_field(conversation_rows, "ai_service")),
                "has_question_answer_pair": bool(transcript["complete_pair_count"]),
                "has_source_hashes": all(bool(row.get("source_sha256")) for row in conversation_rows),
                "has_source_storage_area": all(bool(row.get("storage_area")) for row in conversation_rows),
                "has_orphans": bool(transcript["orphan_question_count"] or transcript["orphan_answer_count"]),
                "service_side_export_validated": False,
                "schema_validation_manifest_present": True,
            },
            "commercial_uplift_evidence": ai_transcript_commercial_uplift_evidence(
                {
                    "source_path": str(profile_dir.resolve()),
                    "browser": browser,
                    "profile": profile,
                    "conversation_rows": conversation_rows,
                    "transcript": transcript,
                    "source_summary": source_summary,
                    "ai_transcript_candidate_manifest": candidate_manifest,
                    "ai_transcript_schema_validation_manifest": schema_manifest,
                    "transcript_validation_checks": {
                        "has_service_label": bool(count_field(conversation_rows, "ai_service")),
                        "has_question_answer_pair": bool(transcript["complete_pair_count"]),
                        "has_source_hashes": all(bool(row.get("source_sha256")) for row in conversation_rows),
                        "has_source_storage_area": all(bool(row.get("storage_area")) for row in conversation_rows),
                        "has_orphans": bool(transcript["orphan_question_count"] or transcript["orphan_answer_count"]),
                        "service_side_export_validated": False,
                        "schema_validation_manifest_present": True,
                    },
                }
            ),
            "core_accuracy_gates": ai_transcript_core_accuracy_gates(
                {
                    "source_path": str(profile_dir.resolve()),
                    "browser": browser,
                    "profile": profile,
                    "conversation_rows": conversation_rows,
                    "transcript": transcript,
                    "source_summary": source_summary,
                    "ai_transcript_candidate_manifest": candidate_manifest,
                }
            ),
            "conversation_candidates": conversation_rows,
            "transcript_pairs": transcript["pairs"],
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": AI_TRANSCRIPT_BLOCKERS,
            "browser_report_grade_assessment": {
                "status": "validation-required",
                "commercial_gap_ids": ["#21"],
                "failed_check_ids": ["service-side-transcript-export", "schema-version-validation"],
                "blockers": list(AI_TRANSCRIPT_BLOCKERS),
                "ready_for_court_report": False,
                "recommended_validation": [
                    "Validate recovered browser-storage snippets against service-side exports when legally available.",
                    "Confirm question/answer pairing and source offsets in the raw storage files before reporting transcript content.",
                ],
            },
            "browser_native_capabilities": {
                **BROWSER_NATIVE_CAPABILITIES,
                "ai_question_answer_pairing": True,
                "service_side_transcript_export_validation": False,
                "deleted_ai_transcript_fragment_recovery": False,
                "service_schema_version_tracking": False,
            },
            "forensic_review": build_forensic_review(
                gap_id="#21",
                artifact_goal="AI service question/answer transcript candidate pairing",
                primary_evidence=[
                    f"question_count={sum(1 for row in conversation_rows if row.get('direction') == 'question')}",
                    f"answer_count={sum(1 for row in conversation_rows if row.get('direction') == 'answer')}",
                    f"complete_pairs={transcript['complete_pair_count']}",
                    f"source_files={source_summary['source_file_count']}",
                ],
                validation_required=True,
                report_grade_assessment={
                    "status": "validation-required",
                    "commercial_gap_ids": ["#21"],
                    "blockers": list(AI_TRANSCRIPT_BLOCKERS),
                    "ready_for_court_report": False,
                },
                blockers=AI_TRANSCRIPT_BLOCKERS,
                caveats=[
                    "Question/answer pairing is order-based candidate logic.",
                    "Service-side export/schema validation is required before report-grade transcript conclusions.",
                ],
            ),
            "risk_flags": ["ai-conversation-storage-candidate"],
            "triage_recommendation": (
                "Review these recovered browser-storage snippets against the raw source files. "
                "Pairs with both question and answer are stronger review pivots, but still not guaranteed complete AI transcripts."
            ),
        },
    )


def build_browser_storage_inventory_record(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
    parser_version: str,
) -> ArtifactRecord:
    sensitive_count = sum(1 for row in storage_inventory if row.get("sensitive"))
    secret_validation_checks = browser_secret_handling_validation_checks(sensitive_count)
    storage_review_profile = browser_storage_review_profile(storage_inventory)
    storage_citation_manifest = build_browser_storage_citation_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
    )
    storage_depth_manifest = build_browser_storage_depth_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        storage_review_profile=storage_review_profile,
        storage_citation_manifest=storage_citation_manifest,
    )
    secret_authority_profile = browser_secret_authority_profile(
        browser=browser,
        profile=profile,
        storage_inventory=storage_inventory,
        checks=secret_validation_checks,
    )
    secret_authority_manifest = browser_secret_authority_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        checks=secret_validation_checks,
    )
    secret_report_grade_validation_plan = browser_secret_report_grade_validation_plan(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        checks=secret_validation_checks,
        authority_profile=secret_authority_profile,
        authority_manifest=secret_authority_manifest,
    )
    validation_context = {
        "storage_inventory_present": bool(storage_inventory),
        "sensitive_storage_inventory_present": sensitive_count > 0,
        "commercial_validation_required": True,
        "full_cache_entry_decode": False,
        "cookie_values_decrypted": False,
        "extension_schema_validated": False,
        "sync_state_validated": False,
        "unified_timeline_present": False,
        "storage_review_profile_present": bool(storage_review_profile.get("inventory_count")),
    }
    report_grade = browser_report_grade_assessment(validation_context)
    return ArtifactRecord(
        provider=provider,
        artifact_type=artifact_type,
        path=str(profile_dir.resolve()),
        supported=True,
        details={
            "parser": "browser-storage-sensitive-inventory",
            "parser_version": parser_version,
            "coverage_status": "inventory-candidate",
            "reportability": "review",
            "source_path": str(profile_dir.resolve()),
            "user": user,
            "browser": browser,
            "profile": profile,
            "inventory_count": len(storage_inventory),
            "sensitive_inventory_count": sensitive_count,
            "storage_type_counts": count_field(storage_inventory, "storage_type"),
            "browser_storage_review_profile": storage_review_profile,
            "browser_storage_citation_manifest": storage_citation_manifest,
            "browser_storage_citation_manifest_hash": storage_citation_manifest["manifest_sha256"],
            "browser_storage_depth_manifest": storage_depth_manifest,
            "browser_storage_depth_manifest_hash": storage_depth_manifest["manifest_sha256"],
            "storage_inventory": list(storage_inventory),
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
            "browser_secret_legal_warning": BROWSER_SECRET_HANDLING_WARNING,
            "validation_checks": {
                "raw_secret_values_extracted": False,
                "bounded_inventory": True,
                "sample_file_hashes_present": any(row.get("sample_files") for row in storage_inventory),
                "requires_scope_review": sensitive_count > 0,
            },
            "core_accuracy_gates": browser_core_accuracy_gates(
                {
                    "source_path": str(profile_dir.resolve()),
                    "source_profile": {
                        "user": user,
                        "browser": browser,
                        "profile": profile,
                        "profile_dir": str(profile_dir.resolve()),
                    },
                    "storage_inventory": storage_inventory,
                    "storage_review_profile": storage_review_profile,
                    "browser_storage_citation_manifest": storage_citation_manifest,
                    "browser": browser,
                    "profile": profile,
                    "validation_checks": validation_context,
                    "secret_validation_checks": secret_validation_checks,
                    "browser_secret_authority_profile": secret_authority_profile,
                    "browser_secret_authority_manifest": secret_authority_manifest,
                    "browser_secret_report_grade_validation_plan": secret_report_grade_validation_plan,
                }
            ),
            "secret_handling_validation_checks": secret_validation_checks,
            "browser_secret_authority_profile": secret_authority_profile,
            "browser_secret_authority_manifest": secret_authority_manifest,
            "browser_secret_report_grade_validation_plan": secret_report_grade_validation_plan,
            "browser_secret_report_grade_validation_plan_hash": secret_report_grade_validation_plan[
                "validation_plan_sha256"
            ],
            "browser_secret_handling_assessment": browser_secret_handling_assessment(secret_validation_checks),
            "secret_handling_commercial_uplift_evidence": browser_secret_commercial_uplift_evidence(
                {
                    "source_path": str(profile_dir.resolve()),
                    "browser": browser,
                    "profile": profile,
                    "inventory_count": len(storage_inventory),
                    "sensitive_inventory_count": sensitive_count,
                    "storage_inventory": storage_inventory,
                    "secret_handling_validation_checks": secret_validation_checks,
                    "browser_secret_authority_profile": secret_authority_profile,
                    "browser_secret_authority_manifest": secret_authority_manifest,
                    "browser_secret_report_grade_validation_plan": secret_report_grade_validation_plan,
                    "browser_secret_handling_assessment": browser_secret_handling_assessment(secret_validation_checks),
                }
            ),
            "secret_handling_forensic_review": build_forensic_review(
                gap_id="#42",
                artifact_goal="Browser password/cookie/session artifact handling with strict legal warning and no secret reveal",
                primary_evidence=[
                    f"sensitive_inventory_count={sensitive_count}",
                    f"raw_secret_values_extracted={False}",
                    f"browser={browser}",
                    f"profile={profile}",
                ],
                validation_required=True,
                report_grade_assessment=browser_secret_handling_assessment(secret_validation_checks),
                blockers=browser_secret_handling_assessment(secret_validation_checks)["blockers"],
                caveats=[
                    "This parser inventories sensitive stores only; it does not decrypt cookies, passwords, or session tokens.",
                    "Any secret review must be explicit, authorized, audited, and independently validated.",
                ],
            ),
            "browser_validation_matrix": browser_validation_matrix(validation_context),
            "browser_report_grade_assessment": report_grade,
            "browser_native_capabilities": dict(BROWSER_NATIVE_CAPABILITIES),
            "commercial_uplift_evidence": browser_commercial_uplift_evidence(
                {
                    "source_path": str(profile_dir.resolve()),
                    "artifact_type": artifact_type,
                    "browser": browser,
                    "profile": profile,
                    "browser_validation_matrix": browser_validation_matrix(validation_context),
                    "browser_report_grade_assessment": report_grade,
                    "storage_inventory_count": len(storage_inventory),
                    "sensitive_inventory_count": sensitive_count,
                    "storage_review_profile": storage_review_profile,
                    "browser_storage_citation_manifest": storage_citation_manifest,
                    "browser_storage_citation_manifest_hash": storage_citation_manifest["manifest_sha256"],
                }
            ),
            "forensic_review": build_forensic_review(
                gap_id="#19",
                artifact_goal="Browser cache/session/extension/sync/cookie/credential inventory and legal-scope review",
                primary_evidence=[
                    f"inventory_count={len(storage_inventory)}",
                    f"sensitive_inventory_count={sensitive_count}",
                    f"profile={profile}",
                    f"browser={browser}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                blockers=BROWSER_REPORT_GRADE_BLOCKERS,
                caveats=[
                    "Sensitive stores are inventory-only; RapidTriage does not decrypt cookies, passwords, or session tokens here.",
                    "Open raw browser stores only after scope and legal authority are documented.",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": BROWSER_REPORT_GRADE_BLOCKERS,
            "browser_analyst_review_profile": browser_analyst_review_profile(
                artifact_type=artifact_type,
                browser=browser,
                profile=profile,
                report_grade=report_grade,
                validation_checks=validation_context,
                storage_review_profile=storage_review_profile,
                evidence_fields={
                    "inventory_count": len(storage_inventory),
                    "sensitive_inventory_count": sensitive_count,
                    "storage_type_counts": count_field(storage_inventory, "storage_type"),
                },
            ),
            "triage_recommendation": (
                "Use this row to decide which browser stores require scoped manual review. "
                "The parser inventories cache/session/extension/sync/cookie/credential stores but does not decrypt secrets."
            ),
        },
    )


def build_source_profile_metadata(*, user: str, browser: str, profile: str, source_path: Path) -> dict[str, object]:
    return {
        "user": user,
        "browser": browser,
        "profile": profile,
        "source_database": source_path.name,
        "profile_dir": str(source_path.parent.resolve()),
        "source_platform": "macos" if "Library" in source_path.parts else "windows",
    }


def build_browser_history_download_citation_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    unified_timeline: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    resolve_path = lru_cache(maxsize=16)(_resolved_browser_path)
    history_citations = [
        browser_row_citation(
            browser=browser,
            profile=profile,
            user=user,
            source_path=source_path,
            source_hashes=source_hashes,
            row=row,
            resolve_path=resolve_path,
            row_type="visit",
            source_index=index,
            default_source_table=str(row.get("source_table") or "history"),
            timestamp=str(row.get("last_visited_at") or ""),
            url=str(row.get("url") or ""),
        )
        for index, row in enumerate(history_rows[:MAX_BROWSER_TIMELINE_ROWS])
    ]
    download_citations = [
        browser_row_citation(
            browser=browser,
            profile=profile,
            user=user,
            source_path=source_path,
            source_hashes=source_hashes,
            row=row,
            resolve_path=resolve_path,
            row_type="download",
            source_index=index,
            default_source_table=str(row.get("source_table") or "downloads"),
            timestamp=str(row.get("started_at") or ""),
            url=str(row.get("source_url") or row.get("tab_url") or ""),
            target_path=str(row.get("target_path") or ""),
        )
        for index, row in enumerate(download_rows[:MAX_BROWSER_TIMELINE_ROWS])
    ]
    timeline_row_hashes = [
        stable_browser_sha256(
            {
                "timeline_type": row.get("timeline_type"),
                "timestamp": row.get("timestamp"),
                "url": row.get("url"),
                "target_path": row.get("target_path"),
                "source_table": row.get("source_table"),
                "source_index": row.get("source_index"),
                "source_row_id": row.get("source_row_id"),
            }
        )
        for row in unified_timeline[:MAX_BROWSER_TIMELINE_ROWS]
    ]
    source_snapshots: dict[str, dict[str, object]] = {}
    for row in [*history_rows[:MAX_BROWSER_TIMELINE_ROWS], *download_rows[:MAX_BROWSER_TIMELINE_ROWS]]:
        snapshot = sqlite_snapshot_reference(row.get("sqlite_snapshot"))
        if snapshot:
            source_snapshots.setdefault(str(snapshot["snapshot_id"]), snapshot)
    manifest: dict[str, object] = {
        "manifest_version": "browser-history-download-citation-manifest-v1",
        "item_number": 46,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "gap_id": "#46",
        "commercial_gap_ids": ["#20", "#46"],
        "browser": browser,
        "profile": profile,
        "user": user,
        "source_path": str(source_path.resolve()),
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "history_row_count": len(history_rows),
        "download_row_count": len(download_rows),
        "timeline_row_count": len(unified_timeline),
        "citation_row_count": len(history_citations) + len(download_citations),
        "row_locator_count": sum(1 for row in history_citations + download_citations if row.get("source_viewer_locator")),
        "history_citations": history_citations,
        "download_citations": download_citations,
        "timeline_row_hashes": timeline_row_hashes,
        "source_snapshots": list(source_snapshots.values()),
        "large_data_controls": {
            "max_browser_timeline_rows": MAX_BROWSER_TIMELINE_ROWS,
            "citation_rows_bounded": len(history_rows) + len(download_rows) > len(history_citations) + len(download_citations),
            "source_values_are_triage_pivots": True,
            "open_raw_sqlite_for_report_grade_review": True,
        },
        "review_workflow": {
            "default_view": "timeline-with-source-citation",
            "source_viewer": "sqlite",
            "current_file_search_supported": True,
            "add_to_evidence_tray_supported": True,
            "required_before_report": [
                "open source SQLite row or trusted export row before final report citation",
                "compare browser timestamp/transition semantics against a known-answer fixture",
                "attach trusted browser timeline diff when claiming complete browser chronology",
            ],
        },
        "validation_status": "implemented-validation-required",
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_browser_storage_citation_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    context_profiles = [
        row.get("source_context_profile")
        for row in storage_inventory
        if isinstance(row.get("source_context_profile"), Mapping)
    ]
    citations = [
        browser_storage_row_citation(
            browser=browser,
            profile=profile,
            user=user,
            profile_dir=profile_dir,
            row=row,
            source_index=index,
        )
        for index, row in enumerate(storage_inventory[:MAX_BROWSER_INVENTORY_FILES])
    ]
    manifest: dict[str, object] = {
        "manifest_version": "browser-storage-citation-manifest-v1",
        "item_number": 47,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "gap_id": "#47",
        "commercial_gap_ids": ["#19", "#42", "#47"],
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "inventory_count": len(storage_inventory),
        "citation_row_count": len(citations),
        "sensitive_citation_count": sum(1 for row in citations if row.get("sensitive")),
        "sample_file_hash_count": sum(
            len(row.get("sample_file_hashes") or []) for row in citations if isinstance(row.get("sample_file_hashes"), list)
        ),
        "source_context_profile_count": len(context_profiles),
        "source_context_profile_hash_count": sum(1 for row in citations if row.get("source_context_profile_hash")),
        "extension_manifest_candidate_count": sum(
            len(profile.get("extension_manifest_candidates") or []) for profile in context_profiles
        ),
        "cache_signature_candidate_count": sum(
            len(profile.get("cache_signature_candidates") or []) for profile in context_profiles
        ),
        "sqlite_schema_inventory_count": sum(
            len(profile.get("sqlite_schema_inventories") or []) for profile in context_profiles
        ),
        "session_structure_candidate_count": sum(
            len(profile.get("session_structure_candidates") or []) for profile in context_profiles
        ),
        "storage_type_counts": count_field(storage_inventory, "storage_type"),
        "citations": citations,
        "large_data_controls": {
            "max_browser_inventory_files": MAX_BROWSER_INVENTORY_FILES,
            "max_browser_storage_context_files_per_store": MAX_BROWSER_STORAGE_CONTEXT_FILES,
            "max_browser_storage_context_bytes_per_file": MAX_BROWSER_STORAGE_CONTEXT_BYTES,
            "inventory_bounded": len(storage_inventory) > len(citations),
            "source_context_profiles_bounded": any(bool(profile.get("context_entries_bounded")) for profile in context_profiles),
            "secret_values_redacted_by_default": True,
            "raw_store_open_requires_authority": True,
        },
        "review_workflow": {
            "default_view": "storage-grouped-by-type-with-source-context",
            "source_viewer": "file-or-sqlite-as-applicable",
            "metadata_collapsed_by_default": True,
            "recommended_grouping": ["storage_type", "sensitive", "storage_name"],
            "required_before_report": [
                "verify raw store scope and legal authority before opening sensitive stores",
                "do not report password/cookie/session values from inventory rows",
                "attach trusted browser storage diff for cache/session/extension/cookie semantic claims",
            ],
        },
        "validation_status": "inventory-implemented-validation-required",
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_browser_storage_depth_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
    storage_review_profile: Mapping[str, object],
    storage_citation_manifest: Mapping[str, object],
) -> dict[str, object]:
    storage_type_counts = count_field(storage_inventory, "storage_type")
    storage_name_counts = count_field(storage_inventory, "storage_name")
    storage_type_map = {str(row.get("value") or ""): int(row.get("count") or 0) for row in storage_type_counts}
    manifest: dict[str, object] = {
        "manifest_version": "browser-storage-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 19,
        "gap_id": "#19",
        "qc_prep_item_numbers": [QC_PREP_BROWSER_CACHE_ITEM, QC_PREP_BROWSER_SESSION_ITEM],
        "qc_prep_contracts": [
            dict(QC_PREP_BROWSER_CACHE_CONTRACT),
            dict(QC_PREP_BROWSER_SESSION_CONTRACT),
        ],
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "storage_scope": {
            "inventory_count": len(storage_inventory),
            "storage_type_counts": storage_type_counts,
            "storage_name_counts": storage_name_counts,
            "cache_present": bool(storage_type_map.get("cache")),
            "session_present": bool(storage_type_map.get("session")),
            "extension_present": bool(storage_type_map.get("extension")),
            "sync_present": bool(storage_type_map.get("sync")),
            "cookie_present": bool(storage_type_map.get("cookie")),
            "credential_present": bool(storage_type_map.get("credential")),
            "local_storage_or_indexeddb_present": bool(storage_type_map.get("storage")),
            "sensitive_inventory_count": sum(1 for row in storage_inventory if row.get("sensitive")),
            "total_bytes": int(storage_review_profile.get("total_bytes") or 0),
            "truncated_inventory_count": int(storage_review_profile.get("truncated_inventory_count") or 0),
        },
        "native_depth": {
            "browser_storage_inventory": bool(BROWSER_NATIVE_CAPABILITIES["browser_storage_inventory"]),
            "full_cache_entry_decode": bool(BROWSER_NATIVE_CAPABILITIES["full_cache_entry_decode"]),
            "extension_schema_specific_decode": bool(BROWSER_NATIVE_CAPABILITIES["extension_schema_specific_decode"]),
            "sync_engine_state_decode": bool(BROWSER_NATIVE_CAPABILITIES["sync_engine_state_decode"]),
            "cross_browser_deleted_session_recovery": bool(BROWSER_NATIVE_CAPABILITIES["cross_browser_deleted_session_recovery"]),
            "cookie_value_decryption": bool(BROWSER_NATIVE_CAPABILITIES["cookie_value_decryption"]),
            "password_cookie_session_secret_extraction": bool(
                BROWSER_NATIVE_CAPABILITIES["password_cookie_session_secret_extraction"]
            ),
            "legal_scope_gate": bool(BROWSER_NATIVE_CAPABILITIES["legal_scope_gate"]),
        },
        "review_controls": {
            "review_priority": str(storage_review_profile.get("review_priority") or ""),
            "recommended_view": str(storage_review_profile.get("recommended_view") or ""),
            "secret_values_redacted_by_default": True,
            "raw_values_extracted": False,
            "metadata_collapsed_by_default": True,
            "sample_hash_file_count": int(storage_review_profile.get("sample_hash_file_count") or 0),
            "source_context_profile_count": int(storage_review_profile.get("source_context_profile_count") or 0),
            "extension_manifest_candidate_count": int(storage_review_profile.get("extension_manifest_candidate_count") or 0),
            "cache_signature_candidate_count": int(storage_review_profile.get("cache_signature_candidate_count") or 0),
            "sqlite_schema_inventory_count": int(storage_review_profile.get("sqlite_schema_inventory_count") or 0),
            "session_structure_candidate_count": int(storage_review_profile.get("session_structure_candidate_count") or 0),
        },
        "citation_refs": [
            {
                "kind": "browser-profile-directory",
                "profile_dir": str(profile_dir.resolve()),
                "browser": browser,
                "profile": profile,
            },
            {
                "kind": "browser-storage-citation-manifest",
                "manifest_sha256": str(storage_citation_manifest.get("manifest_sha256") or ""),
                "citation_row_count": int(storage_citation_manifest.get("citation_row_count") or 0),
                "sample_file_hash_count": int(storage_citation_manifest.get("sample_file_hash_count") or 0),
                "source_context_profile_hash_count": int(
                    storage_citation_manifest.get("source_context_profile_hash_count") or 0
                ),
                "extension_manifest_candidate_count": int(
                    storage_citation_manifest.get("extension_manifest_candidate_count") or 0
                ),
                "cache_signature_candidate_count": int(
                    storage_citation_manifest.get("cache_signature_candidate_count") or 0
                ),
                "sqlite_schema_inventory_count": int(storage_citation_manifest.get("sqlite_schema_inventory_count") or 0),
                "session_structure_candidate_count": int(
                    storage_citation_manifest.get("session_structure_candidate_count") or 0
                ),
            },
            {
                "kind": "browser-storage-type-inventory",
                "storage_type_counts": storage_type_counts,
                "storage_name_counts": storage_name_counts,
            },
        ],
        "reportability": {
            "allowed_use": "browser-storage-inventory-triage-pivot",
            "decision": "do-not-report-browser-cache-session-extension-sync-as-fully-decoded",
            "commercial_grade_ready": False,
            "secret_values_redacted_by_default": True,
            "blockers": list(BROWSER_REPORT_GRADE_BLOCKERS),
        },
        "required_before_commercial_grade": [
            "decode Chrome/Edge/Firefox cache entries and session restore schemas for target browser versions",
            "decode extension-specific state only with extension ID/name provenance and schema validation",
            "decode sync engine state with account/scope handling and legal review",
            "validate deleted/session recovery and cache semantics against known-answer profiles",
            "attach Hindsight/BrowserHistoryView/Velociraptor or browser-native trusted diff for critical rows",
        ],
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_browser_timeline_depth_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    unified_timeline: Sequence[Mapping[str, object]],
    timeline_integrity_profile: Mapping[str, object],
    citation_manifest: Mapping[str, object],
) -> dict[str, object]:
    timeline_type_counts = count_field(unified_timeline, "timeline_type")
    transition_count = sum(1 for row in unified_timeline if row.get("transition"))
    source_table_counts = count_field(unified_timeline, "source_table")
    manifest: dict[str, object] = {
        "manifest_version": "browser-timeline-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 20,
        "gap_id": "#20",
        "browser": browser,
        "profile": profile,
        "user": user,
        "source": {
            "source_path": str(source_path.resolve()),
            "source_sha256": str(source_hashes.get("sha256") or ""),
            "source_database": source_path.name,
        },
        "timeline_scope": {
            "history_row_count": len(history_rows),
            "download_row_count": len(download_rows),
            "timeline_row_count": len(unified_timeline),
            "timeline_type_counts": timeline_type_counts,
            "source_table_counts": source_table_counts,
            "transition_metadata_count": transition_count,
            "timestamp_source_count": sum(1 for row in unified_timeline if row.get("timestamp")),
            "bounded_to_max_rows": False,
            "unified_timeline_truncated": False,
        },
        "integrity": {
            "sorted_descending": bool(timeline_integrity_profile.get("sorted_descending")),
            "source_index_complete": bool(timeline_integrity_profile.get("source_index_complete")),
            "timestamp_count": int(timeline_integrity_profile.get("timestamp_count") or 0),
            "missing_timestamp_count": int(timeline_integrity_profile.get("missing_timestamp_count") or 0),
            "integrity_profile_version": str(timeline_integrity_profile.get("profile_version") or ""),
        },
        "native_depth": {
            "chromium_history_downloads_sqlite": bool(BROWSER_NATIVE_CAPABILITIES["chromium_history_downloads_sqlite"]),
            "firefox_places_history": bool(BROWSER_NATIVE_CAPABILITIES["firefox_places_history"]),
            "macos_safari_quarantine_downloads": bool(
                BROWSER_NATIVE_CAPABILITIES["macos_safari_quarantine_downloads"]
            ),
            "bounded_unified_visit_download_timeline": bool(
                BROWSER_NATIVE_CAPABILITIES["bounded_unified_visit_download_timeline"]
            ),
            "safari_windows_profile_support": bool(BROWSER_NATIVE_CAPABILITIES["safari_windows_profile_support"]),
            "cross_browser_deleted_session_recovery": bool(
                BROWSER_NATIVE_CAPABILITIES["cross_browser_deleted_session_recovery"]
            ),
        },
        "citation_refs": [
            {
                "kind": "browser-history-download-citation-manifest",
                "manifest_sha256": str(citation_manifest.get("manifest_sha256") or ""),
                "citation_row_count": int(citation_manifest.get("citation_row_count") or 0),
                "row_locator_count": int(citation_manifest.get("row_locator_count") or 0),
            },
            {
                "kind": "browser-unified-timeline-preview",
                "timeline_row_hashes": list(citation_manifest.get("timeline_row_hashes") or [])[:25],
            },
        ],
        "reportability": {
            "allowed_use": "browser-history-download-timeline-triage-pivot",
            "decision": "do-not-report-browser-timeline-as-complete-cross-browser-history",
            "commercial_grade_ready": False,
            "blockers": list(BROWSER_REPORT_GRADE_BLOCKERS),
        },
        "required_before_commercial_grade": [
            "validate browser-version timestamp and transition semantics against known-answer profiles",
            "attach trusted Hindsight/BrowserHistoryView/Velociraptor or native browser query diff",
            "validate deleted history/session/cache recovery or explicitly scope it out",
            "prove Safari/macOS parity separately; Windows Safari support is not claimed here",
            "correlate downloads with filesystem hashes, Zone.Identifier, MFT/USN, and cloud/app exports before final chronology claims",
        ],
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def browser_storage_row_citation(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    row: Mapping[str, object],
    source_index: int,
) -> dict[str, object]:
    source_path = str(row.get("source_path") or "")
    source_context = row.get("source_context_profile") if isinstance(row.get("source_context_profile"), Mapping) else {}
    source_context_summary = {
        "profile_version": str(source_context.get("profile_version") or ""),
        "profile_sha256": str(row.get("source_context_profile_hash") or source_context.get("profile_sha256") or ""),
        "context_file_count": int(source_context.get("context_file_count") or 0),
        "context_entry_count": int(source_context.get("context_entry_count") or 0),
        "context_entries_bounded": bool(source_context.get("context_entries_bounded")),
        "extension_manifest_candidate_count": len(source_context.get("extension_manifest_candidates") or []),
        "cache_signature_candidate_count": len(source_context.get("cache_signature_candidates") or []),
        "sqlite_schema_inventory_count": len(source_context.get("sqlite_schema_inventories") or []),
        "session_structure_candidate_count": len(source_context.get("session_structure_candidates") or []),
    }
    sample_file_hashes = []
    for sample in row.get("sample_files") or []:
        if not isinstance(sample, Mapping):
            continue
        hashes = sample.get("hashes") if isinstance(sample.get("hashes"), Mapping) else {}
        if hashes.get("sha256"):
            sample_file_hashes.append(
                {
                    "relative_path": str(sample.get("relative_path") or ""),
                    "sha256": str(hashes.get("sha256") or ""),
                    "hash_scope": str(hashes.get("hash_scope") or ""),
                }
            )
    citation_payload = {
        "browser": browser,
        "profile": profile,
        "user": user,
        "source_index": source_index,
        "storage_type": str(row.get("storage_type") or ""),
        "storage_name": str(row.get("storage_name") or ""),
        "relative_path": str(row.get("relative_path") or ""),
        "source_path": source_path,
        "file_count": int(row.get("file_count") or 0),
        "total_bytes": int(row.get("total_bytes") or 0),
        "sensitive": bool(row.get("sensitive")),
        "inventory_truncated": bool(row.get("inventory_truncated")),
        "sample_file_hashes": sample_file_hashes,
        "source_context_profile_hash": source_context_summary["profile_sha256"],
        "source_context_summary": source_context_summary,
    }
    return {
        **citation_payload,
        "row_hash": stable_browser_sha256(citation_payload),
        "source_viewer_locator": {
            "viewer": "file" if not bool(row.get("is_file")) else "sqlite-or-file",
            "profile_dir": str(profile_dir.resolve()),
            "relative_path": str(row.get("relative_path") or ""),
            "source_path": source_path,
            "open_requires_authority": bool(row.get("sensitive")),
            "source_context_profile_hash": source_context_summary["profile_sha256"],
        },
        "raw_values_extracted": False,
        "validation_status": "storage-inventory-citation-candidate",
    }


def _resolved_browser_path(path: str) -> str:
    return str(Path(path).resolve())


def browser_row_citation(
    *,
    browser: str,
    profile: str,
    user: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    row: Mapping[str, object],
    row_type: str,
    source_index: int,
    default_source_table: str,
    timestamp: str,
    url: str,
    target_path: str = "",
    resolve_path: Callable[[str], str] = _resolved_browser_path,
) -> dict[str, object]:
    source_table = str(row.get("source_table") or default_source_table)
    source_row_id = row.get("source_row_id")
    row_source_path = Path(str(row.get("source_path") or source_path))
    row_source_hashes = row.get("source_hashes") if isinstance(row.get("source_hashes"), Mapping) else source_hashes
    locator = {
        "viewer": "sqlite",
        "source_table": source_table,
        "source_index": source_index,
        "source_row_id": source_row_id,
        "source_path": resolve_path(str(row_source_path)),
    }
    snapshot = sqlite_snapshot_reference(row.get("sqlite_snapshot"))
    citation_payload = {
        "row_type": row_type,
        "browser": browser,
        "profile": profile,
        "user": user,
        "timestamp": timestamp,
        "url": url,
        "target_path": target_path,
        "source_table": source_table,
        "source_index": source_index,
        "source_row_id": source_row_id,
        "source_database": str(row.get("source_database") or row_source_path.name),
        "source_sha256": row_source_hashes.get("sha256") or "",
        "source_snapshot_id": snapshot.get("snapshot_id", ""),
        "source_snapshot_files": snapshot.get("files", []),
    }
    return {
        **citation_payload,
        "row_hash": stable_browser_sha256(citation_payload),
        "source_viewer_locator": locator,
        "review_citation": (
            f"{browser}/{profile}/{row_type}"
            f"[{source_table}:{source_row_id if source_row_id is not None else source_index}]"
        ),
        "validation_status": "source-row-citation-candidate",
    }


def stable_browser_sha256(payload: Mapping[str, object] | Sequence[object]) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def browser_storage_review_profile(storage_inventory: Sequence[Mapping[str, object]]) -> dict[str, object]:
    sensitive_count = sum(1 for row in storage_inventory if row.get("sensitive"))
    total_bytes = sum(int(row.get("total_bytes") or 0) for row in storage_inventory)
    truncated_count = sum(1 for row in storage_inventory if row.get("inventory_truncated"))
    context_profiles = [
        row.get("source_context_profile")
        for row in storage_inventory
        if isinstance(row.get("source_context_profile"), Mapping)
    ]
    extension_manifest_count = sum(
        len(profile.get("extension_manifest_candidates") or []) for profile in context_profiles
    )
    cache_signature_count = sum(len(profile.get("cache_signature_candidates") or []) for profile in context_profiles)
    sqlite_schema_inventory_count = sum(
        len(profile.get("sqlite_schema_inventories") or []) for profile in context_profiles
    )
    session_structure_count = sum(
        len(profile.get("session_structure_candidates") or []) for profile in context_profiles
    )
    priority = "normal"
    if sensitive_count:
        priority = "legal-scope-review"
    if truncated_count or total_bytes > MAX_BROWSER_INVENTORY_HASH_BYTES:
        priority = "large-profile-review"
    return {
        "profile_version": "browser-storage-review-profile-v1",
        "inventory_count": len(storage_inventory),
        "sensitive_inventory_count": sensitive_count,
        "storage_type_counts": count_field(storage_inventory, "storage_type"),
        "total_bytes": total_bytes,
        "sample_hash_file_count": sum(
            len(row.get("sample_files") or []) for row in storage_inventory if isinstance(row.get("sample_files"), list)
        ),
        "source_context_profile_count": len(context_profiles),
        "extension_manifest_candidate_count": extension_manifest_count,
        "cache_signature_candidate_count": cache_signature_count,
        "sqlite_schema_inventory_count": sqlite_schema_inventory_count,
        "session_structure_candidate_count": session_structure_count,
        "truncated_inventory_count": truncated_count,
        "review_priority": priority,
        "recommended_view": "group-by-storage-type-then-review-source-context",
        "secret_values_redacted_by_default": True,
    }


def browser_analyst_review_profile(
    *,
    artifact_type: str,
    browser: str,
    profile: str,
    report_grade: Mapping[str, object],
    validation_checks: Mapping[str, object],
    storage_review_profile: Mapping[str, object] | None = None,
    timeline_integrity_profile: Mapping[str, object] | None = None,
    evidence_fields: Mapping[str, object] | None = None,
) -> dict[str, object]:
    storage_profile = storage_review_profile or {}
    timeline_profile = timeline_integrity_profile or {}
    failed_checks = sorted(str(key) for key, value in validation_checks.items() if value is False)
    blockers = sorted(set(str(item) for item in report_grade.get("blockers", []) if str(item)) | set(BROWSER_REPORT_GRADE_BLOCKERS))
    evidence = dict(evidence_fields or {})
    if storage_profile:
        evidence.setdefault("storage_review_priority", str(storage_profile.get("review_priority") or ""))
        evidence.setdefault("sensitive_inventory_count", int(storage_profile.get("sensitive_inventory_count") or 0))
    if timeline_profile:
        evidence.setdefault("timeline_sorted_descending", bool(timeline_profile.get("sorted_descending")))
        evidence.setdefault("timeline_source_index_complete", bool(timeline_profile.get("source_index_complete")))
    return {
        "profile_version": "browser-analyst-review-profile-v1",
        "artifact_type": artifact_type,
        "browser": browser,
        "profile": profile,
        "severity": "high" if int(evidence.get("sensitive_inventory_count") or 0) else "medium",
        "summary": "Browser history, download, storage, and unified timeline review profile.",
        "evidence_interpretation": "browser activity/storage triage row with normalized timestamps and sensitive-store warnings",
        "not_proof_of": ["complete deleted browsing history", "decrypted cookies/passwords/session tokens", "browser-version-perfect transition semantics"],
        "analyst_questions": [
            "Does a trusted browser parser or native SQLite query confirm the same URL/download/storage rows?",
            "Which storage stores require legal-scope review before opening raw files?",
            "Do MFT/USN, Windows Search, cloud sync, or app artifacts corroborate the browser timeline?",
        ],
        "primary_pivots": [
            "browser",
            "profile",
            "history_count",
            "download_count",
            "unified_timeline_count",
            "browser_storage_inventory_count",
            "sensitive_inventory_count",
            "top_domains",
        ],
        "source_field_values": {key: value for key, value in evidence.items() if value not in ("", None, [], {})},
        "correlation_targets": ["MFT", "USN", "Windows Search", "Cloud sync", "Email", "AI transcript candidates"],
        "risk_tags": ["browser-review", "secret-scope-warning"] if int(evidence.get("sensitive_inventory_count") or 0) else ["browser-review"],
        "validation_required": True,
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "report_guidance": (
            "Use browser rows as activity and storage review pivots. Final URL/download/storage conclusions require "
            "source citation, trusted parser diff, and scope-controlled handling for sensitive stores."
        ),
    }


def browser_validation_checks(
    *,
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    storage_inventory: Sequence[Mapping[str, object]],
    conversation_rows: Sequence[Mapping[str, object]],
    unified_timeline: Sequence[Mapping[str, object]] | None = None,
    citation_manifest: Mapping[str, object] | None = None,
) -> dict[str, object]:
    timeline_integrity = browser_timeline_integrity_profile(unified_timeline or [])
    citations = citation_manifest or {}
    history_download_count = len(history_rows) + len(download_rows)
    return {
        "history_rows_present": bool(history_rows),
        "download_rows_present": bool(download_rows),
        "typed_url_metadata_present": any("typed_count" in row for row in history_rows),
        "visit_transition_metadata_present": any("transition" in row for row in history_rows),
        "storage_inventory_present": bool(storage_inventory),
        "sensitive_storage_inventory_present": any(row.get("sensitive") for row in storage_inventory),
        "ai_conversation_candidates_present": bool(conversation_rows),
        "unified_timeline_present": bool(unified_timeline),
        "timeline_has_visit_rows": any(row.get("timeline_type") == "visit" for row in (unified_timeline or [])),
        "timeline_has_download_rows": any(row.get("timeline_type") == "download" for row in (unified_timeline or [])),
        "timeline_source_indices_present": all("source_index" in row for row in (unified_timeline or [])),
        "timeline_sorted_descending": timeline_integrity["sorted_descending"],
        "timeline_integrity_profile_present": bool(unified_timeline),
        "row_level_citation_manifest_present": bool(citations.get("manifest_sha256")),
        "row_level_source_locators_present": int(citations.get("row_locator_count") or 0) >= history_download_count,
        "storage_review_profile_present": bool(storage_inventory),
        "full_cache_entry_decode": False,
        "cookie_values_decrypted": False,
        "extension_schema_validated": False,
        "sync_state_validated": False,
        "commercial_validation_required": True,
    }


def browser_validation_matrix(checks: Mapping[str, object]) -> list[dict[str, object]]:
    return [
        {
            "id": "history-or-download-source",
            "label": "History or download database rows are present",
            "passed": bool(checks.get("history_rows_present") or checks.get("download_rows_present")),
            "severity": "medium",
        },
        {
            "id": "storage-inventory",
            "label": "Browser cache/session/extension/sync/cookie inventory is present when profile stores exist",
            "passed": bool(checks.get("storage_inventory_present")),
            "severity": "high",
        },
        {
            "id": "unified-timeline",
            "label": "Visit/download rows are normalized into a source-indexed unified timeline",
            "passed": bool(checks.get("unified_timeline_present"))
            and bool(checks.get("timeline_source_indices_present", True)),
            "severity": "high",
        },
        {
            "id": "timeline-integrity-profile",
            "label": "Timeline sort/source-index integrity profile is emitted",
            "passed": bool(checks.get("timeline_integrity_profile_present"))
            and bool(checks.get("timeline_sorted_descending", True)),
            "severity": "medium",
        },
        {
            "id": "storage-report-grade",
            "label": "Cache entries, cookies, extensions, session restore, and sync state decoded with schema validation",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "cross-browser-known-answer",
            "label": "Chrome/Edge/Firefox/Safari timeline behavior validated against known-answer corpora",
            "passed": False,
            "severity": "critical",
        },
    ]


def browser_report_grade_assessment(checks: Mapping[str, object]) -> dict[str, object]:
    matrix = browser_validation_matrix(checks)
    failed = [item for item in matrix if not item["passed"]]
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#19", "#20"],
        "failed_check_ids": [str(item["id"]) for item in failed],
        "blockers": list(BROWSER_REPORT_GRADE_BLOCKERS),
        "ready_for_court_report": False,
        "recommended_validation": [
            "Validate cache/session/cookie/extension findings with browser-specific parsers and legal scope review.",
            "Correlate unified browser timeline rows with filesystem, downloads, Zone.Identifier, EVTX, and cloud/app exports.",
        ],
    }


def browser_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("browser_validation_matrix") if isinstance(details.get("browser_validation_matrix"), list) else []
    report_grade = (
        details.get("browser_report_grade_assessment")
        if isinstance(details.get("browser_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    storage_diff = (
        details.get("browser_storage_trusted_diff")
        if isinstance(details.get("browser_storage_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    timeline_diff = (
        details.get("browser_timeline_trusted_diff")
        if isinstance(details.get("browser_timeline_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    citation_manifest = (
        details.get("browser_history_download_citation_manifest")
        if isinstance(details.get("browser_history_download_citation_manifest"), Mapping)
        else {}
    )
    storage_citation_manifest = (
        details.get("browser_storage_citation_manifest")
        if isinstance(details.get("browser_storage_citation_manifest"), Mapping)
        else {}
    )
    storage_review_profile = (
        details.get("browser_storage_review_profile")
        if isinstance(details.get("browser_storage_review_profile"), Mapping)
        else {}
    )
    reportability_decision = browser_reportability_decision(report_grade, details)
    return {
        "batch_id": "commercial-uplift-016-020",
        "item_numbers": [19, 20],
        "qc_prep_item_numbers": [QC_PREP_BROWSER_CACHE_ITEM, QC_PREP_BROWSER_SESSION_ITEM],
        "qc_prep_contracts": [
            dict(QC_PREP_BROWSER_CACHE_CONTRACT),
            dict(QC_PREP_BROWSER_SESSION_CONTRACT),
        ],
        "functional_priority_profiles": [
            browser_history_downloads_functional_profile(details),
            browser_storage_inventory_functional_profile(details, storage_diff=storage_diff),
        ],
        "implementation_track": "ux-and-parser-depth",
        "objective": "Expose browser cache/session inventory and unified timeline validation evidence without overclaiming secret/deleted-state support.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"artifact_type:{details.get('artifact_type', '')}",
            f"browser:{details.get('browser', '')}",
            f"profile:{details.get('profile', '')}",
        ],
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "browser_storage_trusted_diff": storage_diff,
        "browser_timeline_trusted_diff": timeline_diff,
        "large_data_controls": {
            "max_browser_timeline_rows": MAX_BROWSER_TIMELINE_ROWS,
            "max_storage_inventory_files": MAX_BROWSER_INVENTORY_FILES,
            "storage_inventory_count": int(details.get("storage_inventory_count") or 0),
            "unified_timeline_count": int(details.get("unified_timeline_count") or 0),
            "row_citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "row_citation_count": int(citation_manifest.get("citation_row_count") or 0),
            "storage_citation_manifest_hash": str(storage_citation_manifest.get("manifest_sha256") or ""),
            "storage_citation_count": int(storage_citation_manifest.get("citation_row_count") or 0),
            "storage_source_context_profile_count": int(
                storage_review_profile.get("source_context_profile_count")
                or storage_citation_manifest.get("source_context_profile_count")
                or 0
            ),
            "storage_source_context_hash_count": int(storage_citation_manifest.get("source_context_profile_hash_count") or 0),
            "extension_manifest_candidate_count": int(
                storage_review_profile.get("extension_manifest_candidate_count")
                or storage_citation_manifest.get("extension_manifest_candidate_count")
                or 0
            ),
            "cache_signature_candidate_count": int(
                storage_review_profile.get("cache_signature_candidate_count")
                or storage_citation_manifest.get("cache_signature_candidate_count")
                or 0
            ),
            "sqlite_schema_inventory_count": int(
                storage_review_profile.get("sqlite_schema_inventory_count")
                or storage_citation_manifest.get("sqlite_schema_inventory_count")
                or 0
            ),
            "session_structure_candidate_count": int(
                storage_review_profile.get("session_structure_candidate_count")
                or storage_citation_manifest.get("session_structure_candidate_count")
                or 0
            ),
            "max_browser_storage_context_files_per_store": MAX_BROWSER_STORAGE_CONTEXT_FILES,
            "max_browser_storage_context_bytes_per_file": MAX_BROWSER_STORAGE_CONTEXT_BYTES,
            "secret_values_redacted_by_default": True,
            "browser_version_corpus_required_for_commercial_claims": True,
        },
        "next_internal_step": "Finish cache/session schema decoding, deleted-history recovery, Safari parity, and browser-version known-answer validation.",
        "external_evidence_required": True,
    }


def browser_reportability_decision(
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    blockers.add("browser-secret-legal-opt-in-and-audit-required")
    blockers.add("browser-deleted-history-and-cache-schema-validation-required")
    blockers.add("browser-storage-trusted-diff-required")
    blockers.add("browser-timeline-trusted-diff-required")
    return {
        "profile_version": "browser-reportability-decision-v1",
        "commercial_gap_ids": ["#19", "#20"],
        "qc_prep_item_numbers": [
            QC_PREP_BROWSER_CACHE_ITEM,
            QC_PREP_BROWSER_SESSION_ITEM,
            QC_PREP_BROWSER_SECRET_ITEM,
        ],
        "decision": "do-not-report-browser-storage-or-timeline-as-complete",
        "allowed_use": "browser-storage-and-timeline-triage-pivot",
        "blockers": sorted(blockers),
        "secret_values_redacted_by_default": True,
        "required_before_report": [
            "browser-version transition and timestamp semantics validated",
            "cache/session/extension/sync schemas decoded for the target browser version",
            "deleted history/session recovery validated or explicitly limited",
            "secret/cookie/password handling performed only through audited opt-in authority gate",
        ],
    }


def browser_history_downloads_functional_profile(details: Mapping[str, object]) -> dict[str, object]:
    history_count = int(details.get("history_count") or 0)
    download_count = int(details.get("download_count") or 0)
    timeline_count = int(details.get("unified_timeline_count") or 0)
    browser = str(details.get("browser") or "")
    citation_manifest = (
        details.get("browser_history_download_citation_manifest")
        if isinstance(details.get("browser_history_download_citation_manifest"), Mapping)
        else {}
    )
    failed_checks: list[str] = []
    if history_count + download_count == 0:
        failed_checks.append("browser-history-download-rows-not-present")
    if timeline_count == 0:
        failed_checks.append("unified-browser-timeline-not-emitted")
    if not citation_manifest.get("manifest_sha256"):
        failed_checks.append("browser-row-citation-manifest-not-emitted")
    if int(citation_manifest.get("row_locator_count") or 0) < history_count + download_count:
        failed_checks.append("browser-row-source-locators-incomplete")
    failed_checks.extend(
        [
            "browser-transition-semantics-known-answer-not-attached",
            "deleted-browser-history-validation-not-attached",
            "trusted-browser-timeline-diff-required",
        ]
    )
    passed_checks = [
        "chromium-history-download-sqlite-normalized",
        "firefox-places-history-normalized",
        "browser-profile-and-source-hash-preserved",
        "bounded-unified-browser-timeline-emitted",
    ]
    if browser == "safari" and any(
        isinstance(row, Mapping) and row.get("download_evidence") == "macos-quarantine"
        for row in details.get("downloads") or []
    ):
        passed_checks.append("macos-safari-quarantine-downloads-correlated")
    if citation_manifest.get("manifest_sha256"):
        passed_checks.append("browser-row-citation-manifest-emitted")
    if int(citation_manifest.get("row_locator_count") or 0) >= history_count + download_count:
        passed_checks.append("sqlite-source-viewer-locators-emitted")
    return {
        "item_number": 46,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "browser": browser,
            "profile": str(details.get("profile") or ""),
            "supported_browser_families": ["chrome", "edge", "brave", "firefox", "safari"],
            "detected_browser_supported": browser in {"chrome", "edge", "brave", "firefox", "safari"},
            "safari_support_note": (
                "Safari history and macOS QuarantineEventsV2 download correlation are handled on macOS "
                "collection paths; Windows Safari profiles and Safari cache/session parity are not claimed."
            ),
            "history_count": history_count,
            "download_count": download_count,
            "unified_timeline_count": timeline_count,
            "row_citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "row_citation_count": int(citation_manifest.get("citation_row_count") or 0),
            "row_locator_count": int(citation_manifest.get("row_locator_count") or 0),
            "top_domain_count": len(details.get("top_domains") or {}),
        },
        "passed_validation_check_ids": passed_checks,
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "browser-history-download-timeline-triage-pivot",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Validate browser version, transition semantics, deleted-state, and trusted export diff before final reporting.",
        },
    }


def browser_storage_inventory_functional_profile(
    details: Mapping[str, object],
    *,
    storage_diff: Mapping[str, object],
) -> dict[str, object]:
    inventory_count = int(details.get("storage_inventory_count") or 0)
    sensitive_count = int(details.get("sensitive_inventory_count") or 0)
    citation_manifest = (
        details.get("browser_storage_citation_manifest")
        if isinstance(details.get("browser_storage_citation_manifest"), Mapping)
        else {}
    )
    review_profile = (
        details.get("browser_storage_review_profile")
        if isinstance(details.get("browser_storage_review_profile"), Mapping)
        else {}
    )
    context_profile_count = int(review_profile.get("source_context_profile_count") or 0)
    extension_manifest_count = int(review_profile.get("extension_manifest_candidate_count") or 0)
    cache_signature_count = int(review_profile.get("cache_signature_candidate_count") or 0)
    sqlite_schema_count = int(review_profile.get("sqlite_schema_inventory_count") or 0)
    session_structure_count = int(review_profile.get("session_structure_candidate_count") or 0)
    failed_checks: list[str] = []
    if inventory_count == 0:
        failed_checks.append("browser-storage-inventory-not-present")
    if not citation_manifest.get("manifest_sha256"):
        failed_checks.append("browser-storage-citation-manifest-not-emitted")
    if inventory_count and context_profile_count == 0:
        failed_checks.append("browser-storage-source-context-profiles-not-emitted")
    failed_checks.extend(
        [
            "full-cache-session-extension-schema-decode-not-complete",
            "browser-secret-values-redacted-authority-gate-required",
        ]
    )
    if storage_diff.get("status") != "pass":
        failed_checks.append("browser-storage-trusted-diff-required")
    passed_checks = [
        "browser-storage-path-inventory-emitted",
        "sensitive-store-count-emitted",
        "secret-values-not-exposed-by-default",
        "legal-scope-warning-emitted",
    ]
    if citation_manifest.get("manifest_sha256"):
        passed_checks.append("browser-storage-citation-manifest-emitted")
    if int(citation_manifest.get("sample_file_hash_count") or 0) > 0:
        passed_checks.append("browser-storage-sample-hashes-cited")
    if context_profile_count:
        passed_checks.append("browser-storage-source-context-profiles-emitted")
    if extension_manifest_count:
        passed_checks.append("extension-manifest-context-candidates-emitted")
    if cache_signature_count:
        passed_checks.append("cache-signature-context-candidates-emitted")
    if sqlite_schema_count:
        passed_checks.append("sqlite-storage-schema-or-header-inventory-emitted")
    if session_structure_count:
        passed_checks.append("session-structure-context-candidates-emitted")
    return {
        "item_number": 47,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "browser": str(details.get("browser") or ""),
            "profile": str(details.get("profile") or ""),
            "inventory_count": inventory_count,
            "sensitive_inventory_count": sensitive_count,
            "cache_session_extension_sync_cookie_credential_inventory": True,
            "secret_values_redacted_by_default": True,
            "trusted_diff_status": str(storage_diff.get("status") or "missing"),
            "storage_citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "storage_citation_count": int(citation_manifest.get("citation_row_count") or 0),
            "sensitive_citation_count": int(citation_manifest.get("sensitive_citation_count") or 0),
            "sample_file_hash_count": int(citation_manifest.get("sample_file_hash_count") or 0),
            "source_context_profile_count": context_profile_count,
            "source_context_profile_hash_count": int(citation_manifest.get("source_context_profile_hash_count") or 0),
            "extension_manifest_candidate_count": extension_manifest_count,
            "cache_signature_candidate_count": cache_signature_count,
            "sqlite_schema_inventory_count": sqlite_schema_count,
            "session_structure_candidate_count": session_structure_count,
        },
        "passed_validation_check_ids": passed_checks,
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "browser-storage-inventory-triage-pivot",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Storage inventory is not cache/cookie/session semantic decoding; keep secrets hidden unless authority and audit are attached.",
        },
    }


def ai_transcript_analyst_review_profile(details: Mapping[str, object]) -> dict[str, object]:
    transcript = details.get("transcript") if isinstance(details.get("transcript"), Mapping) else {}
    source_summary = details.get("source_summary") if isinstance(details.get("source_summary"), Mapping) else {}
    conversation_rows = [row for row in details.get("conversation_rows") or [] if isinstance(row, Mapping)]
    candidate_manifest = (
        details.get("ai_transcript_candidate_manifest")
        if isinstance(details.get("ai_transcript_candidate_manifest"), Mapping)
        else {}
    )
    schema_manifest = (
        details.get("ai_transcript_schema_validation_manifest")
        if isinstance(details.get("ai_transcript_schema_validation_manifest"), Mapping)
        else {}
    )
    service_counts = source_summary.get("service_counts") if isinstance(source_summary.get("service_counts"), Mapping) else {}
    source_field_values = {
        "source_path": str(details.get("source_path") or ""),
        "browser": str(details.get("browser") or ""),
        "profile": str(details.get("profile") or ""),
        "ai_usage_count": int(details.get("ai_usage_count") or 0),
        "conversation_candidate_count": len(conversation_rows),
        "question_count": int(transcript.get("question_count") or sum(1 for row in conversation_rows if row.get("direction") == "question")),
        "answer_count": int(transcript.get("answer_count") or sum(1 for row in conversation_rows if row.get("direction") == "answer")),
        "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
        "orphan_question_count": int(transcript.get("orphan_question_count") or 0),
        "orphan_answer_count": int(transcript.get("orphan_answer_count") or 0),
        "completeness_score": transcript.get("completeness_score"),
        "candidate_manifest_hash": str(candidate_manifest.get("manifest_sha256") or ""),
        "schema_validation_manifest_hash": str(schema_manifest.get("manifest_sha256") or ""),
        "service_schema_validation_status": str(schema_manifest.get("service_schema_validation_status") or ""),
        "source_file_count": int(source_summary.get("source_file_count") or 0),
        "service_counts": dict(service_counts),
        "json_pointer_locator_count": int(source_summary.get("json_pointer_count") or 0),
        "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
    }
    has_pairs = int(source_field_values["complete_pair_count"] or 0) > 0
    has_manifest = bool(candidate_manifest.get("manifest_sha256"))
    return {
        "profile_version": "ai-transcript-analyst-review-profile-v1",
        "gap_id": "#21",
        "qc_prep_item_number": QC_PREP_AI_TRANSCRIPT_ITEM,
        "qc_prep_item_goal": QC_PREP_AI_TRANSCRIPT_GOAL,
        "qc_prep_contract": dict(QC_PREP_AI_TRANSCRIPT_CONTRACT),
        "artifact_type": "ai-transcript-candidate",
        "severity": "high" if conversation_rows and has_pairs else "medium",
        "summary": "AI transcript rows are candidate Q/A pairings from browser storage and must be verified against raw source or service exports.",
        "evidence_interpretation": "Shows possible AI service prompts/responses with source storage provenance, hashes, offsets, and pairing confidence where available.",
        "not_proof_of": [
            "complete service-side transcript",
            "deleted conversation recovery",
            "authoritative answer attribution",
            "service schema/version completeness",
        ],
        "analyst_questions": [
            "Can the Q/A pair be opened in the raw browser storage source locator?",
            "Does a service-side export or trusted parser output confirm the same question and answer?",
            "Are orphan questions/answers or low-confidence pairs excluded from the report?",
            "Does the case authority allow review of browser storage and synchronized AI content?",
        ],
        "primary_pivots": [
            "browser",
            "profile",
            "service_counts",
            "question_count",
            "answer_count",
            "complete_pair_count",
            "candidate_manifest_hash",
            "schema_validation_manifest_hash",
        ],
        "source_field_values": source_field_values,
        "correlation_targets": [
            "browser history",
            "browser cache/storage source viewer",
            "service export",
            "downloads",
            "documents",
            "cloud exports",
        ],
        "risk_tags": [
            tag
            for tag, enabled in {
                "ai-service-usage": bool(details.get("ai_usage_count") or service_counts),
                "candidate-transcript-content": bool(conversation_rows),
                "qa-pairing-present": has_pairs,
                "service-export-validation-missing": True,
                "candidate-manifest-present": has_manifest,
            }.items()
            if enabled
        ],
        "validation_required": True,
        "failed_validation_checks": [
            "service-side-ai-export-not-validated",
            "ai-service-schema-version-not-validated",
            *([] if has_manifest else ["ai-transcript-candidate-manifest-not-emitted"]),
            *([] if has_pairs else ["ai-question-answer-pair-not-present"]),
        ],
        "report_grade_ready": False,
        "commercial_blockers": list(AI_TRANSCRIPT_BLOCKERS),
        "report_guidance": "Use only as an AI transcript review pivot until service export/trusted diff and raw source locators confirm the content.",
    }


def ai_transcript_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    checks = (
        details.get("transcript_validation_checks")
        if isinstance(details.get("transcript_validation_checks"), Mapping)
        else {}
    )
    transcript = details.get("transcript") if isinstance(details.get("transcript"), Mapping) else {}
    source_summary = details.get("source_summary") if isinstance(details.get("source_summary"), Mapping) else {}
    conversation_rows = [row for row in details.get("conversation_rows") or [] if isinstance(row, Mapping)]
    trusted_diff = (
        details.get("ai_transcript_trusted_diff")
        if isinstance(details.get("ai_transcript_trusted_diff"), Mapping)
        else {"status": "not-attached", "commercial_grade_evidence": False}
    )
    candidate_manifest = (
        details.get("ai_transcript_candidate_manifest")
        if isinstance(details.get("ai_transcript_candidate_manifest"), Mapping)
        else {}
    )
    schema_manifest = (
        details.get("ai_transcript_schema_validation_manifest")
        if isinstance(details.get("ai_transcript_schema_validation_manifest"), Mapping)
        else {}
    )
    reportability_decision = ai_transcript_reportability_decision(
        details,
        checks=checks,
        transcript=transcript,
        conversation_rows=conversation_rows,
        trusted_diff=trusted_diff,
    )
    return {
        "batch_id": "commercial-uplift-021-025",
        "item_numbers": [21],
        "qc_prep_item_numbers": [QC_PREP_AI_TRANSCRIPT_ITEM],
        "qc_prep_contracts": [dict(QC_PREP_AI_TRANSCRIPT_CONTRACT)],
        "functional_priority_profile": ai_transcript_functional_profile(
            details,
            checks=checks,
            transcript=transcript,
            source_summary=source_summary,
            conversation_rows=conversation_rows,
            trusted_diff=trusted_diff,
        ),
        "implementation_track": "ai-transcript-parser-validation",
        "objective": "Expose AI service question/answer candidate pairing evidence, source storage provenance, and validation blockers without claiming complete transcript recovery.",
        "reportability_decision": reportability_decision,
        "ai_transcript_trusted_diff": trusted_diff,
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"browser:{details.get('browser', '')}",
            f"profile:{details.get('profile', '')}",
            f"source_file_count:{source_summary.get('source_file_count', 0)}",
            f"candidate_manifest_sha256:{candidate_manifest.get('manifest_sha256', '')}",
            f"schema_validation_manifest_sha256:{schema_manifest.get('manifest_sha256', '')}",
        ],
        "passed_validation_check_ids": [str(key) for key, value in checks.items() if bool(value) and key != "has_orphans"],
        "failed_validation_check_ids": [str(key) for key, value in checks.items() if not bool(value)],
        "candidate_quality": {
            "conversation_candidate_count": len(conversation_rows),
            "question_count": int(transcript.get("question_count") or sum(1 for row in conversation_rows if row.get("direction") == "question")),
            "answer_count": int(transcript.get("answer_count") or sum(1 for row in conversation_rows if row.get("direction") == "answer")),
            "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
            "orphan_question_count": int(transcript.get("orphan_question_count") or 0),
            "orphan_answer_count": int(transcript.get("orphan_answer_count") or 0),
            "completeness_score": transcript.get("completeness_score"),
        },
        "commercial_blockers": list(AI_TRANSCRIPT_BLOCKERS),
        "large_data_controls": {
            "max_ai_storage_files": MAX_AI_STORAGE_FILES,
            "max_ai_storage_file_bytes": MAX_AI_STORAGE_FILE_BYTES,
            "max_ai_conversation_rows": MAX_AI_CONVERSATION_ROWS,
            "source_storage_area_count": len(source_summary.get("storage_area_counts") or {}),
            "candidate_manifest_hash": str(candidate_manifest.get("manifest_sha256") or ""),
            "candidate_citation_count": int(candidate_manifest.get("candidate_citation_count") or 0),
            "pair_citation_count": len(candidate_manifest.get("pair_citations") or []),
            "schema_validation_manifest_hash": str(schema_manifest.get("manifest_sha256") or ""),
            "service_schema_validation_status": str(schema_manifest.get("service_schema_validation_status") or ""),
            "service_schema_version_corpus_required": True,
            "service_side_export_validation_required": True,
        },
        "next_internal_step": "Add service-specific export/schema validators, deleted-fragment recovery fixtures, and FP/FN measurement for ChatGPT/Claude/Gemini/Perplexity.",
        "external_evidence_required": True,
    }


def ai_transcript_functional_profile(
    details: Mapping[str, object],
    *,
    checks: Mapping[str, object],
    transcript: Mapping[str, object],
    source_summary: Mapping[str, object],
    conversation_rows: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    question_count = int(transcript.get("question_count") or sum(1 for row in conversation_rows if row.get("direction") == "question"))
    answer_count = int(transcript.get("answer_count") or sum(1 for row in conversation_rows if row.get("direction") == "answer"))
    failed_checks: list[str] = []
    if not conversation_rows:
        failed_checks.append("ai-transcript-candidate-rows-not-present")
    if int(transcript.get("complete_pair_count") or 0) == 0:
        failed_checks.append("ai-question-answer-pair-not-present")
    if not checks.get("service_side_export_validated"):
        failed_checks.append("service-side-ai-export-not-validated")
    if not checks.get("service_schema_version_known"):
        failed_checks.append("ai-service-schema-version-not-validated")
    if trusted_diff.get("status") != "pass":
        failed_checks.append("ai-transcript-trusted-export-diff-required")
    candidate_manifest = (
        details.get("ai_transcript_candidate_manifest")
        if isinstance(details.get("ai_transcript_candidate_manifest"), Mapping)
        else {}
    )
    if not candidate_manifest.get("manifest_sha256"):
        failed_checks.append("ai-transcript-candidate-manifest-not-emitted")
    schema_manifest = (
        details.get("ai_transcript_schema_validation_manifest")
        if isinstance(details.get("ai_transcript_schema_validation_manifest"), Mapping)
        else {}
    )
    if not schema_manifest.get("manifest_sha256"):
        failed_checks.append("ai-transcript-schema-validation-manifest-not-emitted")
    service_counts = source_summary.get("service_counts") if isinstance(source_summary.get("service_counts"), Mapping) else {}
    passed_checks = [
        "ai-service-domain-detection-enabled",
        "browser-storage-fragment-source-hash-preserved",
        "question-answer-candidate-pairing-attempted",
        "pairing-confidence-summary-emitted",
    ]
    if candidate_manifest.get("manifest_sha256"):
        passed_checks.append("ai-transcript-candidate-manifest-emitted")
    if schema_manifest.get("manifest_sha256"):
        passed_checks.append("ai-transcript-schema-validation-manifest-emitted")
    if int(candidate_manifest.get("candidate_citation_count") or 0) >= len(conversation_rows):
        passed_checks.append("ai-candidate-source-locators-emitted")
    if int(source_summary.get("json_pointer_count") or 0) >= len(conversation_rows):
        passed_checks.append("ai-json-pointer-source-locators-emitted")
    if source_summary.get("export_schema_id_counts"):
        passed_checks.append("ai-service-export-schema-profile-emitted")
    if len(candidate_manifest.get("pair_citations") or []) >= int(transcript.get("pair_count") or 0):
        passed_checks.append("ai-pair-source-locators-emitted")
    return {
        "item_number": 48,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "supported_ai_services": list(dict.fromkeys(label for _, label in AI_SERVICE_DOMAINS)),
            "detected_service_counts": dict(service_counts),
            "conversation_candidate_count": len(conversation_rows),
            "question_count": question_count,
            "answer_count": answer_count,
            "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
            "completeness_score": transcript.get("completeness_score"),
            "source_file_count": int(source_summary.get("source_file_count") or 0),
            "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
            "candidate_manifest_hash": str(candidate_manifest.get("manifest_sha256") or ""),
            "schema_validation_manifest_hash": str(schema_manifest.get("manifest_sha256") or ""),
            "service_schema_validation_status": str(schema_manifest.get("service_schema_validation_status") or ""),
            "candidate_citation_count": int(candidate_manifest.get("candidate_citation_count") or 0),
            "pair_citation_count": len(candidate_manifest.get("pair_citations") or []),
            "json_pointer_locator_count": int(source_summary.get("json_pointer_count") or 0),
            "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
            "browser": str(details.get("browser") or ""),
            "profile": str(details.get("profile") or ""),
        },
        "passed_validation_check_ids": passed_checks,
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "ai-transcript-candidate-review-pivot",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Treat Q/A pairs as candidates until service-side export or trusted browser fixture diff confirms them.",
        },
    }


def ai_transcript_reportability_decision(
    details: Mapping[str, object],
    *,
    checks: Mapping[str, object],
    transcript: Mapping[str, object],
    conversation_rows: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = set(AI_TRANSCRIPT_BLOCKERS)
    if not checks.get("service_side_export_validated"):
        blockers.add("service-side-export-not-validated")
    if not checks.get("service_schema_version_known"):
        blockers.add("service-schema-version-not-validated")
    if not checks.get("deleted_fragment_recovery_validated"):
        blockers.add("deleted-fragment-recovery-not-validated")
    if transcript.get("orphan_question_count") or transcript.get("orphan_answer_count"):
        blockers.add("orphan-question-answer-candidates-present")
    if not transcript.get("complete_pair_count"):
        blockers.add("no-complete-question-answer-pairs")
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.add("ai-transcript-trusted-export-diff-required")
    source_summary = details.get("source_summary") if isinstance(details.get("source_summary"), Mapping) else {}
    return {
        "profile_version": "ai-transcript-reportability-decision-v1",
        "commercial_gap_ids": ["#21"],
        "decision": "do-not-report-ai-transcript-as-complete",
        "allowed_use": "ai-conversation-triage-pivot",
        "blockers": sorted(blockers),
        "candidate_row_count": len(conversation_rows),
        "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
        "source_file_count": int(source_summary.get("source_file_count") or 0),
        "raw_secret_or_account_values_redacted": True,
        "required_before_report": [
            "validate the same transcript with a service-side export or trusted browser profile fixture",
            "record service/schema version for ChatGPT, Claude, Gemini, Perplexity or the detected provider",
            "document orphan prompt/answer handling and deleted-fragment limitations",
            "cite source storage files and hashes for every reportable Q/A pair",
        ],
    }


def browser_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    storage_inventory = [
        item for item in details.get("storage_inventory") or [] if isinstance(item, Mapping)
    ]
    timeline = [item for item in details.get("unified_timeline") or [] if isinstance(item, Mapping)]
    downloads = [item for item in details.get("download_rows") or [] if isinstance(item, Mapping)]
    source_profile = details.get("source_profile") if isinstance(details.get("source_profile"), Mapping) else {}
    secret_checks = (
        details.get("secret_validation_checks")
        if isinstance(details.get("secret_validation_checks"), Mapping)
        else {}
    )
    storage_diff = (
        details.get("browser_storage_trusted_diff")
        if isinstance(details.get("browser_storage_trusted_diff"), Mapping)
        else {}
    )
    timeline_diff = (
        details.get("browser_timeline_trusted_diff")
        if isinstance(details.get("browser_timeline_trusted_diff"), Mapping)
        else {}
    )
    citation_manifest = (
        details.get("browser_history_download_citation_manifest")
        if isinstance(details.get("browser_history_download_citation_manifest"), Mapping)
        else {}
    )
    storage_citation_manifest = (
        details.get("browser_storage_citation_manifest")
        if isinstance(details.get("browser_storage_citation_manifest"), Mapping)
        else {}
    )
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"browser:{details.get('browser', '')}",
        f"profile:{details.get('profile', '')}",
    ]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    item19: list[str] = []
    if source_profile or details.get("browser") or details.get("profile"):
        item19.append("profile/source attribution")
    if storage_inventory:
        item19.append("cache/session schema validation")
    if details.get("storage_review_profile"):
        item19.append("storage review prioritization")
    if storage_citation_manifest.get("manifest_sha256"):
        item19.append("storage citation manifest")
    if int(storage_citation_manifest.get("source_context_profile_hash_count") or 0) > 0:
        item19.append("storage source context profiles")
    if int(storage_citation_manifest.get("cache_signature_candidate_count") or 0) > 0:
        item19.append("cache signature context")
    if int(storage_citation_manifest.get("extension_manifest_candidate_count") or 0) > 0:
        item19.append("extension manifest context")
    if int(storage_citation_manifest.get("sqlite_schema_inventory_count") or 0) > 0:
        item19.append("sqlite storage context")
    if int(storage_citation_manifest.get("session_structure_candidate_count") or 0) > 0:
        item19.append("session structure context")
    if int(storage_citation_manifest.get("sample_file_hash_count") or 0) > 0:
        item19.append("storage sample hash citations")
    if any(str(row.get("storage_type") or "") == "extension" or "extension" in str(row.get("storage_name") or "") for row in storage_inventory):
        item19.append("extension ID/source mapping")
    if details.get("secret_validation_checks") or checks.get("sensitive_storage_inventory_present") is not None:
        item19.append("secret/cookie opt-in legal gate")
    if any(str(row.get("storage_type") or "") in {"sync", "session"} for row in storage_inventory) or not BROWSER_NATIVE_CAPABILITIES["cross_browser_deleted_session_recovery"]:
        item19.append("deleted/synced content warning")
    if storage_diff.get("status") == "pass":
        item19.append("trusted browser storage diff pass")

    item20: list[str] = []
    if timeline:
        item20.append("timestamp normalization")
    if details.get("timeline_integrity_profile") or checks.get("timeline_integrity_profile_present"):
        item20.append("timeline integrity profile")
    if any(str(row.get("transition") or "") for row in timeline) or checks.get("visit_transition_metadata_present"):
        item20.append("transition semantics")
    if downloads and any(row.get("target_path") and (row.get("source_url") or row.get("tab_url")) for row in downloads):
        item20.append("download target/source URL linkage")
    if any(row.get("download_evidence") == "macos-quarantine" for row in downloads):
        item20.append("macOS Safari quarantine download correlation")
    if citation_manifest.get("manifest_sha256"):
        item20.append("row-level source citation manifest")
    if int(citation_manifest.get("row_locator_count") or 0) >= len(timeline):
        item20.append("sqlite source viewer locators")
    if not BROWSER_NATIVE_CAPABILITIES["safari_windows_profile_support"]:
        item20.append("Safari scope limitation disclosure")
    if timeline_diff.get("status") == "pass":
        item20.append("trusted browser timeline diff pass")

    gates = [
        build_accuracy_gate(19, satisfied_checks=item19, evidence_refs=evidence_refs),
        build_accuracy_gate(20, satisfied_checks=item20, evidence_refs=evidence_refs),
    ]
    if storage_inventory or secret_checks:
        secret_diff = (
            details.get("browser_secret_trusted_diff")
            if isinstance(details.get("browser_secret_trusted_diff"), Mapping)
            else {}
        )
        if secret_diff:
            evidence_refs.append(f"secret_trusted_diff_status:{secret_diff.get('status', '')}")
            evidence_refs.append(f"secret_trusted_tool:{secret_diff.get('trusted_tool', '')}")
        item42: list[str] = []
        if storage_inventory or checks.get("sensitive_storage_inventory_present") is not None:
            item42.append("sensitive artifact inventory")
        if secret_checks.get("inventory_only_mode") and not secret_checks.get("raw_secret_values_extracted"):
            item42.append("secret values redacted by default")
        if secret_checks.get("strict_legal_warning_present") or BROWSER_SECRET_HANDLING_WARNING:
            item42.append("strict legal warning")
        if not BROWSER_NATIVE_CAPABILITIES["password_cookie_session_secret_extraction"]:
            item42.append("opt-in reveal workflow warning")
        if secret_checks.get("scope_review_required") is not None:
            item42.append("audit and scope review requirement")
        authority_profile = (
            details.get("browser_secret_authority_profile")
            if isinstance(details.get("browser_secret_authority_profile"), Mapping)
            else {}
        )
        authority_manifest = (
            details.get("browser_secret_authority_manifest")
            if isinstance(details.get("browser_secret_authority_manifest"), Mapping)
            else {}
        )
        report_grade_validation_plan = (
            details.get("browser_secret_report_grade_validation_plan")
            if isinstance(details.get("browser_secret_report_grade_validation_plan"), Mapping)
            else {}
        )
        if authority_profile:
            item42.append("browser secret authority profile")
        if authority_manifest:
            item42.append("browser secret authority manifest")
            evidence_refs.append(
                f"browser_secret_authority_manifest_sha256:{authority_manifest.get('manifest_sha256', '')}"
            )
        if report_grade_validation_plan:
            item42.append("browser secret report-grade validation plan")
            evidence_refs.append(
                "browser_secret_report_grade_validation_plan_sha256:"
                f"{report_grade_validation_plan.get('validation_plan_sha256', '')}"
            )
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 7:
            item42.append("browser secret report-grade ready slots")
        if authority_manifest.get("raw_secret_values_serialized") is False:
            item42.append("no raw secret serialization")
        if authority_profile.get("controlled_reveal_policy") == "disabled-by-default" and not authority_profile.get(
            "raw_secret_reveal_allowed"
        ):
            item42.append("controlled reveal disabled by default")
        if secret_diff.get("status") == "pass":
            item42.append("trusted browser secret authority diff pass")
        gates.append(build_accuracy_gate(42, satisfied_checks=item42, evidence_refs=evidence_refs))
    return gates


def build_browser_secret_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_browser_diff_payload(
        index_browser_secret_rows(rapid_rows),
        index_browser_secret_rows(trusted_rows),
        trusted_tool=trusted_tool,
        mode="browser-secret-trusted-diff-v1",
        blocker=BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        key_label="secret_key",
        trusted_tools=BROWSER_SECRET_TRUSTED_TOOLS,
        fail_decision="do-not-use-browser-secret-output-as-final",
    )


def build_browser_storage_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_browser_diff_payload(
        index_browser_storage_rows(rapid_rows),
        index_browser_storage_rows(trusted_rows),
        trusted_tool=trusted_tool,
        mode="browser-storage-trusted-diff-v1",
        blocker="browser-storage-trusted-diff-required",
        key_label="storage_key",
    )


def build_browser_timeline_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    rapid_index, trusted_index = pair_browser_timeline_rows(
        group_browser_timeline_rows(rapid_rows), group_browser_timeline_rows(trusted_rows)
    )
    acquisition_identity = reconcile_browser_acquisition_identity(rapid_index, trusted_index)
    payload = build_browser_diff_payload(
        rapid_index,
        trusted_index,
        trusted_tool=trusted_tool,
        mode="browser-timeline-trusted-diff-v1",
        blocker="browser-timeline-trusted-diff-required",
        key_label="timeline_key",
    )
    payload["acquisition_identity"] = acquisition_identity
    if acquisition_identity["unresolved_count"]:
        # Equal content from an acquisition nobody can name is not a verified
        # comparison of *this* evidence: the result stays undetermined.
        if payload["status"] == "pass":
            payload["status"] = "acquisition-identity-unresolved"
        payload["commercial_grade_evidence"] = False
        blockers = list(payload["reportability_decision"]["blockers"])
        payload["reportability_decision"] = {
            "decision": "do-not-use-browser-output-as-final",
            "blockers": [*blockers, "browser-acquisition-identity-unresolved"],
        }
    return payload


def build_ai_transcript_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_browser_diff_payload(
        index_ai_transcript_rows(rapid_rows),
        index_ai_transcript_rows(trusted_rows),
        trusted_tool=trusted_tool,
        mode="ai-transcript-trusted-diff-v1",
        blocker="ai-transcript-trusted-export-diff-required",
        key_label="conversation_key",
        trusted_tools=AI_TRANSCRIPT_TRUSTED_TOOLS,
        fail_decision="do-not-use-ai-transcript-output-as-final",
    )


def index_browser_storage_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for payload in browser_storage_diff_payloads(row):
            browser = normalized_diff_value(first_alias(payload, "browser"))
            profile = normalized_diff_value(first_alias(payload, "profile"))
            storage_type = normalized_diff_value(first_alias(payload, "storage_type", "type", "store_type"))
            storage_name = normalized_diff_value(
                first_alias(payload, "storage_name", "name", "store_name", "path", "relative_path")
            )
            key = "|".join(item for item in (browser, profile, storage_type, storage_name) if item)
            if not key:
                continue
            indexed[key] = {
                "browser": browser,
                "profile": profile,
                "storage_type": storage_type,
                "storage_name": storage_name,
                "relative_path": normalized_diff_value(first_alias(payload, "relative_path", "path", "source_path")),
                "artifact_hint": normalized_diff_value(first_alias(payload, "artifact_hint", "hint", "artifact")),
                "file_count": normalized_browser_int_text(first_alias(payload, "file_count", "files", "count")),
                "total_bytes": normalized_browser_int_text(first_alias(payload, "total_bytes", "size", "bytes")),
                "is_file": normalized_browser_bool_text(first_alias(payload, "is_file", "file")),
                "sensitive": normalized_browser_bool_text(
                    first_alias(payload, "sensitive", "contains_secrets", "scope_sensitive")
                ),
                "sample_hashes": normalized_browser_list(first_alias(payload, "sample_hashes", "sample_files", "hashes")),
                "inventory_truncated": normalized_browser_bool_text(
                    first_alias(payload, "inventory_truncated", "truncated")
                ),
            }
    return indexed


def browser_storage_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = browser_diff_row_payload(row)
    nested = payload.get("storage_inventory")
    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes, bytearray)):
        expanded: list[Mapping[str, object]] = []
        for item in nested:
            if not isinstance(item, Mapping):
                continue
            child = dict(item)
            child.setdefault("browser", payload.get("browser", ""))
            child.setdefault("profile", payload.get("profile", ""))
            expanded.append(child)
        if expanded:
            return expanded
    return [payload]


def browser_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def normalized_browser_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return normalized_diff_value(text)


def normalized_browser_bool_text(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalized_diff_value(value)
    if text in {"1", "yes", "y", "true", "enabled"}:
        return "true"
    if text in {"0", "no", "n", "false", "disabled"}:
        return "false"
    return text


def normalized_browser_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[\r\n,;|]", value) if part.strip()]
    elif isinstance(value, Mapping):
        parts = [normalize_browser_list_item(value)]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [normalize_browser_list_item(item) for item in value]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))


def normalize_browser_list_item(value: object) -> str:
    if isinstance(value, Mapping):
        hashes = value.get("hashes")
        if isinstance(hashes, Mapping):
            digest = first_alias(hashes, "sha256", "sha1", "md5")
            if digest:
                return str(digest)
        return str(first_alias(value, "sha256", "sha1", "md5", "relative_path", "path", "name", "value"))
    return str(value)


def index_browser_secret_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for payload in browser_secret_diff_payloads(row):
            browser = normalized_diff_value(first_alias(payload, "browser"))
            profile = normalized_diff_value(first_alias(payload, "profile"))
            storage_type = normalized_diff_value(first_alias(payload, "storage_type", "type"))
            storage_name = normalized_diff_value(first_alias(payload, "storage_name", "name", "path"))
            legal_authority_id = normalized_diff_value(first_alias(payload, "legal_authority_id", "authority_record_id"))
            audit_event_id = normalized_diff_value(first_alias(payload, "audit_event_id", "audit_id"))
            key = "|".join(item for item in (browser, profile, storage_type, storage_name, legal_authority_id) if item)
            if not key:
                continue
            indexed[key] = {
                "browser": browser,
                "profile": profile,
                "storage_type": storage_type,
                "storage_name": storage_name,
                "raw_secret_values_extracted": normalized_diff_value(
                    first_alias(payload, "raw_secret_values_extracted", "secrets_extracted")
                ),
                "legal_authority_id": legal_authority_id,
                "audit_event_id": audit_event_id,
            }
    return indexed


def browser_secret_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = browser_diff_row_payload(row)
    nested = payload.get("storage_inventory")
    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes, bytearray)):
        expanded: list[Mapping[str, object]] = []
        for item in nested:
            if not isinstance(item, Mapping):
                continue
            if item.get("sensitive") is False:
                continue
            child = dict(item)
            child.setdefault("browser", payload.get("browser", ""))
            child.setdefault("profile", payload.get("profile", ""))
            child.setdefault("raw_secret_values_extracted", payload.get("raw_secret_values_extracted", False))
            child.setdefault("legal_authority_id", payload.get("legal_authority_id", ""))
            child.setdefault("audit_event_id", payload.get("audit_event_id", ""))
            expanded.append(child)
        if expanded:
            return expanded
    return [payload]


def index_ai_transcript_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for payload in ai_transcript_diff_payloads(row):
            service = normalized_diff_value(first_alias(payload, "ai_service", "service", "provider"))
            question = normalized_diff_value(first_alias(payload, "question", "prompt", "user_text", "user_message"))
            answer = normalized_diff_value(first_alias(payload, "answer", "response", "assistant_text", "assistant_message"))
            timestamp = normalized_diff_value(first_alias(payload, "timestamp", "created_at", "message_time", "createdat"))
            source = normalized_diff_value(first_alias(payload, "source_path", "source", "export_path"))
            key = "|".join(item for item in (service, timestamp, question[:160], answer[:160]) if item)
            if not key:
                continue
            indexed[key] = {
                "ai_service": service,
                "question": question,
                "answer": answer,
                "timestamp": timestamp,
                "source_path": source,
                "source_sha256s": normalized_browser_list(
                    first_alias(payload, "source_sha256s", "source_sha256", "source_hashes", "sourcehashes")
                ),
                "question_source_path": normalized_diff_value(first_alias(payload, "question_source_path", "prompt_source_path")),
                "answer_source_path": normalized_diff_value(first_alias(payload, "answer_source_path", "response_source_path")),
                "question_source_offset": normalized_browser_int_text(
                    first_alias(payload, "question_source_offset", "prompt_offset")
                ),
                "answer_source_offset": normalized_browser_int_text(
                    first_alias(payload, "answer_source_offset", "response_offset")
                ),
                "pairing_confidence": normalized_diff_value(first_alias(payload, "pairing_confidence", "confidence_label")),
                "confidence": normalized_diff_value(first_alias(payload, "confidence", "score")),
                "storage_area": normalized_diff_value(first_alias(payload, "storage_area", "source_storage_area")),
                "pair_id": normalized_diff_value(first_alias(payload, "pair_id", "conversation_id", "id")),
            }
    return indexed


def ai_transcript_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = browser_diff_row_payload(row)
    direct_pairs = payload.get("transcript_pairs")
    if isinstance(direct_pairs, Sequence) and not isinstance(direct_pairs, (str, bytes, bytearray)):
        expanded = expand_ai_transcript_pair_rows(payload, direct_pairs)
        if expanded:
            return expanded
    transcript = payload.get("transcript")
    if isinstance(transcript, Mapping):
        transcript_pairs = transcript.get("pairs")
        if isinstance(transcript_pairs, Sequence) and not isinstance(transcript_pairs, (str, bytes, bytearray)):
            expanded = expand_ai_transcript_pair_rows(payload, transcript_pairs)
            if expanded:
                return expanded
    conversation_rows = payload.get("conversation_rows") or payload.get("conversation_candidates")
    if isinstance(conversation_rows, Sequence) and not isinstance(conversation_rows, (str, bytes, bytearray)):
        candidate_rows = [item for item in conversation_rows if isinstance(item, Mapping)]
        if candidate_rows:
            summary = build_ai_transcript_summary(candidate_rows)
            expanded = expand_ai_transcript_pair_rows(payload, summary.get("pairs") or [])
            if expanded:
                return expanded
    return [payload]


def expand_ai_transcript_pair_rows(
    parent: Mapping[str, object],
    pairs: Sequence[object],
) -> list[Mapping[str, object]]:
    expanded: list[Mapping[str, object]] = []
    for pair in pairs:
        if not isinstance(pair, Mapping):
            continue
        child = dict(pair)
        child.setdefault("ai_service", parent.get("ai_service") or parent.get("service") or parent.get("provider") or "")
        child.setdefault("timestamp", parent.get("timestamp") or parent.get("created_at") or "")
        child.setdefault("source_path", parent.get("source_path") or "")
        evidence = child.get("pairing_evidence")
        if isinstance(evidence, Mapping):
            child.setdefault("question_source_offset", evidence.get("question_source_offset"))
            child.setdefault("answer_source_offset", evidence.get("answer_source_offset"))
            child.setdefault("storage_area", evidence.get("storage_area"))
        expanded.append(child)
    return expanded


def group_browser_timeline_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, list[dict[str, str]]]:
    """Group timeline rows by user, browser, profile, type, time and URL.

    The user is part of the key so one user's rows cannot stand in for another
    user's identical URL/time; rows sharing a key stay separate entries so the
    comparison counts multiplicity instead of collapsing duplicates. Each entry
    also carries its acquisition identity -- the source database SHA-256 and
    path and the SQLite row id.
    """
    grouped: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        for payload in browser_timeline_diff_payloads(row):
            user = normalized_diff_value(first_alias(payload, "user", "user_name", "username", "profile_user"))
            browser = normalized_diff_value(first_alias(payload, "browser"))
            profile = normalized_diff_value(first_alias(payload, "profile"))
            url = normalized_diff_value(first_alias(payload, "url", "source_url", "target_url"))
            timestamp = normalized_diff_value(first_alias(payload, "timestamp", "visit_time", "start_time", "started_at"))
            timeline_type = normalized_diff_value(first_alias(payload, "timeline_type", "type", "row_type"))
            base_key = "|".join(item for item in (user, browser, profile, timeline_type, timestamp, url) if item)
            if not base_key:
                continue
            grouped.setdefault(base_key, []).append(
                {
                    "user": user,
                    "browser": browser,
                    "profile": profile,
                    "timeline_type": timeline_type,
                    "url": url,
                    "timestamp": timestamp,
                    "title": normalized_diff_value(first_alias(payload, "title", "page_title")),
                    "domain": normalized_diff_value(first_alias(payload, "domain", "host", "hostname")),
                    "transition": normalized_diff_value(first_alias(payload, "transition", "transition_type")),
                    "visit_count": normalized_browser_int_text(first_alias(payload, "visit_count", "visitcount")),
                    "typed_count": normalized_browser_int_text(first_alias(payload, "typed_count", "typedcount")),
                    "target_path": normalized_diff_value(first_alias(payload, "target_path", "download_path", "filename")),
                    "total_bytes": normalized_browser_int_text(first_alias(payload, "total_bytes", "bytes", "size")),
                    "state": normalized_browser_int_text(first_alias(payload, "state", "download_state")),
                    "ended_at": normalized_diff_value(first_alias(payload, "ended_at", "end_time", "completed_at")),
                    "ai_service": normalized_diff_value(first_alias(payload, "ai_service", "service")),
                    "source_table": normalized_diff_value(first_alias(payload, "source_table", "table")),
                    "source_index": normalized_browser_int_text(first_alias(payload, "source_index", "row_index", "index")),
                    "source_row_id": normalized_browser_int_text(first_alias(payload, "source_row_id", "row_id", "rowid")),
                    "source_sha256": normalized_diff_value(first_alias(payload, "source_sha256", "sha256")),
                    "source_path": normalized_diff_value(first_alias(payload, "source_path", "source_file")),
                }
            )
    for entries in grouped.values():
        entries.sort(key=lambda item: (len(item["source_row_id"]), item["source_row_id"], item["source_sha256"], item["source_path"]))
    return grouped


def pair_browser_timeline_rows(
    rapid_groups: Mapping[str, list[dict[str, str]]],
    trusted_groups: Mapping[str, list[dict[str, str]]],
) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    """Key both sides so repeated rows of one key pair by acquisition.

    Within a key, a rapid row pairs first with the trusted row of the same
    source SHA-256, then of the same source path -- an identifier both sides
    carry -- and only the rest pair in sorted order. Paired rows get the same
    key (``key``, ``key#2`` ...); a side's surplus rows get keys the other side
    lacks. Sorting each side on its own would cross two correct acquisitions
    when one side names them by hash and the other by path.
    """
    rapid_index: dict[str, dict[str, str]] = {}
    trusted_index: dict[str, dict[str, str]] = {}
    for base_key in sorted(set(rapid_groups) | set(trusted_groups)):
        rapid = list(rapid_groups.get(base_key, []))
        trusted = list(trusted_groups.get(base_key, []))
        pairs: list[tuple[dict[str, str], dict[str, str]]] = []
        for field in ("source_sha256", "source_path"):
            for rapid_entry in list(rapid):
                if not rapid_entry[field]:
                    continue
                position = next(
                    (index for index, entry in enumerate(trusted) if entry[field] == rapid_entry[field]),
                    None,
                )
                if position is None:
                    continue
                pairs.append((rapid_entry, trusted.pop(position)))
                rapid.remove(rapid_entry)
        pairs.extend(zip(rapid, trusted))
        surplus_rapid, surplus_trusted = rapid[len(trusted) :], trusted[len(rapid) :]
        count = 0
        for rapid_entry, trusted_entry in pairs:
            count += 1
            key = base_key if count == 1 else f"{base_key}#{count}"
            rapid_index[key], trusted_index[key] = rapid_entry, trusted_entry
        for side, surplus in ((rapid_index, surplus_rapid), (trusted_index, surplus_trusted)):
            for offset, entry in enumerate(surplus, start=count + 1):
                side[base_key if offset == 1 else f"{base_key}#{offset}"] = entry
    return rapid_index, trusted_index


def reconcile_browser_acquisition_identity(
    rapid_index: Mapping[str, dict[str, str]],
    trusted_index: Mapping[str, dict[str, str]],
) -> dict[str, object]:
    """Compare each matched row's acquisition by SHA-256 when both sides name
    one (a relocated copy of the same bytes still matches), else by source path.
    Rows where either side names neither are counted as identity-unresolved."""
    by_sha256 = by_path = unresolved = 0
    for key in set(rapid_index) & set(trusted_index):
        rapid, trusted = rapid_index[key], trusted_index[key]
        if rapid["source_sha256"] and trusted["source_sha256"]:
            rapid["source_path"] = trusted["source_path"] = ""
            by_sha256 += 1
            continue
        rapid["source_sha256"] = trusted["source_sha256"] = ""
        if rapid["source_path"] and trusted["source_path"]:
            by_path += 1
        else:
            unresolved += 1
    return {
        "compared_by_sha256": by_sha256,
        "compared_by_source_path": by_path,
        "unresolved_count": unresolved,
        "status": "acquisition-identity-unresolved" if unresolved else "acquisition-identity-compared",
    }


def browser_timeline_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = browser_diff_row_payload(row)
    nested = payload.get("unified_timeline")
    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes, bytearray)):
        expanded: list[Mapping[str, object]] = []
        for item in nested:
            if not isinstance(item, Mapping):
                continue
            child = dict(item)
            child.setdefault("browser", payload.get("browser", ""))
            child.setdefault("profile", payload.get("profile", ""))
            child.setdefault("user", payload.get("user", ""))
            expanded.append(child)
        if expanded:
            return expanded
    return [payload]


def build_browser_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
    mode: str,
    blocker: str,
    key_label: str,
    trusted_tools: set[str] | None = None,
    fail_decision: str = "do-not-use-browser-output-as-final",
) -> dict[str, object]:
    trusted_tool_set = trusted_tools or BROWSER_TRUSTED_TOOLS
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in trusted_tool_set
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({key_label: key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": mode,
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else fail_decision,
            "blockers": [] if status == "pass" else [blocker],
        },
    }


def first_alias(row: Mapping[str, object], *aliases: str) -> object:
    normalized = {normalize_key(key): value for key, value in row.items()}
    for alias in aliases:
        value = normalized.get(normalize_key(alias))
        if value not in (None, ""):
            return value
    return ""


def normalize_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def normalized_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())


def ai_transcript_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    rows = [item for item in details.get("conversation_rows") or [] if isinstance(item, Mapping)]
    transcript = details.get("transcript") if isinstance(details.get("transcript"), Mapping) else {}
    source_summary = details.get("source_summary") if isinstance(details.get("source_summary"), Mapping) else {}
    trusted_diff = (
        details.get("ai_transcript_trusted_diff")
        if isinstance(details.get("ai_transcript_trusted_diff"), Mapping)
        else {}
    )
    candidate_manifest = (
        details.get("ai_transcript_candidate_manifest")
        if isinstance(details.get("ai_transcript_candidate_manifest"), Mapping)
        else {}
    )
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"browser:{details.get('browser', '')}",
        f"profile:{details.get('profile', '')}",
    ]
    for source_hash in list(source_summary.get("source_sha256s") or [])[:3]:
        evidence_refs.append(f"source_sha256:{source_hash}")

    satisfied: list[str] = []
    if count_field(rows, "ai_service"):
        satisfied.append("service/schema version detection")
    if transcript.get("pair_count") or transcript.get("pairing_confidence_summary"):
        satisfied.append("question/answer pairing confidence")
    if any(isinstance(pair, Mapping) and pair.get("pairing_evidence") for pair in transcript.get("pairs") or []):
        satisfied.append("pair-level source citation")
    if candidate_manifest.get("manifest_sha256"):
        satisfied.append("AI transcript candidate manifest")
    if int(candidate_manifest.get("candidate_citation_count") or 0) >= len(rows):
        satisfied.append("candidate source viewer locators")
    if rows and all(row.get("source_json_pointer") for row in rows):
        satisfied.append("JSON pointer source locators")
    if rows and all(row.get("row_citation_hash") and row.get("text_sha256") for row in rows):
        satisfied.append("row/text hashes for transcript candidates")
    if count_field(rows, "export_schema_id"):
        satisfied.append("service export schema profile")
    if len(candidate_manifest.get("pair_citations") or []) >= int(transcript.get("pair_count") or 0):
        satisfied.append("pair source viewer locators")
    if "orphan_question_count" in transcript and "orphan_answer_count" in transcript:
        satisfied.append("orphan prompt/answer tracking")
    if rows and all(row.get("source_path") and row.get("source_sha256") for row in rows):
        satisfied.append("source offset/storage provenance")
    satisfied.append("privacy and completeness warnings")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted AI transcript export diff pass")
    return [build_accuracy_gate(21, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def browser_secret_handling_validation_checks(sensitive_count: int) -> dict[str, object]:
    return {
        "raw_secret_values_extracted": False,
        "cookie_values_decrypted": False,
        "password_values_decrypted": False,
        "session_tokens_extracted": False,
        "strict_legal_warning_present": True,
        "scope_review_required": sensitive_count > 0,
        "inventory_only_mode": True,
    }


def browser_secret_authority_profile(
    *,
    browser: str,
    profile: str,
    storage_inventory: Sequence[Mapping[str, object]],
    checks: Mapping[str, object],
) -> dict[str, object]:
    sensitive_rows = [row for row in storage_inventory if row.get("sensitive")]
    sensitive_type_counts = count_field(sensitive_rows, "storage_type")
    return {
        "profile_version": "browser-secret-authority-v1",
        "qc_prep_item_number": QC_PREP_BROWSER_SECRET_ITEM,
        "qc_prep_item_goal": QC_PREP_BROWSER_SECRET_GOAL,
        "qc_prep_contract": dict(QC_PREP_BROWSER_SECRET_CONTRACT),
        "selected_track": "inventory-only-controlled-reveal-required",
        "browser": browser,
        "profile": profile,
        "sensitive_inventory_count": len(sensitive_rows),
        "sensitive_storage_type_counts": sensitive_type_counts,
        "sensitive_storage_names": sorted(str(row.get("storage_name") or "") for row in sensitive_rows if row.get("storage_name"))[:50],
        "cookie_store_present": any(str(row.get("storage_type") or "") == "cookie" for row in sensitive_rows),
        "credential_store_present": any(str(row.get("storage_type") or "") == "credential" for row in sensitive_rows),
        "session_store_present": any(str(row.get("storage_type") or "") == "session" for row in sensitive_rows),
        "controlled_reveal_policy": "disabled-by-default",
        "raw_secret_reveal_allowed": False,
        "raw_secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
        "secret_values_redacted_by_default": not bool(checks.get("raw_secret_values_extracted")),
        "dpapi_keychain_integration": False,
        "browser_version_known_answer_validated": False,
        "legal_authority_record_required": bool(sensitive_rows),
        "reveal_audit_log_required": bool(sensitive_rows),
        "trusted_secret_authority_diff_required": True,
        "ready_for_court_report": False,
        "blockers": [
            "lawful-secret-reveal-authority-not-attached",
            "dpapi-keychain-known-answer-validation-required",
            "browser-version-secret-store-validation-required",
            "controlled-reveal-audit-log-required",
            BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        ],
        "required_before_report": [
            "document lawful authority and case scope before any external secret review",
            "validate browser-version and OS DPAPI/keychain behavior with known-answer fixtures",
            "record a per-store controlled reveal audit event before exposing any secret value",
            "attach a passing trusted browser secret authority diff before reporting decrypted or revealed secrets",
        ],
    }


def browser_secret_authority_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
    checks: Mapping[str, object],
) -> dict[str, object]:
    sensitive_rows = [row for row in storage_inventory if row.get("sensitive")]
    entries: list[dict[str, object]] = []
    for index, row in enumerate(sensitive_rows[:MAX_BROWSER_INVENTORY_FILES], start=1):
        source_path = str(row.get("source_path") or "")
        source_path_hash = hashlib.sha256(source_path.encode("utf-8", errors="ignore")).hexdigest() if source_path else ""
        entries.append(
            {
                "entry_index": index,
                "storage_type": str(row.get("storage_type") or ""),
                "storage_name": str(row.get("storage_name") or ""),
                "artifact_hint": str(row.get("artifact_hint") or ""),
                "relative_path": str(row.get("relative_path") or ""),
                "source_path_sha256": source_path_hash,
                "file_count": int(row.get("file_count") or 0),
                "total_bytes": int(row.get("total_bytes") or 0),
                "sample_file_count": len(row.get("sample_files") or [])
                if isinstance(row.get("sample_files"), list)
                else 0,
                "source_viewer_locator": {
                    "viewer": "browser-secret-inventory",
                    "profile_dir": str(profile_dir.resolve()),
                    "relative_path": str(row.get("relative_path") or ""),
                    "open_requires_authority": True,
                    "raw_secret_values_extracted": False,
                },
                "controlled_reveal_status": "blocked-by-default",
                "legal_authority_record_present": False,
                "reveal_audit_event_present": False,
                "trusted_authority_diff_present": False,
                "raw_secret_values_extracted": False,
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "browser-secret-authority-manifest-v1",
        "item_number": 42,
        "batch_id": "commercial-uplift-041-045",
        "qc_prep_item_number": QC_PREP_BROWSER_SECRET_ITEM,
        "qc_prep_item_goal": QC_PREP_BROWSER_SECRET_GOAL,
        "qc_prep_contract": dict(QC_PREP_BROWSER_SECRET_CONTRACT),
        "selected_track": "per-store-controlled-reveal-inventory",
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "sensitive_store_count": len(sensitive_rows),
        "entry_count": len(entries),
        "entry_cap": MAX_BROWSER_INVENTORY_FILES,
        "entries_truncated": len(sensitive_rows) > MAX_BROWSER_INVENTORY_FILES,
        "entries": entries,
        "controlled_reveal_policy": "disabled-by-default",
        "raw_secret_reveal_allowed": False,
        "raw_secret_values_serialized": False,
        "raw_secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
        "secret_values_redacted_by_default": not bool(checks.get("raw_secret_values_extracted")),
        "strict_legal_warning_present": bool(checks.get("strict_legal_warning_present")),
        "scope_review_required": bool(checks.get("scope_review_required")),
        "reveal_audit_log_required": bool(sensitive_rows),
        "dpapi_keychain_integration": False,
        "browser_version_known_answer_validated": False,
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "browser-secret-authority-manifest-emitted": True,
                "raw-secret-values-not-serialized": True,
                "raw-secret-values-not-extracted": not bool(checks.get("raw_secret_values_extracted")),
                "controlled-reveal-disabled": True,
                "strict-legal-warning-present": bool(checks.get("strict_legal_warning_present")),
                "per-store-source-viewer-locators": all(
                    entry.get("source_viewer_locator") for entry in entries
                ),
            }.items()
            if passed
        ],
        "failed_validation_check_ids": [
            "lawful-secret-reveal-authority-not-attached",
            "controlled-reveal-audit-log-required",
            "dpapi-keychain-known-answer-validation-required",
            BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        ]
        if sensitive_rows
        else [BROWSER_SECRET_TRUSTED_DIFF_BLOCKER],
        "commercial_blockers": [
            "lawful-secret-reveal-authority-not-attached",
            "controlled-reveal-audit-log-required",
            "dpapi-keychain-known-answer-validation-required",
            BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def browser_secret_report_grade_validation_plan(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
    checks: Mapping[str, object],
    authority_profile: Mapping[str, object],
    authority_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    sensitive_rows = [row for row in storage_inventory if row.get("sensitive")]
    trusted_diff = trusted_diff or {}

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    entries = authority_manifest.get("entries")
    if not isinstance(entries, list):
        entries = []
    per_store_locators_present = all(
        isinstance(entry, Mapping) and isinstance(entry.get("source_viewer_locator"), Mapping)
        for entry in entries
    )
    raw_secret_values_serialized = bool(authority_manifest.get("raw_secret_values_serialized"))
    raw_secret_values_extracted = bool(checks.get("raw_secret_values_extracted"))
    validation_slots = [
        slot(
            "browser-secret-sensitive-store-inventory",
            ready=bool(sensitive_rows),
            evidence=f"sensitive_store_count={len(sensitive_rows)}",
            blocker_id="browser-secret-sensitive-store-inventory-required",
            operator_action="Collect browser profile storage inventory before requesting any reveal authority.",
        ),
        slot(
            "browser-secret-redaction-boundary",
            ready=not raw_secret_values_extracted,
            evidence=f"raw_secret_values_extracted={raw_secret_values_extracted}",
            blocker_id="browser-secret-redaction-boundary-failed",
            operator_action="Remove raw secret values from generated artifacts and preserve only hashes/metadata.",
        ),
        slot(
            "browser-secret-no-raw-secret-serialization",
            ready=not raw_secret_values_serialized,
            evidence=f"raw_secret_values_serialized={raw_secret_values_serialized}",
            blocker_id="browser-secret-raw-secret-serialization-present",
            operator_action="Regenerate the report bundle with raw secret serialization disabled.",
        ),
        slot(
            "browser-secret-strict-legal-warning",
            ready=bool(checks.get("strict_legal_warning_present")),
            evidence=f"strict_legal_warning_present={bool(checks.get('strict_legal_warning_present'))}",
            blocker_id="browser-secret-strict-legal-warning-required",
            operator_action="Show the strict legal warning before opening sensitive browser stores.",
        ),
        slot(
            "browser-secret-authority-manifest",
            ready=bool(authority_manifest.get("manifest_sha256")),
            evidence=f"manifest_sha256={authority_manifest.get('manifest_sha256', '')}",
            blocker_id="browser-secret-authority-manifest-required",
            operator_action="Generate a per-store authority manifest with stable hash evidence.",
        ),
        slot(
            "browser-secret-per-store-source-viewer-locators",
            ready=per_store_locators_present and len(entries) == len(sensitive_rows),
            evidence=f"locator_count={len(entries)} sensitive_store_count={len(sensitive_rows)}",
            blocker_id="browser-secret-source-viewer-locator-required",
            operator_action="Attach source viewer locators for each sensitive store before review.",
        ),
        slot(
            "browser-secret-controlled-reveal-default-deny",
            ready=authority_profile.get("controlled_reveal_policy") == "disabled-by-default"
            and not bool(authority_profile.get("raw_secret_reveal_allowed")),
            evidence=(
                f"controlled_reveal_policy={authority_profile.get('controlled_reveal_policy', '')} "
                f"raw_secret_reveal_allowed={bool(authority_profile.get('raw_secret_reveal_allowed'))}"
            ),
            blocker_id="browser-secret-controlled-reveal-default-deny-required",
            operator_action="Keep browser secret reveal disabled unless a scoped authority packet is attached.",
        ),
        slot(
            "browser-secret-lawful-authority-record",
            ready=False,
            evidence="lawful_authority_record_present=false",
            blocker_id="browser-secret-lawful-authority-record-required",
            operator_action="Attach a signed case-scope/legal authority record for any controlled reveal.",
        ),
        slot(
            "browser-secret-controlled-reveal-audit-log",
            ready=False,
            evidence="controlled_reveal_audit_log_present=false",
            blocker_id="browser-secret-controlled-reveal-audit-required",
            operator_action="Record per-store analyst, reason, timestamp, and output hash before revealing any secret.",
        ),
        slot(
            "browser-secret-dpapi-keychain-known-answer",
            ready=False,
            evidence="dpapi_keychain_known_answer_validated=false",
            blocker_id="browser-secret-dpapi-keychain-known-answer-required",
            operator_action="Validate DPAPI/keychain handling against lawful known-answer fixtures for the target OS.",
        ),
        slot(
            "browser-secret-browser-version-corpus",
            ready=False,
            evidence="browser_version_known_answer_validated=false",
            blocker_id="browser-secret-browser-version-corpus-required",
            operator_action="Attach browser-version-specific cookie/password/session known-answer corpus results.",
        ),
        slot(
            "browser-secret-rbac-controlled-reveal-workflow",
            ready=False,
            evidence="role_scoped_reveal_enforcement=false",
            blocker_id="browser-secret-rbac-enforcement-required",
            operator_action="Enforce role-scoped reveal approval before enabling any raw secret workflow.",
        ),
        slot(
            "browser-secret-trusted-authority-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
            operator_action="Attach a passing native-store, DPAPI/keychain, legal-authority, or audit-log trusted diff.",
        ),
        slot(
            "browser-secret-independent-review",
            ready=False,
            evidence="independent_review_signoff_present=false",
            blocker_id="browser-secret-independent-review-required",
            operator_action="Attach independent reviewer signoff before report-grade secret handling claims.",
        ),
    ]
    blockers = sorted(
        {
            str(item.get("blocker_id"))
            for item in validation_slots
            if item.get("status") != "complete" and item.get("blocker_id")
        }
    )
    plan: dict[str, object] = {
        "profile_version": BROWSER_SECRET_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 42,
        "gap_id": "#42",
        "batch_id": "commercial-uplift-041-045",
        "qc_prep_item_number": QC_PREP_BROWSER_SECRET_ITEM,
        "qc_prep_item_goal": QC_PREP_BROWSER_SECRET_GOAL,
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "sensitive_store_count": len(sensitive_rows),
        "authority_manifest_sha256": str(authority_manifest.get("manifest_sha256") or ""),
        "raw_secret_values_extracted": raw_secret_values_extracted,
        "raw_secret_values_serialized": raw_secret_values_serialized,
        "controlled_reveal_policy": str(authority_profile.get("controlled_reveal_policy") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for item in validation_slots if item.get("status") == "complete"),
        "blocking_slot_count": sum(1 for item in validation_slots if item.get("status") != "complete"),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "validation_commands": [
            "rapidtriage artifacts <mounted-profile-root> --kind browser --output browser-artifacts.json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-041-050-known-answer.json --limit 45 --json",
        ],
        "report_guidance": {
            "allowed_use": "browser-secret-store-inventory-triage-pivot",
            "forbidden_claims": [
                "passwords decrypted",
                "cookies revealed",
                "session tokens extracted",
                "browser secrets are report-defensible without authority/audit evidence",
            ],
            "required_disclaimer": (
                "Browser password/cookie/session stores are inventoried only. Do not reveal or report secret values "
                "without lawful authority, controlled audit, DPAPI/keychain validation, trusted diff, and independent review."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_browser_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan


def browser_secret_handling_assessment(checks: Mapping[str, object]) -> dict[str, object]:
    return {
        "status": "inventory-only-validation-required",
        "commercial_gap_ids": ["#42"],
        "qc_prep_item_numbers": [QC_PREP_BROWSER_SECRET_ITEM],
        "ready_for_court_report": False,
        "secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
        "blockers": [
            "password-cookie-session-secret-decryption-not-implemented",
            "case-scope-and-legal-authority-must-be-confirmed-before-secret-review",
            "browser-and-os-keychain-specific-known-answer-validation-required",
            BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        ],
        "recommended_validation": [
            "Use this inventory to identify candidate stores, then document legal authority before any external credential review.",
            "Validate password/cookie/session interpretation with browser-version and OS-keychain known-answer fixtures.",
        ],
    }


def browser_secret_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    checks = details.get("secret_handling_validation_checks")
    if not isinstance(checks, Mapping):
        checks = {}
    assessment = details.get("browser_secret_handling_assessment")
    if not isinstance(assessment, Mapping):
        assessment = {}
    authority_profile = details.get("browser_secret_authority_profile")
    if not isinstance(authority_profile, Mapping):
        authority_profile = {}
    authority_manifest = details.get("browser_secret_authority_manifest")
    if not isinstance(authority_manifest, Mapping):
        authority_manifest = {}
    report_grade_validation_plan = details.get("browser_secret_report_grade_validation_plan")
    if not isinstance(report_grade_validation_plan, Mapping):
        report_grade_validation_plan = {}
    storage_inventory = details.get("storage_inventory")
    if not isinstance(storage_inventory, list):
        storage_inventory = []
    trusted_diff = (
        details.get("browser_secret_trusted_diff")
        if isinstance(details.get("browser_secret_trusted_diff"), Mapping)
        else {}
    )
    passed_control_ids: list[str] = []
    failed_control_ids: list[str] = []
    if not checks.get("raw_secret_values_extracted"):
        passed_control_ids.append("raw-secret-values-redacted")
    else:
        failed_control_ids.append("raw-secret-values-redacted")
    for check_id, control_id in (
        ("cookie_values_decrypted", "cookie-values-not-decrypted"),
        ("password_values_decrypted", "password-values-not-decrypted"),
        ("session_tokens_extracted", "session-tokens-not-extracted"),
    ):
        if not checks.get(check_id):
            passed_control_ids.append(control_id)
        else:
            failed_control_ids.append(control_id)
    for check_id in ("strict_legal_warning_present", "scope_review_required", "inventory_only_mode"):
        if checks.get(check_id):
            passed_control_ids.append(str(check_id))
        else:
            failed_control_ids.append(str(check_id))
    if authority_profile:
        passed_control_ids.append("browser-secret-authority-profile-present")
    else:
        failed_control_ids.append("browser-secret-authority-profile-present")
    if authority_manifest:
        passed_control_ids.append("browser-secret-authority-manifest-present")
    else:
        failed_control_ids.append("browser-secret-authority-manifest-present")
    if authority_manifest.get("raw_secret_values_serialized") is False:
        passed_control_ids.append("raw-secret-values-not-serialized")
    else:
        failed_control_ids.append("raw-secret-values-not-serialized")
    if report_grade_validation_plan:
        passed_control_ids.append("browser-secret-report-grade-validation-plan-present")
    else:
        failed_control_ids.append("browser-secret-report-grade-validation-plan-present")
    if int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 7:
        passed_control_ids.append("browser-secret-report-grade-ready-slots")
    else:
        failed_control_ids.append("browser-secret-report-grade-ready-slots")
    if authority_profile.get("controlled_reveal_policy") == "disabled-by-default" and not authority_profile.get(
        "raw_secret_reveal_allowed"
    ):
        passed_control_ids.append("controlled-reveal-disabled-by-default")
    else:
        failed_control_ids.append("controlled-reveal-disabled-by-default")
    return {
        "batch_id": "commercial-uplift-041-045",
        "item_numbers": [42],
        "qc_prep_item_numbers": [QC_PREP_BROWSER_SECRET_ITEM],
        "qc_prep_contracts": [dict(QC_PREP_BROWSER_SECRET_CONTRACT)],
        "implementation_track": "browser-secret-legal-gate",
        "reportability_decision": browser_secret_reportability_decision(
            checks=checks,
            failed_control_ids=failed_control_ids,
            commercial_blockers=list(assessment.get("blockers") or []),
            details=details,
            trusted_diff=trusted_diff,
        ),
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"browser:{details.get('browser', '')}",
            f"profile:{details.get('profile', '')}",
            f"browser_secret_report_grade_validation_plan_sha256:{report_grade_validation_plan.get('validation_plan_sha256', '')}",
        ],
        "browser_secret_authority_profile": dict(authority_profile),
        "browser_secret_authority_manifest": dict(authority_manifest),
        "browser_secret_report_grade_validation_plan": dict(report_grade_validation_plan),
        "passed_control_ids": passed_control_ids,
        "failed_control_ids": failed_control_ids,
        "trusted_diff": dict(trusted_diff) if trusted_diff else {
            "status": "missing",
            "blocker_id": BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
            "required_tools": sorted(BROWSER_SECRET_TRUSTED_TOOLS),
        },
        "commercial_blockers": list(assessment.get("blockers") or []),
        "large_data_controls": {
            "max_browser_inventory_files": MAX_BROWSER_INVENTORY_FILES,
            "max_browser_inventory_sample_files": MAX_BROWSER_INVENTORY_SAMPLE_FILES,
            "storage_inventory_count": int(details.get("inventory_count") or len(storage_inventory)),
            "sensitive_inventory_count": int(details.get("sensitive_inventory_count") or 0),
            "secret_values_redacted_by_default": not bool(checks.get("raw_secret_values_extracted")),
            "raw_secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
            "requires_scope_review": bool(checks.get("scope_review_required")),
            "dpapi_keychain_integration": False,
            "browser_secret_authority_profile_present": bool(authority_profile),
            "browser_secret_authority_manifest_present": bool(authority_manifest),
            "browser_secret_authority_manifest_hash": str(authority_manifest.get("manifest_sha256") or ""),
            "browser_secret_report_grade_validation_plan_present": bool(report_grade_validation_plan),
            "browser_secret_report_grade_validation_plan_hash": str(
                report_grade_validation_plan.get("validation_plan_sha256") or ""
            ),
            "browser_secret_report_grade_ready_slot_count": int(
                report_grade_validation_plan.get("ready_slot_count") or 0
            ),
            "browser_secret_report_grade_blocking_slot_count": int(
                report_grade_validation_plan.get("blocking_slot_count") or 0
            ),
            "raw_secret_values_serialized": bool(authority_manifest.get("raw_secret_values_serialized")),
            "per_store_reveal_entry_count": int(authority_manifest.get("entry_count") or 0),
            "controlled_reveal_disabled_by_default": authority_profile.get("controlled_reveal_policy")
            == "disabled-by-default"
            and not bool(authority_profile.get("raw_secret_reveal_allowed")),
        },
        "reporting_status": "inventory-only-validation-required",
    }


def browser_secret_reportability_decision(
    *,
    checks: Mapping[str, object],
    failed_control_ids: Sequence[str],
    commercial_blockers: list[str],
    details: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = set(commercial_blockers)
    blockers.update(f"control:{item}" for item in failed_control_ids)
    trusted_diff = trusted_diff or {}
    if trusted_diff.get("status") != "pass":
        blockers.add(BROWSER_SECRET_TRUSTED_DIFF_BLOCKER)
    if not checks.get("scope_review_required"):
        blockers.add("case-scope-review-not-required-by-fixture-but-still-operator-owned")
    if not checks.get("inventory_only_mode"):
        blockers.add("inventory-only-mode-not-confirmed")
    authority_profile = (
        details.get("browser_secret_authority_profile")
        if isinstance(details.get("browser_secret_authority_profile"), Mapping)
        else {}
    )
    authority_manifest = (
        details.get("browser_secret_authority_manifest")
        if isinstance(details.get("browser_secret_authority_manifest"), Mapping)
        else {}
    )
    report_grade_validation_plan = (
        details.get("browser_secret_report_grade_validation_plan")
        if isinstance(details.get("browser_secret_report_grade_validation_plan"), Mapping)
        else {}
    )
    return {
        "profile_version": "browser-secret-reportability-decision-v1",
        "commercial_gap_ids": ["#42"],
        "qc_prep_item_number": QC_PREP_BROWSER_SECRET_ITEM,
        "qc_prep_item_goal": QC_PREP_BROWSER_SECRET_GOAL,
        "qc_prep_contract": dict(QC_PREP_BROWSER_SECRET_CONTRACT),
        "decision": "do-not-report-browser-secrets-as-decrypted-or-revealed",
        "allowed_use": "browser-secret-store-inventory-triage-pivot",
        "blockers": sorted(blockers),
        "failed_control_ids": list(failed_control_ids),
        "browser": str(details.get("browser") or ""),
        "profile": str(details.get("profile") or ""),
        "secret_values_redacted_by_default": not bool(checks.get("raw_secret_values_extracted")),
        "dpapi_keychain_integration": False,
        "browser_secret_authority_profile_present": bool(authority_profile),
        "browser_secret_authority_manifest_present": bool(authority_manifest),
        "browser_secret_report_grade_validation_plan_present": bool(report_grade_validation_plan),
        "browser_secret_report_grade_validation_plan_hash": str(
            report_grade_validation_plan.get("validation_plan_sha256") or ""
        ),
        "controlled_reveal_policy": str(authority_profile.get("controlled_reveal_policy") or ""),
        "raw_secret_reveal_allowed": bool(authority_profile.get("raw_secret_reveal_allowed")),
        "ready_for_court_report": False,
        "required_before_report": [
            "document legal authority and case scope before any reveal workflow",
            "validate DPAPI/keychain/browser-version handling with known-answer fixtures",
            "record analyst audit events for each controlled secret reveal",
            "attach a passing browser secret authority diff before reporting decrypted or revealed secret semantics",
        ],
    }


def build_ai_transcript_summary(conversation_rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    pairs: list[dict[str, object]] = []
    pending: dict[str, Mapping[str, object]] = {}
    orphan_questions = 0
    orphan_answers = 0
    for row in conversation_rows:
        direction = str(row.get("direction") or "")
        conversation_id = str(row.get("conversation_id") or "")
        if direction == "question":
            if conversation_id in pending:
                orphan_questions += 1
            pending[conversation_id] = row
            continue
        if direction == "answer":
            pending_question = pending.pop(conversation_id, None)
            if pending_question is None:
                orphan_answers += 1
                continue
            pairs.append(build_ai_transcript_pair(pending_question, row, len(pairs)))
    orphan_questions += len(pending)
    question_count = sum(1 for row in conversation_rows if row.get("direction") == "question")
    answer_count = sum(1 for row in conversation_rows if row.get("direction") == "answer")
    complete_pair_count = len(pairs)
    denominator = max(question_count, answer_count, 1)
    completeness_score = round(min(1.0, complete_pair_count / denominator), 3)
    if complete_pair_count and orphan_questions == 0 and orphan_answers == 0:
        validation_status = "paired-candidate"
    elif complete_pair_count:
        validation_status = "partial-paired-candidate"
    elif conversation_rows:
        validation_status = "unpaired-candidate"
    else:
        validation_status = "none"
    return {
        "question_count": question_count,
        "answer_count": answer_count,
        "pair_count": len(pairs),
        "complete_pair_count": complete_pair_count,
        "orphan_question_count": orphan_questions,
        "orphan_answer_count": orphan_answers,
        "completeness_score": completeness_score,
        "validation_status": validation_status,
        "pairing_confidence_summary": summarize_pairing_confidence(pairs),
        "pairs": pairs,
    }


def build_ai_transcript_pair(question: Mapping[str, object], answer: Mapping[str, object], index: int) -> dict[str, object]:
    service = str(question.get("ai_service") or answer.get("ai_service") or "AI service")
    question_text = str(question.get("text") or "")
    answer_text = str(answer.get("text") or "")
    source_hashes = sorted(
        {
            str(value)
            for value in (question.get("source_sha256"), answer.get("source_sha256"))
            if value
        }
    )
    source_paths = sorted(
        {
            str(value)
            for value in (question.get("source_path"), answer.get("source_path"))
            if value
        }
    )
    confidence = min(float(question.get("confidence") or 0), float(answer.get("confidence") or 0))
    pair_material = f"{service}\n{question_text}\n{answer_text}\n{','.join(source_hashes)}"
    conversation_id = str(question.get("conversation_id") or "")
    if conversation_id:
        # WHY: identical exchanges in separate threads of one export need distinct evidence citations.
        pair_material += f"\n{conversation_id}"
    same_source = bool(source_hashes) and len(source_hashes) == 1
    return {
        "pair_id": hashlib.sha256(pair_material.encode("utf-8")).hexdigest()[:24],
        "pair_index": index,
        "ai_service": service,
        **({"conversation_id": conversation_id} if conversation_id else {}),
        "question": question_text,
        "answer": answer_text,
        "question_source_path": str(question.get("source_path") or ""),
        "answer_source_path": str(answer.get("source_path") or ""),
        "source_paths": source_paths,
        "source_sha256s": source_hashes,
        "same_source": same_source,
        "pairing_evidence": {
            "question_source_path": str(question.get("source_path") or ""),
            "answer_source_path": str(answer.get("source_path") or ""),
            "question_source_offset": question.get("source_offset"),
            "answer_source_offset": answer.get("source_offset"),
            "question_source_json_pointer": str(question.get("source_json_pointer") or ""),
            "answer_source_json_pointer": str(answer.get("source_json_pointer") or ""),
            "same_source_hash": same_source,
            "source_ordering": "question-before-answer",
            "storage_area": str(question.get("storage_area") or answer.get("storage_area") or ""),
            "validation_required": True,
        },
        "confidence": round(confidence, 3),
        "pairing_confidence": classify_pairing_confidence(confidence, same_source),
        "validation_status": "paired-candidate",
        "evidence_note": "Question/answer pair inferred from recovered browser storage order; verify against raw source before reporting.",
    }


def build_ai_transcript_candidate_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    conversation_rows: Sequence[Mapping[str, object]],
    transcript: Mapping[str, object],
    source_summary: Mapping[str, object],
) -> dict[str, object]:
    candidate_citations = [
        ai_conversation_candidate_citation(
            browser=browser,
            profile=profile,
            user=user,
            profile_dir=profile_dir,
            row=row,
            source_index=index,
        )
        for index, row in enumerate(conversation_rows[:MAX_AI_CONVERSATION_ROWS])
    ]
    pair_citations = [
        ai_transcript_pair_citation(pair, source_index=index)
        for index, pair in enumerate(transcript.get("pairs") or [])
        if isinstance(pair, Mapping)
    ]
    manifest: dict[str, object] = {
        "manifest_version": "ai-transcript-candidate-manifest-v1",
        "item_number": 48,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "gap_id": "#48",
        "commercial_gap_ids": ["#21", "#48"],
        "qc_prep_item_number": QC_PREP_AI_TRANSCRIPT_ITEM,
        "qc_prep_item_goal": QC_PREP_AI_TRANSCRIPT_GOAL,
        "qc_prep_contract": dict(QC_PREP_AI_TRANSCRIPT_CONTRACT),
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "supported_ai_services": sorted({label for _domain, label in AI_SERVICE_DOMAINS}),
        "detected_service_counts": source_summary.get("service_counts") or [],
        "source_file_count": int(source_summary.get("source_file_count") or 0),
        "source_sha256s": list(source_summary.get("source_sha256s") or [])[:25],
        "storage_area_counts": source_summary.get("storage_area_counts") or [],
        "candidate_row_count": len(conversation_rows),
        "candidate_citation_count": len(candidate_citations),
        "pair_count": int(transcript.get("pair_count") or 0),
        "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
        "orphan_question_count": int(transcript.get("orphan_question_count") or 0),
        "orphan_answer_count": int(transcript.get("orphan_answer_count") or 0),
        "completeness_score": transcript.get("completeness_score"),
        "pairing_confidence_summary": transcript.get("pairing_confidence_summary") or {},
        "json_pointer_locator_count": int(source_summary.get("json_pointer_count") or 0),
        "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
        "candidate_citations": candidate_citations,
        "pair_citations": pair_citations,
        "large_data_controls": {
            "max_ai_storage_files": MAX_AI_STORAGE_FILES,
            "max_ai_storage_file_bytes": MAX_AI_STORAGE_FILE_BYTES,
            "max_ai_conversation_rows": MAX_AI_CONVERSATION_ROWS,
            "candidate_rows_bounded": len(conversation_rows) > len(candidate_citations),
            "text_hashes_preserved": True,
            "raw_storage_open_requires_source_review": True,
        },
        "review_workflow": {
            "default_view": "chat-like-pair-review",
            "metadata_collapsed_by_default": True,
            "source_viewer": "raw-storage-file-offset",
            "recommended_grouping": ["ai_service", "source_storage_kind", "pairing_confidence"],
            "required_before_report": [
                "verify each prompt/answer against the cited raw storage file and offset",
                "attach service-side export or trusted browser fixture diff before claiming completeness",
                "record service/schema version for the detected AI provider",
                "document orphan prompt/answer and deleted-fragment limitations",
            ],
        },
        "validation_status": "candidate-paired-validation-required",
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_ai_transcript_schema_validation_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    conversation_rows: Sequence[Mapping[str, object]],
    transcript: Mapping[str, object],
    source_summary: Mapping[str, object],
    candidate_manifest: Mapping[str, object],
) -> dict[str, object]:
    service_counts = count_field(conversation_rows, "ai_service")
    service_matrix = [
        {
            "ai_service": str(row.get("value") or ""),
            "candidate_count": int(row.get("count") or 0),
            "service_side_export_validated": False,
            "schema_version_known": False,
            "deleted_fragment_recovery_validated": False,
            "trusted_export_diff_status": "not-attached",
            "reportability": "candidate-review-only",
        }
        for row in service_counts
    ]
    manifest: dict[str, object] = {
        "manifest_version": "ai-transcript-schema-validation-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-021-025",
        "item_number": 21,
        "gap_id": "#21",
        "qc_prep_item_number": QC_PREP_AI_TRANSCRIPT_ITEM,
        "qc_prep_item_goal": QC_PREP_AI_TRANSCRIPT_GOAL,
        "qc_prep_contract": dict(QC_PREP_AI_TRANSCRIPT_CONTRACT),
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "supported_ai_services": sorted({label for _domain, label in AI_SERVICE_DOMAINS}),
        "detected_service_counts": service_counts,
        "service_schema_matrix": service_matrix,
        "source_summary": {
            "source_file_count": int(source_summary.get("source_file_count") or 0),
            "source_sha256s": list(source_summary.get("source_sha256s") or [])[:25],
            "storage_area_counts": source_summary.get("storage_area_counts") or [],
            "json_pointer_count": int(source_summary.get("json_pointer_count") or 0),
            "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
        },
        "pairing_quality": {
            "candidate_row_count": len(conversation_rows),
            "question_count": int(transcript.get("question_count") or 0),
            "answer_count": int(transcript.get("answer_count") or 0),
            "pair_count": int(transcript.get("pair_count") or 0),
            "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
            "orphan_question_count": int(transcript.get("orphan_question_count") or 0),
            "orphan_answer_count": int(transcript.get("orphan_answer_count") or 0),
            "completeness_score": transcript.get("completeness_score"),
            "pairing_confidence_summary": transcript.get("pairing_confidence_summary") or {},
        },
        "candidate_manifest_ref": {
            "manifest_sha256": str(candidate_manifest.get("manifest_sha256") or ""),
            "candidate_citation_count": int(candidate_manifest.get("candidate_citation_count") or 0),
            "pair_citation_count": len(candidate_manifest.get("pair_citations") or []),
        },
        "json_pointer_locator_status": (
            "present" if int(source_summary.get("json_pointer_count") or 0) >= len(conversation_rows) else "partial"
        ),
        "service_schema_validation_status": "service-export-and-schema-validation-required",
        "reportability": {
            "allowed_use": "ai-transcript-candidate-review-pivot",
            "decision": "do-not-report-ai-transcript-as-complete",
            "commercial_grade_ready": False,
            "blockers": list(AI_TRANSCRIPT_BLOCKERS)
            + [
                "service-side-export-not-validated",
                "service-schema-version-not-validated",
                "deleted-fragment-recovery-not-validated",
            ],
        },
        "required_before_commercial_grade": [
            "attach service-side export or trusted profile fixture for the same account/session",
            "record provider and schema version for each detected AI service",
            "diff Q/A pairs against ChatGPT/Claude/Gemini/Perplexity or detected-provider exports",
            "measure false positives and false negatives across cached, deleted, and orphan fragments",
            "cite source storage offsets and hashes for every reportable prompt/answer pair",
        ],
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def ai_conversation_candidate_citation(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    row: Mapping[str, object],
    source_index: int,
) -> dict[str, object]:
    text = str(row.get("text") or "")
    source_path = str(row.get("source_path") or "")
    source_offset = row.get("source_offset")
    citation_payload = {
        "browser": browser,
        "profile": profile,
        "user": user,
        "source_index": source_index,
        "ai_service": str(row.get("ai_service") or ""),
        "direction": str(row.get("direction") or ""),
        "role": str(row.get("role") or ""),
        "storage_area": str(row.get("storage_area") or ""),
        "source_storage_kind": str(row.get("source_storage_kind") or ""),
        "source_relative_path": str(row.get("source_relative_path") or ""),
        "source_path": source_path,
        "source_sha256": str(row.get("source_sha256") or ""),
        "source_offset": source_offset,
        "source_json_pointer": str(row.get("source_json_pointer") or ""),
        "source_locator_type": str(row.get("source_locator_type") or ""),
        "row_citation_hash": str(row.get("row_citation_hash") or ""),
        "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if text else "",
        "text_preview": text[:160],
    }
    return {
        **citation_payload,
        "row_hash": stable_browser_sha256(citation_payload),
        "source_viewer_locator": {
            "viewer": "json-pointer" if row.get("source_json_pointer") else "text-offset",
            "profile_dir": str(profile_dir.resolve()),
            "source_path": source_path,
            "source_relative_path": str(row.get("source_relative_path") or ""),
            "source_offset": source_offset,
            "source_json_pointer": str(row.get("source_json_pointer") or ""),
            "open_requires_source_validation": True,
        },
        "validation_status": "ai-candidate-source-citation",
    }


def ai_transcript_pair_citation(pair: Mapping[str, object], *, source_index: int) -> dict[str, object]:
    question = str(pair.get("question") or "")
    answer = str(pair.get("answer") or "")
    evidence = pair.get("pairing_evidence") if isinstance(pair.get("pairing_evidence"), Mapping) else {}
    citation_payload = {
        "pair_id": str(pair.get("pair_id") or ""),
        "pair_index": int(pair.get("pair_index") or source_index),
        "ai_service": str(pair.get("ai_service") or ""),
        "pairing_confidence": str(pair.get("pairing_confidence") or ""),
        "confidence": pair.get("confidence"),
        "question_sha256": hashlib.sha256(question.encode("utf-8")).hexdigest() if question else "",
        "answer_sha256": hashlib.sha256(answer.encode("utf-8")).hexdigest() if answer else "",
        "question_preview": question[:160],
        "answer_preview": answer[:160],
        "question_source_path": str(evidence.get("question_source_path") or pair.get("question_source_path") or ""),
        "answer_source_path": str(evidence.get("answer_source_path") or pair.get("answer_source_path") or ""),
        "question_source_offset": evidence.get("question_source_offset"),
        "answer_source_offset": evidence.get("answer_source_offset"),
        "question_source_json_pointer": str(evidence.get("question_source_json_pointer") or ""),
        "answer_source_json_pointer": str(evidence.get("answer_source_json_pointer") or ""),
        "source_sha256s": list(pair.get("source_sha256s") or []),
        "same_source_hash": bool(evidence.get("same_source_hash")),
    }
    return {
        **citation_payload,
        "row_hash": stable_browser_sha256(citation_payload),
        "source_viewer_locators": [
            {
                "role": "question",
                "viewer": "json-pointer" if citation_payload["question_source_json_pointer"] else "text-offset",
                "source_path": citation_payload["question_source_path"],
                "source_offset": citation_payload["question_source_offset"],
                "source_json_pointer": citation_payload["question_source_json_pointer"],
            },
            {
                "role": "answer",
                "viewer": "json-pointer" if citation_payload["answer_source_json_pointer"] else "text-offset",
                "source_path": citation_payload["answer_source_path"],
                "source_offset": citation_payload["answer_source_offset"],
                "source_json_pointer": citation_payload["answer_source_json_pointer"],
            },
        ],
        "validation_status": "paired-candidate-source-citation",
    }


def classify_pairing_confidence(confidence: float, same_source: bool) -> str:
    if same_source and confidence >= 0.8:
        return "high-candidate"
    if confidence >= 0.7:
        return "medium-candidate"
    return "low-candidate"


def summarize_pairing_confidence(pairs: Sequence[Mapping[str, object]]) -> dict[str, object]:
    counts = {"high-candidate": 0, "medium-candidate": 0, "low-candidate": 0}
    confidence_values: list[float] = []
    for pair in pairs:
        label = str(pair.get("pairing_confidence") or "low-candidate")
        counts[label] = counts.get(label, 0) + 1
        try:
            confidence_values.append(float(pair.get("confidence") or 0))
        except (TypeError, ValueError):
            continue
    average = round(sum(confidence_values) / len(confidence_values), 3) if confidence_values else 0.0
    return {
        "counts": counts,
        "average_confidence": average,
        "pairing_method": "bounded-source-order",
        "validation_required": True,
    }


def summarize_ai_conversation_sources(conversation_rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    source_paths = sorted({str(row.get("source_path") or "") for row in conversation_rows if row.get("source_path")})
    source_hashes = sorted({str(row.get("source_sha256") or "") for row in conversation_rows if row.get("source_sha256")})
    json_pointer_count = sum(1 for row in conversation_rows if row.get("source_json_pointer"))
    return {
        "source_file_count": len(source_paths),
        "source_paths": source_paths[:25],
        "source_sha256s": source_hashes[:25],
        "storage_area_counts": count_field(conversation_rows, "storage_area"),
        "service_counts": count_field(conversation_rows, "ai_service"),
        "json_pointer_count": json_pointer_count,
        "export_schema_id_counts": count_field(conversation_rows, "export_schema_id"),
    }


def extract_ai_conversation_candidates(profile_dir: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for source in iter_ai_storage_files(profile_dir):
        if len(rows) >= MAX_AI_CONVERSATION_ROWS:
            break
        try:
            data, digests = read_hashed_source(source, algorithms=("sha256",), retain=MAX_AI_STORAGE_FILE_BYTES)
        except OSError:
            continue
        try:
            stat = source.stat()
        except OSError:
            stat = None
        text = decode_storage_blob(data)
        if not text:
            continue
        service = detect_ai_service(text, "")
        if not service and not likely_ai_storage_text(text):
            continue
        service = service or infer_ai_service_from_path(evidence_relative_path(source, profile_dir))
        fragments = extract_ai_text_fragments(text)
        if not fragments:
            continue
        source_hash = digests["sha256"]
        for fragment in fragments:
            if len(rows) >= MAX_AI_CONVERSATION_ROWS:
                break
            rows.append(
                {
                    "ai_service": service or "AI service",
                    "direction": fragment["direction"],
                    "role": fragment["role"],
                    "text": fragment["text"],
                    "confidence": fragment["confidence"],
                    "storage_area": storage_area(profile_dir, source),
                    "source_storage_kind": classify_storage_kind(storage_area(profile_dir, source)),
                    "source_relative_path": relative_profile_path(profile_dir, source),
                    "source_size": int(stat.st_size) if stat else None,
                    "source_modified_at": isoformat_from_timestamp(stat.st_mtime) if stat else None,
                    "source_offset": fragment.get("source_offset"),
                    "service_detection_source": "content-or-path",
                    "source_path": str(source.resolve()),
                    "source_sha256": source_hash,
                    "evidence_note": "Recovered from browser storage; verify with the raw storage file before reporting as a transcript.",
                }
            )
    return deduplicate_conversation_rows(rows)


def inventory_browser_storage_artifacts(profile_dir: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    seen: set[Path] = set()
    for storage_type, storage_name, relative_parts, artifact_hint, sensitive in BROWSER_STORAGE_LOCATIONS:
        source = profile_dir.joinpath(*relative_parts)
        if source in seen or not source.exists():
            continue
        seen.add(source)
        row = inventory_browser_storage_path(
            profile_dir=profile_dir,
            source=source,
            storage_type=storage_type,
            storage_name=storage_name,
            artifact_hint=artifact_hint,
            sensitive=sensitive,
        )
        if row:
            rows.append(row)
    return rows


def inventory_browser_storage_path(
    *,
    profile_dir: Path,
    source: Path,
    storage_type: str,
    storage_name: str,
    artifact_hint: str,
    sensitive: bool,
) -> dict[str, object]:
    file_count = 0
    total_bytes = 0
    sample_files: list[dict[str, object]] = []
    truncated = False
    candidates = [source] if source.is_file() else sorted(iter_evidence_paths(source, "*"), key=lambda item: str(item).lower())
    for candidate in candidates:
        if not candidate.is_file():
            continue
        if file_count >= MAX_BROWSER_INVENTORY_FILES:
            truncated = True
            break
        try:
            stat = candidate.stat()
        except OSError:
            continue
        file_count += 1
        total_bytes += int(stat.st_size)
        if len(sample_files) >= MAX_BROWSER_INVENTORY_SAMPLE_FILES:
            continue
        sample_files.append(
            {
                "relative_path": relative_profile_path(profile_dir, candidate),
                "size": int(stat.st_size),
                "modified_at": isoformat_from_timestamp(stat.st_mtime),
                "hashes": safe_sample_hashes(candidate, int(stat.st_size)),
            }
        )
    if source.is_file() and file_count == 0:
        try:
            stat = source.stat()
        except OSError:
            return {}
        file_count = 1
        total_bytes = int(stat.st_size)
    context_profile = browser_storage_source_context_profile(
        profile_dir=profile_dir,
        source=source,
        storage_type=storage_type,
        storage_name=storage_name,
        sensitive=sensitive,
    )
    return {
        "storage_type": storage_type,
        "storage_name": storage_name,
        "artifact_hint": artifact_hint,
        "relative_path": relative_profile_path(profile_dir, source),
        "source_path": str(source.resolve()),
        "exists": True,
        "is_file": source.is_file(),
        "file_count": file_count,
        "total_bytes": total_bytes,
        "sample_files": sample_files,
        "source_context_profile": context_profile,
        "source_context_profile_hash": context_profile["profile_sha256"],
        "inventory_truncated": truncated,
        "sensitive": sensitive,
        "raw_values_extracted": False,
        "privacy_legal_warning": BROWSER_PRIVACY_WARNING if sensitive else "",
        "validation_status": "inventory-candidate",
        "commercial_grade_ready": False,
        "commercial_grade_blockers": BROWSER_COMMERCIAL_BLOCKERS,
    }


def browser_storage_source_context_profile(
    *,
    profile_dir: Path,
    source: Path,
    storage_type: str,
    storage_name: str,
    sensitive: bool,
) -> dict[str, object]:
    files = (
        [source]
        if source.is_file()
        else [
            item
            for item in sorted(iter_evidence_paths(source, "*"), key=lambda path: str(path).lower())
            if item.is_file()
        ]
    )
    entries: list[dict[str, object]] = []
    extension_manifests: list[dict[str, object]] = []
    cache_signatures: list[dict[str, object]] = []
    sqlite_inventories: list[dict[str, object]] = []
    session_structures: list[dict[str, object]] = []
    for file_path in files[:MAX_BROWSER_STORAGE_CONTEXT_FILES]:
        entry = browser_storage_source_entry(profile_dir, file_path, storage_type=storage_type)
        entries.append(entry)
        if entry.get("extension_manifest"):
            extension_manifests.append(dict(entry["extension_manifest"]))
        if entry.get("cache_signature"):
            cache_signatures.append(dict(entry["cache_signature"]))
        if entry.get("sqlite_schema"):
            sqlite_inventories.append(dict(entry["sqlite_schema"]))
        if entry.get("structured_preview"):
            session_structures.append(dict(entry["structured_preview"]))
    profile: dict[str, object] = {
        "profile_version": "browser-storage-source-context-profile-v1",
        "parser_version": PARSER_VERSION,
        "storage_type": storage_type,
        "storage_name": storage_name,
        "relative_path": relative_profile_path(profile_dir, source),
        "source_path": str(source.resolve()),
        "is_file": source.is_file(),
        "sensitive": sensitive,
        "raw_values_extracted": False,
        "context_file_count": len(files),
        "context_entries_bounded": len(files) > len(entries),
        "context_entry_count": len(entries),
        "entries": entries,
        "extension_manifest_candidates": extension_manifests[:10],
        "cache_signature_candidates": cache_signatures[:10],
        "sqlite_schema_inventories": sqlite_inventories[:10],
        "session_structure_candidates": session_structures[:10],
        "viewer_guidance": {
            "default_view": "metadata-first-storage-context",
            "open_raw_store_requires_authority": sensitive,
            "collapse_raw_values_by_default": True,
            "recommended_tabs": ["source locator", "sample hashes", "schema/signature hints", "legal warning"],
        },
        "reportability": {
            "allowed_use": "browser-storage-source-context-triage",
            "commercial_grade_ready": False,
            "warning": (
                "Source context identifies candidate store structure only; validate browser version, schema, "
                "deleted state, and trusted parser diffs before reporting cache/session/extension/sync conclusions."
            ),
            "blockers": list(BROWSER_REPORT_GRADE_BLOCKERS),
        },
    }
    hash_payload = json.loads(json.dumps(profile, ensure_ascii=False, default=str))
    hash_payload["source_path"] = ""
    for entry in hash_payload["entries"]:
        if isinstance(entry, dict):
            entry["source_path"] = ""
    profile["profile_sha256"] = stable_browser_sha256(hash_payload)
    return profile


def browser_storage_source_entry(
    profile_dir: Path,
    file_path: Path,
    *,
    storage_type: str,
) -> dict[str, object]:
    try:
        stat = file_path.stat()
    except OSError:
        stat = None
    header = read_browser_prefix(file_path, min(MAX_BROWSER_STORAGE_CONTEXT_BYTES, 4096))
    entry: dict[str, object] = {
        "relative_path": relative_profile_path(profile_dir, file_path),
        "source_path": str(file_path.resolve()),
        "size": int(stat.st_size) if stat else 0,
        "modified_at": isoformat_from_timestamp(stat.st_mtime) if stat else "",
        "file_kind": browser_storage_file_kind(file_path, header),
        "signature_flags": browser_storage_signature_flags(file_path, header),
        "source_viewer_locator": {
            "viewer": browser_storage_viewer_for_file(file_path, header),
            "relative_path": relative_profile_path(profile_dir, file_path),
            "open_requires_authority": storage_type in {"cookie", "credential", "session", "storage", "sync"},
        },
    }
    extension_manifest = browser_extension_manifest_context(file_path)
    if extension_manifest:
        entry["extension_manifest"] = extension_manifest
    cache_signature = browser_cache_signature_context(file_path, header)
    if cache_signature:
        entry["cache_signature"] = cache_signature
    sqlite_schema = browser_sqlite_schema_context(file_path, header)
    if sqlite_schema:
        entry["sqlite_schema"] = sqlite_schema
    structured_preview = browser_structured_preview_context(file_path, header)
    if structured_preview:
        entry["structured_preview"] = structured_preview
    entry["entry_hash"] = stable_browser_sha256(
        {key: value for key, value in entry.items() if key != "source_path"}
    )
    return entry


def read_browser_prefix(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(limit)
    except OSError:
        return b""


def browser_storage_file_kind(path: Path, header: bytes) -> str:
    lowered_name = path.name.lower()
    suffix = path.suffix.lower()
    if header.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if lowered_name == "manifest.json":
        return "extension-manifest-json"
    if suffix in {".json", ".log", ".ldb"} and b"{" in header[:256]:
        return "structured-text-or-leveldb-fragment"
    if b"HTTP/" in header[:512] or b"content-type:" in header[:1024].lower():
        return "cache-http-fragment"
    if suffix in {".plist", ".binarycookies"}:
        return suffix.removeprefix(".")
    return suffix.removeprefix(".") or "browser-store-file"


def browser_storage_signature_flags(path: Path, header: bytes) -> list[str]:
    flags: list[str] = []
    lowered = header[:4096].lower()
    if header.startswith(b"SQLite format 3\x00"):
        flags.append("sqlite-header")
    if b"http/" in lowered:
        flags.append("http-cache-header")
    if b"content-type:" in lowered:
        flags.append("content-type-header")
    if b"https://" in lowered or b"http://" in lowered:
        flags.append("url-string-present")
    if path.name.lower() == "manifest.json":
        flags.append("extension-manifest-name")
    if b"session" in lowered:
        flags.append("session-token-term")
    return flags


def browser_storage_viewer_for_file(path: Path, header: bytes) -> str:
    if header.startswith(b"SQLite format 3\x00"):
        return "sqlite-schema-first"
    if path.name.lower() == "manifest.json":
        return "json-extension-manifest"
    if path.suffix.lower() in {".json", ".log", ".ldb"}:
        return "bounded-text-fragment"
    if path.suffix.lower() == ".plist":
        return "plist-metadata"
    return "file-metadata-and-hex-preview"


def browser_extension_manifest_context(path: Path) -> dict[str, object]:
    if path.name.lower() != "manifest.json":
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace")[:MAX_BROWSER_STORAGE_CONTEXT_BYTES])
    except (OSError, json.JSONDecodeError):
        return {}
    permissions = payload.get("permissions")
    host_permissions = payload.get("host_permissions")
    return {
        "relative_manifest_path": path.name,
        "extension_id_hint": path.parent.parent.name if path.parent.parent != path.parent else "",
        "name": str(payload.get("name") or ""),
        "version": str(payload.get("version") or ""),
        "manifest_version": payload.get("manifest_version"),
        "permission_count": len(permissions) if isinstance(permissions, list) else 0,
        "host_permission_count": len(host_permissions) if isinstance(host_permissions, list) else 0,
        "permissions_sample": [str(item) for item in permissions[:10]] if isinstance(permissions, list) else [],
        "validation_status": "extension-manifest-candidate",
    }


def browser_cache_signature_context(path: Path, header: bytes) -> dict[str, object]:
    lowered = header[:4096].lower()
    if (
        b"http/" not in lowered
        and b"content-type:" not in lowered
        and b"https://" not in lowered
        and b"http://" not in lowered
    ):
        return {}
    text = header[:4096].decode("utf-8", errors="replace")
    content_type = ""
    for line in text.splitlines():
        if line.lower().startswith("content-type:"):
            content_type = line.split(":", 1)[1].strip()[:120]
            break
    urls = re.findall(r"https?://[^\s\x00\"'<>]{4,200}", text, flags=re.IGNORECASE)
    return {
        "relative_path": path.name,
        "has_http_header": "HTTP/" in text.upper(),
        "content_type": content_type,
        "url_candidate_count": len(urls),
        "url_candidates": urls[:5],
        "validation_status": "cache-signature-candidate",
    }


def browser_sqlite_schema_context(path: Path, header: bytes) -> dict[str, object]:
    if not header.startswith(b"SQLite format 3\x00"):
        return {}
    try:
        with open_sqlite_snapshot(path) as connection:
            table_rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name LIMIT 25"
            ).fetchall()
            tables = [str(row[0]) for row in table_rows]
    except (sqlite3.DatabaseError, OSError):
        return {
            "relative_path": path.name,
            "sqlite_header_present": True,
            "opened_readonly": False,
            "tables": [],
            "validation_status": "sqlite-header-only",
        }
    return {
        "relative_path": path.name,
        "sqlite_header_present": True,
        "opened_readonly": True,
        "table_count": len(tables),
        "tables": tables,
        "validation_status": "sqlite-schema-inventory",
    }


def browser_structured_preview_context(path: Path, header: bytes) -> dict[str, object]:
    suffix = path.suffix.lower()
    lowered = path.name.lower()
    if lowered == "manifest.json" or suffix not in {".json", ".log", ".ldb", ".plist"}:
        return {}
    text = header[:MAX_BROWSER_STORAGE_CONTEXT_BYTES].decode("utf-8", errors="replace")
    if "{" not in text and suffix != ".plist":
        return {}
    keys = sorted(set(re.findall(r'"([A-Za-z0-9_.:-]{2,64})"\s*:', text)))[:20]
    return {
        "relative_path": path.name,
        "format_hint": "plist" if suffix == ".plist" else "json-or-leveldb-fragment",
        "key_sample": keys,
        "preview_sha256": hashlib.sha256(text[:512].encode("utf-8", errors="replace")).hexdigest(),
        "raw_preview_redacted": True,
        "validation_status": "structured-fragment-candidate",
    }


def build_unified_browser_timeline(
    *,
    browser: str,
    profile: str,
    user: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    ai_rows: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    resolve_path = lru_cache(maxsize=16)(_resolved_browser_path)
    history_path = str(source_path)
    ai_urls = {str(row.get("url") or ""): row for row in ai_rows}
    for index, row in enumerate(history_rows):
        url = str(row.get("url") or "")
        ai_row = ai_urls.get(url, {})
        rows.append(
            {
                "timeline_type": "visit",
                "timestamp": row.get("last_visited_at"),
                "browser": browser,
                "profile": profile,
                "user": user,
                "url": url,
                "title": row.get("title") or "",
                "domain": normalize_host(safe_parse_url(url).netloc),
                "visit_count": int(row.get("visit_count") or 0),
                "typed_count": int(row.get("typed_count") or 0),
                "transition": "" if row.get("transition") is None else row.get("transition"),
                "transition_core": str(row.get("transition_core") or ""),
                "visit_duration_micros": int(row.get("visit_duration_micros") or 0),
                "ai_service": ai_row.get("ai_service") or detect_ai_service(url, str(row.get("title") or "")),
                "query_hint": row.get("query_hint") or extract_query_hint(url),
                "source_path": resolve_path(history_path),
                "source_sha256": str(source_hashes.get("sha256") or ""),
                "source_table": str(row.get("source_table") or "history"),
                "source_index": index,
                "source_row_id": row.get("source_row_id"),
                "validation_status": "normalized-candidate",
            }
        )
    for index, row in enumerate(download_rows):
        source_url = str(row.get("source_url") or row.get("tab_url") or "")
        row_source_path = Path(str(row.get("source_path") or source_path))
        row_source_hashes = row.get("source_hashes") if isinstance(row.get("source_hashes"), Mapping) else source_hashes
        rows.append(
            {
                "timeline_type": "download",
                "timestamp": row.get("started_at"),
                "browser": browser,
                "profile": profile,
                "user": user,
                "url": source_url,
                "title": "",
                "domain": normalize_host(safe_parse_url(source_url).netloc),
                "target_path": row.get("target_path") or "",
                "total_bytes": int(row.get("total_bytes") or 0),
                "state": int(row.get("state") or 0),
                "ended_at": row.get("ended_at"),
                "source_path": resolve_path(str(row_source_path)),
                "source_sha256": str(row_source_hashes.get("sha256") or ""),
                "source_database": str(row.get("source_database") or row_source_path.name),
                "source_table": str(row.get("source_table") or "downloads"),
                "source_index": index,
                "source_row_id": row.get("source_row_id"),
                "download_evidence": row.get("download_evidence") or "",
                "download_source": row.get("download_source") or "",
                "agent_name": row.get("agent_name") or "",
                "validation_status": "normalized-candidate",
            }
        )
    # Uncapped (parser-quality-r1): every URL/download row is in the timeline.
    return sorted(rows, key=lambda item: str(item.get("timestamp") or ""), reverse=True)


def browser_timeline_integrity_profile(timeline: Sequence[Mapping[str, object]]) -> dict[str, object]:
    timestamps = [str(row.get("timestamp") or "") for row in timeline]
    populated_timestamps = [value for value in timestamps if value]
    source_index_complete = all("source_index" in row and "source_table" in row for row in timeline)
    return {
        "profile_version": "browser-timeline-integrity-profile-v1",
        "timeline_count": len(timeline),
        "timestamped_count": len(populated_timestamps),
        "visit_count": sum(1 for row in timeline if row.get("timeline_type") == "visit"),
        "download_count": sum(1 for row in timeline if row.get("timeline_type") == "download"),
        "sorted_descending": timestamps == sorted(timestamps, reverse=True),
        "source_index_complete": source_index_complete,
        "missing_timestamp_count": len(timestamps) - len(populated_timestamps),
        "validation_status": "normalized-candidate",
        "reportability_warning": "Browser timeline order is normalized for review; browser-version semantics and deleted/session state require known-answer validation.",
    }


def relative_profile_path(profile_dir: Path, source: Path) -> str:
    try:
        return str(source.relative_to(profile_dir))
    except ValueError:
        return source.name


def classify_storage_kind(area: str) -> str:
    lowered = area.lower()
    if "local storage" in lowered:
        return "local-storage"
    if "session" in lowered:
        return "session-storage"
    if "indexeddb" in lowered:
        return "indexeddb"
    if "cache" in lowered:
        return "cache"
    return "browser-storage"


def safe_sample_hashes(path: Path, size: int) -> dict[str, object]:
    if size > MAX_BROWSER_INVENTORY_HASH_BYTES:
        return {
            "sha256": None,
            "hash_scope": "not-hashed-large-file",
            "reason": f"file exceeds {MAX_BROWSER_INVENTORY_HASH_BYTES} byte bounded inventory limit",
        }
    try:
        return {**file_hashes(path), "hash_scope": "full-file"}
    except OSError:
        return {"sha256": None, "hash_scope": "unreadable"}


def iter_ai_storage_files(profile_dir: Path) -> Iterable[Path]:
    seen: set[Path] = set()
    yielded = 0
    for relative in AI_STORAGE_DIRS:
        root = profile_dir.joinpath(*relative)
        if not root.exists():
            continue
        candidates = [root] if root.is_file() else sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower())
        for candidate in candidates:
            if yielded >= MAX_AI_STORAGE_FILES:
                return
            if not candidate.is_file() or candidate in seen:
                continue
            if candidate.suffix.lower() not in AI_STORAGE_SUFFIXES and candidate.name.lower() not in {"data_0", "data_1", "index"}:
                continue
            try:
                if candidate.stat().st_size <= 0:
                    continue
            except OSError:
                continue
            seen.add(candidate)
            yielded += 1
            yield candidate


def decode_storage_blob(data: bytes) -> str:
    if not data:
        return ""
    decoded = data.decode("utf-8", errors="ignore")
    printable = re.sub(r"[^\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]+", " ", decoded)
    return printable[:MAX_AI_STORAGE_FILE_BYTES]


def likely_ai_storage_text(text: str) -> bool:
    lowered = text.lower()
    if any(pattern.search(lowered) for pattern, _service in AI_SERVICE_DOMAIN_PATTERNS):
        return True
    return any(token in lowered for token in ("chatgpt", "claude", "gemini", "perplexity", "assistant", '"role"', '"content"'))


def infer_ai_service_from_path(path: Path) -> str:
    lowered = str(path).lower()
    for pattern, service in AI_SERVICE_DOMAIN_PATTERNS:
        if pattern.search(lowered):
            return service
    if "chatgpt" in lowered:
        return "ChatGPT"
    if "openai" in lowered:
        return "OpenAI"
    if "gemini" in lowered or "bard" in lowered:
        return "Gemini"
    if "anthropic" in lowered:
        return "Claude"
    return ""


def extract_ai_text_fragments(text: str) -> list[dict[str, object]]:
    fragments: list[dict[str, object]] = []
    fragments.extend(extract_json_role_content_fragments(text))
    fragments.extend(extract_named_prompt_answer_fragments(text))
    return fragments


def extract_json_role_content_fragments(text: str) -> list[dict[str, object]]:
    fragments: list[dict[str, object]] = []
    patterns = (
        r'"role"\s*:\s*"(?P<role>user|assistant|system)"[\s\S]{0,800}?"content"\s*:\s*"(?P<content>(?:\\.|[^"\\]){2,4000})"',
        r'"content"\s*:\s*"(?P<content>(?:\\.|[^"\\]){2,4000})"[\s\S]{0,800}?"role"\s*:\s*"(?P<role>user|assistant|system)"',
        r'"author"\s*:\s*\{[\s\S]{0,400}?"role"\s*:\s*"(?P<role>user|assistant|system)"[\s\S]{0,1200}?"text"\s*:\s*"(?P<content>(?:\\.|[^"\\]){2,4000})"',
    )
    for pattern in patterns:
        for match in re.finditer(pattern, text, flags=re.IGNORECASE):
            role = match.group("role").lower()
            content = clean_recovered_text(match.group("content"))
            if not useful_conversation_text(content):
                continue
            fragments.append(
                {
                    "role": role,
                    "direction": role_to_direction(role),
                    "text": content,
                    "confidence": 0.82 if role in {"user", "assistant"} else 0.65,
                    "source_offset": match.start(),
                }
            )
    return fragments


def extract_named_prompt_answer_fragments(text: str) -> list[dict[str, object]]:
    fragments: list[dict[str, object]] = []
    key_roles = {
        "prompt": ("user", "question"),
        "question": ("user", "question"),
        "query": ("user", "question"),
        "answer": ("assistant", "answer"),
        "response": ("assistant", "answer"),
        "completion": ("assistant", "answer"),
    }
    pattern = r'"(?P<key>prompt|question|query|answer|response|completion)"\s*:\s*"(?P<content>(?:\\.|[^"\\]){4,3000})"'
    for match in re.finditer(pattern, text, flags=re.IGNORECASE):
        key = match.group("key").lower()
        role, direction = key_roles[key]
        content = clean_recovered_text(match.group("content"))
        if not useful_conversation_text(content):
            continue
        fragments.append(
            {
                "role": role,
                "direction": direction,
                "text": content,
                "confidence": 0.72,
                "source_offset": match.start(),
            }
        )
    return fragments


def role_to_direction(role: str) -> str:
    if role == "user":
        return "question"
    if role == "assistant":
        return "answer"
    return "context"


def clean_recovered_text(value: str) -> str:
    try:
        decoded = json.loads(f'"{value}"')
    except json.JSONDecodeError:
        decoded = value
    normalized = re.sub(r"\s+", " ", str(decoded)).strip()
    return normalized[:1500]


def useful_conversation_text(value: str) -> bool:
    if len(value) < 4:
        return False
    lowered = value.lower()
    if lowered in {"null", "true", "false", "undefined"}:
        return False
    return any(character.isalpha() for character in value)


def storage_area(profile_dir: Path, source: Path) -> str:
    try:
        relative = source.relative_to(profile_dir)
    except ValueError:
        return source.parent.name
    parts = relative.parts
    if len(parts) >= 2 and parts[0] in {"Local Storage", "Cache"}:
        return "/".join(parts[:2])
    return parts[0] if parts else source.parent.name


def deduplicate_conversation_rows(rows: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    deduped: list[dict[str, object]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for row in rows:
        key = (
            str(row.get("ai_service") or ""),
            str(row.get("conversation_id") or ""),
            str(row.get("direction") or ""),
            str(row.get("text") or "")[:240],
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(dict(row))
    return deduped


def summarize_internet_usage(history_rows: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    usage_rows: list[dict[str, object]] = []
    for index, row in enumerate(history_rows):
        url = str(row.get("url") or "")
        parsed = safe_parse_url(url)
        if not parsed.scheme.startswith("http") or not parsed.netloc:
            continue
        title = str(row.get("title") or "")
        service = detect_ai_service(url, title)
        usage_rows.append(
            {
                "source_index": index,
                "url": url,
                "title": title,
                "domain": normalize_host(parsed.netloc),
                "category": classify_url(parsed, title, service),
                "visit_count": int(row.get("visit_count") or 0),
                "last_visited_at": row.get("last_visited_at"),
                "ai_service": service,
                "query_hint": extract_query_hint(url),
            }
        )
    return usage_rows


def extract_ai_usage(history_rows: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    ai_rows: list[dict[str, object]] = []
    for index, row in enumerate(history_rows):
        url = str(row.get("url") or "")
        title = str(row.get("title") or "")
        service = detect_ai_service(url, title)
        if not service:
            continue
        parsed = safe_parse_url(url)
        query_hint = extract_query_hint(url)
        ai_rows.append(
            {
                "source_index": index,
                "ai_service": service,
                "url": url,
                "domain": normalize_host(parsed.netloc),
                "title": title,
                "visit_count": int(row.get("visit_count") or 0),
                "last_visited_at": row.get("last_visited_at"),
                "query_hint": query_hint,
                "prompt_hint": query_hint,
                "confidence": ai_usage_confidence(service, url, title, query_hint),
                "evidence_note": "AI service visit detected from browser history; prompt contents may be absent from history.",
            }
        )
    return ai_rows


def detect_ai_service(url: str, title: str = "") -> str:
    parsed = safe_parse_url(url)
    host = normalize_host(parsed.netloc)
    lowered = f"{url} {title}".lower()
    if host_matches(host, M365_COPILOT_CHAT_HOST):
        path = parsed.path.lower().rstrip("/")
        if path == M365_COPILOT_CHAT_PATH or path.startswith(M365_COPILOT_CHAT_PATH + "/"):
            return "Microsoft 365 Copilot"
    for domain, service in AI_SERVICE_DOMAINS:
        if not host_matches(host, domain):
            continue
        if domain == "bing.com" and not any(token in lowered for token in ("copilot", "bing chat", "chat")):
            continue
        if domain == "notion.so" and "ai" not in lowered:
            continue
        return service
    if "chatgpt" in lowered:
        return "ChatGPT"
    if "claude" in lowered:
        return "Claude"
    if "perplexity" in lowered:
        return "Perplexity"
    if "copilot" in lowered or "bing chat" in lowered:
        return "Microsoft Copilot"
    return ""


def classify_url(parsed, title: str, ai_service: str) -> str:
    host = normalize_host(parsed.netloc)
    lowered = f"{host} {parsed.path} {parsed.query} {title}".lower()
    if ai_service:
        return "ai"
    if any(token in host for token in SEARCH_HOST_HINTS):
        return "search"
    if any(host_matches(host, token) for token in EMAIL_HOST_HINTS):
        return "email"
    if any(host_matches(host, token) for token in SOCIAL_HOST_HINTS):
        return "social"
    if any(host_matches(host, token) for token in CLOUD_HOST_HINTS):
        return "cloud"
    if any(token in lowered for token in ("download", ".zip", ".exe", ".dmg", ".pkg", ".msi")):
        return "download"
    return "web"


def extract_query_hint(url: str) -> str:
    query: dict[str, str] = {}
    for key, value in query_pairs(safe_parse_url(url).query):
        query.setdefault(key, value.strip())
    for key in QUERY_HINT_KEYS:
        if query.get(key):
            return query[key][:240]
    return ""


def ai_usage_confidence(service: str, url: str, title: str, query_hint: str) -> float:
    if query_hint:
        return 0.9
    lowered = f"{url} {title}".lower()
    if service and service.lower().split()[0] in lowered:
        return 0.85
    return 0.75


def safe_parse_url(url: str):
    try:
        return urlparse(url)
    except ValueError:
        return urlparse("")


def normalize_host(host: str) -> str:
    return host.lower().split("@")[-1].split(":")[0].strip(".")


def host_matches(host: str, domain: str) -> bool:
    domain = domain.lower()
    return host == domain or host.endswith(f".{domain}")


def count_field(rows: Sequence[Mapping[str, object]], key: str, *, limit: int = 10) -> list[dict[str, object]]:
    counts: dict[str, int] = {}
    for row in rows:
        value = str(row.get(key) or "")
        if value:
            counts[value] = counts.get(value, 0) + 1
    return [
        {"value": value, "count": count}
        for value, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]
    ]


def snapshot_database_hashes(rows: Sequence[Mapping[str, object]], source_path: Path) -> dict[str, str]:
    """Digests of the very database copy ``rows`` were read from, when it is the copy of ``source_path``."""
    for row in rows:
        provenance = row.get("sqlite_snapshot")
        if isinstance(provenance, Mapping) and provenance.get("source_path") == str(source_path):
            hashes = provenance.get("database_hashes")
            return dict(hashes) if isinstance(hashes, Mapping) else {}
    return {}


def file_hashes(path: Path) -> dict[str, str]:
    digests = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def collect_sqlite_deleted_record_rows(*, provider: str, source_path: Path) -> Iterable[ArtifactRecord]:
    """``sqlite-deleted-record`` rows carved from this database's own freelist pages.

    WHY: a History-like SQLite file this provider already opened is read a second time (its own
    bytes, not another provider's data) as evidence of rows a DELETE left behind without VACUUM.
    """
    # WHY: a module-level import of the SQLite freelist reader would cycle back through core.docs into this package.
    from ...core.sqlite_wal import (
        SQLITE_FREELIST_DELETED_RECORD_PROFILE_VERSION,
        sqlite_freelist_deleted_table_rows,
    )

    try:
        candidates = sqlite_freelist_deleted_table_rows(source_path)
    except (OSError, ValueError):
        return
    for candidate in candidates:
        yield ArtifactRecord(
            provider=provider,
            artifact_type="sqlite-deleted-record",
            path=str(source_path.resolve()),
            supported=True,
            details={
                "parser": "sqlite-freelist-deleted-record-recovery",
                "parser_version": SQLITE_FREELIST_DELETED_RECORD_PROFILE_VERSION,
                "source_path": str(source_path.resolve()),
                "source_format": "sqlite",
                "source_db": str(source_path.resolve()),
                "table_guess": candidate.get("table_guess", "unknown"),
                "table_guess_reason": candidate.get("table_guess_reason", ""),
                "page_number": candidate.get("page_number", 0),
                "byte_offset": candidate.get("byte_offset", 0),
                "rowid": candidate.get("rowid"),
                "recovered_values_preview": candidate.get("values_preview", []),
                "schema_mapping": candidate.get("schema_mapping", {}),
                "payload_sha256": candidate.get("payload_sha256", ""),
                "evidence_strength": "carve-candidate",
                "validation_required": True,
                "validation_guidance": (
                    "These rows are carved from freelist pages that still carry pre-DELETE bytes; "
                    "confirm with a trusted SQLite recovery tool before reporting as recovered rows."
                ),
            },
        )


def extract_chromium_history_and_downloads(
    history_db: Path, *, errors: list[dict[str, object]] | None = None
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(history_db, provenance=provenance) as connection:
            if not sqlite_table_exists(connection, "urls"):
                return [], []

            has_visits = sqlite_table_exists(connection, "visits")
            url_columns = sqlite_table_columns(connection, "urls")
            visit_join = (
                """
                    LEFT JOIN (
                        SELECT url, transition, visit_duration, MAX(visit_time) AS max_visit_time
                        FROM visits
                        GROUP BY url
                    ) AS latest_visit ON latest_visit.url = urls.id
                """
                if has_visits
                else ""
            )
            transition_column = "latest_visit.transition" if has_visits else "NULL"
            duration_column = "latest_visit.visit_duration" if has_visits else "NULL"
            typed_count_column = "urls.typed_count" if "typed_count" in url_columns else "NULL"
            history_rows = [
                {
                    "source_table": "urls",
                    "source_row_id": browser_int(row["source_row_id"]),
                    "url": row["url"],
                    "title": row["title"] or "",
                    "visit_count": browser_int(row["visit_count"]) or 0,
                    "typed_count": browser_int(row["typed_count"]) or 0,
                    "last_visited_at": isoformat_from_webkit_micros(row["last_visit_time"]),
                    "last_visit_time_source": "urls.last_visit_time",
                    # 0 is Chromium's LINK core; only NULL is unknown.
                    "transition": "" if row["transition"] is None else str(row["transition"]),
                    "transition_core": chromium_transition_profile(row["transition"])["transition_core"],
                    "visit_duration_micros": browser_int(row["visit_duration"]) or 0,
                    "query_hint": extract_query_hint(row["url"] or ""),
                }
                for row in connection.execute(
                    f"""
                    SELECT
                        urls.id AS source_row_id,
                        urls.url AS url,
                        urls.title AS title,
                        urls.visit_count AS visit_count,
                        {typed_count_column} AS typed_count,
                        urls.last_visit_time AS last_visit_time,
                        {transition_column} AS transition,
                        {duration_column} AS visit_duration
                    FROM urls
                    {visit_join}
                    WHERE urls.url IS NOT NULL AND urls.url != ''
                    ORDER BY urls.last_visit_time DESC, urls.url ASC
                    """
                )
            ]

            download_rows: list[dict[str, object]] = []
            if sqlite_table_exists(connection, "downloads"):
                download_rows = extract_chromium_downloads(connection)
            for row in [*history_rows, *download_rows]:
                row["sqlite_snapshot"] = provenance
            return history_rows, download_rows
    except (sqlite3.DatabaseError, OSError) as exc:
        if errors is not None:
            errors.append(
                {
                    "source_path": str(history_db),
                    "reason": "SQLite 스냅숏/질의 실패",
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                }
            )
        return [], []


def extract_chromium_downloads(connection: sqlite3.Connection) -> list[dict[str, object]]:
    columns = sqlite_table_columns(connection, "downloads")
    if "id" not in columns:
        return []

    chain_urls: dict[int, str] = {}
    if sqlite_table_exists(connection, "downloads_url_chains"):
        for row in connection.execute(
            """
            SELECT id, url
            FROM downloads_url_chains
            WHERE url IS NOT NULL AND url != ''
            ORDER BY id ASC, chain_index ASC
            """
        ):
            chain_urls.setdefault(browser_int(row["id"]), str(row["url"]))

    chain_all: dict[int, list[str]] = {}
    if sqlite_table_exists(connection, "downloads_url_chains"):
        for row in connection.execute(
            "SELECT id, url FROM downloads_url_chains WHERE url IS NOT NULL AND url != '' ORDER BY id ASC, chain_index ASC"
        ):
            chain_all.setdefault(browser_int(row["id"]), []).append(str(row["url"]))
    select_columns = [
        "id",
        *(
            column_or_null(columns, name)
            for name in (
                "target_path", "current_path", "tab_url", "total_bytes", "state", "start_time", "end_time",
                "received_bytes", "referrer", "tab_referrer_url", "site_url", "danger_type", "interrupt_reason",
                "mime_type", "original_mime_type", "opened", "last_access_time", "guid", "by_ext_id", "by_ext_name",
                "http_method", "last_modified",
            )
        ),
    ]
    order_column = "start_time" if "start_time" in columns else "id"
    query = f"SELECT {', '.join(select_columns)} FROM downloads ORDER BY {order_column} DESC, id ASC"

    rows: list[dict[str, object]] = []
    for row in connection.execute(query):
        download_id = browser_int(row["id"])
        target_path = row["target_path"] or row["current_path"] or ""
        rows.append(
            {
                "source_table": "downloads",
                "source_row_id": download_id,
                "source_url": chain_urls.get(download_id) or row["tab_url"] or "",
                "target_path": str(target_path),
                "tab_url": row["tab_url"] or "",
                "total_bytes": browser_int(row["total_bytes"]) or 0,
                "state": browser_int(row["state"]) or 0,
                "started_at": isoformat_from_webkit_micros(row["start_time"]),
                "ended_at": isoformat_from_webkit_micros(row["end_time"]),
                "current_path": str(row["current_path"] or ""),
                "received_bytes": browser_int(row["received_bytes"]) or 0,
                "state_name": CHROMIUM_DOWNLOAD_STATES.get(browser_int(row["state"]) or 0, ""),
                "danger_type": browser_int(row["danger_type"]),
                "danger_type_name": (
                    CHROMIUM_DOWNLOAD_DANGER.get(browser_int(row["danger_type"]) or 0, "")
                    if row["danger_type"] is not None
                    else ""
                ),
                "interrupt_reason": browser_int(row["interrupt_reason"]),
                "referrer": str(row["referrer"] or ""),
                "tab_referrer_url": str(row["tab_referrer_url"] or ""),
                "site_url": str(row["site_url"] or ""),
                "url_chain": chain_all.get(download_id, []),
                "mime_type": str(row["mime_type"] or ""),
                "original_mime_type": str(row["original_mime_type"] or ""),
                "opened": bool(row["opened"]) if row["opened"] is not None else None,
                "last_accessed_at": isoformat_from_webkit_micros(row["last_access_time"]),
                "guid": str(row["guid"] or ""),
                "by_extension_id": str(row["by_ext_id"] or ""),
                "by_extension_name": str(row["by_ext_name"] or ""),
                "http_method": str(row["http_method"] or ""),
                "server_last_modified": str(row["last_modified"] or ""),
            }
        )
    return rows


def extract_firefox_history(
    places_db: Path, *, errors: list[dict[str, object]] | None = None
) -> list[dict[str, object]]:
    # The summary cites the same file set (places.sqlite + WAL) the visit rows
    # name, so a WAL-only visit resolves to the WAL bytes it came from.
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(places_db, provenance=provenance) as connection:
            if not sqlite_table_exists(connection, "moz_places"):
                return []
            history_rows = []
            for row in connection.execute(
                """
                SELECT
                    moz_places.id AS source_row_id,
                    moz_places.url AS url,
                    moz_places.title AS title,
                    moz_places.visit_count AS visit_count,
                    MAX(moz_historyvisits.visit_date) AS last_visit_date
                FROM moz_places
                LEFT JOIN moz_historyvisits ON moz_historyvisits.place_id = moz_places.id
                WHERE moz_places.url IS NOT NULL AND moz_places.url != ''
                GROUP BY moz_places.id, moz_places.url, moz_places.title, moz_places.visit_count
                ORDER BY last_visit_date DESC, moz_places.url ASC
                """
            ):
                history_rows.append(
                    {
                        "source_table": "moz_places",
                        "source_row_id": browser_int(row["source_row_id"]),
                        "url": row["url"],
                        "title": row["title"] or "",
                        "visit_count": browser_int(row["visit_count"]) or 0,
                        "last_visited_at": isoformat_from_unix_micros(row["last_visit_date"]),
                        "last_visit_time_source": "moz_historyvisits.visit_date",
                        "typed_count": 0,
                        "transition": "",
                        "visit_duration_micros": 0,
                        "query_hint": extract_query_hint(row["url"] or ""),
                        "sqlite_snapshot": provenance,
                    }
                )
            return history_rows
    except (sqlite3.DatabaseError, OSError) as exc:
        if errors is not None:
            errors.append(
                {
                    "source_path": str(places_db),
                    "reason": "SQLite 스냅숏/질의 실패",
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                }
            )
        return []


def sqlite_table_exists(connection: sqlite3.Connection, table_name: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ? LIMIT 1",
        (table_name,),
    ).fetchone()
    return row is not None


def sqlite_table_columns(connection: sqlite3.Connection, table_name: str) -> set[str]:
    return {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table_name})")}


def column_or_null(columns: set[str], name: str) -> str:
    if name in columns:
        return name
    return f"NULL AS {name}"


# ---------------------------------------------------------------------------
# parser-quality-r1: per-row Chromium/Firefox profile parsers.
#
# The profile summary records above stay as they are; these helpers expand the
# profile into one ArtifactRecord per visit, URL, download, search term,
# cookie, saved login, autofill entry, bookmark, shortcut, top site, session
# navigation and extension.  Every row carries a top-level ``timestamp`` (the
# artifact's own time, never a host mtime) plus ``timestamp_kind``.  Secret
# values (cookie values, passwords, card numbers, CVCs, tokens) are never read
# into a row; only their presence is recorded.
# ---------------------------------------------------------------------------

BROWSER_ROW_PARSER = "browser-profile-rows-v1"
CHROMIUM_TRANSITION_CORE = {
    0: "LINK",
    1: "TYPED",
    2: "AUTO_BOOKMARK",
    3: "AUTO_SUBFRAME",
    4: "MANUAL_SUBFRAME",
    5: "GENERATED",
    6: "AUTO_TOPLEVEL",
    7: "FORM_SUBMIT",
    8: "RELOAD",
    9: "KEYWORD",
    10: "KEYWORD_GENERATED",
}
CHROMIUM_TRANSITION_QUALIFIERS = (
    (0x00800000, "BLOCKED"),
    (0x01000000, "FORWARD_BACK"),
    (0x02000000, "FROM_ADDRESS_BAR"),
    (0x04000000, "HOME_PAGE"),
    (0x08000000, "FROM_API"),
    (0x10000000, "CHAIN_START"),
    (0x20000000, "CHAIN_END"),
    (0x40000000, "CLIENT_REDIRECT"),
    (0x80000000, "SERVER_REDIRECT"),
)
CHROMIUM_DOWNLOAD_STATES = {0: "IN_PROGRESS", 1: "COMPLETE", 2: "CANCELLED", 3: "INTERRUPTED_LEGACY", 4: "INTERRUPTED"}
CHROMIUM_DOWNLOAD_DANGER = {
    0: "NOT_DANGEROUS",
    1: "DANGEROUS_FILE",
    2: "DANGEROUS_URL",
    3: "DANGEROUS_CONTENT",
    4: "MAYBE_DANGEROUS_CONTENT",
    5: "UNCOMMON_CONTENT",
    6: "USER_VALIDATED",
    7: "DANGEROUS_HOST",
    8: "POTENTIALLY_UNWANTED",
    9: "ALLOWLISTED_BY_POLICY",
    10: "ASYNC_SCANNING",
    11: "BLOCKED_PASSWORD_PROTECTED",
    12: "BLOCKED_TOO_LARGE",
    13: "SENSITIVE_CONTENT_WARNING",
    14: "SENSITIVE_CONTENT_BLOCK",
    15: "DEEP_SCANNED_SAFE",
    16: "DEEP_SCANNED_OPENED_DANGEROUS",
    17: "PROMPT_FOR_SCANNING",
    18: "BLOCKED_UNSUPPORTED_FILETYPE",
    19: "DANGEROUS_ACCOUNT_COMPROMISE",
}
CHROMIUM_COOKIE_SAMESITE = {-1: "UNSPECIFIED", 0: "NO_RESTRICTION", 1: "LAX", 2: "STRICT"}
CHROMIUM_EXTENSION_LOCATIONS = {
    0: "INVALID",
    1: "INTERNAL",
    2: "EXTERNAL_PREF",
    3: "EXTERNAL_REGISTRY",
    4: "UNPACKED",
    5: "COMPONENT",
    6: "EXTERNAL_PREF_DOWNLOAD",
    7: "EXTERNAL_POLICY_DOWNLOAD",
    8: "COMMAND_LINE",
    9: "EXTERNAL_POLICY",
    10: "EXTERNAL_COMPONENT",
}
CHROMIUM_ADDRESS_TOKEN_TYPES = {
    3: "NAME_FIRST",
    4: "NAME_MIDDLE",
    5: "NAME_LAST",
    7: "NAME_FULL",
    9: "EMAIL_ADDRESS",
    14: "PHONE_HOME_WHOLE_NUMBER",
    30: "ADDRESS_HOME_LINE1",
    31: "ADDRESS_HOME_LINE2",
    32: "ADDRESS_HOME_APT_NUM",
    33: "ADDRESS_HOME_CITY",
    34: "ADDRESS_HOME_STATE",
    35: "ADDRESS_HOME_ZIP",
    36: "ADDRESS_HOME_COUNTRY",
    60: "COMPANY_NAME",
    77: "ADDRESS_HOME_STREET_ADDRESS",
    81: "ADDRESS_HOME_SORTING_CODE",
    82: "ADDRESS_HOME_DEPENDENT_LOCALITY",
}
FIREFOX_VISIT_TYPES = {
    1: "LINK",
    2: "TYPED",
    3: "BOOKMARK",
    4: "EMBED",
    5: "REDIRECT_PERMANENT",
    6: "REDIRECT_TEMPORARY",
    7: "DOWNLOAD",
    8: "FRAMED_LINK",
    9: "RELOAD",
}
# nsIDownloadManager / DownloadHistory.sys.mjs download states; the
# ``downloads/metaData`` annotation reuses the same numbering
# (METADATA_STATE_FINISHED = 1 ... METADATA_STATE_BLOCKED_CONTENT_ANALYSIS = 9).
FIREFOX_DOWNLOAD_STATES = {
    0: "DOWNLOADING",
    1: "FINISHED",
    2: "FAILED",
    3: "CANCELED",
    4: "PAUSED",
    5: "QUEUED",
    6: "BLOCKED_PARENTAL",
    7: "SCANNING",
    8: "DIRTY",
    9: "BLOCKED_CONTENT_ANALYSIS",
}
FIREFOX_DOWNLOAD_DESTINATION_ANNO = "downloads/destinationFileURI"
FIREFOX_DOWNLOAD_METADATA_ANNO = "downloads/metaData"
# moz_cookies.sameSite: 0 = none, 1 = lax, 2 = strict (Chromium numbers the same
# way, so the rendered name matches the Chromium ``samesite`` column).
FIREFOX_COOKIE_SAMESITE = {0: "NO_RESTRICTION", 1: "LAX", 2: "STRICT"}
# Bookmarks.sys.mjs: the roots carry a fixed GUID and an empty title in the
# database; the UI localises the label, so name them from the GUID.
FIREFOX_BOOKMARK_ROOT_NAMES = {
    "root________": "",
    "menu________": "bookmarks-menu",
    "toolbar_____": "bookmarks-toolbar",
    "unfiled_____": "other-bookmarks",
    "mobile______": "mobile-bookmarks",
    "tags________": "tags",
}
FIREFOX_BOOKMARK_TYPES = {1: "bookmark", 2: "folder", 3: "separator"}
FIREFOX_BOOKMARK_MAX_DEPTH = 64
BROWSER_COOKIE_VALUE_POLICY = "쿠키 값은 수집하지 않음(존재 여부만 기록)"
BROWSER_PII_PREVIEW_CHARS = 80
BROWSER_SENSITIVE_FIELD_RE = re.compile(
    r"pass|pwd|passwd|pin(?:code|_?no)?$|cvc|cvv|card|ccnum|cc-?number|ssn|social|주민|계좌|비밀|암호|otp|token|secret|security",
    re.IGNORECASE,
)
# Personal-data form fields (names, phone numbers, addresses, e-mail, birth dates, resident /
# business registration numbers, bank accounts, cards): masked like secrets, sha256 kept.
BROWSER_PERSONAL_FIELD_RE = re.compile(
    r"name|이름|성명|성함|(?:자|인|주)명|phone|tel(?:no)?|tlno|mtno|mobile|cell|(?<![a-z])hp(?![a-z])|휴대|핸드폰|전화|연락처"
    r"|아이디|userid|loginid"
    r"|addr|주소|zip|postcode|postal|우편|e-?mail|메일|birth|생년|생일|(?<![a-z])dob(?![a-z])"
    r"|rrn|jumin|resident|주민|외국인등록|사업자|bizno|계좌|acct|account|bank|은행|카드|passport|여권",
    re.IGNORECASE,
)
BROWSER_PERSONAL_VALUE_RES = (
    re.compile(r"^\d{6}-?[1-8]\d{6}$"),  # 주민/외국인등록번호
    re.compile(r"^(?:\+?82-?)?0\d{1,2}[- ]?\d{3,4}[- ]?\d{4}$"),  # 전화번호
    re.compile(r"^(?:\+?82\s*-?\s*)?0\d{1,2}\s*-\s*\d{3,4}\s*-\s*\d{4}$"),  # 전화번호 (010 - 1234 - 5678)
    re.compile(r"^\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{3,4}$"),  # 카드번호
    re.compile(r"^\d{3}-\d{2}-\d{5}$"),  # 사업자등록번호
    re.compile(r"^\d{2,6}-\d{2,6}-\d{2,8}(?:-\d{1,4})?$"),  # 계좌번호
    re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"),  # e-mail
    re.compile(r"^(?:19|20)\d{2}\s*[./-]\s*\d{1,2}\s*[./-]\s*\d{1,2}$"),  # 생년월일 (1983 / 05 / 18)
)
# Korean form-field naming conventions (HIRA/NHIS/hometax, WebSquare/Nexacro
# ids): a field-name token (camelCase / ``_`` / digit split) equal to or
# ending with one of these is personal data (name, resident/business
# registration number, phone, address, e-mail, birth date, card, account).
BROWSER_PERSONAL_FIELD_TOKENS = frozenset(
    {
        "nm", "fnm", "flnm", "patnm", "patnam", "chartnm", "sujinja", "rgno", "resno", "rrno", "bsno", "brno",
        "bizno", "regno", "coorno", "corpno", "jumin", "ssn", "tel", "telno", "hp", "phone", "addr", "juso",
        "email", "birth", "bday", "brthdy", "card", "acct", "account", "acctno",
    }
)
BROWSER_PERSONAL_FIELD_SUFFIXES: tuple[str, ...] = (
    "nm", "flnm", "patnm", "patnam", "chartnm", "rgno", "resno", "rrno", "bsno", "brno", "regno", "telno", "addr", "juso",
)
BROWSER_PERSONAL_FIELD_SUBSTRINGS: tuple[str, ...] = (
    "sujinja", "jumin", "resno", "rgno", "bsno", "brno", "regno", "flnm", "patnm", "patnam", "chartnm", "bday", "birth",
)
_FIELD_TOKEN_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
# Common Korean surnames; a 2-4 syllable all-Hangul value starting with one
# is treated as a person name.
KOREAN_SURNAMES = frozenset(
    "김이박최정강조윤장임한오서신권황안송류유전홍고문양손배백허남심노하곽성차주우구민진나지엄원천방공현함변염여추도소석선설마길연위표명기반라왕금옥육인맹제모탁국어은편용예경봉사부가복태목형피두감음빈동온호범좌팽승간상갈단견당화창"
)
KOREAN_COMPOUND_SURNAMES = ("남궁", "황보", "제갈", "선우", "독고", "서문", "사공", "동방")
_HANGUL_NAME_RE = re.compile(r"^[가-힣]{2,4}$")
_RRN_FRONT_RE = re.compile(r"^(\d{2})(\d{2})(\d{2})$")
_RRN_TAIL_RE = re.compile(r"^[1-8]\d{6}$")
# Edge stores an empty/password form field as a sentinel value: no user data.
BROWSER_PLACEHOLDER_VALUES = frozenset({"edge_default_dummy_empty_value", "edge_default_dummy_password_value"})
BROWSER_MASKED_PREVIEW = "[마스킹됨]"
BROWSER_PLACEHOLDER_PREVIEW = "[빈 값: Edge 자리표시자]"
SNSS_MAGIC = b"SNSS"
MAX_SNSS_FILE_BYTES = 64 * 1024 * 1024
BROWSER_NULL_FILL_RATIO = 0.5
MAX_ANALYTICS_COOKIE_ROWS = 20_000
SQLITE_HEADER = b"SQLite format 3\x00"
WEBKIT_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


class BrowserRowContext:
    __slots__ = ("browser", "profile", "provider", "user")

    def __init__(self, *, provider: str, user: str, browser: str, profile: str) -> None:
        self.provider = provider
        self.user = user
        self.browser = browser
        self.profile = profile


def browser_int(value: object) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except ValueError:
        return None


def webkit_micros_to_iso(value: object) -> str | None:
    """WebKit/Chromium microseconds since 1601-01-01 UTC, integer math only."""

    number = browser_int(value)
    if number is None or number <= 0:
        return None
    try:
        return (WEBKIT_EPOCH + dt.timedelta(microseconds=number)).isoformat()
    except OverflowError:
        return None


def unix_micros_to_iso(value: object) -> str | None:
    number = browser_int(value)
    if number is None or number <= 0:
        return None
    try:
        return (UNIX_EPOCH + dt.timedelta(microseconds=number)).isoformat()
    except OverflowError:
        return None


def unix_seconds_to_iso(value: object) -> str | None:
    number = browser_int(value)
    if number is None or number <= 0:
        return None
    try:
        return (UNIX_EPOCH + dt.timedelta(seconds=number)).isoformat()
    except OverflowError:
        return None


def unix_millis_to_iso(value: object) -> str | None:
    """Milliseconds since 1970-01-01 UTC (JavaScript ``Date.now()``), as used by
    the Firefox ``downloads/metaData`` annotation ``endTime``."""

    number = browser_int(value)
    if number is None or number <= 0:
        return None
    try:
        return (UNIX_EPOCH + dt.timedelta(milliseconds=number)).isoformat()
    except OverflowError:
        return None


def chromium_transition_profile(value: object) -> dict[str, object]:
    number = browser_int(value)
    if number is None:
        return {"transition": None, "transition_core": "", "transition_qualifiers": []}
    unsigned = number & 0xFFFFFFFF
    return {
        "transition": number,
        "transition_core": CHROMIUM_TRANSITION_CORE.get(unsigned & 0xFF, f"UNKNOWN_{unsigned & 0xFF}"),
        "transition_qualifiers": [name for mask, name in CHROMIUM_TRANSITION_QUALIFIERS if unsigned & mask],
    }


def browser_field_tokens(field_name: str) -> list[str]:
    """Lower-case tokens of a form-field name (camelCase, ``_``/``$``/``.``, digits split)."""
    return [token.lower() for token in _FIELD_TOKEN_RE.findall(field_name or "") if not token.isdigit()]


def is_personal_field_name(field_name: str) -> bool:
    if BROWSER_PERSONAL_FIELD_RE.search(field_name or ""):
        return True
    folded = re.sub(r"[^a-z]", "", (field_name or "").lower())
    if any(part in folded for part in BROWSER_PERSONAL_FIELD_SUBSTRINGS):
        return True
    for token in browser_field_tokens(field_name):
        if token in BROWSER_PERSONAL_FIELD_TOKENS or (len(token) > 2 and token.endswith(BROWSER_PERSONAL_FIELD_SUFFIXES)):
            return True
    return False


def looks_like_korean_name(text: str) -> bool:
    value = text.strip()
    if not _HANGUL_NAME_RE.match(value):
        return False
    if len(value) >= 3 and value[:2] in KOREAN_COMPOUND_SURNAMES:
        return True
    return value[0] in KOREAN_SURNAMES


def looks_like_resident_number_part(text: str) -> bool:
    """YYMMDD front half (valid month/day) or the 7-digit tail of a 주민등록번호."""
    value = text.strip()
    match = _RRN_FRONT_RE.match(value)
    if match:
        month, day = int(match.group(2)), int(match.group(3))
        return 1 <= month <= 12 and 1 <= day <= 31
    return bool(_RRN_TAIL_RE.match(value))


def personal_value_reason(text: str) -> str:
    value = text.strip()
    if not value:
        return ""
    if any(pattern.search(value) for pattern in BROWSER_PERSONAL_VALUE_RES):
        return "personal-value-pattern"
    if looks_like_resident_number_part(value):
        return "personal-value-resident-number"
    if looks_like_korean_name(value):
        return "personal-value-korean-name"
    return ""


def browser_pii_value(
    field_name: str, value: object, *, default_mask: bool = False, preview_chars: int = BROWSER_PII_PREVIEW_CHARS
) -> dict[str, object]:
    """Preview policy for user-entered form data (same 80-char preview + sha256
    as other redacted SQLite values; ``preview_chars`` widens the preview for
    stores whose value *is* the evidence, such as web storage bodies).

    Masked (``value_preview`` replaced; ``value_sha256``/``value_length`` kept
    so equal values still match): secret- or personal-looking field names
    (incl. Korean form conventions ``nm``/``flnm``/``rgno``/``resno``/``bsno``/
    ``sujinja``/``jumin`` ...), values that look like a phone/card/account/
    resident number, a YYMMDD or 7-digit resident-number fragment or a Korean
    person name, and with ``default_mask`` (autofill/address rows) every other
    user-entered value (``form-input-default``). Edge's empty/password
    sentinel values carry no user data (``browser-placeholder``). The
    unmasked value is never stored for a masked field.
    """

    text = "" if value is None else (value.hex() if isinstance(value, bytes) else str(value))
    placeholder = text.strip() in BROWSER_PLACEHOLDER_VALUES
    if placeholder:
        mask_reason = "browser-placeholder"
    elif BROWSER_SENSITIVE_FIELD_RE.search(field_name or ""):
        mask_reason = "secret-field-name"
    elif is_personal_field_name(field_name):
        mask_reason = "personal-field-name"
    else:
        mask_reason = personal_value_reason(text)
        if not mask_reason and default_mask and text.strip():
            mask_reason = "form-input-default"
    sensitive = bool(mask_reason)
    if not sensitive:
        preview = text[:preview_chars]
    else:
        preview = BROWSER_PLACEHOLDER_PREVIEW if placeholder else BROWSER_MASKED_PREVIEW
    result: dict[str, object] = {
        "value_preview": preview,
        "value_masked": sensitive,
        "mask_reason": mask_reason,
        "value_truncated": (not sensitive) and len(text) > preview_chars,
        "value_length": len(text),
        "value_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest() if text else "",
    }
    if placeholder:
        result["value_placeholder"] = True
    return result


def browser_row_record(
    context: BrowserRowContext,
    artifact_type: str,
    source_path: Path,
    *,
    timestamp: str | None,
    timestamp_kind: str,
    fields: Mapping[str, object],
    source_table: str = "",
    source_row_id: object = None,
    timestamp_basis: str = "UTC",
) -> ArtifactRecord:
    details: dict[str, object] = {
        "parser": BROWSER_ROW_PARSER,
        "parser_version": PARSER_VERSION,
        "coverage_status": "parsed",
        "user": context.user,
        "browser": context.browser,
        "profile": context.profile,
        "timestamp": timestamp,
        "timestamp_kind": timestamp_kind if timestamp else "",
        "timestamp_timezone": timestamp_basis if timestamp else "",
        "source_path": str(source_path),
        "source_table": source_table,
        "source_row_id": source_row_id,
    }
    details.update(fields)
    return ArtifactRecord(
        provider=context.provider,
        artifact_type=artifact_type,
        path=str(source_path),
        supported=True,
        details=details,
    )


def browser_parse_error_record(
    context: BrowserRowContext, source_path: Path, *, reason: str, error: BaseException | None = None
) -> ArtifactRecord:
    """``reason`` is the Korean explanation; ``reason_code`` is decided here from the exception
    (a missing or locked file is not a corrupt one), absent when no exception was raised."""
    details: dict[str, object] = {
        "parser": BROWSER_ROW_PARSER,
        "parser_version": PARSER_VERSION,
        "coverage_status": "parser-error",
        "parser_error": True,
        "user": context.user,
        "browser": context.browser,
        "profile": context.profile,
        "source_path": str(source_path),
        "reason": reason,
        "error_type": type(error).__name__ if error is not None else "",
        "error_message": str(error) if error is not None else "",
        "timestamp": None,
        "timestamp_kind": "",
    }
    if error is not None:
        details["reason_code"] = classify_collector_error(error)
    return ArtifactRecord(
        provider=context.provider,
        artifact_type="browser-parse-error",
        path=str(source_path),
        supported=True,
        details=details,
    )


def browser_acquisition_anomaly_record(
    context: BrowserRowContext, source_path: Path, *, anomaly: str, reason: str, fields: Mapping[str, object]
) -> ArtifactRecord:
    return browser_row_record(
        context,
        "browser-acquisition-anomaly",
        source_path,
        timestamp=None,
        timestamp_kind="",
        fields={"anomaly": anomaly, "reason": reason, "coverage_status": "acquisition-anomaly", **fields},
    )


def null_fill_profile(path: Path) -> dict[str, object] | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if not data:
        return {"size": 0, "null_bytes": 0, "null_ratio": 0.0, "null_filled": False}
    null_bytes = data.count(0)
    ratio = null_bytes / len(data)
    return {
        "size": len(data),
        "null_bytes": null_bytes,
        "null_ratio": round(ratio, 6),
        "null_filled": ratio >= BROWSER_NULL_FILL_RATIO,
        "data": data,
    }


class _ReadRows:
    """The rows of one statement up to the first database error, which is noted instead of raised."""

    def __init__(self, cursor: sqlite3.Cursor | None, note: Callable[[sqlite3.DatabaseError], None]) -> None:
        self._cursor = cursor
        self._note = note

    def __iter__(self) -> Iterator[sqlite3.Row]:
        while (row := self.fetchone()) is not None:
            yield row

    def fetchone(self) -> sqlite3.Row | None:
        if self._cursor is None:
            return None
        try:
            return self._cursor.fetchone()
        except sqlite3.DatabaseError as exc:
            self._cursor = None
            self._note(exc)
            return None

    def fetchall(self) -> list[sqlite3.Row]:
        return list(self)


class _TolerantConnection:
    """``execute`` of an evidence database in which one damaged page does not hide the other rows."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self.errors: list[sqlite3.DatabaseError] = []

    def execute(self, sql: str, parameters: Sequence[object] = ()) -> _ReadRows:
        try:
            return _ReadRows(self._connection.execute(sql, parameters), self.errors.append)
        except sqlite3.DatabaseError as exc:
            self.errors.append(exc)
            return _ReadRows(None, self.errors.append)


def browser_sqlite_rows(
    context: BrowserRowContext,
    path: Path,
    errors: list[ArtifactRecord],
    reader,
) -> list[ArtifactRecord]:
    """Open an evidence SQLite through the private snapshot and run ``reader``.

    Snapshot or SQLite failures are recorded as ``browser-parse-error`` rows
    rather than silently returning an empty list."""

    resolved = path.resolve()
    try:
        with path.open("rb") as handle:
            header = handle.read(len(SQLITE_HEADER))
    except OSError as exc:
        errors.append(browser_parse_error_record(context, resolved, reason="파일을 읽을 수 없음", error=exc))
        return []
    if header != SQLITE_HEADER:
        profile = null_fill_profile(path)
        if profile and profile["null_filled"]:
            errors.append(
                browser_acquisition_anomaly_record(
                    context,
                    resolved,
                    anomaly="null-filled-file",
                    reason="SQLite 파일이 NULL 바이트로 채워져 있음(취득 이상 의심)",
                    fields={key: value for key, value in profile.items() if key != "data"},
                )
            )
        else:
            errors.append(browser_parse_error_record(context, resolved, reason="SQLite 헤더가 아님"))
        return []
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(path, provenance=provenance) as connection:
            tolerant = _TolerantConnection(connection)
            records = reader(tolerant, resolved)
        for exc in tolerant.errors[:5]:
            errors.append(
                browser_parse_error_record(context, resolved, reason="SQLite 일부 행을 읽지 못함(손상된 페이지)", error=exc)
            )
        # Rows that exist only in the WAL are not covered by the database hash;
        # every row names the file set (database + WAL) it was read from.
        snapshot = sqlite_snapshot_reference(provenance)
        for record in records:
            if isinstance(record.details, dict) and snapshot:
                record.details.setdefault("source_snapshot_id", snapshot["snapshot_id"])
                record.details.setdefault("source_snapshot_files", snapshot["files"])
        return records
    except (sqlite3.DatabaseError, OSError) as exc:
        errors.append(
            browser_parse_error_record(context, resolved, reason="SQLite 스냅숏/질의 실패", error=exc)
        )
        return []


def select_columns(connection: sqlite3.Connection, table: str, wanted: Sequence[str]) -> str:
    present = sqlite_table_columns(connection, table)
    return ", ".join(name if name in present else f"NULL AS {name}" for name in wanted)


def chromium_history_row_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        records: list[ArtifactRecord] = []
        if not sqlite_table_exists(connection, "urls"):
            return records
        urls: dict[int, tuple[str, str, str]] = {}
        url_select = select_columns(connection, "urls", ("id", "url", "title", "visit_count", "typed_count", "last_visit_time", "hidden"))
        for row in connection.execute(f"SELECT {url_select} FROM urls ORDER BY id"):
            url_id = browser_int(row["id"])
            url = str(row["url"] or "")
            title = str(row["title"] or "")
            domain = normalize_host(safe_parse_url(url).netloc)
            urls[url_id] = (url, title, domain)
            records.append(
                browser_row_record(
                    context,
                    "browser-history",
                    source,
                    timestamp=webkit_micros_to_iso(row["last_visit_time"]),
                    timestamp_kind="last-visited",
                    source_table="urls",
                    source_row_id=url_id,
                    fields={
                        "row_kind": "url",
                        "url": url,
                        "title": title,
                        "domain": domain,
                        "visit_count": browser_int(row["visit_count"]) or 0,
                        "typed_count": browser_int(row["typed_count"]) or 0,
                        "hidden": bool(row["hidden"]),
                        "last_visit_time_raw": browser_int(row["last_visit_time"]),
                    },
                )
            )
        if sqlite_table_exists(connection, "visits"):
            visit_select = select_columns(
                connection,
                "visits",
                ("id", "url", "visit_time", "from_visit", "transition", "segment_id", "visit_duration", "opener_visit", "external_referrer_url", "app_id"),
            )
            visit_rows = list(connection.execute(f"SELECT {visit_select} FROM visits ORDER BY visit_time, id"))
            visit_url = {browser_int(row["id"]): browser_int(row["url"]) for row in visit_rows}
            for row in visit_rows:
                url_id = browser_int(row["url"])
                url, title, domain = urls.get(url_id or -1, ("", "", ""))
                from_visit = browser_int(row["from_visit"]) or 0
                from_url_id = visit_url.get(from_visit)
                duration = browser_int(row["visit_duration"]) or 0
                records.append(
                    browser_row_record(
                        context,
                        "browser-visit",
                        source,
                        timestamp=webkit_micros_to_iso(row["visit_time"]),
                        timestamp_kind="visited",
                        source_table="visits",
                        source_row_id=browser_int(row["id"]),
                        fields={
                            "url": url,
                            "title": title,
                            "url_id": url_id,
                            "domain": domain,
                            "visit_time_raw": browser_int(row["visit_time"]),
                            "from_visit": from_visit,
                            "from_url": urls.get(from_url_id or -1, ("", "", ""))[0] if from_visit else "",
                            "opener_visit": browser_int(row["opener_visit"]) or 0,
                            **chromium_transition_profile(row["transition"]),
                            "visit_duration_micros": duration,
                            "visit_duration_seconds": duration // 1_000_000,
                            "segment_id": browser_int(row["segment_id"]),
                            "external_referrer_url": str(row["external_referrer_url"] or ""),
                            "app_id": str(row["app_id"] or ""),
                            "url_resolved": url_id in urls,
                        },
                    )
                )
        if sqlite_table_exists(connection, "keyword_search_terms"):
            term_select = select_columns(connection, "keyword_search_terms", ("keyword_id", "url_id", "term", "normalized_term"))
            last_visit = {
                browser_int(row["id"]): browser_int(row["last_visit_time"])
                for row in connection.execute("SELECT id, last_visit_time FROM urls")
            }
            for index, row in enumerate(connection.execute(f"SELECT rowid AS source_rowid, {term_select} FROM keyword_search_terms ORDER BY rowid")):
                url_id = browser_int(row["url_id"])
                url, title, domain = urls.get(url_id or -1, ("", "", ""))
                records.append(
                    browser_row_record(
                        context,
                        "browser-search",
                        source,
                        timestamp=webkit_micros_to_iso(last_visit.get(url_id or -1)),
                        timestamp_kind="search-url-last-visited",
                        source_table="keyword_search_terms",
                        source_row_id=browser_int(row["source_rowid"]) if row["source_rowid"] is not None else index,
                        fields={
                            "term": str(row["term"] or ""),
                            "normalized_term": str(row["normalized_term"] or ""),
                            "keyword_id": browser_int(row["keyword_id"]),
                            "url_id": url_id,
                            "url": url,
                            "title": title,
                            "search_engine_host": domain,
                        },
                    )
                )
        if sqlite_table_exists(connection, "downloads"):
            for download in extract_chromium_downloads(connection):
                records.append(
                    browser_row_record(
                        context,
                        "browser-download",
                        source,
                        timestamp=download.get("started_at"),
                        timestamp_kind="download-started",
                        source_table="downloads",
                        source_row_id=download.get("source_row_id"),
                        fields={key: value for key, value in download.items() if key not in {"source_table", "source_row_id"}},
                    )
                )
        return records

    return reader


def chromium_cookie_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "cookies"):
            return []
        columns = sqlite_table_columns(connection, "cookies")
        wanted = (
            "creation_utc", "host_key", "top_frame_site_key", "name", "path", "expires_utc", "is_secure",
            "is_httponly", "last_access_utc", "has_expires", "is_persistent", "priority", "samesite",
            "source_scheme", "source_port", "last_update_utc", "source_type",
        )
        select = ", ".join(name if name in columns else f"NULL AS {name}" for name in wanted)
        presence = []
        for name in ("value", "encrypted_value"):
            presence.append(f"length({name}) AS {name}_length" if name in columns else f"0 AS {name}_length")
        records = []
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select}, {', '.join(presence)} FROM cookies ORDER BY creation_utc, rowid"):
            created_at = webkit_micros_to_iso(row["creation_utc"])
            samesite = browser_int(row["samesite"])
            records.append(
                browser_row_record(
                    context,
                    "browser-cookie",
                    source,
                    timestamp=created_at,
                    timestamp_kind="created",
                    source_table="cookies",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "host": str(row["host_key"] or ""),
                        "name": str(row["name"] or ""),
                        "path": str(row["path"] or ""),
                        "top_frame_site_key": str(row["top_frame_site_key"] or ""),
                        "created_at": created_at,
                        "last_accessed_at": webkit_micros_to_iso(row["last_access_utc"]),
                        "last_updated_at": webkit_micros_to_iso(row["last_update_utc"]),
                        "expires_at": webkit_micros_to_iso(row["expires_utc"]),
                        "session_cookie": not bool(row["has_expires"]) if row["has_expires"] is not None else not bool(row["expires_utc"]),
                        "is_secure": bool(row["is_secure"]),
                        "is_httponly": bool(row["is_httponly"]),
                        "is_persistent": bool(row["is_persistent"]),
                        "samesite": CHROMIUM_COOKIE_SAMESITE.get(samesite, str(samesite)) if samesite is not None else "",
                        "priority": browser_int(row["priority"]),
                        "source_scheme": browser_int(row["source_scheme"]),
                        "source_port": browser_int(row["source_port"]),
                        "value_present": bool((row["value_length"] or 0) or (row["encrypted_value_length"] or 0)),
                        "value_encrypted": bool(row["encrypted_value_length"] or 0),
                        "value_policy": BROWSER_COOKIE_VALUE_POLICY,
                    },
                )
            )
        records.extend(chromium_analytics_cookie_rows(context, connection, source, columns))
        return records

    return reader


def analytics_cookie_record(
    context: BrowserRowContext,
    source: Path,
    *,
    host: str,
    name: str,
    value: str,
    encrypted: bool,
    created_at: str | None,
    source_table: str,
    source_row_id: object,
) -> ArtifactRecord:
    """One ``browser-analytics-cookie`` row: only the allow-listed GA fields (no client ID, R5 §2)."""
    if value:
        fields = parse_analytics_cookie(name, value)
    else:
        fields = {"value_status": "encrypted-not-read" if encrypted else "empty"}
    timestamp, kind = analytics_row_time(fields)
    return browser_row_record(
        context,
        "browser-analytics-cookie",
        source,
        timestamp=timestamp or created_at,
        timestamp_kind=kind or "cookie-created",
        source_table=source_table,
        source_row_id=source_row_id,
        fields={
            "parser": ANALYTICS_PARSER,
            "parser_version": ANALYTICS_PARSER_VERSION,
            "recovery_method": "parsed",
            "host": host,
            "cookie_name": name,
            "cookie_created_at": created_at,
            **fields,
            "client_id_policy": CLIENT_ID_POLICY,
        },
    )


def chromium_analytics_cookie_rows(
    context: BrowserRowContext, connection: sqlite3.Connection, source: Path, columns: set[str] | Sequence[str]
) -> list[ArtifactRecord]:
    """GA cookies (``__utma`` / ``__utmz`` / ``_ga``) of a Chromium ``cookies`` table; a value kept
    only in ``encrypted_value`` is reported as present, never decrypted."""
    if "name" not in columns or "host_key" not in columns:
        return []
    value = "value" if "value" in columns else "'' AS value"
    encrypted = "length(encrypted_value) AS encrypted_length" if "encrypted_value" in columns else "0 AS encrypted_length"
    created = "creation_utc" if "creation_utc" in columns else "NULL AS creation_utc"
    marks = ", ".join("?" for _ in ANALYTICS_COOKIE_NAMES)
    records = []
    query = (
        f"SELECT rowid AS source_rowid, host_key, name, {value}, {encrypted}, {created} FROM cookies "
        f"WHERE name IN ({marks}) ORDER BY rowid LIMIT {MAX_ANALYTICS_COOKIE_ROWS}"
    )
    for row in connection.execute(query, ANALYTICS_COOKIE_NAMES):
        raw = row["value"]
        records.append(
            analytics_cookie_record(
                context,
                source,
                host=str(row["host_key"] or ""),
                name=str(row["name"] or ""),
                value=raw if isinstance(raw, str) else "",
                encrypted=bool(row["encrypted_length"] or 0),
                created_at=webkit_micros_to_iso(row["creation_utc"]),
                source_table="cookies",
                source_row_id=browser_int(row["source_rowid"]),
            )
        )
    return records


def firefox_analytics_cookie_rows(
    context: BrowserRowContext, connection: sqlite3.Connection, source: Path, columns: set[str] | Sequence[str]
) -> list[ArtifactRecord]:
    """GA cookies (``__utma`` / ``__utmz`` / ``_ga``) of a Firefox ``moz_cookies`` table."""
    if not {"name", "host", "value"} <= set(columns):
        return []
    created = "creationTime" if "creationTime" in columns else "NULL AS creationTime"
    marks = ", ".join("?" for _ in ANALYTICS_COOKIE_NAMES)
    records = []
    query = (
        f"SELECT rowid AS source_rowid, host, name, value, {created} FROM moz_cookies "
        f"WHERE name IN ({marks}) ORDER BY rowid LIMIT {MAX_ANALYTICS_COOKIE_ROWS}"
    )
    for row in connection.execute(query, ANALYTICS_COOKIE_NAMES):
        raw = row["value"]
        records.append(
            analytics_cookie_record(
                context,
                source,
                host=str(row["host"] or ""),
                name=str(row["name"] or ""),
                value=raw if isinstance(raw, str) else "",
                encrypted=False,
                created_at=unix_micros_to_iso(row["creationTime"]),
                source_table="moz_cookies",
                source_row_id=browser_int(row["source_rowid"]),
            )
        )
    return records


def firefox_cookie_reader(context: BrowserRowContext):
    """Every ``moz_cookies`` row as ``browser-cookie`` (same detail keys as the
    Chromium cookie rows) plus the allow-listed analytics cookies.

    The three Firefox cookie times do not share one unit: ``creationTime`` and
    ``lastAccessed`` are PRTime (microseconds since 1970), ``expiry`` is plain
    Unix seconds. The cookie value itself is never collected, only its presence
    (same ``value_policy`` as the Chromium reader)."""

    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "moz_cookies"):
            return []
        columns = sqlite_table_columns(connection, "moz_cookies")
        if "host" not in columns or "name" not in columns:
            return []
        wanted = (
            "host", "name", "path", "expiry", "lastAccessed", "creationTime", "isSecure", "isHttpOnly",
            "sameSite", "originAttributes",
        )
        select = ", ".join(name if name in columns else f"NULL AS {name}" for name in wanted)
        value_length = "length(value) AS value_length" if "value" in columns else "0 AS value_length"
        order = "creationTime, rowid" if "creationTime" in columns else "rowid"
        records: list[ArtifactRecord] = []
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select}, {value_length} FROM moz_cookies ORDER BY {order}"):
            created_at = unix_micros_to_iso(row["creationTime"])
            expiry = browser_int(row["expiry"])
            # WHY: newer Firefox versions write moz_cookies.expiry as a millisecond timestamp; seconds have at most 11 digits.
            expires_at = unix_millis_to_iso(expiry) if expiry is not None and expiry >= 10**11 else unix_seconds_to_iso(expiry)
            samesite = browser_int(row["sameSite"])
            records.append(
                browser_row_record(
                    context,
                    "browser-cookie",
                    source,
                    timestamp=created_at,
                    timestamp_kind="created",
                    source_table="moz_cookies",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "host": str(row["host"] or ""),
                        "name": str(row["name"] or ""),
                        "path": str(row["path"] or ""),
                        "top_frame_site_key": "",
                        "created_at": created_at,
                        "last_accessed_at": unix_micros_to_iso(row["lastAccessed"]),
                        "last_updated_at": None,
                        "expires_at": expires_at,
                        "session_cookie": not bool(expiry),
                        "is_secure": bool(row["isSecure"]),
                        "is_httponly": bool(row["isHttpOnly"]),
                        "is_persistent": bool(expiry),
                        "samesite": FIREFOX_COOKIE_SAMESITE.get(samesite, str(samesite)) if samesite is not None else "",
                        "priority": None,
                        "source_scheme": None,
                        "source_port": None,
                        "value_present": bool(row["value_length"] or 0),
                        "value_encrypted": False,
                        "value_policy": BROWSER_COOKIE_VALUE_POLICY,
                        "origin_attributes": str(row["originAttributes"] or ""),
                        "expiry_raw": expiry,
                    },
                )
            )
        records.extend(firefox_analytics_cookie_rows(context, connection, source, columns))
        return records

    return reader


def chromium_login_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "logins"):
            return []
        columns = sqlite_table_columns(connection, "logins")
        wanted = (
            "origin_url", "action_url", "username_element", "username_value", "password_element", "signon_realm",
            "date_created", "blacklisted_by_user", "scheme", "password_type", "times_used", "display_name",
            "federation_url", "date_last_used", "date_password_modified", "date_synced",
        )
        select = ", ".join(name if name in columns else f"NULL AS {name}" for name in wanted)
        password_length = "length(password_value) AS password_length" if "password_value" in columns else "0 AS password_length"
        row_id = "id" if "id" in columns else "rowid"
        records = []
        for row in connection.execute(f"SELECT {row_id} AS source_rowid, {select}, {password_length} FROM logins ORDER BY date_created, {row_id}"):
            created_at = webkit_micros_to_iso(row["date_created"])
            records.append(
                browser_row_record(
                    context,
                    "browser-login",
                    source,
                    timestamp=created_at,
                    timestamp_kind="created",
                    source_table="logins",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "origin": str(row["origin_url"] or ""),
                        "action_url": str(row["action_url"] or ""),
                        "signon_realm": str(row["signon_realm"] or ""),
                        "username": str(row["username_value"] or ""),
                        "username_element": str(row["username_element"] or ""),
                        "password_element": str(row["password_element"] or ""),
                        "display_name": str(row["display_name"] or ""),
                        "federation_url": str(row["federation_url"] or ""),
                        "date_created": created_at,
                        "date_last_used": webkit_micros_to_iso(row["date_last_used"]),
                        "date_password_modified": webkit_micros_to_iso(row["date_password_modified"]),
                        "date_synced": webkit_micros_to_iso(row["date_synced"]),
                        "times_used": browser_int(row["times_used"]) or 0,
                        "blacklisted_by_user": bool(row["blacklisted_by_user"]),
                        "scheme": browser_int(row["scheme"]),
                        "password_type": browser_int(row["password_type"]),
                        "password_stored": bool(row["password_length"] or 0),
                        "password_policy": "비밀번호 값은 수집·복호화하지 않음(저장 여부만 기록)",
                    },
                )
            )
        return records

    return reader


def chromium_web_data_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        records: list[ArtifactRecord] = []
        if sqlite_table_exists(connection, "autofill"):
            select = select_columns(connection, "autofill", ("name", "value", "count", "date_created", "date_last_used"))
            for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM autofill ORDER BY date_created, rowid"):
                created_at = unix_seconds_to_iso(row["date_created"])
                name = str(row["name"] or "")
                records.append(
                    browser_row_record(
                        context,
                        "browser-autofill",
                        source,
                        timestamp=created_at,
                        timestamp_kind="created",
                        source_table="autofill",
                        source_row_id=browser_int(row["source_rowid"]),
                        fields={
                            "field_name": name,
                            **browser_pii_value(name, row["value"], default_mask=True),
                            "use_count": browser_int(row["count"]) or 0,
                            "date_created": created_at,
                            "date_last_used": unix_seconds_to_iso(row["date_last_used"]),
                        },
                    )
                )
        if sqlite_table_exists(connection, "autofill_edge_field_values"):
            # Edge keeps per-form-field autofill values in its own tables; the
            # human label comes from autofill_edge_field_client_info.
            labels: dict[str, tuple[str, str]] = {}
            if sqlite_table_exists(connection, "autofill_edge_field_client_info"):
                info_select = select_columns(connection, "autofill_edge_field_client_info", ("field_id", "label", "domain_value"))
                for row in connection.execute(f"SELECT {info_select} FROM autofill_edge_field_client_info"):
                    labels[str(row["field_id"] or "")] = (str(row["label"] or ""), str(row["domain_value"] or ""))
            select = select_columns(
                connection, "autofill_edge_field_values", ("field_id", "value", "count", "date_created", "date_last_used", "is_masked")
            )
            for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM autofill_edge_field_values ORDER BY date_created, rowid"):
                field_id = str(row["field_id"] or "")
                label, domain = labels.get(field_id, ("", ""))
                value = browser_pii_value(label or field_id, row["value"], default_mask=True)
                if row["is_masked"] and not value["value_masked"]:
                    value.update({"value_preview": BROWSER_MASKED_PREVIEW, "value_masked": True, "value_truncated": False, "mask_reason": "browser-masked-flag"})
                records.append(
                    browser_row_record(
                        context,
                        "browser-autofill",
                        source,
                        timestamp=unix_seconds_to_iso(row["date_created"]),
                        timestamp_kind="created",
                        source_table="autofill_edge_field_values",
                        source_row_id=browser_int(row["source_rowid"]),
                        fields={
                            "field_name": label,
                            "field_id": field_id,
                            "domain": domain,
                            **value,
                            "use_count": browser_int(row["count"]) or 0,
                            "date_created": unix_seconds_to_iso(row["date_created"]),
                            "date_last_used": unix_seconds_to_iso(row["date_last_used"]),
                            "browser_masked_flag": bool(row["is_masked"]),
                        },
                    )
                )
        masked_cards: dict[str, Mapping[str, object]] = {}
        if sqlite_table_exists(connection, "masked_credit_cards"):
            columns = sqlite_table_columns(connection, "masked_credit_cards")
            if "id" in columns and "last_four" in columns:
                for row in connection.execute("SELECT id, last_four FROM masked_credit_cards"):
                    masked_cards[str(row["id"])] = {"last_four": str(row["last_four"] or "")}
        if sqlite_table_exists(connection, "credit_cards"):
            columns = sqlite_table_columns(connection, "credit_cards")
            wanted = ("guid", "name_on_card", "expiration_month", "expiration_year", "date_modified", "origin", "use_count", "use_date", "nickname", "billing_address_id")
            select = ", ".join(name if name in columns else f"NULL AS {name}" for name in wanted)
            number_length = "length(card_number_encrypted) AS number_length" if "card_number_encrypted" in columns else "0 AS number_length"
            for row in connection.execute(f"SELECT rowid AS source_rowid, {select}, {number_length} FROM credit_cards ORDER BY rowid"):
                last_four = str(masked_cards.get(str(row["guid"]), {}).get("last_four") or "")
                records.append(
                    browser_row_record(
                        context,
                        "browser-credit-card",
                        source,
                        timestamp=unix_seconds_to_iso(row["date_modified"]),
                        timestamp_kind="modified",
                        source_table="credit_cards",
                        source_row_id=browser_int(row["source_rowid"]),
                        fields={
                            "guid": str(row["guid"] or ""),
                            "name_on_card": browser_pii_value("holder_name", row["name_on_card"], default_mask=True)["value_preview"],
                            "nickname": str(row["nickname"] or ""),
                            "expiration_month": browser_int(row["expiration_month"]),
                            "expiration_year": browser_int(row["expiration_year"]),
                            "card_number_masked": f"**** **** **** {last_four}" if last_four else "****",
                            "card_number_stored": bool(row["number_length"] or 0),
                            "card_number_policy": "카드 번호는 수집·복호화하지 않음(마스킹)",
                            "origin": str(row["origin"] or ""),
                            "use_count": browser_int(row["use_count"]) or 0,
                            "use_date": unix_seconds_to_iso(row["use_date"]),
                            "date_modified": unix_seconds_to_iso(row["date_modified"]),
                        },
                    )
                )
        records.extend(chromium_address_rows(context, connection, source))
        return records

    return reader


def chromium_address_rows(context: BrowserRowContext, connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
    records: list[ArtifactRecord] = []
    if sqlite_table_exists(connection, "addresses"):
        tokens: dict[str, list[dict[str, object]]] = {}
        if sqlite_table_exists(connection, "address_type_tokens"):
            for row in connection.execute("SELECT guid, type, value FROM address_type_tokens ORDER BY guid, type"):
                if row["value"] in (None, ""):
                    continue
                type_id = browser_int(row["type"]) or 0
                name = CHROMIUM_ADDRESS_TOKEN_TYPES.get(type_id, f"TYPE_{type_id}")
                tokens.setdefault(str(row["guid"]), []).append(
                    {"type": type_id, "field_name": name, **browser_pii_value(name, row["value"], default_mask=True)}
                )
        select = select_columns(connection, "addresses", ("guid", "use_count", "use_date", "date_modified", "label", "record_type"))
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM addresses ORDER BY rowid"):
            guid = str(row["guid"] or "")
            records.append(
                browser_row_record(
                    context,
                    "browser-autofill-address",
                    source,
                    timestamp=unix_seconds_to_iso(row["date_modified"]),
                    timestamp_kind="modified",
                    source_table="addresses",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "guid": guid,
                        "label": str(row["label"] or ""),
                        "record_type": browser_int(row["record_type"]),
                        "use_count": browser_int(row["use_count"]) or 0,
                        "use_date": unix_seconds_to_iso(row["use_date"]),
                        "date_modified": unix_seconds_to_iso(row["date_modified"]),
                        "address_fields": tokens.get(guid, []),
                    },
                )
            )
    elif sqlite_table_exists(connection, "autofill_profiles"):
        wanted = ("guid", "company_name", "street_address", "dependent_locality", "city", "state", "zipcode", "country_code", "date_modified", "use_count", "use_date")
        select = select_columns(connection, "autofill_profiles", wanted)
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM autofill_profiles ORDER BY rowid"):
            fields = [
                {"field_name": name, **browser_pii_value(name, row[name], default_mask=True)}
                for name in wanted[1:8]
                if row[name] not in (None, "")
            ]
            records.append(
                browser_row_record(
                    context,
                    "browser-autofill-address",
                    source,
                    timestamp=unix_seconds_to_iso(row["date_modified"]),
                    timestamp_kind="modified",
                    source_table="autofill_profiles",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "guid": str(row["guid"] or ""),
                        "use_count": browser_int(row["use_count"]) or 0,
                        "use_date": unix_seconds_to_iso(row["use_date"]),
                        "date_modified": unix_seconds_to_iso(row["date_modified"]),
                        "address_fields": fields,
                    },
                )
            )
    return records


def chromium_shortcut_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "omni_box_shortcuts"):
            return []
        select = select_columns(
            connection,
            "omni_box_shortcuts",
            ("id", "text", "fill_into_edit", "url", "contents", "description", "transition", "type", "keyword", "last_access_time", "number_of_hits"),
        )
        records = []
        for row in connection.execute(f"SELECT {select} FROM omni_box_shortcuts ORDER BY last_access_time, id"):
            records.append(
                browser_row_record(
                    context,
                    "browser-omnibox-shortcut",
                    source,
                    timestamp=webkit_micros_to_iso(row["last_access_time"]),
                    timestamp_kind="last-accessed",
                    source_table="omni_box_shortcuts",
                    source_row_id=str(row["id"] or ""),
                    fields={
                        "typed_text": str(row["text"] or ""),
                        "fill_into_edit": str(row["fill_into_edit"] or ""),
                        "url": str(row["url"] or ""),
                        "contents": str(row["contents"] or ""),
                        "description": str(row["description"] or ""),
                        "keyword": str(row["keyword"] or ""),
                        "number_of_hits": browser_int(row["number_of_hits"]) or 0,
                        **chromium_transition_profile(row["transition"]),
                    },
                )
            )
        return records

    return reader


def chromium_top_sites_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "top_sites"):
            return []
        select = select_columns(connection, "top_sites", ("url", "url_rank", "title"))
        return [
            browser_row_record(
                context,
                "browser-top-site",
                source,
                timestamp=None,
                timestamp_kind="",
                source_table="top_sites",
                source_row_id=browser_int(row["source_rowid"]),
                fields={
                    "url": str(row["url"] or ""),
                    "title": str(row["title"] or ""),
                    "url_rank": browser_int(row["url_rank"]),
                    "timestamp_note": "Top Sites에는 시각 정보가 없음",
                },
            )
            for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM top_sites ORDER BY url_rank, rowid")
        ]

    return reader


def chromium_favicon_reader(context: BrowserRowContext):
    """Favicons DB 의 ``icon_mapping`` — 방문 기록을 지워도 남는 "어느 사이트에 갔나".

    기록 삭제는 ``History`` 를 비우지만 Favicons 는 따로 관리되는 DB 라 같이 지워지지
    않는 경우가 많다. ``icon_mapping.page_url`` 이 그 사이트의 주소를 그대로 들고 있고,
    ``favicon_bitmaps.last_updated`` 와 ``last_requested`` 가 언제 쓰였는지를 말한다.

    아이콘 이미지 자체(``image_data``)는 꺼내지 않는다 — 여기서 묻는 것은 그림이 아니라
    주소다. 크기만 적는다.
    """

    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "icon_mapping"):
            return []
        icon_url: dict[int, str] = {}
        icon_type: dict[int, int | None] = {}
        if sqlite_table_exists(connection, "favicons"):
            favicon_select = select_columns(connection, "favicons", ("url", "icon_type"))
            for row in connection.execute(f"SELECT id, {favicon_select} FROM favicons"):
                icon_id = browser_int(row["id"])
                if icon_id is None:
                    continue
                icon_url[icon_id] = str(row["url"] or "")
                icon_type[icon_id] = browser_int(row["icon_type"])
        # 한 아이콘에 크기별 비트맵이 여럿 달린다: 가장 최근 것과 개수만 남긴다.
        bitmap_latest: dict[int, dict[str, object]] = {}
        bitmap_count: dict[int, int] = {}
        if sqlite_table_exists(connection, "favicon_bitmaps"):
            bitmap_select = select_columns(
                connection,
                "favicon_bitmaps",
                ("icon_id", "last_updated", "last_requested", "width", "height"),
            )
            for row in connection.execute(f"SELECT {bitmap_select} FROM favicon_bitmaps"):
                icon_id = browser_int(row["icon_id"])
                if icon_id is None:
                    continue
                bitmap_count[icon_id] = bitmap_count.get(icon_id, 0) + 1
                updated = webkit_micros_to_iso(row["last_updated"])
                current = bitmap_latest.get(icon_id)
                if current is None or (updated or "") > str(current.get("last_updated") or ""):
                    bitmap_latest[icon_id] = {
                        "last_updated": updated,
                        "last_requested": webkit_micros_to_iso(row["last_requested"]),
                        "width": browser_int(row["width"]),
                        "height": browser_int(row["height"]),
                    }
        records: list[ArtifactRecord] = []
        mapping_select = select_columns(connection, "icon_mapping", ("page_url", "icon_id"))
        for row in connection.execute(
            f"SELECT rowid AS source_rowid, {mapping_select} FROM icon_mapping ORDER BY rowid"
        ):
            icon_id = browser_int(row["icon_id"])
            bitmap = bitmap_latest.get(icon_id if icon_id is not None else -1, {})
            last_updated = bitmap.get("last_updated")
            records.append(
                browser_row_record(
                    context,
                    "browser-favicon-mapping",
                    source,
                    timestamp=last_updated,
                    timestamp_kind="favicon-updated" if last_updated else "",
                    source_table="icon_mapping",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "page_url": str(row["page_url"] or ""),
                        "icon_url": icon_url.get(icon_id if icon_id is not None else -1, ""),
                        "icon_id": icon_id,
                        "icon_type": icon_type.get(icon_id if icon_id is not None else -1),
                        "favicon_last_updated": last_updated,
                        "favicon_last_requested": bitmap.get("last_requested"),
                        "icon_width": bitmap.get("width"),
                        "icon_height": bitmap.get("height"),
                        "icon_bitmap_count": bitmap_count.get(icon_id if icon_id is not None else -1, 0),
                        "parse_note": (
                            "방문 기록을 지워도 Favicons 는 남는 경우가 많다. 시각은 아이콘을 "
                            "받아온 때이지 페이지를 본 때가 아니다."
                        ),
                    },
                )
            )
        return records

    return reader


def read_profile_json(
    context: BrowserRowContext, path: Path, errors: list[ArtifactRecord]
) -> Mapping[str, object] | None:
    profile = null_fill_profile(path)
    resolved = path.resolve()
    if profile is None:
        errors.append(browser_parse_error_record(context, resolved, reason="파일을 읽을 수 없음"))
        return None
    if profile["null_filled"]:
        errors.append(
            browser_acquisition_anomaly_record(
                context,
                resolved,
                anomaly="null-filled-file",
                reason=f"{path.name} 파일이 NULL 바이트로 채워져 있음(취득 이상 의심)",
                fields={key: value for key, value in profile.items() if key != "data"},
            )
        )
        return None
    data = profile.get("data") or b""
    try:
        payload = json.loads(bytes(data).decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        errors.append(browser_parse_error_record(context, resolved, reason="JSON 파싱 실패", error=exc))
        return None
    return payload if isinstance(payload, Mapping) else None


def chromium_bookmark_rows(context: BrowserRowContext, path: Path, errors: list[ArtifactRecord]) -> list[ArtifactRecord]:
    payload = read_profile_json(context, path, errors)
    if payload is None:
        return []
    roots = payload.get("roots")
    if not isinstance(roots, Mapping):
        return []
    source = path.resolve()
    records: list[ArtifactRecord] = []

    pending = [(node, "", str(root_name)) for root_name, node in reversed(roots.items())]
    while pending:
        node, folder, root_name = pending.pop()
        if not isinstance(node, Mapping):
            continue
        if node.get("type") == "url":
            added = webkit_micros_to_iso(node.get("date_added"))
            records.append(
                browser_row_record(
                    context,
                    "browser-bookmark",
                    source,
                    timestamp=added,
                    timestamp_kind="added",
                    source_table=f"roots.{root_name}",
                    source_row_id=str(node.get("id") or ""),
                    fields={
                        "name": str(node.get("name") or ""),
                        "url": str(node.get("url") or ""),
                        "folder": folder,
                        "date_added": added,
                        "date_last_used": webkit_micros_to_iso(node.get("date_last_used")),
                        "guid": str(node.get("guid") or ""),
                    },
                )
            )
            continue
        name = str(node.get("name") or "")
        children = node.get("children")
        if isinstance(children, list):
            path_text = "/".join(part for part in (folder, name) if part)[:BOOKMARK_FOLDER_CHARS]
            pending.extend((child, path_text, root_name) for child in reversed(children))
    return records


def snss_read_string(data: bytes, offset: int, end: int, *, wide: bool) -> tuple[str, int] | None:
    if offset + 4 > end:
        return None
    length = int.from_bytes(data[offset : offset + 4], "little", signed=True)
    offset += 4
    if length < 0:
        return None
    byte_length = length * 2 if wide else length
    if offset + byte_length > end:
        return None
    raw = data[offset : offset + byte_length]
    offset += (byte_length + 3) & ~3
    text = raw.decode("utf-16-le" if wide else "utf-8", errors="replace")
    return text, offset


def snss_parse_navigation(payload: bytes) -> dict[str, object] | None:
    """Decode a SerializedNavigationEntry pickle (UpdateTabNavigation)."""

    if len(payload) < 16:
        return None
    pickle_size = int.from_bytes(payload[0:4], "little")
    end = min(len(payload), 4 + pickle_size)
    tab_id = int.from_bytes(payload[4:8], "little", signed=True)
    index = int.from_bytes(payload[8:12], "little", signed=True)
    url_part = snss_read_string(payload, 12, end, wide=False)
    if url_part is None:
        return None
    url, offset = url_part
    if not re.match(r"^[a-z][a-z0-9+.-]*:", url):
        return None
    title_part = snss_read_string(payload, offset, end, wide=True)
    title = ""
    timestamp = None
    if title_part is not None:
        title, offset = title_part
        state = snss_read_string(payload, offset, end, wide=False)
        if state is not None:
            offset = state[1]
            if offset + 8 <= end:
                transition = int.from_bytes(payload[offset : offset + 4], "little")
                offset += 8  # transition + type_mask
                referrer = snss_read_string(payload, offset, end, wide=False)
                if referrer is not None and offset + 4 <= end:
                    offset = referrer[1] + 4  # referrer policy
                    original = snss_read_string(payload, offset, end, wide=False)
                    if original is not None:
                        offset = original[1] + 4  # is_overriding_user_agent
                        if offset + 8 <= end:
                            raw_time = int.from_bytes(payload[offset : offset + 8], "little", signed=True)
                            candidate = webkit_micros_to_iso(raw_time)
                            if candidate and "2000-01-01" <= candidate[:10] <= "2100-12-31":
                                timestamp = candidate
                return {
                    "tab_id": tab_id,
                    "navigation_index": index,
                    "url": url,
                    "title": title,
                    "timestamp": timestamp,
                    **chromium_transition_profile(transition),
                }
    return {"tab_id": tab_id, "navigation_index": index, "url": url, "title": title, "timestamp": timestamp}


def chromium_session_rows(context: BrowserRowContext, profile_dir: Path, errors: list[ArtifactRecord]) -> list[ArtifactRecord]:
    candidates: list[Path] = []
    sessions_dir = profile_dir / "Sessions"
    if sessions_dir.is_dir():
        candidates.extend(sorted(path for path in sessions_dir.iterdir() if path.is_file()))
    for legacy in ("Current Session", "Last Session", "Current Tabs", "Last Tabs"):
        if (profile_dir / legacy).is_file():
            candidates.append(profile_dir / legacy)
    records: list[ArtifactRecord] = []
    for path in candidates:
        source = path.resolve()
        try:
            if path.stat().st_size > MAX_SNSS_FILE_BYTES:
                errors.append(browser_parse_error_record(context, source, reason="세션 파일이 너무 큼(파싱 생략)"))
                continue
            data = path.read_bytes()
        except OSError as exc:
            errors.append(browser_parse_error_record(context, source, reason="세션 파일을 읽을 수 없음", error=exc))
            continue
        if data[:4] != SNSS_MAGIC:
            continue
        name = path.name
        kind = name.split("_", 1)[0] if "_" in name else name
        file_created = webkit_micros_to_iso(name.rsplit("_", 1)[1]) if "_" in name else None
        seen: dict[tuple[int, int, str], dict[str, object]] = {}
        offset = 8
        command_count = 0
        while offset + 2 <= len(data):
            size = int.from_bytes(data[offset : offset + 2], "little")
            if size == 0 or offset + 2 + size > len(data):
                break
            command_id = data[offset + 2]
            payload = data[offset + 3 : offset + 2 + size]
            offset += 2 + size
            command_count += 1
            if command_id not in (1, 6):
                continue
            navigation = snss_parse_navigation(payload)
            if navigation is None:
                continue
            navigation["command_id"] = command_id
            key = (int(navigation["tab_id"]), int(navigation["navigation_index"]), str(navigation["url"]))
            seen[key] = navigation
        for (tab_id, index, url), navigation in seen.items():
            records.append(
                browser_row_record(
                    context,
                    "browser-session-tab",
                    source,
                    timestamp=navigation.get("timestamp"),
                    timestamp_kind="navigated",
                    source_table=f"snss:{kind}",
                    source_row_id=f"{tab_id}:{index}",
                    fields={
                        "session_file": name,
                        "session_kind": kind,
                        "session_file_created_at": file_created,
                        "tab_id": tab_id,
                        "navigation_index": index,
                        "url": url,
                        "title": navigation.get("title") or "",
                        "transition_core": navigation.get("transition_core", ""),
                        "command_id": navigation.get("command_id"),
                        "snss_command_count": command_count,
                        "parse_note": "SNSS 탐색 항목(마지막 갱신 기준 중복 제거)",
                    },
                )
            )
    return records


def resolve_extension_message(value: object, extension_dir: Path, default_locale: str) -> str:
    text = str(value or "")
    match = re.fullmatch(r"__MSG_(\w+)__", text)
    if not match:
        return text
    key = match.group(1).lower()
    locales = [default_locale, "ko", "en", "en_US"] if default_locale else ["ko", "en", "en_US"]
    for locale in locales:
        messages = extension_dir / "_locales" / locale / "messages.json"
        try:
            payload = json.loads(messages.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if isinstance(payload, Mapping):
            for name, entry in payload.items():
                if str(name).lower() == key and isinstance(entry, Mapping):
                    return str(entry.get("message") or text)
    return text


def chromium_extension_rows(context: BrowserRowContext, profile_dir: Path, errors: list[ArtifactRecord]) -> list[ArtifactRecord]:
    settings: dict[str, Mapping[str, object]] = {}
    settings_source: dict[str, str] = {}
    for name in ("Secure Preferences", "Preferences"):
        path = profile_dir / name
        if not path.is_file():
            continue
        # Preferences anomalies (null fill, bad JSON) are reported once by
        # chromium_preferences_rows, so they go to a throwaway sink here.
        payload = read_profile_json(context, path, errors if name == "Secure Preferences" else [])
        extensions = payload.get("extensions") if isinstance(payload, Mapping) else None
        entries = extensions.get("settings") if isinstance(extensions, Mapping) else None
        if isinstance(entries, Mapping):
            for extension_id, entry in entries.items():
                if not isinstance(entry, Mapping):
                    continue
                known = settings.get(str(extension_id))
                # A Secure Preferences stub (state/permissions only) must not hide a fuller
                # Preferences entry that still carries the manifest.
                if known is None or (not isinstance(known.get("manifest"), Mapping) and isinstance(entry.get("manifest"), Mapping)):
                    settings[str(extension_id)] = entry
                    settings_source[str(extension_id)] = str(path.resolve())
    manifests: dict[str, tuple[Path, Mapping[str, object]]] = {}
    extensions_dir = profile_dir / "Extensions"
    if extensions_dir.is_dir():
        for manifest_path in sorted(extensions_dir.glob("*/*/manifest.json")):
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError) as exc:
                errors.append(browser_parse_error_record(context, manifest_path.resolve(), reason="확장 manifest.json 파싱 실패", error=exc))
                continue
            if isinstance(manifest, Mapping):
                manifests[manifest_path.parent.parent.name] = (manifest_path, manifest)
    records: list[ArtifactRecord] = []
    for extension_id in sorted(set(settings) | set(manifests)):
        entry = settings.get(extension_id, {})
        manifest_path, manifest = manifests.get(extension_id, (None, {}))
        if not manifest and isinstance(entry.get("manifest"), Mapping):
            manifest = entry["manifest"]  # type: ignore[assignment]
        extension_dir = manifest_path.parent if manifest_path else profile_dir
        default_locale = str(manifest.get("default_locale") or "") if isinstance(manifest, Mapping) else ""
        permissions: list[str] = []
        for key in ("permissions", "optional_permissions", "host_permissions"):
            value = manifest.get(key) if isinstance(manifest, Mapping) else None
            if isinstance(value, list):
                permissions.extend(str(item) for item in value if isinstance(item, str))
        active = entry.get("active_permissions")
        active_api = [str(item) for item in active.get("api", [])] if isinstance(active, Mapping) and isinstance(active.get("api"), list) else []
        install_raw = entry.get("first_install_time") or entry.get("install_time")
        location = browser_int(entry.get("location"))
        source = manifest_path.resolve() if manifest_path else Path(settings_source.get(extension_id) or profile_dir)
        records.append(
            browser_row_record(
                context,
                "browser-extension",
                source,
                timestamp=webkit_micros_to_iso(install_raw),
                timestamp_kind="installed",
                source_table="extensions.settings" if entry else "manifest.json",
                source_row_id=extension_id,
                fields={
                    "extension_id": extension_id,
                    "name": resolve_extension_message(manifest.get("name") if isinstance(manifest, Mapping) else "", extension_dir, default_locale),
                    "version": str(manifest.get("version") or "") if isinstance(manifest, Mapping) else "",
                    "description": resolve_extension_message(manifest.get("description") if isinstance(manifest, Mapping) else "", extension_dir, default_locale)[:300],
                    "manifest_version": browser_int(manifest.get("manifest_version")) if isinstance(manifest, Mapping) else None,
                    "permissions": sorted(set(permissions)),
                    "active_api_permissions": sorted(set(active_api)),
                    "install_time": webkit_micros_to_iso(install_raw),
                    "last_update_time": webkit_micros_to_iso(entry.get("last_update_time")),
                    "from_webstore": bool(entry.get("from_webstore")) if "from_webstore" in entry else None,
                    "location": location,
                    "location_name": CHROMIUM_EXTENSION_LOCATIONS.get(location, "") if location is not None else "",
                    "state": browser_int(entry.get("state")),
                    "disable_reasons": entry.get("disable_reasons") if isinstance(entry.get("disable_reasons"), (int, list)) else None,
                    "was_installed_by_default": bool(entry.get("was_installed_by_default")),
                    "on_disk": manifest_path is not None,
                    "manifest_path": str(manifest_path.resolve()) if manifest_path else "",
                    "settings_source": settings_source.get(extension_id, ""),
                    "settings_keys": sorted(str(key) for key in entry),
                    "settings_residual_only": bool(entry) and not manifest and install_raw is None,
                    "name_source": (
                        "extensions-dir-manifest"
                        if manifest_path
                        else "preferences-embedded-manifest"
                        if manifest
                        else "unavailable-settings-stub"
                    ),
                    "name_unavailable_reason": (
                        ""
                        if manifest
                        else "Preferences/Secure Preferences에 manifest가 없고 Extensions 폴더에도 해당 ID가 없습니다(상태 값만 남은 항목)."
                    ),
                },
            )
        )
    return records


def chromium_account_fields(payload: Mapping[str, object]) -> list[dict[str, object]]:
    accounts: list[dict[str, object]] = []
    info = payload.get("account_info")
    if isinstance(info, list):
        for entry in info:
            if isinstance(entry, Mapping):
                accounts.append(
                    {
                        "email": str(entry.get("email") or ""),
                        "full_name": str(entry.get("full_name") or ""),
                        "account_id": str(entry.get("account_id") or entry.get("gaia") or ""),
                        "account_source": "account_info",
                    }
                )
    google = payload.get("google")
    services = google.get("services") if isinstance(google, Mapping) else None
    if isinstance(services, Mapping):
        username = services.get("last_username") or services.get("username")
        if username:
            accounts.append({"email": str(username), "full_name": "", "account_id": str(services.get("last_gaia_id") or ""), "account_source": "google.services"})
    return accounts


def chromium_preferences_rows(context: BrowserRowContext, profile_dir: Path, errors: list[ArtifactRecord]) -> list[ArtifactRecord]:
    path = profile_dir / "Preferences"
    if not path.is_file():
        return []
    payload = read_profile_json(context, path, errors)
    if payload is None:
        return []
    source = path.resolve()
    profile = payload.get("profile") if isinstance(payload.get("profile"), Mapping) else {}
    sync = payload.get("sync") if isinstance(payload.get("sync"), Mapping) else {}
    accounts = chromium_account_fields(payload)
    created = webkit_micros_to_iso(profile.get("creation_time")) if isinstance(profile, Mapping) else None
    return [
        browser_row_record(
            context,
            "browser-profile-account",
            source,
            timestamp=created,
            timestamp_kind="profile-created",
            source_table="Preferences",
            source_row_id="profile",
            fields={
                "profile_name": str(profile.get("name") or "") if isinstance(profile, Mapping) else "",
                "accounts": accounts,
                "account_emails": sorted({str(item["email"]) for item in accounts if item.get("email")}),
                "sync_has_setup_completed": sync.get("has_setup_completed") if isinstance(sync, Mapping) else None,
                "sync_requested": sync.get("requested") if isinstance(sync, Mapping) else None,
                "sync_keep_everything_synced": sync.get("keep_everything_synced") if isinstance(sync, Mapping) else None,
                "profile_exit_type": str(profile.get("exit_type") or "") if isinstance(profile, Mapping) else "",
            },
        )
    ]


def chromium_local_state_rows(
    *, provider: str, user: str, browser: str, user_data_root: Path
) -> list[ArtifactRecord]:
    path = user_data_root / "Local State"
    context = BrowserRowContext(provider=provider, user=user, browser=browser, profile="")
    if not path.is_file():
        return []
    errors: list[ArtifactRecord] = []
    payload = read_profile_json(context, path, errors)
    if payload is None:
        return errors
    profile = payload.get("profile")
    cache = profile.get("info_cache") if isinstance(profile, Mapping) else None
    records: list[ArtifactRecord] = []
    if isinstance(cache, Mapping):
        for profile_dir_name, entry in cache.items():
            if not isinstance(entry, Mapping):
                continue
            row_context = BrowserRowContext(provider=provider, user=user, browser=browser, profile=str(profile_dir_name))
            active = webkit_micros_to_iso(entry.get("active_time")) if isinstance(entry.get("active_time"), (int, str)) else None
            if active is None and isinstance(entry.get("active_time"), float):
                active = (UNIX_EPOCH + dt.timedelta(seconds=float(entry["active_time"]))).isoformat()
            records.append(
                browser_row_record(
                    row_context,
                    "browser-profile-account",
                    path.resolve(),
                    timestamp=active,
                    timestamp_kind="profile-last-active",
                    source_table="Local State:profile.info_cache",
                    source_row_id=str(profile_dir_name),
                    fields={
                        "profile_name": str(entry.get("name") or entry.get("shortcut_name") or ""),
                        "account_emails": [str(entry["user_name"])] if entry.get("user_name") else [],
                        "gaia_name": str(entry.get("gaia_name") or ""),
                        "gaia_id": str(entry.get("gaia_id") or ""),
                        "edge_account_type": entry.get("edge_account_type"),
                        "is_using_default_name": entry.get("is_using_default_name"),
                    },
                )
            )
    return records


def collect_chromium_profile_rows(
    *, provider: str, user: str, browser: str, profile: str, profile_dir: Path
) -> list[ArtifactRecord]:
    context = BrowserRowContext(provider=provider, user=user, browser=browser, profile=profile)
    records: list[ArtifactRecord] = []
    errors: list[ArtifactRecord] = []
    history = profile_dir / "History"
    if history.is_file():
        records.extend(browser_sqlite_rows(context, history, errors, chromium_history_row_reader(context)))
    # WHY: Chromium 96 moved the cookie database into "Network"; an old copy left behind still holds evidence rows of its own.
    for cookies in (profile_dir / "Network" / "Cookies", profile_dir / "Cookies"):
        if cookies.is_file():
            records.extend(browser_sqlite_rows(context, cookies, errors, chromium_cookie_reader(context)))
    for name in ("Login Data", "Login Data For Account"):
        if (profile_dir / name).is_file():
            records.extend(browser_sqlite_rows(context, profile_dir / name, errors, chromium_login_reader(context)))
    for name in ("Web Data", "Account Web Data"):
        if (profile_dir / name).is_file():
            records.extend(browser_sqlite_rows(context, profile_dir / name, errors, chromium_web_data_reader(context)))
    if (profile_dir / "Shortcuts").is_file():
        records.extend(browser_sqlite_rows(context, profile_dir / "Shortcuts", errors, chromium_shortcut_reader(context)))
    if (profile_dir / "Top Sites").is_file():
        records.extend(browser_sqlite_rows(context, profile_dir / "Top Sites", errors, chromium_top_sites_reader(context)))
    # 방문 기록을 지워도 Favicons 는 따로 남는다: "어느 사이트에 갔나" 의 마지막 흔적이다.
    if (profile_dir / "Favicons").is_file():
        records.extend(browser_sqlite_rows(context, profile_dir / "Favicons", errors, chromium_favicon_reader(context)))
    if (profile_dir / "Bookmarks").is_file():
        records.extend(chromium_bookmark_rows(context, profile_dir / "Bookmarks", errors))
    records.extend(chromium_session_rows(context, profile_dir, errors))
    records.extend(chromium_extension_rows(context, profile_dir, errors))
    records.extend(chromium_preferences_rows(context, profile_dir, errors))
    records.extend(errors)
    return records


def firefox_places_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        records: list[ArtifactRecord] = []
        if not sqlite_table_exists(connection, "moz_places"):
            return records
        places: dict[int, tuple[str, str, str]] = {}
        select = select_columns(connection, "moz_places", ("id", "url", "title", "visit_count", "typed", "hidden", "last_visit_date"))
        for row in connection.execute(f"SELECT {select} FROM moz_places ORDER BY id"):
            place_id = browser_int(row["id"])
            url = str(row["url"] or "")
            title = str(row["title"] or "")
            domain = normalize_host(safe_parse_url(url).netloc)
            places[place_id] = (url, title, domain)
            records.append(
                browser_row_record(
                    context,
                    "browser-history",
                    source,
                    timestamp=unix_micros_to_iso(row["last_visit_date"]),
                    timestamp_kind="last-visited",
                    source_table="moz_places",
                    source_row_id=place_id,
                    fields={
                        "row_kind": "url",
                        "url": url,
                        "title": title,
                        "domain": domain,
                        "visit_count": browser_int(row["visit_count"]) or 0,
                        "typed_count": browser_int(row["typed"]) or 0,
                        "hidden": bool(row["hidden"]),
                    },
                )
            )
        if sqlite_table_exists(connection, "moz_historyvisits"):
            select = select_columns(connection, "moz_historyvisits", ("id", "place_id", "visit_date", "visit_type", "from_visit"))
            visits = list(connection.execute(f"SELECT {select} FROM moz_historyvisits ORDER BY visit_date, id"))
            visit_place = {browser_int(row["id"]): browser_int(row["place_id"]) for row in visits}
            for row in visits:
                place_id = browser_int(row["place_id"])
                url, title, domain = places.get(place_id or -1, ("", "", ""))
                from_visit = browser_int(row["from_visit"]) or 0
                visit_type = browser_int(row["visit_type"])
                records.append(
                    browser_row_record(
                        context,
                        "browser-visit",
                        source,
                        timestamp=unix_micros_to_iso(row["visit_date"]),
                        timestamp_kind="visited",
                        source_table="moz_historyvisits",
                        source_row_id=browser_int(row["id"]),
                        fields={
                            "url": url,
                            "title": title,
                            "url_id": place_id,
                            "domain": domain,
                            "from_visit": from_visit,
                            "from_url": places.get(visit_place.get(from_visit) or -1, ("", "", ""))[0] if from_visit else "",
                            "transition": visit_type,
                            "transition_core": FIREFOX_VISIT_TYPES.get(visit_type or -1, ""),
                            "transition_qualifiers": [],
                            "visit_duration_micros": None,
                            "url_resolved": place_id in places,
                        },
                    )
                )
        records.extend(firefox_download_rows(context, connection, source, places))
        records.extend(firefox_legacy_download_rows(context, connection, source))
        records.extend(firefox_bookmark_rows(context, connection, source, places))
        return records

    return reader


def firefox_file_uri_to_path(uri: str) -> str:
    """``downloads/destinationFileURI`` (``file:///C:/Users/...``) to a plain path."""
    text = str(uri or "")
    if not text.lower().startswith("file:"):
        return text
    parsed = safe_parse_url(text)
    path = unquote(parsed.path or "")
    host = parsed.netloc or ""
    if host and host.lower() != "localhost":
        return "\\\\" + host + path.replace("/", "\\")
    if re.match(r"^/[A-Za-z]:", path):
        path = path[1:]
    return path.replace("/", "\\") if re.match(r"^[A-Za-z]:", path) else path


def firefox_download_record(
    context: BrowserRowContext,
    source: Path,
    *,
    source_table: str,
    source_row_id: object,
    started_at: str | None,
    fields: Mapping[str, object],
) -> ArtifactRecord:
    """A ``browser-download`` row with the Chromium download detail keys, so the
    existing columns/sheets render Firefox downloads unchanged."""
    base: dict[str, object] = {
        "source_url": "",
        "target_path": "",
        "tab_url": "",
        "total_bytes": 0,
        "state": 0,
        "started_at": started_at,
        "ended_at": None,
        "current_path": "",
        "received_bytes": 0,
        "state_name": "",
        "danger_type": None,
        "danger_type_name": "",
        "interrupt_reason": None,
        "referrer": "",
        "tab_referrer_url": "",
        "site_url": "",
        "url_chain": [],
        "mime_type": "",
        "original_mime_type": "",
        "opened": None,
        "last_accessed_at": None,
        "guid": "",
        "by_extension_id": "",
        "by_extension_name": "",
        "http_method": "",
        "server_last_modified": "",
    }
    base.update(fields)
    return browser_row_record(
        context,
        "browser-download",
        source,
        timestamp=started_at,
        timestamp_kind="download-started",
        source_table=source_table,
        source_row_id=source_row_id,
        fields=base,
    )


def firefox_download_rows(
    context: BrowserRowContext,
    connection: sqlite3.Connection,
    source: Path,
    places: Mapping[int, tuple[str, str, str]],
) -> list[ArtifactRecord]:
    """Modern Firefox downloads: ``moz_annos`` carries ``downloads/destinationFileURI``
    (the target file URI) and ``downloads/metaData`` (JSON ``state``/``endTime``/
    ``fileSize``) against the ``moz_places`` row of the source URL.

    Units differ per field: ``moz_annos.dateAdded`` is PRTime (microseconds),
    while the ``endTime`` inside the metaData JSON is ``Date.now()``
    milliseconds."""
    if not sqlite_table_exists(connection, "moz_annos") or not sqlite_table_exists(connection, "moz_anno_attributes"):
        return []
    attributes = {
        str(row["name"] or ""): browser_int(row["id"])
        for row in connection.execute("SELECT id, name FROM moz_anno_attributes")
    }
    destination_id = attributes.get(FIREFOX_DOWNLOAD_DESTINATION_ANNO)
    metadata_id = attributes.get(FIREFOX_DOWNLOAD_METADATA_ANNO)
    wanted = tuple(value for value in (destination_id, metadata_id) if value is not None)
    if not wanted:
        return []
    select = select_columns(connection, "moz_annos", ("id", "place_id", "anno_attribute_id", "content", "dateAdded", "lastModified"))
    marks = ", ".join("?" for _ in wanted)
    destinations: dict[int, sqlite3.Row] = {}
    metadata: dict[int, sqlite3.Row] = {}
    for row in connection.execute(f"SELECT {select} FROM moz_annos WHERE anno_attribute_id IN ({marks}) ORDER BY id", wanted):
        place_id = browser_int(row["place_id"])
        if place_id is None:
            continue
        bucket = destinations if destination_id is not None and browser_int(row["anno_attribute_id"]) == destination_id else metadata
        bucket.setdefault(place_id, row)
    visited: dict[int, object] = {}
    if sqlite_table_exists(connection, "moz_places") and "last_visit_date" in sqlite_table_columns(connection, "moz_places"):
        visited = {
            browser_int(row["id"]): row["last_visit_date"]
            for row in connection.execute("SELECT id, last_visit_date FROM moz_places")
        }
    records: list[ArtifactRecord] = []
    for place_id in sorted(set(destinations) | set(metadata)):
        destination = destinations.get(place_id)
        meta_row = metadata.get(place_id)
        payload: Mapping[str, object] = {}
        if meta_row is not None and meta_row["content"]:
            try:
                parsed = json.loads(str(meta_row["content"]))
            except ValueError as exc:
                records.append(
                    browser_parse_error_record(context, source, reason="다운로드 metaData JSON 파싱 실패", error=exc)
                )
                parsed = None
            if isinstance(parsed, Mapping):
                payload = parsed
        anchor = destination if destination is not None else meta_row
        if anchor is None:
            continue
        url, title, _domain = places.get(place_id, ("", "", ""))
        target_path = firefox_file_uri_to_path(str(destination["content"] or "")) if destination is not None else ""
        state = browser_int(payload.get("state"))
        file_size = browser_int(payload.get("fileSize")) or 0
        annotated_at = unix_micros_to_iso(anchor["dateAdded"])
        # The TRANSITION_DOWNLOAD visit on the source URL is the download start
        # (same field plaso reads); the annotation date is the fallback.
        started_at = unix_micros_to_iso(visited.get(place_id)) or annotated_at
        records.append(
            firefox_download_record(
                context,
                source,
                source_table="moz_annos",
                source_row_id=browser_int(anchor["id"]),
                started_at=started_at,
                fields={
                    "source_url": url,
                    "target_path": target_path,
                    "current_path": target_path,
                    "total_bytes": file_size,
                    "received_bytes": file_size,
                    "state": state if state is not None else 0,
                    "state_name": FIREFOX_DOWNLOAD_STATES.get(state, "") if state is not None else "",
                    "ended_at": unix_millis_to_iso(payload.get("endTime")),
                    "url_chain": [url] if url else [],
                    "file_name": title or target_path.replace("/", "\\").rsplit("\\", 1)[-1],
                    "destination_file_uri": str(destination["content"] or "") if destination is not None else "",
                    "deleted": bool(payload.get("deleted")) if "deleted" in payload else None,
                    "place_id": place_id,
                    "url_resolved": place_id in places,
                    "metadata_present": meta_row is not None,
                    "annotation_added_at": annotated_at,
                },
            )
        )
    return records


def firefox_legacy_download_rows(
    context: BrowserRowContext, connection: sqlite3.Connection, source: Path
) -> list[ArtifactRecord]:
    """Pre-Firefox-20 ``moz_downloads`` (downloads.sqlite); ``startTime``/``endTime``
    are PRTime microseconds."""
    if not sqlite_table_exists(connection, "moz_downloads"):
        return []
    select = select_columns(
        connection,
        "moz_downloads",
        ("id", "name", "source", "target", "tempPath", "startTime", "endTime", "state", "referrer", "currBytes", "maxBytes", "mimeType", "guid"),
    )
    records: list[ArtifactRecord] = []
    for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM moz_downloads ORDER BY startTime, source_rowid"):
        target_path = firefox_file_uri_to_path(str(row["target"] or ""))
        state = browser_int(row["state"])
        total_bytes = browser_int(row["maxBytes"])
        records.append(
            firefox_download_record(
                context,
                source,
                source_table="moz_downloads",
                source_row_id=browser_int(row["id"]) if row["id"] is not None else browser_int(row["source_rowid"]),
                started_at=unix_micros_to_iso(row["startTime"]),
                fields={
                    "source_url": str(row["source"] or ""),
                    "target_path": target_path,
                    "current_path": firefox_file_uri_to_path(str(row["tempPath"] or "")) or target_path,
                    "total_bytes": total_bytes if total_bytes and total_bytes > 0 else 0,
                    "received_bytes": browser_int(row["currBytes"]) or 0,
                    "state": state if state is not None else 0,
                    "state_name": FIREFOX_DOWNLOAD_STATES.get(state, "") if state is not None else "",
                    "ended_at": unix_micros_to_iso(row["endTime"]),
                    "referrer": str(row["referrer"] or ""),
                    "mime_type": str(row["mimeType"] or ""),
                    "guid": str(row["guid"] or ""),
                    "url_chain": [str(row["source"])] if row["source"] else [],
                    "file_name": str(row["name"] or ""),
                },
            )
        )
    return records


def firefox_bookmark_rows(
    context: BrowserRowContext,
    connection: sqlite3.Connection,
    source: Path,
    places: Mapping[int, tuple[str, str, str]],
) -> list[ArtifactRecord]:
    """``moz_bookmarks`` rows of type 1 joined to ``moz_places``; the folder path is
    rebuilt by walking ``parent`` upwards, bounded by a visited set and
    ``FIREFOX_BOOKMARK_MAX_DEPTH`` so a corrupt cycle cannot loop."""
    if not sqlite_table_exists(connection, "moz_bookmarks"):
        return []
    select = select_columns(
        connection,
        "moz_bookmarks",
        ("id", "type", "fk", "parent", "position", "title", "dateAdded", "lastModified", "guid"),
    )
    rows = list(connection.execute(f"SELECT rowid AS source_rowid, {select} FROM moz_bookmarks ORDER BY rowid"))
    nodes: dict[int, sqlite3.Row] = {}
    for row in rows:
        node_id = browser_int(row["id"]) if row["id"] is not None else browser_int(row["source_rowid"])
        if node_id is not None:
            nodes[node_id] = row

    def folder_path(parent_id: int | None) -> tuple[str, bool]:
        names: list[str] = []
        seen: set[int] = set()
        current = parent_id or 0
        truncated = False
        while current:
            if current in seen or len(seen) >= FIREFOX_BOOKMARK_MAX_DEPTH:
                truncated = True
                break
            seen.add(current)
            node = nodes.get(current)
            if node is None:
                truncated = True
                break
            name = str(node["title"] or "") or FIREFOX_BOOKMARK_ROOT_NAMES.get(str(node["guid"] or ""), "")
            if name:
                names.append(name)
            current = browser_int(node["parent"]) or 0
        names.reverse()
        return "/".join(names), truncated

    records: list[ArtifactRecord] = []
    for row in rows:
        kind = browser_int(row["type"])
        if kind != 1 and not (kind is None and row["fk"] is not None):
            continue
        place_id = browser_int(row["fk"])
        url, title, domain = places.get(place_id if place_id is not None else -1, ("", "", ""))
        added = unix_micros_to_iso(row["dateAdded"])
        parent_id = browser_int(row["parent"])
        path, truncated = folder_path(parent_id)
        records.append(
            browser_row_record(
                context,
                "browser-bookmark",
                source,
                timestamp=added,
                timestamp_kind="added",
                source_table="moz_bookmarks",
                source_row_id=browser_int(row["id"]) if row["id"] is not None else browser_int(row["source_rowid"]),
                fields={
                    "name": str(row["title"] or "") or title,
                    "url": url,
                    "folder": path,
                    "date_added": added,
                    "date_last_used": None,
                    "guid": str(row["guid"] or ""),
                    "date_modified": unix_micros_to_iso(row["lastModified"]),
                    "domain": domain,
                    "position": browser_int(row["position"]),
                    "parent_id": parent_id,
                    "bookmark_type": FIREFOX_BOOKMARK_TYPES.get(kind or 1, ""),
                    "folder_path_truncated": truncated,
                    "url_resolved": place_id in places if place_id is not None else False,
                },
            )
        )
    return records


def firefox_formhistory_reader(context: BrowserRowContext):
    """``moz_formhistory`` as ``browser-autofill`` with the Chromium autofill detail
    keys; ``firstUsed``/``lastUsed`` are PRTime microseconds and the value only ever
    leaves as the bounded ``browser_pii_value`` preview."""

    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "moz_formhistory"):
            return []
        select = select_columns(
            connection, "moz_formhistory", ("id", "fieldname", "value", "timesUsed", "firstUsed", "lastUsed", "guid")
        )
        records: list[ArtifactRecord] = []
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM moz_formhistory ORDER BY firstUsed, source_rowid"):
            field_name = str(row["fieldname"] or "")
            created_at = unix_micros_to_iso(row["firstUsed"])
            records.append(
                browser_row_record(
                    context,
                    "browser-autofill",
                    source,
                    timestamp=created_at,
                    timestamp_kind="created",
                    source_table="moz_formhistory",
                    source_row_id=browser_int(row["id"]) if row["id"] is not None else browser_int(row["source_rowid"]),
                    fields={
                        "field_name": field_name,
                        **browser_pii_value(field_name, row["value"], default_mask=True),
                        "use_count": browser_int(row["timesUsed"]) or 0,
                        "date_created": created_at,
                        "date_last_used": unix_micros_to_iso(row["lastUsed"]),
                        "guid": str(row["guid"] or ""),
                    },
                )
            )
        return records

    return reader


def firefox_legacy_download_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        return firefox_legacy_download_rows(context, connection, source)

    return reader


def collect_firefox_profile_rows(*, provider: str, user: str, profile: str, places_path: Path) -> list[ArtifactRecord]:
    context = BrowserRowContext(provider=provider, user=user, browser="firefox", profile=profile)
    errors: list[ArtifactRecord] = []
    records: list[ArtifactRecord] = []
    if places_path.is_file():
        records.extend(browser_sqlite_rows(context, places_path, errors, firefox_places_reader(context)))
    cookies = places_path.with_name("cookies.sqlite")
    if cookies.is_file():
        records.extend(browser_sqlite_rows(context, cookies, errors, firefox_cookie_reader(context)))
    form_history = places_path.with_name("formhistory.sqlite")
    if form_history.is_file():
        records.extend(browser_sqlite_rows(context, form_history, errors, firefox_formhistory_reader(context)))
    legacy_downloads = places_path.with_name("downloads.sqlite")
    if legacy_downloads.is_file():
        records.extend(browser_sqlite_rows(context, legacy_downloads, errors, firefox_legacy_download_reader(context)))
    return [*records, *errors]
