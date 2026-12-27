"""Browser parser roots, limits, contracts and readiness wording."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from ....core.ai_service_domains import AI_CHAT_SERVICE_DOMAINS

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


def xp_profile_parts(parts: Sequence[str]) -> tuple[str, ...]:
    r"""The Windows XP/2003 place of a folder below ``AppData``: ``Local Settings\Application Data`` for
    ``AppData\Local``, ``Application Data`` for ``AppData\Roaming`` (Chrome, Edge and Opera ran on XP)."""
    if tuple(parts[:2]) == ("AppData", "Local"):
        return ("Local Settings", "Application Data", *parts[2:])
    if tuple(parts[:2]) == ("AppData", "Roaming"):
        return ("Application Data", *parts[2:])
    return tuple(parts)


def profile_folder(user_root: Path, parts: Sequence[str]) -> Path:
    """``user_root/parts``, or its Windows XP/2003 place when only that one exists."""
    folder = user_root.joinpath(*parts)
    if folder.is_dir():
        return folder
    legacy = user_root.joinpath(*xp_profile_parts(parts))
    return legacy if legacy.is_dir() else folder


PROVIDER_NAME = "windows-browser-artifacts"
FIREFOX_PROFILE_ROOT = ("AppData", "Roaming", "Mozilla", "Firefox", "Profiles")
PARSER_VERSION = "windows-browser-v15"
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
WEBCACHE_NAMES = {"webcachev01.dat"}
WEBCACHE_TABLE_MARKERS = {
    "history": ("container_1", "history", "visited", "visit", "typedurl"),
    "cache": ("cache", "response", "request", "contenttype", "etag"),
    "cookie": ("cookie", "cookies", "expires", "httponly"),
    "download": ("download", "filename", "targetpath"),
    "webview": ("webcache", "wininet", "webview", "iedownloadhistory"),
}
CLOUD_SYNC_DB_NAMES = {"sync_engine.db", "metadata_sqlite_db", "sync_config.db", "snapshot.db", "sync.db"}
# WHY: format: only one client uses each of these database names, so the file is evidence of it wherever the copy lies.
CLOUD_SYNC_DB_CLIENTS = {"metadata_sqlite_db": "google-drive", "syncenginedatabase.db": "onedrive"}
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
# WHY: these are the result pages of web search engines (host, first folder of the path, query field with the search words);
# on other pages of the same companies a field of that name is no evidence of a search (a text to translate, a page token).
SEARCH_PAGES = (
    (re.compile(r"(?:(?:www|m|news|images|scholar|books|encrypted)\.)?google\.(?:com|[a-z]{2}|com?\.[a-z]{2})"), {"", "search", "webhp", "news", "scholar", "books", "images", "imghp"}, "q"),
    (re.compile(r"(?:[a-z]{2,3}\.)?bing\.com"), {"search", "news", "images", "videos", "shop"}, "q"),
    (re.compile(r"(?:(?:html|lite|www)\.)?duckduckgo\.com"), {"", "html", "lite"}, "q"),
    (re.compile(r"(?:[a-z]+\.)?search\.naver\.com"), {"search.naver"}, "query"),
    (re.compile(r"(?:m)?search\.shopping\.naver\.com|(?:m\.)?kin\.naver\.com"), {"search"}, "query"),
    (re.compile(r"(?:(?:www|m|music)\.)?youtube\.com"), {"results"}, "search_query"),
    (re.compile(r"(?:m\.)?search\.daum\.net"), {"search", "nate"}, "q"),
    (re.compile(r"(?:[a-z.]+\.)?search\.yahoo\.(?:com|co\.jp)"), {"search", "yhs"}, "p"),
    (re.compile(r"(?:(?:www|m)\.)?baidu\.com"), {"s"}, "wd"),
)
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
BROWSER_SECRET_TRUSTED_TOOLS = {
    "browser-native-store-inventory",
    "dpapi-known-answer",
    "keychain-known-answer",
    "legal-authority-record",
    "audit-log-export",
}
AI_TRANSCRIPT_BLOCKERS = [
    "service-side-transcript-export-not-validated",
    "browser-storage-snippet-pairing-is-order-based",
    "deleted-fragment-recovery-and-schema-versioning-incomplete",
    "known-answer-validation-corpus-required",
    "ai-transcript-trusted-export-diff-required",
]
