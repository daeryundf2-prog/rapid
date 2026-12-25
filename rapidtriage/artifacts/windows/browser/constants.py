"""Browser parser roots, limits and warning texts."""

from __future__ import annotations

import re
from collections.abc import Sequence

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
PROVIDER_NAME = "windows-browser-artifacts"
FIREFOX_PROFILE_ROOT = ("AppData", "Roaming", "Mozilla", "Firefox", "Profiles")
PARSER_VERSION = "windows-browser-v12"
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
BROWSER_STORAGE_HEADER_BYTES = 4096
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
)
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
AI_TRANSCRIPT_LIMITATIONS = (
    "Questions and answers are paired by their order in browser storage, not by a conversation id.",
    "Deleted fragments were not recovered and the service's own export was not compared.",
)
AI_STORAGE_READ_LIMITATION = (
    f"Per profile at most {MAX_AI_STORAGE_FILES} storage files, {MAX_AI_STORAGE_FILE_BYTES:,} bytes of each file and "
    f"{MAX_AI_CONVERSATION_ROWS} messages are read."
)
AI_EXPORT_READ_LIMITATION = (
    f"Of an export at most {MAX_AI_STORAGE_FILE_BYTES:,} characters, {MAX_AI_CONVERSATION_ROWS} messages (of a JSONL file "
    f"{MAX_AI_CONVERSATION_ROWS} lines) and, in a ZIP file, {MAX_AI_EXPORT_ARCHIVE_ENTRIES} entries are read."
)
