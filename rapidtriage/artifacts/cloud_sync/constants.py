"""Cloud sync client labels, caps and format signatures."""

from __future__ import annotations

import re

PARSER = "cloud-sync-clients"
PARSER_VERSION = "cloud-sync-clients-v4"

CLIENT_LABELS: dict[str, str] = {
    "onedrive": "OneDrive",
    "dropbox": "Dropbox",
    "google-drive": "Google Drive",
    "naver-mybox": "네이버 MYBOX",
    "icloud": "iCloud",
}
OPERATION_LABELS: dict[str, str] = {
    "upload": "업로드",
    "download": "다운로드",
    "delete": "삭제",
    "rename": "이름 변경·이동",
    "share": "공유",
    "unshare": "공유 해제",
    "sign-in": "계정 로그인",
    "sign-out": "계정 로그아웃",
}

# --- caps -------------------------------------------------------------------------
MIB = 1024 * 1024
MAX_CLIENT_FILES = 20_000  # client files listed per instance (more are counted, not listed)
MAX_SQLITE_BYTES = 512 * MIB
MAX_CONFIG_BYTES = 1 * MIB
MAX_HASH_BYTES = 256 * MIB
MAX_LOG_FILES = 400  # per run
MAX_LOG_FILE_BYTES = 64 * MIB  # on disk
MAX_LOG_INFLATED_BYTES = 128 * MIB  # after gzip
MAX_LOG_TOTAL_BYTES = 512 * MIB  # all logs of a run, after gzip
MAX_LOG_RECORD_BYTES = 64 * 1024
MAX_LOG_RECORDS_SCANNED = 2_000_000  # record signatures walked per log file (no offset list is kept)
MAX_LOG_EVENTS_PER_FILE = 5_000
MAX_LOG_STRINGS_PER_RECORD = 32
MAX_FILE_ROWS_PER_SOURCE = 50_000
MAX_EVENT_ROWS_PER_SOURCE = 20_000
MAX_TREE_NODES = 400_000  # folder / parent map entries per database
MAX_PATH_DEPTH = 64
# Parent links walked per chain (empty-named nodes count too) and resolved prefixes memoised per database.
MAX_CHAIN_STEPS = 2 * MAX_PATH_DEPTH
MAX_CHAIN_CACHE = 100_000
MAX_ROWS_TOTAL = 250_000
MAX_OBFUSCATION_MAP_BYTES = 16 * MIB
MAX_OBFUSCATION_ENTRIES = 500_000
MAX_INVENTORY_SAMPLES = 20
MAX_SOURCE_ERRORS = 50
MAX_SQLITE_TABLES_LISTED = 40

SQLITE_MAGIC = b"SQLite format 3\x00"
GZIP_MAGIC = b"\x1f\x8b"
ODL_FILE_MAGIC = b"EBFGONED"
ODL_HEADER_SIZE = 0x100
ODL_RECORD_SIGNATURE = b"\xcc\xdd\xee\xff\x00\x00\x00\x00"
ODL_SUFFIXES = (".odl", ".odlgz", ".odlsent", ".aodl")
# Plausible log record times (2010-01-01 .. 2040-01-01) in Unix milliseconds.
ODL_MIN_MS = 1_262_304_000_000
ODL_MAX_MS = 2_208_988_800_000

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}")
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
QUOTED_WINDOWS_PATH_RE = re.compile(r'"((?:[A-Za-z]:\\|\\\\)[^"\r\n]{0,400})"')
WINDOWS_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\)[^\x00-\x1f\"<>|*?]{1,400}")
FILE_NAME_RE = re.compile(r"^[^\\/:*?\"<>|\x00-\x1f]{1,200}\.[A-Za-z0-9]{1,6}$")
ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{3,1024}")
# UTF-16LE runs of ASCII and Hangul syllables (U+AC00-U+D7A3): Korean file names in log parameters.
UTF16_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00|[\x00-\xff][\xac-\xd7]){4,512}")
LOG_KEYWORDS = (b"upload", b"download", b"hydrat", b"delete", b"recycle", b"rename", b"move", b"share", b"sharing")
DRIVE_LOG_NAME_RE = re.compile(r"^sync_log.*\.log(?:\.\d+)?$")
SOURCE_SUFFIX_EXCLUDED = ("-wal", "-shm", "-journal")
# URL-like row fields: credential query values are replaced, the raw value's sha256 kept in ``<field>_sha256``.
URL_FIELDS = ("site_url", "item_path", "url")
SOURCE_CODE_SUFFIXES = (".cpp", ".c", ".h", ".hpp", ".cxx")
# A bare drive (the DriveFS virtual drive G:\) is a mount point, not a sync folder.
BARE_DRIVE_RE = re.compile(r"^[A-Za-z]:\\?$")

# Operation keywords, matched against whole tokens (CamelCase / punctuation split, lower-cased) and
# checked in this order: a "DeleteUploadedFile" function is a delete; "SharedFolder" and "SharePoint"
# are not a share; "Dehydrate" (free local space) is not a download; "RemoveFromCache" is not a delete.
OPERATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("share", re.compile(r"shar(?:e|es|ing)")),
    ("delete", re.compile(r"delete[ds]?|deleting|deletion|recycle[ds]?|recycling|remove[ds]?|removing|removal")),
    ("rename", re.compile(r"rename[ds]?|renaming|move[ds]?|moving")),
    ("upload", re.compile(r"upload(?:s|ed|ing|er)?")),
    ("download", re.compile(r"download(?:s|ed|ing|er)?|hydrat(?:e|es|ed|ing|ion)")),
)
# WHY: format: Sharing that ended, matched against the tokens joined by spaces: "UnshareItem", "StopSharing", "remove_share_link".
ENDED_SHARING_RE = re.compile(
    r"\b(?:unshar(?:e|es|ed|ing)|(?:stop(?:s|ped|ping)?|remov(?:e|es|ed|ing)|revok(?:e|es|ed|ing)|delet(?:e|es|ed|ing)) shar(?:e|es|ing))\b"
)
# Compound vendor words that would otherwise split into operation tokens.
OPERATION_COMPOUNDS = re.compile(r"(?i)sharepoint|onedrive")
# Tokens that turn a "remove" into a cache eviction rather than a delete of the item.
CACHE_TOKENS = frozenset({"cache", "cached", "dehydrate", "dehydrated", "dehydration", "dehydrating"})
OPERATION_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")

EXECUTABLE_TRACES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("onedrive", ("ONEDRIVE.EXE-",)),
    ("dropbox", ("DROPBOX.EXE-",)),
    ("google-drive", ("GOOGLEDRIVEFS.EXE-", "GOOGLEDRIVESYNC.EXE-")),
    ("icloud", ("ICLOUDDRIVE.EXE-", "ICLOUDSERVICES.EXE-", "ICLOUDHOME.EXE-", "ICLOUD.EXE-")),
    ("naver-mybox", ("NAVERMYBOX", "MYBOX", "NDRIVE", "NAVERNDRIVE")),
)
PATH_PREFILTER_TERMS = ("onedrive", "dropbox", "drivefs", "google", "mybox", "ndrive", "icloud", "apple", "prefetch")
NAVER_CLIENT_SEGMENTS = ("mybox", "naver mybox", "navermybox", "ndrive", "naver ndrive", "naverndrive")
BROWSER_SEGMENTS = ("indexeddb", "user data", "cache_data", "local storage", "service worker", "webcache")
INSTALL_ANCHORS = ("appdata", "program files", "program files (x86)", "programdata")
# R5 L3: Google Docs stubs and DriveFS google-apps mime types.
GOOGLE_STUB_TYPES: dict[str, str] = {
    ".gdoc": "document",
    ".gsheet": "spreadsheet",
    ".gslides": "presentation",
    ".gdraw": "drawing",
    ".gform": "form",
    ".gtable": "table",
    ".gsite": "site",
    ".gmap": "map",
    ".gjam": "jam",
    ".gscript": "script",
}
GOOGLE_DOC_LABELS: dict[str, str] = {
    "document": "Google 문서",
    "spreadsheet": "Google 스프레드시트",
    "presentation": "Google 프레젠테이션",
    "drawing": "Google 드로잉",
    "form": "Google 설문지",
    "table": "Google 표",
    "site": "Google 사이트",
    "map": "Google 내 지도",
    "jam": "Jamboard",
    "script": "Apps Script",
    "folder": "Google Drive 폴더",
    "shortcut": "Google Drive 바로가기",
}
GOOGLE_DOC_URL_PATHS = {
    "document": "document",
    "spreadsheet": "spreadsheets",
    "presentation": "presentation",
    "drawing": "drawings",
    "form": "forms",
}
GOOGLE_APPS_MIME_PREFIX = "application/vnd.google-apps."
GOOGLE_DOC_ID_RE = re.compile(r"^[A-Za-z0-9_-]{10,200}$")
MAX_GOOGLE_STUBS = 20_000
MAX_GOOGLE_STUB_BYTES = 64 * 1024
NO_CLIENT_NOTICE = (
    "클라우드 동기화 클라이언트 흔적 없음: OneDrive·Dropbox·Google Drive·네이버 MYBOX·iCloud의 "
    "설정·DB·로그 경로 서명이 입력에 없음"
)
