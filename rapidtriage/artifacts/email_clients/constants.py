"""Desktop mail client names, folders, bounds and patterns."""

from __future__ import annotations

import re

PARSER = "email-clients"
PARSER_VERSION = "email-clients-v4"
SQLITE_HEADER = b"SQLite format 3\x00"
ESE_SIGNATURE = bytes.fromhex("efcdab89")

MAX_WALK_FILES = 100_000
MAX_MBOX_READ_BYTES = 512 * 1024 * 1024
MAX_PROFILE_MBOX_BYTES = 2 * 1024 * 1024 * 1024
MAX_MESSAGE_BYTES = 32 * 1024 * 1024
MAX_MESSAGES_PER_ROOT = 50_000
MAX_EML_BYTES = 64 * 1024 * 1024
MAX_SQLITE_BYTES = 1024 * 1024 * 1024
MAX_SQLITE_ROWS = 50_000
MAX_PREFS_BYTES = 8 * 1024 * 1024
MAX_ESE_BYTES = 256 * 1024 * 1024
MAX_ESE_ROWS_COUNTED = 200_000
MAX_ESE_SCAN_BYTES = 16 * 1024 * 1024
MAX_ADDRESS_CANDIDATES = 200

THUNDERBIRD = "Thunderbird"
WINDOWS_MAIL = "Windows Mail"
WINDOWS_LIVE_MAIL = "Windows Live Mail"
OUTLOOK_EXPRESS = "Outlook Express"
CLIENT_LABELS_KO = {OUTLOOK_EXPRESS: "Outlook Express", THUNDERBIRD: "Thunderbird", WINDOWS_MAIL: "Windows 메일(메일 및 일정)", WINDOWS_LIVE_MAIL: "Windows Live Mail"}
CLIENT_IDS = {OUTLOOK_EXPRESS: "outlook-express", THUNDERBIRD: "thunderbird", WINDOWS_MAIL: "windows-mail", WINDOWS_LIVE_MAIL: "windows-live-mail"}

THUNDERBIRD_PROFILES = ("appdata", "roaming", "thunderbird", "profiles")
LIVECOMM = ("appdata", "local", "packages", "microsoft.windowscommunicationsapps_8wekyb3d8bbwe", "localstate", "indexed", "livecomm")
LIVECOMM_PARTS = ("AppData", "Local", "Packages", "microsoft.windowscommunicationsapps_8wekyb3d8bbwe", "LocalState", "Indexed", "LiveComm")
THUNDERBIRD_PARTS = ("AppData", "Roaming", "Thunderbird", "Profiles")
LIVE_MAIL_PARTS = ("AppData", "Local", "Microsoft", "Windows Live Mail")
LIVE_MAIL = ("appdata", "local", "microsoft", "windows live mail")
CREDENTIAL_STORE_FILES = ("logins.json", "key4.db", "key3.db", "signons.sqlite", "logins-backup.json")
# ``News`` holds newsgroup folders (same mbox + .msf layout); the email provider skips the whole profile.
MAIL_STORE_DIRS = ("Mail", "ImapMail", "News")
NON_MBOX_SUFFIXES = frozenset({".msf", ".dat", ".json", ".js", ".html", ".htm", ".sqlite", ".db", ".txt", ".ini", ".xml", ".log", ".bak", ".eml"})
MOZ_READ = 0x0001
MOZ_REPLIED = 0x0002
MOZ_MARKED = 0x0004
MOZ_EXPUNGED = 0x0008
# WHY: format of Thunderbird local.sqlite: CAL_ITEM_FLAG.EVENT_ALLDAY in flags, OFFLINE_FLAG_DELETED_RECORD in offline_journal.
CALENDAR_ALL_DAY = 8
CALENDAR_DELETED_RECORD = 4
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}")
PREF_RE = re.compile(r'^\s*user_pref\(\s*"((?:[^"\\]|\\.)+)"\s*,\s*(.+?)\s*\)\s*;\s*$')
PREF_PREFIXES = ("mail.identity.", "mail.server.", "mail.account.", "mail.smtpserver.", "mail.accountmanager.")
_SECRET_MARKERS = ("password", "passwd", "token", "secret", "oauth", "credential", "cookie")
OEACCOUNT_TAG_RE = re.compile(r"<([A-Za-z0-9_]+)(?:\s[^>]*)?>([^<]{0,512})</\1>")
OEACCOUNT_TAG_ALLOW = re.compile(r"(email_address|server|user_name|account_name|display_name|port|secure_connection)", re.IGNORECASE)
PRTIME_DIVISOR = 1_000_000
