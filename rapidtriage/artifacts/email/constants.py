"""Mail formats, bounds and external tool names."""

from __future__ import annotations

import re

PROVIDER_NAME = "email-artifacts"
PARSER_VERSION = "email-artifacts-v4"
EMAIL_SUFFIXES = {".eml", ".emlx", ".mbox", ".msg", ".oft", ".pst", ".ost"}
MAX_MBOX_MESSAGES = 200_000
# Maildir 판정: 부모 폴더 이름(cur/new)만 보면 소스 트리의 new/ 디렉터리가 걸린다.
# 앞부분만 읽어 RFC 5322 머리글을 확인한다.
MAILDIR_HEADER_PROBE_BYTES = 8 * 1024
MAILDIR_REQUIRED_HEADERS = (
    b"From",
    b"To",
    b"Subject",
    b"Date",
    b"Message-ID",
    b"Received",
    b"Return-Path",
    b"MIME-Version",
)
CONTAINER_SCAN_LIMIT = 16 * 1024 * 1024
MAX_CONTAINER_CANDIDATES = 200
SIGNATURE_LIMITATION = (
    "DKIM, ARC, SPF, S/MIME and OpenPGP results are quoted from the message as written; no signature was verified here."
)
EMAIL_ATTACHMENT_PREVIEW_BYTES = 64
# RFC 2046 5.2.1: an enclosed message (forward-as-attachment, bounce original) is its own message.
# Its text and attachments are attributed to that attachment entry, never to the enclosing message.
MAX_ENCLOSURE_DEPTH = 8
MAX_MESSAGE_ATTACHMENTS = 100
ATTACHMENT_HASH_BASIS = {
    "decoded-transfer-payload": "size/sha256 of the part body after Content-Transfer-Encoding decoding",
    "enclosed-message-source-bytes": (
        "size/sha256 of the enclosed message exactly as stored in the source: the bytes after the "
        "message/rfc822 part's header blank line up to (not including) the line break before the next "
        "boundary delimiter; source_byte_offset is the absolute offset in the source file"
    ),
    "enclosed-message-reserialized-crlf": (
        "size/sha256 of the enclosed message re-serialised by Python email (policy SMTP, CRLF line "
        "breaks) because its stored bytes could not be located; may differ from the source bytes"
    ),
}
# Apple Mail .emlx trailer (XML property list of Mail flags/dates/ids); larger trailers are hashed only.
EMLX_TRAILER_PARSE_LIMIT = 1024 * 1024
EMLX_METADATA_ITEM_LIMIT = 200
EMLX_METADATA_TOTAL_ITEM_LIMIT = 10_000
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SUBJECT_RE = re.compile(rb"(?:Subject|SUBJECT)\s*:\s*([^\r\n]{1,240})")
EMAIL_REQUIRED_TOOLS_BY_FORMAT = {
    "pst": ["libpff/pffexport", "readpst", "Outlook/Microsoft Purview export"],
    "ost": ["libpff/pffexport", "Outlook cached mailbox export", "Microsoft Purview export"],
    "msg": ["libpff/pffexport", "Outlook MSG export", "MAPI property decoder"],
    "mbox": ["python-email", "Thunderbird or vendor MBOX ground truth"],
    "eml": ["python-email", "ground-truth EML fixture"],
    "emlx": ["python-email", "Apple Mail envelope/index ground truth"],
    "maildir": ["python-email", "Maildir folder-state ground truth"],
}


CACHE_LIKE_DIRS = frozenset({"cache", "cache2", "code cache", "gpucache", "inetcache", "temp", "tmp", "winsxs", "entries"})
HEX_ENTRY_NAME = re.compile(r"^[0-9A-Fa-f]{16,}$")
