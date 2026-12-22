"""Mail formats, bounds, readiness wording and trusted-tool names."""

from __future__ import annotations

import re

PROVIDER_NAME = "email-artifacts"
PARSER_VERSION = "email-artifacts-v2"
FUNCTIONAL_SOURCE_BATCH_ID = "commercial-uplift-046-050"
EMAIL_SUFFIXES = {".eml", ".emlx", ".mbox", ".msg", ".pst", ".ost"}
MAX_MBOX_MESSAGES = 200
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
# R5 L1: an extensionless mbox (Thunderbird folder copied outside a profile) is parsed up to this size;
# a larger one gets the bounded container string inventory instead of a whole-file read.
MAX_EXTENSIONLESS_MBOX_BYTES = 256 * 1024 * 1024
CONTAINER_SCAN_LIMIT = 16 * 1024 * 1024
MAX_CONTAINER_CANDIDATES = 200
EMAIL_ATTACHMENT_PREVIEW_BYTES = 64
# RFC 2046 5.2.1: an enclosed message (forward-as-attachment, bounce original) is its own message.
# Its text and attachments are attributed to that attachment entry, never to the enclosing message.
ENCLOSED_MESSAGE_TYPES = frozenset({"message/rfc822", "message/global"})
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
EMAIL_NATIVE_CAPABILITIES = {
    "eml_header_body_attachment_metadata": True,
    "mbox_bounded_message_parse": True,
    "pst_ost_msg_bounded_string_inventory": True,
    "source_hashing": True,
    "native_pst_ost_msg_object_decode": False,
    "folder_hierarchy_decode": False,
    "deleted_item_recovery": False,
    "conversation_thread_reconstruction": False,
    "broad_mailbox_known_answer_corpus": False,
}
EMAIL_REPORT_GRADE_BLOCKERS = [
    "native-pst-ost-msg-object-decoding-not-implemented",
    "folder-hierarchy-and-message-flags-not-implemented",
    "deleted-item-recovery-not-implemented",
    "conversation-threading-and-dedup-validation-required",
    "broad-mailbox-known-answer-corpus-required",
]
EMAIL_REPORT_GRADE_VALIDATION_PLAN_VERSION = "email-report-grade-validation-plan-v1"
EMAIL_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "trusted-email-mailbox-export-native-diff-required",
    "native-mapi-object-decoding-or-trusted-export-required",
    "deleted-item-recovery-corpus-required",
    "thread-dedup-timezone-corpus-required",
    "attachment-byte-validation-required",
    "auth-signature-crypto-validation-required",
    "privilege-scope-review-required",
    "independent-mailbox-review-required",
]
EMAIL_TRUSTED_DIFF_BLOCKER = "email-mailbox-trusted-diff-required"
EMAIL_TRUSTED_DIFF_TOOLS = {
    "libpff",
    "pffexport",
    "readpst",
    "outlook-export",
    "microsoft-purview-export",
    "thunderbird-export",
    "eml-ground-truth",
    "mbox-ground-truth",
    "maildir-ground-truth",
    "vendor-mailbox-export",
}
EMAIL_QC_PREP_ITEM_NUMBER = 42
EMAIL_QC_PREP_GOAL = (
    "Add PST/OST mailbox parsing depth for folders, messages, attachments, deleted items, headers, and threading."
)
EMAIL_QC_PREP_CONTRACT = {
    "item_number": EMAIL_QC_PREP_ITEM_NUMBER,
    "goal": EMAIL_QC_PREP_GOAL,
    "implemented_outputs": [
        "EML/EMLX/MBOX/Maildir message parsing with hashes, headers, body hash, attachments, and citation manifest",
        "PST/OST/MSG bounded mailbox inventory with candidate folders, subjects, email addresses, attachments, and source viewer locator",
        "Mailbox strategy, reportability decision, attachment locator profile, and trusted-diff blocker metadata",
    ],
    "commercial_blockers": [
        "native PST/OST/MSG MAPI object decode",
        "folder hierarchy, message flags, deleted/recoverable items, and corrupt-store recovery",
        "conversation threading/deduplication and attachment byte validation",
        "trusted libpff/readpst/Outlook/Purview diff plus broad mailbox known-answer corpus",
    ],
}
EMAIL_FORMAT_PROFILES = {
    "eml": {
        "family": "internet-message",
        "support_tier": "parsed-triage",
        "native_decode": True,
        "known_gaps": ["mime-edge-cases", "dkim-arc-smime-openpgp-validation", "thread-graph-validation"],
    },
    "emlx": {
        "family": "apple-mail-message",
        "support_tier": "parsed-triage",
        "native_decode": True,
        "known_gaps": ["apple-envelope-index-correlation", "attachment-folder-correlation", "thread-graph-validation"],
    },
    "mbox": {
        "family": "unix-mailbox",
        "support_tier": "bounded-parse",
        "native_decode": True,
        "known_gaps": ["message-boundary-edge-cases", "large-mailbox-pagination", "thread-graph-validation"],
    },
    "maildir": {
        "family": "maildir-message",
        "support_tier": "parsed-triage",
        "native_decode": True,
        "known_gaps": ["maildir-flag-semantics", "folder-state-correlation", "thread-graph-validation"],
    },
    "pst": {
        "family": "mapi-container",
        "support_tier": "bounded-string-inventory",
        "native_decode": False,
        "known_gaps": ["folder-tree", "message-flags", "deleted-items", "corrupt-store-recovery", "attachments"],
    },
    "ost": {
        "family": "exchange-cache",
        "support_tier": "bounded-string-inventory",
        "native_decode": False,
        "known_gaps": ["server-sync-state", "folder-tree", "deleted-items", "conversion-differences", "attachments"],
    },
    "msg": {
        "family": "mapi-message",
        "support_tier": "bounded-string-inventory",
        "native_decode": False,
        "known_gaps": ["mapi-properties", "embedded-attachments", "rtf-body", "recipient-tables"],
    },
}
EMAIL_MAILBOX_STRATEGY_TRACKS = {
    "eml": "mime-message-parse-known-answer-validation",
    "emlx": "apple-mail-message-plus-envelope-index-validation",
    "mbox": "bounded-mbox-parse-threading-validation",
    "maildir": "maildir-message-folder-state-validation",
    "pst": "pst-libpff-or-outlook-export-diff-required",
    "ost": "ost-libpff-or-outlook-export-diff-required",
    "msg": "msg-mapi-property-export-diff-required",
}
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
