"""Google Docs stubs and Google Drive account hints."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Mapping, Sequence

from ..url_redaction import redact_url
from .constants import (
    BARE_DRIVE_RE,
    EMAIL_RE,
    GOOGLE_APPS_MIME_PREFIX,
    GOOGLE_DOC_ID_RE,
    GOOGLE_DOC_LABELS,
    GOOGLE_DOC_URL_PATHS,
)
from .sqlite_schema import find_column, quote_identifier
from .values import CloudSyncParseError, decode_text, scalar


def google_doc_fields(mime_type: object = None, item_id: object = None, *, doc_type: str = "") -> dict[str, object]:
    """``google_doc_type`` / label / document URL of a Google-native item (R5 L3); empty for other items."""
    kind = doc_type
    if not kind and isinstance(mime_type, str) and mime_type.startswith(GOOGLE_APPS_MIME_PREFIX):
        kind = mime_type[len(GOOGLE_APPS_MIME_PREFIX) :].strip()
    if not kind:
        return {}
    fields: dict[str, object] = {"google_doc_type": kind, "google_doc_type_label": GOOGLE_DOC_LABELS.get(kind, kind)}
    path = GOOGLE_DOC_URL_PATHS.get(kind)
    if path and isinstance(item_id, str) and GOOGLE_DOC_ID_RE.fullmatch(item_id):
        fields["google_doc_url"] = f"https://docs.google.com/{path}/d/{item_id}"
    return fields


def parse_google_stub(data: bytes) -> dict[str, object]:
    """Fields of a Google Docs stub JSON (``url``, ``doc_id``, ``email``, ``resource_id``); never ``resource_key``."""
    try:
        payload = json.loads(decode_text(data))
    except ValueError as exc:
        raise CloudSyncParseError(f"Google 문서 바로가기 JSON이 아닙니다: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise CloudSyncParseError("Google 문서 바로가기 JSON이 객체가 아닙니다")
    doc_id = payload.get("doc_id")
    resource_id = payload.get("resource_id")
    if not isinstance(doc_id, str) and isinstance(resource_id, str) and ":" in resource_id:
        doc_id = resource_id.split(":", 1)[1]
    url = payload.get("url")
    email = payload.get("email")
    return {
        "doc_id": doc_id if isinstance(doc_id, str) and GOOGLE_DOC_ID_RE.fullmatch(doc_id) else None,
        # R5 review: ``resourcekey`` / token query values and userinfo never leave the stub (any stub type).
        "stub_url": redact_url(url) if isinstance(url, str) and url.startswith("https://") else None,
        "email": email if isinstance(email, str) and EMAIL_RE.fullmatch(email) else None,
        "resource_key_present": bool(payload.get("resource_key")),
    }


def google_account_hints(connection: sqlite3.Connection, tables: Mapping[str, Sequence[str]]) -> tuple[list[str], list[str]]:
    """E-mail addresses and sync-root paths from DriveFS / Backup and Sync key-value and root tables (bounded)."""
    emails: list[str] = []
    roots: list[str] = []
    for table, columns in tables.items():
        lowered = table.lower()
        # Backup and Sync ``data``: ``entry_key`` names the setting, ``data_key`` is the literal "value".
        key_col = find_column(columns, "entry_key", "data_key", "property", "key", "name")
        value_col = find_column(columns, "data_value", "value")
        if lowered in ("data", "properties", "property", "preferences", "settings") and key_col and value_col:
            for key, value in connection.execute(
                f"SELECT {quote_identifier(key_col)}, {quote_identifier(value_col)} FROM {quote_identifier(table)} LIMIT 2000"
            ):
                text = str(scalar(value) or "")
                key_text = str(key or "").lower()
                if "email" in key_text or "account" in key_text:
                    emails.extend(email for email in EMAIL_RE.findall(text) if email not in emails)
                if ("root" in key_text or "path" in key_text) and re.match(r"^(?:[A-Za-z]:\\|\\\\\?\\|/)", text):
                    cleaned = text.removeprefix("\\\\?\\")
                    if cleaned not in roots and not BARE_DRIVE_RE.match(cleaned):
                        roots.append(cleaned)
        if lowered == "roots":
            path_cols = [column for column in columns if "path" in column.lower()]
            account_cols = [column for column in columns if "account" in column.lower() or "email" in column.lower()]
            selected = path_cols + account_cols
            if selected:
                for row in connection.execute(
                    f"SELECT {', '.join(quote_identifier(name) for name in selected)} FROM {quote_identifier(table)} LIMIT 200"
                ):
                    for name, value in zip(selected, row):
                        text = str(scalar(value) or "")
                        if name in account_cols:
                            emails.extend(email for email in EMAIL_RE.findall(text) if email not in emails)
                        elif re.match(r"^(?:[A-Za-z]:\\|\\\\\?\\|/)", text):
                            cleaned = text.removeprefix("\\\\?\\")
                            if cleaned not in roots and not BARE_DRIVE_RE.match(cleaned):
                                roots.append(cleaned)
    return emails[:10], roots[:10]
