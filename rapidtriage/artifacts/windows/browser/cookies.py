"""Chromium and Firefox cookie rows without cookie values."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..browser_analytics import (
    ANALYTICS_COOKIE_NAMES,
    ANALYTICS_PARSER,
    ANALYTICS_PARSER_VERSION,
    CLIENT_ID_POLICY,
    analytics_row_time,
    parse_analytics_cookie,
)
from .row_records import BrowserRowContext, browser_row_record
from .values import (
    browser_flag,
    browser_int,
    column_or_null,
    sqlite_table_columns,
    sqlite_table_exists,
    unix_micros_to_iso,
    unix_millis_to_iso,
    unix_seconds_to_iso,
    webkit_micros_to_iso,
)

CHROMIUM_COOKIE_SAMESITE = {-1: "UNSPECIFIED", 0: "NO_RESTRICTION", 1: "LAX", 2: "STRICT"}
# moz_cookies.sameSite: 0 = none, 1 = lax, 2 = strict (Chromium numbers the same
# way, so the rendered name matches the Chromium ``samesite`` column).
FIREFOX_COOKIE_SAMESITE = {0: "NO_RESTRICTION", 1: "LAX", 2: "STRICT"}
FIREFOX_COOKIE_EXPIRY_MILLIS_SCHEMA = 16
BROWSER_COOKIE_VALUE_POLICY = "쿠키 값은 수집하지 않음(존재 여부만 기록)"
MAX_ANALYTICS_COOKIE_ROWS = 20_000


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
        select = ", ".join(column_or_null(columns, name) for name in wanted)
        presence = []
        for name in ("value", "encrypted_value"):
            presence.append(f"length({name}) AS {name}_length" if name in columns else f"0 AS {name}_length")
        records = []
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select}, {', '.join(presence)} FROM cookies ORDER BY creation_utc, rowid"):
            created_at = webkit_micros_to_iso(row["creation_utc"])
            samesite = browser_int(row["samesite"])
            has_expires, expires = browser_int(row["has_expires"]), browser_int(row["expires_utc"])
            if has_expires is None and expires is not None:
                # WHY: schema: cookie databases without has_expires state a session cookie by the expiry 0.
                has_expires = int(expires != 0)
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
                        "session_cookie": {0: True, 1: False}.get(has_expires),
                        "is_secure": browser_flag(row["is_secure"]),
                        "is_httponly": browser_flag(row["is_httponly"]),
                        "is_persistent": browser_flag(row["is_persistent"]),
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
    created = "creationTime" if "creationtime" in columns else "NULL AS creationTime"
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
    ``lastAccessed`` are PRTime (microseconds since 1970), ``expiry`` is Unix
    seconds up to schema version 15 and milliseconds from version 16
    (CookiePersistentStorage.cpp). The cookie value itself is never collected, only its presence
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
        select = ", ".join(column_or_null(columns, name) for name in wanted)
        value_length = "length(value) AS value_length" if "value" in columns else "0 AS value_length"
        order = "creationTime, rowid" if "creationtime" in columns else "rowid"
        schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
        expiry_to_iso = unix_millis_to_iso if schema_version >= FIREFOX_COOKIE_EXPIRY_MILLIS_SCHEMA else unix_seconds_to_iso
        records: list[ArtifactRecord] = []
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select}, {value_length} FROM moz_cookies ORDER BY {order}"):
            created_at = unix_micros_to_iso(row["creationTime"])
            expiry = browser_int(row["expiry"])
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
                        "expires_at": expiry_to_iso(expiry),
                        "session_cookie": not bool(expiry) if expiry is not None else None,
                        "is_secure": browser_flag(row["isSecure"]),
                        "is_httponly": browser_flag(row["isHttpOnly"]),
                        "is_persistent": bool(expiry) if expiry is not None else None,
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
