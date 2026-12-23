"""Source digests and small text, time and SQLite cell readers."""

from __future__ import annotations

import datetime as dt
import re
import sqlite3
from collections.abc import Iterable, Sequence
from pathlib import Path

from ...core.sqlite_snapshot import DatabaseCopy
from ...core.submission import compute_hashes
from .._shared import normalize_key, quote_sqlite_identifier, sha256_text
from .constants import LARGE_FILE_HASH_DEFER_BYTES

W3CDTF_ZONE_RE = re.compile(r"(?:Z|[+-]\d{2}:?\d{2})$")


def seconds_to_iso_duration(seconds: int) -> str:
    hours, remainder = divmod(max(0, int(seconds)), 3600)
    minutes, secs = divmod(remainder, 60)
    return f"PT{hours}H{minutes}M{secs}S"


def filetime_to_iso(value: int) -> str:
    """FILETIME (100 ns since 1601-01-01 UTC) to ISO-8601 UTC using integer math."""
    if not value or value < 0:
        return ""
    try:
        moment = FILETIME_EPOCH + dt.timedelta(microseconds=value // 10)
    except OverflowError:
        return ""
    if not 1970 <= moment.year <= 2200:
        return ""
    return moment.isoformat()


FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
CODEPAGE_NAMES = {949: "cp949", 1252: "cp1252", 65001: "utf-8", 1200: "utf-16le", 932: "cp932", 936: "gbk", 950: "cp950"}


def decode_ansi_text(raw: bytes, codepage: int | None = None) -> str:
    raw = raw.split(b"\x00", 1)[0]
    encodings: list[str] = []
    if codepage and CODEPAGE_NAMES.get(codepage):
        encodings.append(CODEPAGE_NAMES[codepage])
    encodings.extend(["utf-8", "cp949"])
    for encoding in encodings:
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("cp949", errors="replace")


def sqlite_count_rows(connection: sqlite3.Connection, table_name: str) -> int | None:
    try:
        row = connection.execute(f"SELECT COUNT(*) AS count FROM {quote_sqlite_identifier(table_name)}").fetchone()
    except sqlite3.Error:
        return None
    return int(row["count"] or 0) if row is not None else None


def sqlite_table_columns(connection: sqlite3.Connection, table_name: str) -> list[str]:
    rows = connection.execute(f"PRAGMA table_info({quote_sqlite_identifier(table_name)})").fetchall()
    return [str(row[1]) for row in rows]


def sqlite_rows_query(table_name: str, columns: Iterable[str]) -> str:
    """Query for ``rowid`` and the named columns, each once, with the row limit as its parameter."""
    selected = ", ".join(quote_sqlite_identifier(column) for column in dict.fromkeys(columns) if column)
    return f"SELECT rowid, {selected} FROM {quote_sqlite_identifier(table_name)} LIMIT ?"


def safe_source_hashes(path: Path) -> dict[str, str]:
    stat_result = safe_stat(path)
    size = int(stat_result.get("size", 0) or 0)
    if size and size <= LARGE_FILE_HASH_DEFER_BYTES:
        try:
            hashes = compute_hashes(path)
        except OSError:
            hashes = {}
        if hashes:
            return hashes
    return unhashed_source_hashes(path, size)


def database_citation(path: Path, database_copy: DatabaseCopy) -> dict[str, object]:
    """``source_hashes`` of the copy the rows were read from, and ``source_snapshot`` when a WAL was read too.

    Without a copy (not SQLite, or the snapshot failed) no row was read and the file itself is hashed.
    """
    if not database_copy.hashes:
        hashes = safe_source_hashes(path)
    elif database_copy.size > LARGE_FILE_HASH_DEFER_BYTES:
        hashes = unhashed_source_hashes(path, database_copy.size)
    else:
        hashes = dict(database_copy.hashes)
    return {"source_hashes": hashes, **database_copy.citation()}


def unhashed_source_hashes(path: Path, size: int) -> dict[str, str]:
    return {
        "md5": "",
        "sha1": "",
        "sha256": "",
        "hash_status": "deferred-large-file" if size > LARGE_FILE_HASH_DEFER_BYTES else "unavailable",
        "path_sha256": sha256_text(str(path.resolve())),
    }


def safe_stat(path: Path) -> dict[str, object]:
    try:
        stat_result = path.stat()
    except OSError:
        return {"size": 0, "modified_at": ""}
    return {
        "size": int(stat_result.st_size),
        "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, tz=dt.timezone.utc).isoformat(),
    }


def first_regex_match(value: str, pattern: re.Pattern[str]) -> str:
    match = pattern.search(value)
    return match.group(0) if match else ""


def first_matching_column(columns: Sequence[str], names: Sequence[str]) -> str:
    by_normalized = {normalize_key(column): column for column in columns}
    for name in names:
        column = by_normalized.get(normalize_key(name))
        if column:
            return column
    for normalized_name in names:
        wanted = normalize_key(normalized_name)
        for column in columns:
            if wanted in normalize_key(column):
                return column
    return ""


def unique_values(values: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for value in values:
        cleaned = " ".join(str(value).split()).strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        output.append(cleaned)
    return output


def optional_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def boolish(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() in {"1", "true", "yes", "y", "deleted"}


def normalize_sqlite_time(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 10_000_000_000_000:
            number = number / 1_000_000
        elif number > 10_000_000_000:
            number = number / 1000
        try:
            return dt.datetime.fromtimestamp(number, dt.timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return str(value)
    return str(value)


def redact_note_preview(text: str) -> str:
    preview = " ".join(text.split())[:1200]
    return preview
