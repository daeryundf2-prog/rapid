"""Browser value readers, hashes and paths."""

from __future__ import annotations

import datetime as dt
import hashlib
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.sqlite_snapshot import DatabaseCopy
from ....core.stream_digest import update_digests
from ..common import evidence_profile_folder
from .constants import MAX_BROWSER_DEEP_FILE_HASH_BYTES

CHROMIUM_TIME_PARSER_VERSION = "chromium-time-v2"
SQLITE_HEADER = b"SQLite format 3\x00"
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
WEBKIT_UNIX_OFFSET_SECONDS = 11_644_473_600
UNIX_2100_SECONDS = 4_102_444_800
WEBKIT_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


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


def browser_unique_preserve_order(values: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        unique.append(value)
    return unique


def windows_browser_user_profile(path: Path, *, root: Path) -> dict[str, object]:
    """Evidence user of ``path``; a profile folder of the host that only holds the evidence copy is not one."""
    source = path.resolve()
    profile_root = evidence_profile_folder(source, root.resolve())
    if profile_root is not None:
        return {
            "profile_name": profile_root.name,
            "profile_root": str(profile_root),
            "relative_path": str(source.relative_to(profile_root)),
            "attribution_basis": "path-under-users-profile",
            "root": str(root.resolve()),
            "validation_required": True,
        }
    return {
        "profile_name": "",
        "profile_root": "",
        "relative_path": str(path),
        "attribution_basis": "not-under-users-profile",
        "root": str(root.resolve()),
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
    return _unhashed_browser_file(path, size)


def browser_database_citation(path: Path, database_copy: DatabaseCopy) -> dict[str, object]:
    """``source_hashes`` of the copy the rows were read from, and ``source_snapshot`` when a WAL was read too.

    Without a copy (not SQLite, or the snapshot failed) no row was read and the file itself is hashed.
    """
    if not database_copy.hashes:
        hashes = safe_browser_file_hashes(path)
    elif database_copy.size > MAX_BROWSER_DEEP_FILE_HASH_BYTES:
        hashes = _unhashed_browser_file(path, database_copy.size)
    else:
        hashes = dict(database_copy.hashes)
    return {"source_hashes": hashes, **database_copy.citation()}


def _unhashed_browser_file(path: Path, size: int) -> dict[str, str]:
    return {
        "md5": "",
        "sha1": "",
        "sha256": "",
        "hash_status": "deferred-large-browser-file" if size > MAX_BROWSER_DEEP_FILE_HASH_BYTES else "unavailable",
        "path_sha256": hashlib.sha256(str(path.resolve()).encode("utf-8", "surrogatepass")).hexdigest(),
    }


def _resolved_browser_path(path: str) -> str:
    return str(Path(path).resolve())


def relative_profile_path(profile_dir: Path, source: Path) -> str:
    try:
        return str(source.relative_to(profile_dir))
    except ValueError:
        return source.name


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


def file_hashes(path: Path) -> dict[str, str]:
    digests = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with path.open("rb") as handle:
        update_digests(handle, *digests.values())
    return {name: digest.hexdigest() for name, digest in digests.items()}


def sqlite_table_exists(connection: sqlite3.Connection, table_name: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ? COLLATE NOCASE LIMIT 1",
        (table_name,),
    ).fetchone()
    return row is not None


def sqlite_table_columns(connection: sqlite3.Connection, table_name: str) -> set[str]:
    return {str(row[1]).lower() for row in connection.execute(f"PRAGMA table_info({table_name})")}


def column_or_null(columns: set[str], name: str) -> str:
    if name.lower() in columns:
        return name
    return f"NULL AS {name}"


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


def browser_flag(value: object) -> bool | None:
    return {0: False, 1: True}.get(browser_int(value))


def column_presence(columns: set[str], name: str) -> str:
    return f"length({name}) > 0" if name in columns else "NULL"


def row_number(value: object) -> int | None:
    """Row id of a table; None for a cell that holds no whole number."""
    return value if isinstance(value, int) else browser_int(value)


def epoch_offset_to_iso(epoch: dt.datetime, value: object, unit: dt.timedelta) -> str | None:
    """``epoch`` plus a positive whole number of ``unit``, integer math only; None when absent or out of range."""
    number = browser_int(value)
    if number is None or number <= 0:
        return None
    try:
        return (epoch + number * unit).isoformat()
    except OverflowError:
        return None


def webkit_micros_to_iso(value: object) -> str | None:
    """WebKit/Chromium microseconds since 1601-01-01 UTC, integer math only."""

    return epoch_offset_to_iso(WEBKIT_EPOCH, value, dt.timedelta(microseconds=1))


def chromium_time_to_iso(value: object) -> str | None:
    """A Chromium time from a column that earlier schemas filled with Unix seconds (``Time::ToTimeT``).

    WHY: evidence: ``logins.date_created`` held seconds up to schema 8 (login_database.cc), and ``favicon_bitmaps.last_updated``
    of icons stored before schema 6 still does, beside newer rows (UpgradeToVersion6 of thumbnail_database.cc copies them).
    The size tells the unit: as microseconds since 1601 every number of seconds up to 2100 lies in the first 70 minutes of 1601."""
    number = browser_int(value)
    if number is not None and number < UNIX_2100_SECONDS:
        return unix_seconds_to_iso(number)
    return webkit_micros_to_iso(number)


def unix_micros_to_iso(value: object) -> str | None:
    return epoch_offset_to_iso(UNIX_EPOCH, value, dt.timedelta(microseconds=1))


def unix_seconds_to_iso(value: object) -> str | None:
    return epoch_offset_to_iso(UNIX_EPOCH, value, dt.timedelta(seconds=1))


def unix_millis_to_iso(value: object) -> str | None:
    """Milliseconds since 1970-01-01 UTC (JavaScript ``Date.now()``), as used by
    the Firefox ``downloads/metaData`` annotation ``endTime``."""

    return epoch_offset_to_iso(UNIX_EPOCH, value, dt.timedelta(milliseconds=1))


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


def select_columns(connection: sqlite3.Connection, table: str, wanted: Sequence[str]) -> str:
    present = sqlite_table_columns(connection, table)
    return ", ".join(column_or_null(present, name) for name in wanted)


def first_existing(paths: Sequence[Path]) -> Path | None:
    for path in paths:
        if path.is_file():
            return path
    return None
