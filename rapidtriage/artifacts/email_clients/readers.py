"""Bounded folder walks and SQLite reads of mail client profiles."""

from __future__ import annotations

import os
import re
import sqlite3
import sys
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from ...core.files.recorded_times import file_modified
from ...core.unread_evidence import note_damaged_start
from .constants import (
    MAX_SQLITE_BYTES,
    MAX_SQLITE_ROWS,
    MAX_WALK_FILES,
    NON_MBOX_SUFFIXES,
    SQLITE_HEADER,
)


def _path_key(path: Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def is_extensionless_mbox(path: Path) -> bool:
    """A Thunderbird-style mbox: no ``.msf``/known suffix, and a ``<name>.msf`` pair or a ``From `` first line."""
    if path.suffix.lower() in NON_MBOX_SUFFIXES or path.name.lower().endswith(".msf"):
        return False
    try:
        if path.with_name(path.name + ".msf").is_file():
            return True
        with path.open("rb") as handle:
            return handle.read(5) == b"From "
    except OSError:
        return False


# --- module helpers -------------------------------------------------------------------------------


def _child_dirs(directory: Path) -> list[Path]:
    """Sub-folders of ``directory`` (none when it does not exist); an unreadable folder raises."""
    if not directory.is_dir():
        return []
    return sorted((item for item in directory.iterdir() if item.is_dir()), key=lambda item: item.name.lower())


def _existing_dir(directory: Path) -> list[Path]:
    return [directory] if directory.is_dir() else []


def _walk(root: Path, limit: int = MAX_WALK_FILES) -> Iterator[Path]:
    count = 0
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        # WHY: paths made from ``root`` keep the link rule of the evidence walks, which os.walk does not have.
        base = root / os.path.relpath(directory, root)
        dirnames[:] = sorted((name for name in dirnames if (base / name).is_dir()), key=str.lower)
        for name in sorted(filenames, key=str.lower):
            yield base / name
            count += 1
            if count >= limit:
                return


def _mbox_files(server_dir: Path) -> list[Path]:
    return [path for path in _walk(server_dir) if is_extensionless_mbox(path)]


def _folder_name(server_dir: Path, mbox: Path) -> str:
    parts = list(mbox.relative_to(server_dir).parts)
    return "/".join(part[:-4] if part.lower().endswith(".sbd") else part for part in parts)


def _server_directories(accounts: Iterable[Mapping[str, object]]) -> dict[str, str]:
    """``"imapmail/<dir>"`` → account label, from ``directory-rel`` (``[ProfD]ImapMail/host``) or ``directory``."""
    mapping: dict[str, str] = {}
    for account in accounts:
        directory = str(account.get("server_directory") or "").replace("\\", "/")
        if not directory:
            continue
        directory = directory.removeprefix("[ProfD]")
        parts = [part for part in directory.split("/") if part]
        if len(parts) >= 2:
            mapping[f"{parts[-2]}/{parts[-1]}".lower()] = str(account.get("account") or parts[-1])
    return mapping


def _presence(root: Path, names: Iterable[str]) -> list[dict[str, object]]:
    listed: list[dict[str, object]] = []
    for name in names:
        try:
            stat_result = (root / name).stat()
        except OSError:
            continue
        listed.append(
            {
                "name": name,
                "bytes": stat_result.st_size,
                **file_modified(root / name, stat_result).fields("modified"),
                "content_read": False,
            }
        )
    return listed


def _read_text(path: Path, limit: int) -> str:
    with path.open("rb") as handle:
        data = handle.read(limit)
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def _sqlite_ok(path: Path) -> bool:
    try:
        if path.stat().st_size > MAX_SQLITE_BYTES:
            return False
        with path.open("rb") as handle:
            if handle.read(16) == SQLITE_HEADER:
                return True
    except OSError:
        return False
    note_damaged_start(path)
    return False


def _tables(connection: sqlite3.Connection) -> dict[str, str]:
    connection.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
    names = [str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    return {name.lower(): name for name in names if re.fullmatch(r"[A-Za-z0-9_]+", name)}


def _gloda_texts(connection: sqlite3.Connection, table: str, messages: list[dict[str, object]]) -> dict[str, dict[str, object]]:
    """Gloda texts for the selected messages, keyed by docid and limited to 4,000 body characters each."""
    columns = {str(row[1]).lower() for row in connection.execute(f'PRAGMA table_info("{table}")').fetchall()}
    wanted = [name for name in ("c1subject", "c2attachmentnames", "c3author", "c4recipients") if name in columns]
    body = ", substr(c0body, 1, 4000) AS c0body, length(c0body) AS body_length" if "c0body" in columns else ""
    select = ", ".join(["docid", *wanted]) + body
    ids = [row["id"] for row in messages if row.get("id") is not None]
    texts = {}
    # Each batch scans the entire text table when docid has no index. Only the ids need placeholders.
    batch_size = max(1, connection.getlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER)) if sys.version_info >= (3, 11) else 999
    for start in range(0, len(ids), batch_size):
        batch = ids[start : start + batch_size]
        markers = ", ".join("?" for _ in batch)
        cursor = connection.execute(f'SELECT {select} FROM "{table}" WHERE docid IN ({markers}) LIMIT {len(batch)}', batch)
        names = [str(item[0]).lower() for item in cursor.description or ()]
        texts.update({str(row[0]): dict(zip(names, row, strict=False)) for row in cursor})
    return texts


def _rows(connection: sqlite3.Connection, table: str, limit: int = MAX_SQLITE_ROWS) -> list[dict[str, object]]:
    cursor = connection.execute(f'SELECT * FROM "{table}" LIMIT ?', (limit,))
    names = [str(item[0]).lower() for item in cursor.description or ()]
    return [dict(zip(names, row, strict=False)) for row in cursor.fetchall()]
