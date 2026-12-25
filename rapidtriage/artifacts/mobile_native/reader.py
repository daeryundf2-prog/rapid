"""One opened source: its private copy, its tables, and the rows built from them."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path

from ...core import collection_index
from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from .._shared import quote_sqlite_identifier, read_hashed_source
from .constants import MAX_FILE_BYTES, MAX_ROWS_PER_TABLE, PARSER, PARSER_VERSION
from .sources import NativeSource
from .times import TimeCell
from .wal_check import wal_problem


class UnknownSchemaError(Exception):
    """The file opened, but it holds none of the tables this reader knows."""


class SourceFile:
    """Row builder of one source. ``base`` holds what every row of the source cites."""

    def __init__(self, source: NativeSource, walk_root: Path, shared: dict[tuple[str, Path], object] | None = None) -> None:
        self.source = source
        # WHY: evidence completeness: What an earlier source of the same phone told: its installed packages, the names of its WhatsApp contacts.
        self.shared: dict[tuple[str, Path], object] = {} if shared is None else shared
        self._data: bytes | None = None
        self.counts: Counter[str] = Counter()
        self.direction_counts: Counter[str] = Counter()
        self.duplicate_count = 0
        self.mirrored_count = 0
        self.truncated: dict[str, int] = {}
        self.unread_tables: dict[str, int] = {}
        self.skipped: Counter[str] = Counter()
        # WHY: evidence completeness: Columns a reader cannot do without that this database lacks, by table.
        self.missing_columns: dict[str, list[str]] = {}
        self.wal_problem = ""
        try:
            device = source.device_root.relative_to(walk_root).as_posix() or "."
        except ValueError:
            device = str(source.device_root)
        self.base: dict[str, object] = {
            "parser": PARSER,
            "parser_version": PARSER_VERSION,
            "coverage_status": "parsed",
            "platform": source.platform,
            "mobile_acquisition_root": device,
            "mobile_acquisition_root_kind": source.root_kind,
            "source_path": str(source.path),
            "source_logical_path": source.logical_path,
            "source_role": source.role,
            "reportability": "triage",
            "validation_required": True,
        }
        if source.android_user:
            self.base["android_user"] = source.android_user

    def row(
        self,
        artifact_type: str,
        *,
        table: str,
        row_id: object,
        time: TimeCell | None = None,
        time_column: str = "",
        time_kind: str = "",
        **values: object,
    ) -> ArtifactRecord:
        time = time or TimeCell()
        details: dict[str, object] = {
            **self.base,
            "source_table": table,
            "source_row_id": row_id,
            "timestamp": time.iso,
            "timestamp_kind": time_kind if time.iso else "",
        }
        if time.iso:
            details["timestamp_timezone"] = "UTC"
        if time.raw is not None:
            details.update({"timestamp_raw": time.raw, "timestamp_encoding": time.encoding, "timestamp_source": f"column:{time_column}"})
        if time.status:
            details["timestamp_status"] = time.status
        details.update({key: value for key, value in values.items() if value is not None})
        return ArtifactRecord(PARSER, artifact_type, str(self.source.path), True, details)

    def read_bytes(self, source_format: str) -> bytes:
        if self._data is None:
            self._data, hashes = read_hashed_source(self.source.path, retain=MAX_FILE_BYTES)
            self.base["source_hashes"] = hashes
        self.base["source_format"] = source_format
        return self._data


class Database(SourceFile):
    """A :class:`SourceFile` opened as SQLite."""

    connection: sqlite3.Connection

    @contextmanager
    def opened(self) -> Iterator[Database]:
        copy = DatabaseCopy()
        with _source_copy(self.source) as path, open_sqlite_snapshot(path, database_copy=copy) as connection:
            self.connection = connection
            self.tables = {
                str(row[0]).lower(): str(row[0])
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
            self._columns: dict[str, dict[str, str]] = {}
            self.wal_problem = wal_problem(copy.path) if copy.path is not None else ""
            self.base.update({"source_format": "sqlite", "source_hashes": dict(copy.hashes), **copy.citation()})
            yield self

    def has(self, *tables: str) -> bool:
        return all(table.lower() in self.tables for table in tables)

    def require(self, *tables: str) -> None:
        if not self.has(*tables):
            raise UnknownSchemaError(", ".join(table for table in tables if not self.has(table)))

    def columns(self, table: str) -> dict[str, str]:
        """Lower-case column name -> name as written."""
        name = self.tables.get(table.lower())
        if name is None:
            return {}
        if name not in self._columns:
            self._columns[name] = {
                str(row[1]).lower(): str(row[1])
                for row in self.connection.execute(f"PRAGMA table_info({quote_sqlite_identifier(name)})")
            }
        return self._columns[name]

    def select(
        self, table: str, wanted: Sequence[str], *, needed: Sequence[str] = (), limit: int = MAX_ROWS_PER_TABLE
    ) -> Iterator[dict[str, object]]:
        """Rows by rowid with every wanted column; a column this schema version lacks is None. ``rowid`` is always there.

        ``needed`` names the columns every known version has: one that is missing means an unknown version, whose rows are
        read but reported as partial. The newest rows are kept when a table holds more than ``limit``.
        """
        name = self.tables.get(table.lower())
        if name is None:
            return
        present = self.columns(table)
        if missing := [column for column in needed if column.lower() not in present]:
            self.missing_columns[name] = missing
            self.base["coverage_status"] = "partial"
        fields = [column for column in wanted if column.lower() in present]
        quoted = quote_sqlite_identifier(name)
        keys = self._row_keys(name)
        listed = ", ".join(quote_sqlite_identifier(column) for column in [*keys, *(present[column.lower()] for column in fields)])
        order = ", ".join(quote_sqlite_identifier(column) for column in keys)
        if keys == ["rowid"]:
            listed, order = listed.replace('"rowid"', "rowid", 1), "rowid"
        total = int(self.connection.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0])
        offset = max(0, total - limit)
        if offset:
            self.truncated[name] = total
        empty = dict.fromkeys(wanted)
        for row in self.connection.execute(f"SELECT {listed} FROM {quoted} ORDER BY {order} LIMIT -1 OFFSET {offset}"):
            cells = tuple(row)
            key = cells[0] if len(keys) == 1 else "|".join(map(str, cells[: len(keys)]))
            yield {**empty, **dict(zip(fields, cells[len(keys) :], strict=True)), "rowid": key}

    def _row_keys(self, name: str) -> list[str]:
        """``rowid``, or the primary key of a ``WITHOUT ROWID`` table, which has none."""
        quoted = quote_sqlite_identifier(name)
        try:
            self.connection.execute(f"SELECT rowid FROM {quoted} LIMIT 0")
        except sqlite3.OperationalError:
            key = sorted((row[5], str(row[1])) for row in self.connection.execute(f"PRAGMA table_info({quoted})") if row[5])
            if key:
                return [column for _position, column in key]
            raise
        return ["rowid"]

    def count(self, table: str) -> int:
        name = self.tables.get(table.lower())
        return 0 if name is None else int(self.connection.execute(f"SELECT COUNT(*) FROM {quote_sqlite_identifier(name)}").fetchone()[0])


@contextmanager
def _source_copy(source: NativeSource) -> Iterator[Path]:
    """The database path to open. A backup stores database and WAL under unrelated names; they are copied side by side."""
    if source.wal_path is None:
        yield source.path
        return
    with tempfile.TemporaryDirectory(
        prefix="rapidtriage-mobile-", dir=collection_index.snapshot_scratch_directory(source.path)
    ) as folder:
        target = Path(folder) / Path(source.logical_path).name
        for origin, copy in ((source.path, target), (source.wal_path, target.with_name(target.name + "-wal"))):
            with collection_index.open_content(origin) as stream, copy.open("wb") as handle:
                shutil.copyfileobj(stream, handle)
        yield target


def text_of(value: object, limit: int | None = None) -> str:
    """Text of a cell; bytes are decoded as UTF-8 and None is empty."""
    if value is None:
        return ""
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    return text if limit is None else text[:limit]


def integer(value: object) -> int | None:
    try:
        return None if value is None else int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError):
        return None


def filled(values: Mapping[str, object]) -> dict[str, object]:
    """The entries that say something, for a compact ``raw_fields``."""
    return {
        key: (f"<{len(value)} bytes>" if isinstance(value, bytes) else value)
        for key, value in values.items()
        if value not in (None, "")
    }


def distinct(values: Sequence[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))
