"""Schema bootstrap and inspection helpers."""

from __future__ import annotations

import datetime as dt
import logging
import sqlite3
import zlib
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from ..evidence_text import json_text
from ..sqlite_files import copy_database, sidecar, sqlite_file_uri
from ..textnorm import normalize_nfc
from .base import (
    CaseDatabaseError,
)
from .constants import (
    ARTIFACT_FTS_SOURCE_VIEW,
    SCHEMA_SQL,
    SCHEMA_SQL_COMPRESSED_ARTIFACTS,
    SCHEMA_VERSION,
)
from .intake import (
    CASE_NUMBER_NOCASE_INDEX,
    CITATION_PREFIX_INDEX,
    apply_intake_schema,
)

LOGGER = logging.getLogger(__name__)
REVIEW_MARK_MIGRATION_COLUMNS = ("assignee", "priority", "due_at", "source_citation_package_json")

# Schema extensions kept in their own modules (e.g. review_schema.py, AXIOM E3):
# WHY: each one also completes an older schema (``_complete_schema``), so it must be idempotent.
_SCHEMA_EXTENSIONS: list[Callable[[sqlite3.Connection], None]] = []


def register_schema_extension(apply: Callable[[sqlite3.Connection], None]) -> None:
    """Make ``apply(connection)`` part of the schema: it runs after the base schema, in registration order."""
    if apply not in _SCHEMA_EXTENSIONS:
        _SCHEMA_EXTENSIONS.append(apply)


def _statements(script: str) -> Iterator[str]:
    """The statements of ``script`` one by one (``executescript`` would commit the open transaction)."""
    pending: list[str] = []
    for line in script.splitlines(keepends=True):
        pending.append(line)
        if ";" in line and sqlite3.complete_statement("".join(pending)):
            yield "".join(pending)
            pending.clear()


def _create_schema(connection: sqlite3.Connection, *, base_sql: str = SCHEMA_SQL) -> None:
    for statement in _statements(base_sql):
        connection.execute(statement)
    ensure_column(connection, "artifact", "data_blob", "BLOB")
    ensure_column(connection, "artifact", "data_codec", "TEXT NOT NULL DEFAULT ''")
    ensure_document_trigram_index(connection)
    ensure_column(connection, "review_mark", "assignee", "TEXT NOT NULL DEFAULT ''")
    ensure_column(connection, "review_mark", "priority", "TEXT NOT NULL DEFAULT 'normal'")
    ensure_column(connection, "review_mark", "due_at", "TEXT NOT NULL DEFAULT ''")
    ensure_column(connection, "review_mark", "source_citation_package_json", "TEXT NOT NULL DEFAULT '{}'")
    apply_intake_schema(connection)
    for apply in _SCHEMA_EXTENSIONS:
        apply(connection)


def _complete_schema(connection: sqlite3.Connection) -> None:
    """Add whatever a DB lacks of the current shape: version 1 named every shape from the first case DB on."""
    _create_schema(
        connection, base_sql=SCHEMA_SQL_COMPRESSED_ARTIFACTS if artifact_fts_is_external(connection) else SCHEMA_SQL
    )


def _is_incomplete(connection: sqlite3.Connection) -> bool:
    return not schema_is_complete(connection)


@dataclass(frozen=True)
class Migration:
    """One step to ``version``; runs inside the migration transaction and must not commit.

    ``needed`` tells whether the step would change this DB at all: a DB it leaves alone only
    gets the new version number, without a backup copy of the whole file.
    """

    version: int
    apply: Callable[[sqlite3.Connection], None]
    needed: Callable[[sqlite3.Connection], bool]


MIGRATIONS: tuple[Migration, ...] = (Migration(2, _complete_schema, _is_incomplete),)
"""Every step in version order; the last one's version is ``SCHEMA_VERSION``. A change of the
stored shape adds a step here and raises ``SCHEMA_VERSION``."""

_OPTIONAL_OBJECTS = frozenset({CASE_NUMBER_NOCASE_INDEX, CITATION_PREFIX_INDEX, "artifact_fts_ai"})
"""Objects a complete case DB may lack: the unique indexes stay off while legacy duplicate rows
remain, and the bulk import drops and re-creates the insert trigger."""


def _schema_shape(connection: sqlite3.Connection) -> frozenset[tuple[str, str, str]]:
    """``(table, column)`` pairs plus the names of the triggers and (unique) indexes."""
    shape = {
        (str(kind), str(name), "unique" if str(sql or "").upper().startswith("CREATE UNIQUE") else "")
        for kind, name, sql in connection.execute("SELECT type, name, sql FROM sqlite_master WHERE type IN ('index', 'trigger')")
        if name not in _OPTIONAL_OBJECTS and not str(name).startswith("sqlite_")
    }
    shape.update(
        ("column", str(table), str(column))
        for table, column in connection.execute(
            "SELECT m.name, c.name FROM sqlite_master AS m JOIN pragma_table_info(m.name) AS c "
            "WHERE m.type = 'table' AND m.name NOT LIKE '%!_fts%' ESCAPE '!' "
            "AND m.name NOT LIKE '%!_trigram%' ESCAPE '!'"
        )
    )
    return frozenset(shape)


@lru_cache(maxsize=2)
def _required_shape(extensions: tuple[Callable[[sqlite3.Connection], None], ...]) -> frozenset[tuple[str, str, str]]:
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.row_factory = sqlite3.Row
        register_case_db_functions(reference)
        _create_schema(reference)
        return _schema_shape(reference)


def schema_is_complete(connection: sqlite3.Connection) -> bool:
    """Whether the DB holds every column, index and trigger this program's schema has."""
    return _required_shape(tuple(_SCHEMA_EXTENSIONS)) <= _schema_shape(connection)


class CaseDatabaseVersionError(CaseDatabaseError):
    """The case DB was written by a newer Rapid; nothing in the file was changed."""


def _refuse_newer_version(version: int) -> None:
    if version > SCHEMA_VERSION:
        raise CaseDatabaseVersionError(
            f"더 새로운 버전의 Rapid로 만든 케이스 DB라 열 수 없습니다(DB 스키마 버전: {version}, "
            f"이 프로그램이 지원하는 버전: {SCHEMA_VERSION}). DB 파일은 바꾸지 않았습니다. "
            "Rapid를 최신 버전으로 업데이트한 뒤 다시 여세요."
        )


def _is_read_only(exc: sqlite3.OperationalError) -> bool:
    return "readonly" in str(exc).lower() or "read-only" in str(exc).lower()


def _readable_without_migration(connection: sqlite3.Connection) -> bool:
    review_mark = {str(row[1]) for row in connection.execute("PRAGMA table_info(review_mark)")}
    artifact = {str(row[1]) for row in connection.execute("PRAGMA table_info(artifact)")}
    return set(REVIEW_MARK_MIGRATION_COLUMNS) <= review_mark and set(ARTIFACT_DATA_COLUMNS) <= artifact


def apply_schema(connection: sqlite3.Connection, *, compressed_artifacts: bool = False) -> None:
    """Create the case DB schema, or migrate an older one, in one transaction.

    A DB of the current version and shape is not written. Before an existing DB changes
    shape, its last committed state is copied to ``<name>.schema-v<version>-<time>.bak``
    beside it; when any step fails the transaction is rolled back and the DB stays as it
    was. A read-only file whose older shape every reader handles is used as it is.

    ``compressed_artifacts`` only matters for a DB without tables yet (the
    run persist step's fresh, disposable DB): it is then created with the
    compressed artifact layout (``SCHEMA_SQL_COMPRESSED_ARTIFACTS``). An
    existing DB keeps the artifact layout it was created with.
    """
    version = get_schema_version(connection)
    _refuse_newer_version(version)
    if version == SCHEMA_VERSION and schema_is_complete(connection):
        return
    try:
        _migrate(connection, compressed_artifacts=compressed_artifacts)
    except sqlite3.OperationalError as exc:
        if not _is_read_only(exc):
            raise
        if not _readable_without_migration(connection):
            raise CaseDatabaseError(
                "이전 버전의 케이스 DB인데 파일이 읽기 전용이라 업그레이드할 수 없습니다. "
                "DB를 쓸 수 있는 폴더로 복사한 뒤 복사본을 여세요."
            ) from exc


def _migrate(connection: sqlite3.Connection, *, compressed_artifacts: bool) -> None:
    own_transaction = not connection.in_transaction
    connection.execute("BEGIN IMMEDIATE" if own_transaction else "SAVEPOINT case_db_migration")
    backup: Path | None = None
    try:
        # WHY: another process may have migrated the evidence DB while this one waited for the write lock.
        version = get_schema_version(connection)
        _refuse_newer_version(version)
        fresh = version == 0 and not connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'artifact'"
        ).fetchone()
        if fresh:
            _create_schema(connection, base_sql=SCHEMA_SQL_COMPRESSED_ARTIFACTS if compressed_artifacts else SCHEMA_SQL)
        else:
            steps = [step.apply for step in MIGRATIONS if step.version > version and step.needed(connection)]
            if version == SCHEMA_VERSION and _is_incomplete(connection):
                steps = [_complete_schema]
            if steps:
                backup = _backup_before_migration(connection, version)
            for apply in steps:
                apply(connection)
            if steps and _is_incomplete(connection):
                raise CaseDatabaseError(
                    "케이스 DB를 업그레이드한 결과가 현재 형식과 맞지 않아 되돌렸습니다. DB는 그대로입니다. "
                    "DB 파일을 보관하고 진단 정보와 함께 문의하세요."
                )
        connection.execute(
            """
            INSERT INTO schema_info (key, value)
            VALUES ('schema_version', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (str(SCHEMA_VERSION),),
        )
        connection.execute("COMMIT" if own_transaction else "RELEASE case_db_migration")
    except BaseException:
        if own_transaction:
            connection.rollback()
        else:
            connection.execute("ROLLBACK TO case_db_migration")
            connection.execute("RELEASE case_db_migration")
        if backup is not None:
            backup.unlink(missing_ok=True)
        raise
    if backup is not None:
        LOGGER.warning("케이스 DB를 스키마 버전 %s에서 %s(으)로 업그레이드했습니다. 이전 상태 백업: %s", version, SCHEMA_VERSION, backup)


def _backup_before_migration(connection: sqlite3.Connection, version: int) -> Path | None:
    """Copy the last committed state of the DB beside it; ``None`` for an in-memory DB.

    The caller holds the write lock, so no other writer can commit between this copy and
    the migration.
    """
    location = next((str(row[2] or "") for row in connection.execute("PRAGMA database_list") if row[1] == "main"), "")
    if not location:
        return None
    path = Path(location)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.schema-v{version}-{stamp}.bak")
    try:
        copy_database(path, backup)
    except (OSError, sqlite3.Error) as exc:
        raise CaseDatabaseError(
            f"케이스 DB를 업그레이드하기 전에 백업을 만들지 못해 중단했습니다. DB는 그대로입니다: {path} (원인: {exc}). "
            "이 폴더의 여유 공간과 쓰기 권한을 확인한 뒤 다시 여세요."
        ) from exc
    return backup


DOCUMENT_TRIGRAM_TABLE = "indexed_document_trigram"

# --- compressed artifact data (parser-quality r2) ---------------------------
#
# A compressed artifact row stores its data_json text zlib-compressed in
# ``data_blob`` with ``data_codec = 'zlib'``; ``data_json`` then holds only
# the ``source_locator`` stub, so SQL json_extract(data_json,
# '$.source_locator...') lookups keep working without decoding. Every
# reader of the full data goes through artifact_row_data_json() (Python) or
# rt_artifact_data() (SQL), selected with artifact_data_select_sql().
ARTIFACT_DATA_CODEC_ZLIB = "zlib"
ARTIFACT_DATA_ZLIB_LEVEL = 1
ARTIFACT_DATA_COLUMNS = ("data_blob", "data_codec")
ARTIFACT_DATA_LOCATOR_KEY = "source_locator"


def encode_artifact_data(data_json: str, *, locator: Mapping[str, object] | None = None) -> tuple[str, bytes, str]:
    """``(data_json stub, data_blob, data_codec)`` for a compressed artifact row."""
    stub = (
        json_text({ARTIFACT_DATA_LOCATOR_KEY: dict(locator)}, sort_keys=True)
        if locator
        else "{}"
    )
    return stub, zlib.compress(data_json.encode("utf-8", "backslashreplace"), ARTIFACT_DATA_ZLIB_LEVEL), ARTIFACT_DATA_CODEC_ZLIB


def decode_artifact_data(data_json: object, data_blob: object = None, data_codec: object = "") -> str:
    """The artifact row's full data_json text, whatever the storage codec."""
    if data_codec == ARTIFACT_DATA_CODEC_ZLIB and data_blob is not None:
        return zlib.decompress(bytes(data_blob)).decode("utf-8")
    if data_codec:
        raise CaseDatabaseError(f"unsupported artifact data codec: {data_codec}")
    return "" if data_json is None else str(data_json)


def artifact_row_data_json(row: Mapping[str, object] | sqlite3.Row) -> str:
    """Full data_json of a fetched artifact row (``sqlite3.Row`` or mapping).

    Rows selected without the codec columns (legacy DBs, or queries that
    did not use artifact_data_select_sql) return ``data_json`` unchanged.
    """
    keys = row.keys()
    if "data_codec" in keys and "data_blob" in keys:
        return decode_artifact_data(row["data_json"], row["data_blob"], row["data_codec"])
    return "" if row["data_json"] is None else str(row["data_json"])


# WHY: an event stores its evidence path as plain text; the key of its own file tells an escaped name from a real one.
EVENT_TARGET_KEY_SQL = (
    "(SELECT normalized_path FROM file_record WHERE file_record.id = event.file_record_id "
    "AND file_record.path = event.target) AS target_key"
)


def artifact_data_select_sql(connection: sqlite3.Connection, alias: str = "") -> str:
    """SELECT-list fragment for artifact data: ``data_json, data_blob, data_codec``.

    Older DBs opened read-only (no codec columns yet) get NULL/'' stand-ins,
    so artifact_row_data_json() works on every case DB.
    """
    prefix = f"{alias}." if alias else ""
    columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(artifact)")}
    if set(ARTIFACT_DATA_COLUMNS) <= columns:
        return f"{prefix}data_json AS data_json, {prefix}data_blob AS data_blob, {prefix}data_codec AS data_codec"
    return f"{prefix}data_json AS data_json, NULL AS data_blob, '' AS data_codec"


def _sql_nfc(value: object) -> object:
    return normalize_nfc(value) if isinstance(value, str) else value


def _sql_artifact_data(data_json: object, data_blob: object, data_codec: object) -> str:
    return decode_artifact_data(data_json, data_blob, data_codec or "")


def _sql_artifact_fts_text(data_json: object, data_blob: object, data_codec: object) -> str:
    return normalize_nfc(decode_artifact_data(data_json, data_blob, data_codec or ""))


def register_case_db_functions(connection: sqlite3.Connection) -> None:
    """SQL functions of the compressed artifact layout (view, triggers, readers).

    ``rt_artifact_data(data_json, data_blob, data_codec)`` -> full data_json;
    ``rt_artifact_fts_text(...)`` -> the same in NFC (what artifact_fts
    indexes); ``rt_nfc(text)`` -> NFC text.
    """
    connection.create_function("rt_nfc", 1, _sql_nfc, deterministic=True)
    connection.create_function("rt_artifact_data", 3, _sql_artifact_data, deterministic=True)
    connection.create_function("rt_artifact_fts_text", 3, _sql_artifact_fts_text, deterministic=True)


def artifact_fts_is_external(connection: sqlite3.Connection) -> bool:
    """True when artifact_fts is the external-content index (compressed layout)."""
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'artifact_fts'"
    ).fetchone()
    return row is not None and ARTIFACT_FTS_SOURCE_VIEW in str(row[0] or "")


def sqlite_supports_trigram() -> bool:
    """FTS5 ``trigram`` tokenizer ships with SQLite 3.34.0+."""
    return sqlite3.sqlite_version_info >= (3, 34, 0)


def ensure_document_trigram_index(connection: sqlite3.Connection) -> bool:
    """Create the substring (trigram) index over indexed_document when supported.

    unicode61 splits on whitespace, so Korean words with particles
    ("계약서를") never match "계약서"; the trigram table matches any
    substring of 3+ characters. It complements (does not replace)
    ``indexed_document_fts``: 1-2 character queries still use unicode61
    prefix terms.
    """
    if not sqlite_supports_trigram():
        return False
    if document_trigram_available(connection):
        return True
    try:
        connection.execute(
            f"CREATE VIRTUAL TABLE {DOCUMENT_TRIGRAM_TABLE} USING fts5("
            "title, body, content='indexed_document', content_rowid='id', tokenize='trigram')"
        )
    except sqlite3.OperationalError:
        return False
    # WHY: the document search asks only this index once it exists; the evidence rows an older DB
    # already holds would never be found by it.
    connection.execute(f"INSERT INTO {DOCUMENT_TRIGRAM_TABLE}({DOCUMENT_TRIGRAM_TABLE}) VALUES ('rebuild')")
    return True


def document_trigram_available(connection: sqlite3.Connection) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (DOCUMENT_TRIGRAM_TABLE,)
    ).fetchone()
    return row is not None


def document_index_tables(connection: sqlite3.Connection) -> list[str]:
    """Every full-text table over ``indexed_document``."""
    return ["indexed_document_fts", *([DOCUMENT_TRIGRAM_TABLE] if document_trigram_available(connection) else [])]


def insert_document_trigram_row(connection: sqlite3.Connection, rowid: int, title: str, body: str) -> None:
    if document_trigram_available(connection):
        connection.execute(
            f"INSERT INTO {DOCUMENT_TRIGRAM_TABLE}(rowid, title, body) VALUES (?, ?, ?)",
            (rowid, title, body),
        )


def _names_a_case_database(path: Path) -> bool:
    """Whether the stored bytes, read past the journal, are those of a case DB.

    WHY: a user can name an evidence database here; undoing its unfinished write would change the evidence file."""
    try:
        with closing(sqlite3.connect(sqlite_file_uri(path, "mode=ro&immutable=1"), uri=True)) as connection:
            return get_schema_version(connection) > 0
    except (sqlite3.DatabaseError, CaseDatabaseError):
        return False


def _open_existing(path: Path) -> sqlite3.Connection:
    """A read-only connection to a DB of this program, after SQLite has undone a write that was cut short."""
    for options in ("mode=ro", "mode=rw", "mode=ro"):
        connection = sqlite3.connect(sqlite_file_uri(path, options), uri=True)
        try:
            connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlite3.OperationalError as exc:
            connection.close()
            # WHY: SQLite file format: a power failure or an ended process during a write leaves a rollback journal, and a
            # read-only connection must not apply it. Every later run in the folder then failed to build its case DB.
            if options != "mode=ro" or "readonly" not in str(exc) or not sidecar(path, "-journal").is_file():
                raise
            if not _names_a_case_database(path):
                raise sqlite3.OperationalError("another program left an unfinished write in this file") from exc
            continue
        except sqlite3.DatabaseError:
            connection.close()
            raise
        if options == "mode=ro":
            return connection
        connection.close()
    raise sqlite3.OperationalError("the rollback journal could not be applied")


def assert_supported_existing_schema_version(path: Path) -> None:
    """Refuse a file that is no case DB, or one a newer Rapid wrote, without writing to it."""
    if not path.exists():
        return
    try:
        # sqlite3.Connection's context manager commits instead of closing;
        # use closing() so the read-only handle does not keep case.db locked
        # (which breaks temp-dir cleanup on Windows).
        with closing(_open_existing(path)) as connection:
            if not connection.execute("SELECT count(*) FROM sqlite_master WHERE type = 'table'").fetchone()[0]:
                return
            has_schema_info = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_info'"
            ).fetchone()
            if has_schema_info is None:
                raise CaseDatabaseError("unsupported case DB schema version: unversioned database")
            version = get_schema_version(connection)
    except sqlite3.DatabaseError as exc:
        raise CaseDatabaseError(f"unsupported case DB file: {exc}") from exc
    _refuse_newer_version(version)


def refuse_newer_case_database(path: Path) -> None:
    """Refuse a DB from a newer Rapid before a writable connection could checkpoint or convert it."""
    if not path.is_file():
        return
    try:
        with closing(_open_existing(path)) as connection:
            version = get_schema_version(connection)
    except sqlite3.DatabaseError:
        return
    _refuse_newer_version(version)


def ensure_column(connection: sqlite3.Connection, table_name: str, column_name: str, definition: str) -> None:
    columns = {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table_name})")}
    if column_name not in columns:
        connection.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")


def get_schema_version(connection: sqlite3.Connection) -> int:
    row = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_info'"
    ).fetchone()
    if row is None:
        return 0
    version = connection.execute("SELECT value FROM schema_info WHERE key = 'schema_version'").fetchone()
    if version is None:
        return 0
    value = version[0]
    # WHY: int() also takes " 2", "+2" or "٢"; a stored schema version Rapid never writes is refused, not read as another number.
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    raise CaseDatabaseError(f"unsupported case DB schema version: {value!r}")


def has_table(connection: sqlite3.Connection, name: str) -> bool:
    return connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


def list_tables(connection: sqlite3.Connection) -> list[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    return [str(row["name"]) for row in rows]


def ensure_case_exists(connection: sqlite3.Connection, case_id: str) -> None:
    if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (case_id,)).fetchone() is None:
        raise CaseDatabaseError(f"case not found: {case_id}")
