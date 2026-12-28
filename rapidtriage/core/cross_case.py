"""Cross-case correlation across multiple case databases (R-8a).

Given N case database paths, find shared entities across case scopes:
file content hashes, file paths, artifact identifiers, and the phone numbers,
mail addresses and postal addresses of :mod:`.shared_contacts`. Emits a stable,
deterministically-ordered JSON correlation report.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
from ast import literal_eval
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from itertools import chain, combinations, groupby
from operator import itemgetter
from pathlib import Path

from .case_db.base import CaseDatabaseError, normalize_identifier
from .case_db.given_case_id import stored_case_id
from .case_db.schema import assert_supported_existing_schema_version, list_tables
from .docs import write_result
from .evidence_text import path_key, stored_path
from .shared_contacts import CONTACT_KINDS, ContactComparison, open_temporary_store
from .sqlite_files import sqlite_file_uri

__all__ = [
    "CROSS_CASE_DEFAULT_REPORT_NAME",
    "CROSS_CASE_REPORT_VERSION",
    "CrossCaseError",
    "correlate_case_databases",
    "resolve_cross_case_output",
    "write_cross_case_report",
]

CROSS_CASE_REPORT_VERSION = "cross-case-correlation-v1"
CROSS_CASE_DEFAULT_REPORT_NAME = "cross-case-correlation.json"
CROSS_CASE_MAX_SHARED = 5000
CROSS_CASE_MAX_OCCURRENCES = 200
_REQUIRED_TABLES = {"case_record", "file_record", "artifact"}
_HASH_COLUMNS: tuple[tuple[str, str], ...] = (
    ("md5", "hash_md5"),
    ("sha1", "hash_sha1"),
    ("sha256", "hash_sha256"),
)


class CrossCaseError(ValueError):
    """Raised when a cross-case correlation request is invalid."""


def _open_readonly(path: Path) -> sqlite3.Connection:
    resolved = path.expanduser().resolve()
    if not resolved.is_file():
        raise CrossCaseError(f"case database not found: {resolved}")
    try:
        assert_supported_existing_schema_version(resolved)
    except Exception as exc:
        raise CrossCaseError(f"unsupported case DB: {resolved}: {exc}") from exc
    try:
        connection = sqlite3.connect(sqlite_file_uri(resolved), uri=True)
        connection.row_factory = sqlite3.Row
    except sqlite3.DatabaseError as exc:
        raise CrossCaseError(f"cannot open case DB {resolved}: {exc}") from exc
    missing = _REQUIRED_TABLES - set(list_tables(connection))
    if missing:
        connection.close()
        raise CrossCaseError(
            f"{resolved} is missing required case DB tables: {', '.join(sorted(missing))}"
        )
    return connection


def _occurrence(scope: Mapping[str, str], citation_id: str, **extra: object) -> dict[str, object]:
    entry: dict[str, object] = {**scope, "citation_id": citation_id}
    entry.update({key: value for key, value in extra.items() if value not in (None, "")})
    return entry


def _normalized_path(raw_path: object, normalized: object) -> str:
    return str(normalized or "").strip() or path_key(str(raw_path or "").strip())


class _SharedIndex:
    """Hashes, paths and artifact identifiers of every case in a temporary file, so memory does not grow with the rows."""

    def __init__(self) -> None:
        columns = "(key BLOB, scope INTEGER, citation BLOB, path BLOB)"
        self._store = open_temporary_store(
            f"CREATE TABLE hashes {columns}; CREATE TABLE paths {columns}; CREATE TABLE artifacts {columns};"
        )
        self._scopes: dict[str, tuple[int, Mapping[str, str]]] = {}

    def close(self) -> None:
        self._store.close()

    def _insert(self, table: str, rows: Iterable[tuple[str, int, str, str]]) -> None:
        # WHY: an evidence path can hold a lone surrogate, which SQLite text cannot; the bytes sort like the text.
        self._store.execute("BEGIN")
        self._store.executemany(
            f"INSERT INTO {table} VALUES (?, ?, ?, ?)",
            ((_stored(key), scope, _stored(citation), _stored(path)) for key, scope, citation, path in rows),
        )
        self._store.execute("COMMIT")

    def add_case(self, connection: sqlite3.Connection, scope: Mapping[str, str]) -> dict[str, object]:
        """Add one case's files and artifacts; returns its scope row."""
        case_id = scope["case_id"]
        number, _scope = self._scopes.setdefault(scope["scope"], (len(self._scopes), scope))
        file_query = """
            SELECT citation_id, path, normalized_path, hash_md5, hash_sha1, hash_sha256
            FROM file_record WHERE case_id = ? ORDER BY id ASC
        """

        def hashes() -> Iterator[tuple[str, int, str, str]]:
            for row in connection.execute(file_query, (case_id,)):
                for algorithm, column in _HASH_COLUMNS:
                    value = str(row[column] or "").strip().lower()
                    if value:
                        path = stored_path(str(row["path"] or ""), str(row["normalized_path"] or ""))
                        yield repr((algorithm, value)), number, str(row["citation_id"]), path

        def paths() -> Iterator[tuple[str, int, str, str]]:
            for row in connection.execute(file_query, (case_id,)):
                path = stored_path(str(row["path"] or ""), str(row["normalized_path"] or ""))
                normalized = _normalized_path(path, row["normalized_path"])
                if normalized:
                    yield normalized, number, str(row["citation_id"]), path

        def artifacts() -> Iterator[tuple[str, int, str, str]]:
            for row in connection.execute(
                "SELECT citation_id, artifact_type, title FROM artifact WHERE case_id = ? ORDER BY id ASC", (case_id,)
            ):
                kind, title = str(row["artifact_type"] or ""), str(row["title"] or "").strip()
                # WHY: a row titled by its own type (a scan status) names no evidence, and every case has it.
                if kind and title and title != kind:
                    yield repr((kind, str(row["title"]))), number, str(row["citation_id"]), ""

        self._insert("hashes", hashes())
        self._insert("paths", paths())
        self._insert("artifacts", artifacts())
        counts = {
            table: connection.execute(f"SELECT COUNT(*) FROM {table} WHERE case_id = ?", (case_id,)).fetchone()[0]
            for table in ("file_record", "artifact")
        }
        return {**scope, "file_record_count": counts["file_record"], "artifact_count": counts["artifact"]}

    def shared(self, table: str, limit: int, key_fields: Callable[[str], dict[str, object]]) -> tuple[list[dict[str, object]], bool]:
        """Entities seen in at least two scopes, and whether ``limit`` cut the list."""
        self._store.executescript(
            """
            DROP TABLE IF EXISTS picked;
            DROP TABLE IF EXISTS scope_order;
            CREATE TABLE picked (key BLOB PRIMARY KEY, records INTEGER, scopes INTEGER) WITHOUT ROWID;
            CREATE TABLE scope_order (scope INTEGER PRIMARY KEY, place INTEGER);
            """
        )
        by_number = [scope for _number, scope in self._scopes.values()]
        self._store.executemany(
            "INSERT INTO scope_order VALUES (?, ?)",
            ((self._scopes[name][0], place) for place, name in enumerate(sorted(self._scopes))),
        )
        self._store.execute(
            f"INSERT INTO picked SELECT key, COUNT(*), COUNT(DISTINCT scope) FROM {table} "
            "GROUP BY key HAVING COUNT(DISTINCT scope) >= 2 ORDER BY key LIMIT ?",
            (limit + 1,),
        )
        rows = self._store.execute(
            f"""
            SELECT key, records, scopes, scope, citation, path FROM (
                SELECT s.key, s.scope, s.citation, s.path, p.records, p.scopes,
                       ROW_NUMBER() OVER (PARTITION BY s.key ORDER BY o.place, s.citation, s.rowid) AS nth
                FROM {table} s CROSS JOIN picked p ON p.key = s.key JOIN scope_order o ON o.scope = s.scope
            ) WHERE nth <= ? ORDER BY key, nth
            """,
            (CROSS_CASE_MAX_OCCURRENCES,),
        )
        groups: list[dict[str, object]] = []
        for key, entries in groupby(rows, key=itemgetter(0)):
            if len(groups) == limit:
                return groups, True
            fields = key_fields(_text(key))
            named = fields if table == "artifacts" else {}
            occurrences: list[dict[str, object]] = []
            records = scopes = 0
            for _key, records, scopes, number, citation, path in entries:
                occurrences.append(_occurrence(by_number[number], _text(citation), path=_text(path), **named))
            groups.append({**fields, "occurrences": occurrences, "occurrence_count": records, "scope_count": scopes})
        return groups, False


def _stored(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def _text(stored: bytes) -> str:
    return stored.decode("utf-8", "surrogatepass")


def _pair_fields(first: str, second: str) -> Callable[[str], dict[str, object]]:
    return lambda key: dict(zip((first, second), literal_eval(key), strict=True))


def _correlated_pairs(groups: Iterable[Mapping[str, object]]) -> list[dict[str, object]]:
    """Shared-entity count of every scope pair."""
    pair_counts: Counter[tuple[str, str]] = Counter()
    for group in groups:
        pair_counts.update(combinations(sorted({entry["scope"] for entry in group["occurrences"]}), 2))
    return [
        {"left_scope": left, "right_scope": right, "shared_entity_count": count}
        for (left, right), count in sorted(pair_counts.items())
    ]


def correlate_case_databases(
    database_paths: Sequence[Path],
    *,
    case_ids: Sequence[str] | None = None,
    max_shared: int = CROSS_CASE_MAX_SHARED,
    check_cancel: Callable[[], None] = lambda: None,
) -> dict[str, object]:
    """Correlate shared hashes, paths, artifact identifiers and contact values across case DBs."""
    resolved_paths = [Path(path).expanduser().resolve() for path in database_paths]
    if len(resolved_paths) < 2:
        raise CrossCaseError("cross-case correlation requires at least two case databases")
    wanted_cases = {
        normalize_identifier(case_id, fallback="") for case_id in (case_ids or [])
    }
    wanted_cases.discard("")

    scopes: list[dict[str, object]] = []

    # WHY: pc/run and usb/run can share both a database name and case ID.
    # A basename-only label hides shared hashes and artifacts across those runs.
    name_counts = Counter(path.name for path in set(resolved_paths))
    limit = max(1, int(max_shared))
    with closing(_SharedIndex()) as index, closing(ContactComparison(check_cancel)) as contacts:
        for database_path in resolved_paths:
            label = str(database_path) if name_counts[database_path.name] > 1 else database_path.name
            with closing(_open_readonly(database_path)) as connection:
                try:
                    for given in case_ids or ():
                        if given.strip() and given.strip() != normalize_identifier(given, fallback=""):
                            stored_case_id(connection, given)
                except CaseDatabaseError as exc:
                    raise CrossCaseError(str(exc)) from exc
                case_rows = connection.execute(
                    "SELECT case_id, name FROM case_record ORDER BY case_id ASC"
                ).fetchall()
                for case_row in case_rows:
                    case_id = str(case_row["case_id"])
                    if wanted_cases and case_id not in wanted_cases:
                        continue
                    scope = {
                        "database": str(database_path),
                        "case_id": case_id,
                        "scope": f"{label}:{case_id}",
                    }
                    scopes.append(index.add_case(connection, scope))
                    check_cancel()
                    contacts.read_case(connection, scope)

        if len(scopes) < 2:
            raise CrossCaseError(
                "cross-case correlation requires at least two case scopes"
                + (" matching --case-id" if wanted_cases else "")
            )
        shared_contacts, contacts_truncated, contacts_coverage = contacts.result(limit)
        shared_hashes, hashes_truncated = index.shared("hashes", limit, _pair_fields("algorithm", "value"))
        shared_paths, paths_truncated = index.shared("paths", limit, lambda key: {"normalized_path": key})
        shared_artifacts, artifacts_truncated = index.shared("artifacts", limit, _pair_fields("artifact_type", "title"))

    correlated_pairs = _correlated_pairs(chain(shared_hashes, shared_paths, shared_artifacts))

    report = {
        "command": "cross-case-correlate",
        "profile_version": CROSS_CASE_REPORT_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "databases": [str(path) for path in resolved_paths],
        "case_id_filter": sorted(wanted_cases),
        "scopes": sorted(scopes, key=lambda scope: (str(scope["database"]), str(scope["case_id"]))),
        "summary": {
            "scope_count": len(scopes),
            "shared_hash_count": len(shared_hashes),
            "shared_path_count": len(shared_paths),
            "shared_artifact_identifier_count": len(shared_artifacts),
            "correlated_scope_pair_count": len(correlated_pairs),
            "truncated": hashes_truncated or paths_truncated or artifacts_truncated or contacts_truncated,
            "shared_contact_count": len(shared_contacts),
            "shared_contact_counts": {kind: sum(entry["kind"] == kind for entry in shared_contacts) for kind in CONTACT_KINDS},
            "shared_contacts_truncated": contacts_truncated,
        },
        "shared_hashes": shared_hashes,
        "shared_paths": shared_paths,
        "shared_artifact_identifiers": shared_artifacts,
        "correlated_scope_pairs": correlated_pairs,
        "shared_contacts": shared_contacts,
        "shared_contacts_coverage": contacts_coverage,
        "commercial_claim_allowed": False,
    }
    report["report_hash"] = hashlib.sha256(
        json.dumps(
            {
                "scopes": report["scopes"],
                "shared_hashes": report["shared_hashes"],
                "shared_paths": report["shared_paths"],
                "shared_artifact_identifiers": report["shared_artifact_identifiers"],
                "correlated_scope_pairs": report["correlated_scope_pairs"],
            },
            sort_keys=True,
        ).encode("utf-8", "backslashreplace")
    ).hexdigest()
    report["shared_contacts_sha256"] = hashlib.sha256(
        json.dumps(shared_contacts, sort_keys=True).encode("utf-8", "backslashreplace")
    ).hexdigest()
    return report


def resolve_cross_case_output(
    database_paths: Sequence[Path],
    output: Path | None,
) -> Path:
    from .case_export import check_export_path

    first = Path(database_paths[0]).expanduser().resolve()
    path = output.expanduser().resolve() if output is not None else first.parent / CROSS_CASE_DEFAULT_REPORT_NAME
    for database in database_paths:
        check_export_path(Path(database), path)
    return path


def write_cross_case_report(payload: Mapping[str, object], output: Path) -> Path:
    resolved = output.expanduser().resolve()
    write_result(dict(payload), resolved)
    return resolved
