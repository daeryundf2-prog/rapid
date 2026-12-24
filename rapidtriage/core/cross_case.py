"""Cross-case correlation across multiple case databases (R-8a).

Given N case database paths, find shared entities across case scopes:
file content hashes, file paths, and artifact identifiers. Emits a stable,
deterministically-ordered JSON correlation report.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import itertools
import json
import sqlite3
from collections import Counter
from collections.abc import Mapping, Sequence
from contextlib import closing
from pathlib import Path

from .case_db.base import normalize_identifier
from .case_db.schema import assert_supported_existing_schema_version, list_tables
from .docs import write_result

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
        uri = f"{resolved.as_uri()}?mode=ro"
        connection = sqlite3.connect(uri, uri=True)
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
    text = str(normalized or "").strip() or str(raw_path or "").strip()
    return text.replace("\\", "/").lower()


def correlate_case_databases(
    database_paths: Sequence[Path],
    *,
    case_ids: Sequence[str] | None = None,
    max_shared: int = CROSS_CASE_MAX_SHARED,
) -> dict[str, object]:
    """Correlate shared hashes, paths, and artifact identifiers across case DBs."""
    resolved_paths = [Path(path).expanduser().resolve() for path in database_paths]
    if len(resolved_paths) < 2:
        raise CrossCaseError("cross-case correlation requires at least two case databases")
    wanted_cases = {
        normalize_identifier(case_id, fallback="") for case_id in (case_ids or [])
    }
    wanted_cases.discard("")

    hash_index: dict[tuple[str, str], list[dict[str, object]]] = {}
    path_index: dict[str, list[dict[str, object]]] = {}
    artifact_index: dict[tuple[str, str, str], list[dict[str, object]]] = {}
    scopes: list[dict[str, object]] = []

    # WHY: pc/run and usb/run can share both a database name and case ID.
    # A basename-only label hides shared hashes and artifacts across those runs.
    name_counts = Counter(path.name for path in set(resolved_paths))
    for database_path in resolved_paths:
        label = str(database_path) if name_counts[database_path.name] > 1 else database_path.name
        with closing(_open_readonly(database_path)) as connection:
            case_rows = connection.execute(
                "SELECT case_id, name FROM case_record ORDER BY case_id ASC"
            ).fetchall()
            for case_row in case_rows:
                case_id = str(case_row["case_id"])
                if wanted_cases and case_id not in wanted_cases:
                    continue
                file_rows = connection.execute(
                    """
                    SELECT citation_id, path, normalized_path,
                           hash_md5, hash_sha1, hash_sha256
                    FROM file_record WHERE case_id = ? ORDER BY id ASC
                    """,
                    (case_id,),
                ).fetchall()
                artifact_rows = connection.execute(
                    """
                    SELECT citation_id, artifact_type, title, summary
                    FROM artifact WHERE case_id = ? ORDER BY id ASC
                    """,
                    (case_id,),
                ).fetchall()
                scope = {
                    "database": str(database_path),
                    "case_id": case_id,
                    "scope": f"{label}:{case_id}",
                }
                scopes.append(
                    {
                        **scope,
                        "file_record_count": len(file_rows),
                        "artifact_count": len(artifact_rows),
                    }
                )
                for row in file_rows:
                    citation_id = str(row["citation_id"])
                    path = str(row["path"] or "")
                    for algorithm, column in _HASH_COLUMNS:
                        value = str(row[column] or "").strip().lower()
                        if not value:
                            continue
                        hash_index.setdefault((algorithm, value), []).append(
                            _occurrence(scope, citation_id, path=path)
                        )
                    normalized = _normalized_path(path, row["normalized_path"])
                    if normalized:
                        path_index.setdefault(normalized, []).append(
                            _occurrence(scope, citation_id, path=path)
                        )
                for row in artifact_rows:
                    title = str(row["title"] or "")
                    # WHY: a stored title cuts its value at 80 characters and ends in "..."; two different URLs or
                    # paths with one beginning are not the same artifact, so the uncut summary decides.
                    identifier = (
                        str(row["artifact_type"] or ""),
                        title,
                        str(row["summary"] or "") if title.endswith("...") else "",
                    )
                    # WHY: a title that is only the artifact type names no value, so it links no two cases.
                    if not identifier[0] or title in ("", identifier[0]):
                        continue
                    artifact_index.setdefault(identifier, []).append(
                        _occurrence(
                            scope,
                            str(row["citation_id"]),
                            artifact_type=identifier[0],
                            title=identifier[1],
                        )
                    )

    if len(scopes) < 2:
        raise CrossCaseError(
            "cross-case correlation requires at least two case scopes"
            + (" matching --case-id" if wanted_cases else "")
        )

    def shared_entries(index: Mapping[object, list[dict[str, object]]]) -> list[tuple[object, list[dict[str, object]]]]:
        shared = [
            (key, occurrences)
            for key, occurrences in index.items()
            if len({entry["scope"] for entry in occurrences}) >= 2
        ]
        return sorted(shared, key=lambda item: (str(item[0]), str(item[1][0].get("citation_id") or "")))

    limit = max(1, int(max_shared))
    pair_counts: dict[tuple[str, str], int] = {}

    def shared_fields(occurrences: list[dict[str, object]]) -> dict[str, object]:
        """Bounded ``occurrences`` (every scope kept in view), the full counts, and the scope pairs tallied.

        WHY: the bound used to cut whole scopes, so a hash found 200 times in one case hid the other case it was
        shared with, both in the row and in the pair counts."""
        by_scope: dict[str, list[dict[str, object]]] = {}
        for entry in sorted(occurrences, key=lambda entry: (str(entry["scope"]), str(entry["citation_id"]))):
            by_scope.setdefault(str(entry["scope"]), []).append(entry)
        for pair in itertools.combinations(sorted(by_scope), 2):
            pair_counts[pair] = pair_counts.get(pair, 0) + 1
        ranked = [(rank, entry) for entries in by_scope.values() for rank, entry in enumerate(entries)]
        ranked.sort(key=lambda item: item[0])
        shown = [entry for _rank, entry in ranked[:CROSS_CASE_MAX_OCCURRENCES]]
        return {
            "occurrences": sorted(shown, key=lambda entry: (str(entry["scope"]), str(entry["citation_id"]))),
            "occurrence_count": len(occurrences),
            "scope_count": len(by_scope),
        }

    shared_hashes: list[dict[str, object]] = []
    truncated = False
    for (algorithm, value), occurrences in shared_entries(hash_index):
        if len(shared_hashes) >= limit:
            truncated = True
            break
        shared_hashes.append({"algorithm": algorithm, "value": value, **shared_fields(occurrences)})

    shared_paths: list[dict[str, object]] = []
    for normalized, occurrences in shared_entries(path_index):
        if len(shared_paths) >= limit:
            truncated = True
            break
        shared_paths.append({"normalized_path": normalized, **shared_fields(occurrences)})

    shared_artifacts: list[dict[str, object]] = []
    for (artifact_type, title, _uncut), occurrences in shared_entries(artifact_index):
        if len(shared_artifacts) >= limit:
            truncated = True
            break
        shared_artifacts.append({"artifact_type": artifact_type, "title": title, **shared_fields(occurrences)})

    correlated_pairs = [
        {"left_scope": left, "right_scope": right, "shared_entity_count": count}
        for (left, right), count in sorted(pair_counts.items())
    ]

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
            "truncated": truncated,
        },
        "shared_hashes": shared_hashes,
        "shared_paths": shared_paths,
        "shared_artifact_identifiers": shared_artifacts,
        "correlated_scope_pairs": correlated_pairs,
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
        ).encode("utf-8")
    ).hexdigest()
    return report


def resolve_cross_case_output(
    database_paths: Sequence[Path],
    output: Path | None,
) -> Path:
    if output is not None:
        return output.expanduser().resolve()
    first = Path(database_paths[0]).expanduser().resolve()
    return first.parent / CROSS_CASE_DEFAULT_REPORT_NAME


def write_cross_case_report(payload: Mapping[str, object], output: Path) -> Path:
    resolved = output.expanduser().resolve()
    write_result(dict(payload), resolved)
    return resolved
