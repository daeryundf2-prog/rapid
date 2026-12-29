"""BITS transfer queue (qmgr) files."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy
from ....core.unread_evidence import note_zeroed_start
from ..._places import EvidencePlaces
from ..._shared import hashed_source_or_refusal, read_prefix, regex_candidates
from ..._walk import sorted_evidence_files
from ..common import open_sqlite_snapshot
from .constants import PROVIDER_NAME
from .sqlite_inventory import (
    safe_sqlite_identifier,
    sqlite_row_count,
    sqlite_table_columns,
)
from .strings import (
    URL_RE,
    evidence_paths,
    evidence_strings,
    extract_ascii_strings,
)
from .values import source_details, unique_preserve_order

BITS_QMGR_SCAN_LIMIT = 16 * 1024 * 1024
BITS_QMGR_CANDIDATE_LIMIT = 200
BITS_QMGR_SQLITE_TABLE_LIMIT = 20
BITS_QMGR_SQLITE_ROW_LIMIT = 100
BITS_FOLDER = "network/downloader"
BITS_QMGR_NAMES = {"qmgr0.dat", "qmgr1.dat", "qmgr.db", "qmgr.dat"}


def collect_bits_qmgr_artifacts(root: Path, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    place = EvidencePlaces(root, (BITS_FOLDER,), "BITS 전송 기록으로")
    for path in sorted_evidence_files(root):
        if path.name.lower() not in BITS_QMGR_NAMES:
            if path.suffix.lower() not in {".dat", ".db"}:
                continue
            if BITS_FOLDER not in place(path):
                place.leave_out(path, lambda whole: BITS_FOLDER in whole)
                continue
        stat_result = path.stat()
        database_copy = DatabaseCopy()
        sqlite_profile, blob = bits_qmgr_sqlite_profile(path, database_copy)
        if database_copy.hashes:
            citation: dict[str, object] = {
                "source_hashes": {"sha256": database_copy.hashes["sha256"]}, **database_copy.citation(),
            }
        else:
            source = hashed_source_or_refusal(
                PROVIDER_NAME, path, algorithms=("sha256",), retain=BITS_QMGR_SCAN_LIMIT
            )
            if isinstance(source, ArtifactRecord):
                yield source
                continue
            blob, citation = source.read(), {"source_hashes": source.hashes}
        strings = evidence_strings(blob, truncated=stat_result.st_size > len(blob))
        all_urls = regex_candidates(strings, URL_RE)
        all_paths = evidence_paths(strings)
        urls, paths = all_urls[:BITS_QMGR_CANDIDATE_LIMIT], all_paths[:BITS_QMGR_CANDIDATE_LIMIT]
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="bits-qmgr-transfer-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "bits-qmgr-file"),
                **citation,
                "size": stat_result.st_size,
                **file_modified(path, stat_result).fields("modified_at", "timestamp"),
                "timestamp_source": "qmgr_file_modified_at",
                "scan_bytes": len(blob),
                "scan_truncated": stat_result.st_size > len(blob),
                "url_candidates": urls,
                "path_candidates": paths,
                "url_candidate_count": len(all_urls),
                "path_candidate_count": len(all_paths),
                "extracted_string_count": len(strings),
                "string_samples": strings[:50],
                "bits_qmgr_sqlite_profile": sqlite_profile,
                "coverage_status": "bits-qmgr-sqlite-row-inventory"
                if sqlite_profile.get("opened_readonly")
                else "bits-qmgr-bounded-string-inventory",
                "reportability": "triage",
                "parser_confidence": "high"
                if sqlite_profile.get("row_candidate_count")
                else ("medium" if urls or paths else "low"),
                "risk_flags": bits_qmgr_risk_flags(urls, paths, sqlite_profile),
                "validation_required": True,
                "validation_guidance": (
                    "BITS qmgr file is scanned for transfer pivots. Validate job IDs, owners, retry state, and "
                    "complete URL/path fields with a BITS structure decoder before report-grade exfil/download claims."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "bits-qmgr-structure-decoder-not-implemented",
                    "job-owner-and-state-validation-required",
                    "trusted-bits-parser-diff-required",
                ],
            },
        )
        for candidate in sqlite_profile["row_candidates"]:
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="bits-qmgr-sqlite-job-candidate",
                path=str(path.resolve()),
                supported=True,
                details={
                    **source_details(path, "bits-qmgr-sqlite-row"),
                    **citation,
                    **file_modified(path, stat_result).fields("timestamp"),
                    "timestamp_source": "qmgr_file_modified_at",
                    "bits_qmgr_sqlite_row": candidate,
                    "table": candidate["table"],
                    "rowid": candidate["rowid"],
                    "url_candidates": candidate["url_candidates"],
                    "path_candidates": candidate["path_candidates"],
                    "owner_candidates": candidate["owner_candidates"],
                    "state_candidates": candidate["state_candidates"],
                    "job_id_candidates": candidate["job_id_candidates"],
                    "row_hash": candidate["row_hash"],
                    "coverage_status": "bits-qmgr-sqlite-row-candidate",
                    "reportability": "triage",
                    "parser_confidence": "medium",
                    "risk_flags": bits_qmgr_risk_flags(
                        candidate["url_candidates"],
                        candidate["path_candidates"],
                        sqlite_profile,
                    )
                    + ["bits-sqlite-row-candidate"],
                    "validation_required": True,
                    "validation_guidance": (
                        "SQLite-style BITS row is a schema-guided transfer candidate. Validate schema version, job state, "
                        "owner SID/account, retry history, and transfer timestamps with a trusted BITS parser before reporting."
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "bits-qmgr-sqlite-schema-version-validation-required",
                        "job-owner-and-state-validation-required",
                        "trusted-bits-parser-diff-required",
                    ],
                },
            )
    place.tell(notes)


def bits_qmgr_sqlite_profile(path: Path, database_copy: DatabaseCopy) -> tuple[dict[str, object], bytes]:
    """The queue tables and the first bytes of one private copy, which ``database_copy`` then describes."""
    blob = b""
    profile: dict[str, object] = {
        "profile_version": "bits-qmgr-sqlite-profile-v1",
        "opened_readonly": False,
        "open_status": "not-sqlite-header",
        "table_count": 0,
        "row_candidate_count": 0,
        "row_candidates": [],
        "row_limit": BITS_QMGR_SQLITE_ROW_LIMIT,
        "table_limit": BITS_QMGR_SQLITE_TABLE_LIMIT,
        "values_are_candidates": True,
    }
    if read_prefix(path, 16) != b"SQLite format 3\x00":
        # WHY: format: up to Windows 8.1 the queue is a binary file, later the ESE or SQLite database qmgr.db.
        note_zeroed_start(path)
        return profile, blob
    try:
        with open_sqlite_snapshot(path, database_copy=database_copy) as connection:
            blob = read_prefix(database_copy.path, BITS_QMGR_SCAN_LIMIT)
            table_names = [
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name"
                ).fetchall()
                if safe_sqlite_identifier(str(row[0]))
            ]
            candidates: list[dict[str, object]] = []
            table_profiles = []
            for table_name in table_names[:BITS_QMGR_SQLITE_TABLE_LIMIT]:
                columns = sqlite_table_columns(connection, table_name)
                selected = bits_qmgr_candidate_columns(columns)
                table_profiles.append(
                    {
                        "name": table_name,
                        "columns": columns[:80],
                        "candidate_columns": selected,
                        "row_count": sqlite_row_count(connection, table_name),
                    }
                )
                if not selected:
                    continue
                # WHY: A declared rowid shadows the SQLite alias. WITHOUT ROWID tables have only their key.
                names = {column.casefold() for column in columns}
                alias = next((a for a in ("rowid", "_rowid_", "oid") if a not in names), "NULL")
                key_info = connection.execute(f'PRAGMA table_info("{table_name}")').fetchall()
                keys = [str(x[1]) for x in key_info if x[5] and safe_sqlite_identifier(str(x[1]))]
                fields = list(dict.fromkeys([*selected, *keys]))
                selected_clause = ", ".join(f'"{column}"' for column in fields)
                for locator in (alias, "NULL"):
                    try:
                        rows = connection.execute(
                            f'SELECT {locator} AS "__rapid_rowid__", {selected_clause} FROM "{table_name}" LIMIT ?',
                            (BITS_QMGR_SQLITE_ROW_LIMIT + 1 - len(candidates),),
                        ).fetchall()
                    except sqlite3.Error as exc:
                        if locator == "NULL":
                            table_profiles[-1]["read_error"] = str(exc)
                        continue
                    candidates.extend(bits_qmgr_row_candidate(table_name, selected, row, keys) for row in rows)
                    break
                if len(candidates) > BITS_QMGR_SQLITE_ROW_LIMIT:
                    break
            truncated = (len(candidates) > BITS_QMGR_SQLITE_ROW_LIMIT or len(table_names) > len(table_profiles)
                         or any("read_error" in table for table in table_profiles))
            del candidates[BITS_QMGR_SQLITE_ROW_LIMIT:]
            profile.update(
                {
                    "opened_readonly": True,
                    "open_status": "opened",
                    "table_count": len(table_names),
                    "tables": table_profiles,
                    "row_candidate_count": len(candidates),
                    "row_candidates": candidates,
                    "scan_truncated": truncated,
                    "review_profile": {
                        "profile_version": "bits-qmgr-sqlite-review-profile-v1",
                        "review_priority": "high" if any(item.get("url_candidates") for item in candidates) else "normal",
                        "source_viewer_hint": "Open the source DB with the SQLite viewer and jump to table/rowid locators.",
                        "report_use_warning": "BITS SQLite rows are schema-guided candidates until validated against the BITS job format.",
                    },
                }
            )
    except (sqlite3.Error, OSError) as exc:
        profile["open_status"] = "sqlite-open-failed"
        profile["sqlite_error"] = str(exc)[:240]
    return profile, blob


def bits_qmgr_row_candidate(table_name: str, selected: list[str], row: sqlite3.Row, keys: Sequence[str] = ()) -> dict[str, object]:
    rowid = row["__rapid_rowid__"]
    primary = {key: stringify_sqlite_value(row[key]) for key in keys} if rowid is None else {}
    row_values = {column: stringify_sqlite_value(row[column]) for column in selected}
    cells = list(row_values.values())
    url_columns = bits_column_values(row_values, ("url", "uri", "remote"))
    path_columns = bits_column_values(row_values, ("local", "path", "file"))
    row_hash = hashlib.sha256(
        json.dumps(
            {"table": table_name, "rowid": rowid, "values": row_values, **({"primary_key": primary} if primary else {})},
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8", "backslashreplace")
    ).hexdigest()
    return {
        "table": table_name,
        "rowid": rowid,
        "columns": selected,
        "values": row_values,
        "url_candidates": unique_preserve_order([*url_columns, *regex_candidates(cells, URL_RE)])[:10],
        "path_candidates": unique_preserve_order([*path_columns, *evidence_paths(cells)])[:10],
        "owner_candidates": bits_column_values(row_values, ("owner", "user", "account", "sid")),
        "state_candidates": bits_column_values(row_values, ("state", "status")),
        "job_id_candidates": bits_column_values(row_values, ("jobid", "job_id", "jobguid")),
        "row_hash": row_hash,
        "citation_text": f"SQLite table {table_name} rowid {rowid}" if rowid is not None else f"SQLite table {table_name} key {primary}",
        "source_locator": {
            "locator_type": "sqlite-table-row",
            "table": table_name,
            "rowid": rowid,
            **({"primary_key": primary} if primary else {}),
            "columns": selected,
        },
    }


def bits_qmgr_candidate_columns(columns: Sequence[str]) -> list[str]:
    selected: list[str] = []
    priority_terms = (
        "url",
        "uri",
        "remote",
        "local",
        "path",
        "file",
        "job",
        "display",
        "name",
        "owner",
        "user",
        "sid",
        "state",
        "status",
        "priority",
        "time",
        "date",
    )
    for column in columns:
        lowered = column.lower()
        if any(term in lowered for term in priority_terms) and safe_sqlite_identifier(column):
            selected.append(column)
        if len(selected) >= 12:
            break
    return selected


def bits_column_values(row_values: Mapping[str, str], terms: Sequence[str]) -> list[str]:
    values: list[str] = []
    for column, value in row_values.items():
        if not value or not any(term in column.lower() for term in terms):
            continue
        if value not in values:
            values.append(value)
        if len(values) >= 12:
            break
    return values


def stringify_sqlite_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return " ".join(extract_ascii_strings(value)[:5])[:500]
    return str(value)


def bits_qmgr_risk_flags(
    urls: Sequence[str],
    paths: Sequence[str],
    sqlite_profile: Mapping[str, object],
) -> list[str]:
    flags = ["bits-qmgr-file"]
    if urls:
        flags.append("bits-url-candidate")
    if paths:
        flags.append("bits-local-path-candidate")
    if sqlite_profile["opened_readonly"]:
        flags.append("bits-sqlite-opened")
    if sqlite_profile["row_candidate_count"]:
        flags.append("bits-sqlite-transfer-row-candidate")
    lowered_urls = " ".join(urls).lower()
    if any(term in lowered_urls for term in ("http://", "pastebin", "discord", "mega.", "anonfiles", "transfer")):
        flags.append("possible-suspicious-bits-transfer")
    return flags
