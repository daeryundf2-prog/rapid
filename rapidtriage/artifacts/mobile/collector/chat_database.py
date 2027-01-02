"""Read-only table inventory of messenger SQLite databases."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from ....core.collector_errors import classify_collector_error
from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from ....core.submission import compute_hashes
from ..._shared import sqlite_table_names
from ..constants import MAX_SQLITE_TABLES
from ..detect import chat_profile_message_tables, detect_chat_service, service_family
from ..helpers import (
    CHAT_LINK_COLUMNS,
    chat_app_blockers,
    chat_app_gap_ids,
    chat_table_is_message_candidate,
    sqlite_columns,
    sqlite_row_count,
)
from ..messengers import (
    chat_app_issue_matrix,
    chat_app_native_capabilities,
    chat_app_report_grade_assessment,
    chat_app_scope_profile,
    extended_messenger_database_review_payload,
    kakaotalk_compatibility_payload,
    kakaotalk_database_review_payload,
    signal_database_review_payload,
    telegram_database_review_payload,
    whatsapp_database_review_payload,
)
from .records import build_record

_PARTICIPANT_COLUMN = re.compile("sender|author|from|user|contact|jid")
_MEDIA_COLUMN = re.compile("media|attach|file|path|thumb")


def _inventory_names(connection: sqlite3.Connection, tables: list[str], profile: tuple[str, ...]) -> list[str]:
    """Prefer exact service tables, then message candidates in schema order, then other tables."""
    if len(tables) <= MAX_SQLITE_TABLES:
        return tables

    # A regular table must declare its link column. Skip a PRAGMA per unrelated table,
    # but always verify possible matches (including virtual tables) against actual columns.
    possible = {
        name for name, sql in connection.execute("SELECT name, lower(sql) FROM sqlite_master WHERE type='table'")
        if not sql or "virtual" in sql or any(key in sql for key in CHAT_LINK_COLUMNS)
    }
    exact = [name for name in tables if name.lower() in profile]
    candidates = []
    others = []
    for name in tables:
        if len(exact) + len(candidates) >= MAX_SQLITE_TABLES:
            break
        if name.lower() in profile:
            continue
        if chat_table_is_message_candidate(name, (), profile) or (
            name in possible and chat_table_is_message_candidate(name, sqlite_columns(connection, name), ())
        ):
            candidates.append(name)
        elif len(others) < MAX_SQLITE_TABLES:
            others.append(name)
    return (exact + candidates + others)[:MAX_SQLITE_TABLES]


def collect_chat_app_database_inventory(path: Path, *, hint: Path | None = None) -> ArtifactRecord:
    service = detect_chat_service({}, hint if hint is not None else Path(path.name)) or "Mobile chat app"
    database_copy = DatabaseCopy()
    table_summaries: list[dict[str, object]] = []
    tables_skipped = 0
    failure: sqlite3.Error | None = None
    validation: dict[str, object] = {
        "chat_database_candidate": True,
        "opened_readonly": False,
        "message_table_candidate_count": 0,
        "sample_values_redacted": True,
        "decryption_attempted": False,
        "app_schema_validated": False,
    }
    snapshot_provenance: dict[str, object] = {}
    try:
        # Private working copy: evidence is never opened in place (no -wal/-shm).
        with open_sqlite_snapshot(path, provenance=snapshot_provenance, database_copy=database_copy) as connection:
            profile_tables = chat_profile_message_tables(service)
            tables = sqlite_table_names(connection)
            validation["opened_readonly"] = True
            selected = _inventory_names(connection, tables, profile_tables)
            tables_skipped = len(tables) - len(selected)
            for table_name in selected:
                errors: list[sqlite3.Error] = []
                columns = sqlite_columns(connection, table_name, errors=errors)
                row_count = sqlite_row_count(connection, table_name, errors=errors)
                if errors and failure is None:
                    failure = errors[0]
                is_message_candidate = chat_table_is_message_candidate(table_name, columns, profile_tables)
                if is_message_candidate:
                    validation["message_table_candidate_count"] = int(validation["message_table_candidate_count"]) + 1
                names = [(column, column.lower()) for column in columns]
                table_summaries.append(
                    {
                        "table": table_name,
                        "row_count": row_count,
                        **({"sqlite_error": str(errors[0])[:240]} if errors else {}),
                        "columns": columns,
                        "message_table_candidate": is_message_candidate,
                        "timestamp_column_candidates": [column for column, lower in names if "time" in lower or "date" in lower][:10],
                        "participant_column_candidates": [column for column, lower in names if _PARTICIPANT_COLUMN.search(lower)][:10],
                        "media_column_candidates": [column for column, lower in names if _MEDIA_COLUMN.search(lower)][:10],
                    }
                )
    except sqlite3.Error as error:
        failure = error
    error_details: dict[str, object] = {}
    if failure is not None:
        validation["sqlite_error"] = str(failure)[:240]
        if not validation["opened_readonly"]:
            validation["message_table_candidate_count"] = None
        error_details = {
            "parser_error": True,
            "collection_status": "unreadable-partial",
            "error": validation["sqlite_error"],
            "reason": classify_collector_error(failure),
            "reason_ko": "메신저 DB의 표 목록이나 행 수를 끝까지 읽지 못했습니다. 원본 DB와 함께 복사한 파일을 확인하세요.",
        }
    if snapshot_provenance.get("damaged_pages"):
        error_details["count_scope_note"] = "손상된 DB에서 읽을 수 있는 행만 셌습니다. 0건으로 표시된 표도 원래 비어 있었다고 단정할 수 없습니다."
    if error_details or tables_skipped:
        error_details["coverage_status"] = "partial"
    reviews = {
        **kakaotalk_database_review_payload(service, table_summaries),
        **whatsapp_database_review_payload(service, table_summaries),
        **telegram_database_review_payload(service, table_summaries),
        **signal_database_review_payload(service, table_summaries),
        **extended_messenger_database_review_payload(service, table_summaries),
    } if validation["opened_readonly"] else {}
    if tables_skipped:
        error_details["tables_skipped"] = tables_skipped
        validation["table_count"] = len(tables)
        validation["tables_skipped"] = tables_skipped
        for profile in reviews.values():
            profile.update(table_count=len(tables), tables_skipped=tables_skipped)
    record = build_record(
        path,
        artifact_type="mobile-chat-database",
        source_index=0,
        source_hashes=database_copy.hashes or compute_hashes(path),
        source_format="sqlite-chat-database",
        source_tool="authorized-app-backup",
        details={
            "event_type": "mobile-chat-database",
            "timestamp": "",
            "service": service,
            "service_family": service_family(service),
            "database_name": path.name,
            "sqlite_snapshot_provenance": snapshot_provenance,
            "table_summaries": table_summaries,
            **reviews,
            **error_details,
            "validation_checks": validation,
            "chat_app_gap_ids": chat_app_gap_ids(service),
            "chat_app_report_grade_assessment": chat_app_report_grade_assessment(service),
            "chat_app_native_capabilities": chat_app_native_capabilities(service),
            "chat_app_scope_profile": chat_app_scope_profile(service),
            "chat_app_issue_matrix": chat_app_issue_matrix(service, artifact_type="mobile-chat-database", app_version=""),
            **kakaotalk_compatibility_payload(service, ""),
            "commercial_grade_blockers": chat_app_blockers(service),
            "legal_warning": (
                "Authorized export/backup inventory only. RapidTriage does not bypass app encryption, decrypt protected stores, "
                "or expose secret material from chat databases."
            ),
            "risk_flags": ["mobile-chat-database", f"{service_family(service)}-candidate"],
            "reporting_guidance": "Use this row to decide which authorized export/database needs app-specific validation before report-grade conclusions.",
        },
    )
    # Service manifests and citations need the entire schema, but the exported sample stays bounded.
    for summary in table_summaries:
        columns = summary["columns"]
        if isinstance(columns, list) and len(columns) > 50:
            summary["column_count"] = len(columns)
            summary["columns"] = columns[:50]
    return record
