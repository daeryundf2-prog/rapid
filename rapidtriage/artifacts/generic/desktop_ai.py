"""Desktop AI application stores and conversation candidates."""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import (
    DatabaseCopy,
    TolerantConnection,
    open_sqlite_snapshot,
)
from .._shared import normalize_key, sha256_text, sqlite_table_names
from .._walk import evidence_relative_path, sorted_evidence_files
from .constants import (
    DESKTOP_AI_APP_PATH_TERMS,
    DESKTOP_AI_APP_STORAGE_MARKERS,
    DESKTOP_AI_APP_SUFFIXES,
    DESKTOP_AI_MESSAGE_ROW_LIMIT,
    DESKTOP_AI_MESSAGE_TABLE_LIMIT,
    DESKTOP_AI_TABLE_LIMIT,
    EMAIL_RE,
    PARSER_VERSION,
    PROVIDER_NAME,
    URL_RE,
)
from .values import (
    damaged_table_record,
    database_citation,
    first_matching_column,
    first_regex_match,
    is_core_data_table,
    limit_record,
    normalize_sqlite_time,
    optional_text,
    redact_note_preview,
    safe_stat,
    sqlite_count_rows,
    sqlite_rows_query,
    sqlite_table_columns,
)


def collect_desktop_ai_app_inventory(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in DESKTOP_AI_APP_SUFFIXES:
            continue
        product = infer_desktop_ai_product(evidence_relative_path(path, root))
        if not product:
            continue
        stat_result = safe_stat(path)
        database_copy = DatabaseCopy()
        sqlite_profile = desktop_ai_sqlite_profile(path, database_copy)
        message_tables = sqlite_profile.get("message_table_candidates", []) if isinstance(sqlite_profile, Mapping) else []
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="desktop-ai-app-artifact",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "desktop-ai-app-inventory",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                **database_citation(path, database_copy),
                "product_hint": product,
                "artifact_role": desktop_ai_app_role(path),
                "source_size": stat_result.get("size", 0),
                "source_file_mtime": stat_result.get("modified_at", ""),
                "database_profile": sqlite_profile,
                "message_table_candidates": message_tables,
                "coverage_status": "desktop-ai-app-file-inventory",
                "validation_required": True,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "desktop-ai-app-schema-version-not-validated",
                    "prompt-history-db-parser-not-complete",
                    "service-export-diff-required",
                ],
                "risk_flags": desktop_ai_app_risk_flags(path, sqlite_profile),
            },
        )
        yield from collect_desktop_ai_conversation_candidates(
            path=path,
            product=product,
            sqlite_profile=sqlite_profile,
        )


def collect_desktop_ai_conversation_candidates(
    *,
    path: Path,
    product: str,
    sqlite_profile: Mapping[str, object],
) -> Iterable[ArtifactRecord]:
    if path.suffix.lower() not in {".sqlite", ".sqlite3", ".db"}:
        return
    message_tables = sqlite_profile.get("message_table_candidates")
    if not isinstance(message_tables, list) or not (message_tables or sqlite_profile.get("truncated_tables")):
        return
    database_copy = DatabaseCopy()
    # Evidence SQLite is only ever read from a private snapshot copy
    # (immutable working copy), never opened in place.
    snapshot_stack = contextlib.ExitStack()
    try:
        connection = snapshot_stack.enter_context(open_sqlite_snapshot(path.resolve(), database_copy=database_copy))
        connection.row_factory = sqlite3.Row
    except sqlite3.Error:
        snapshot_stack.close()
        return
    citation = database_citation(path, database_copy)
    emitted = 0
    rows_dropped = len(message_tables) > DESKTOP_AI_MESSAGE_TABLE_LIMIT or bool(sqlite_profile.get("truncated_tables"))
    with snapshot_stack:
        tolerant = TolerantConnection(connection)
        for table_profile in message_tables[:DESKTOP_AI_MESSAGE_TABLE_LIMIT]:
            table_name = str(table_profile.get("name") or "")
            columns = [str(column) for column in table_profile.get("columns") or []]
            if not table_name or not columns:
                continue
            content_column = first_matching_column(
                columns,
                ("content", "text", "message", "body", "prompt", "answer", "response", "completion"),
            )
            if not content_column:
                continue
            role_column = first_matching_column(columns, ("role", "author", "sender", "speaker", "type"))
            created_column = first_matching_column(
                columns,
                ("createdat", "created_at", "created", "timestamp", "time", "date", "updatedat", "updated_at"),
            )
            conversation_column = first_matching_column(
                columns,
                ("conversationid", "conversation_id", "chatid", "chat_id", "threadid", "thread_id", "sessionid"),
            )
            sql = sqlite_rows_query(table_name, (content_column, role_column, created_column, conversation_column))
            rows = tolerant.execute(sql, (DESKTOP_AI_MESSAGE_ROW_LIMIT - emitted + 1,)).fetchall()
            for exc in tolerant.errors:
                yield damaged_table_record(path, table_name, exc, citation)
            tolerant.errors.clear()
            for row in rows:
                content = optional_text(row[content_column])
                if not content.strip():
                    continue
                if emitted >= DESKTOP_AI_MESSAGE_ROW_LIMIT:
                    rows_dropped = True
                    break
                role_hint = optional_text(row[role_column]) if role_column else ""
                conversation_hint = optional_text(row[conversation_column]) if conversation_column else ""
                created_at = (
                    normalize_sqlite_time(row[created_column], core_data=is_core_data_table(columns))
                    if created_column
                    else ""
                )
                direction = desktop_ai_message_direction(role_hint, content_column)
                emitted += 1
                yield ArtifactRecord(
                    provider=PROVIDER_NAME,
                    artifact_type="desktop-ai-conversation-candidate",
                    path=str(path.resolve()),
                    supported=True,
                    details={
                        "parser": "desktop-ai-app-inventory",
                        "parser_version": PARSER_VERSION,
                        "source_path": str(path.resolve()),
                        **citation,
                        "product_hint": product,
                        "source_table": table_name,
                        "source_index": emitted - 1,
                        "rowid": row["__rapid_rowid__"],
                        "role_hint": role_hint,
                        "direction": direction,
                        "conversation_id_hint": conversation_hint,
                        "created_at": created_at,
                        "content_preview": redact_note_preview(content),
                        "content_sha256": sha256_text(content),
                        "content_length": len(content),
                        "desktop_ai_conversation_review_profile": desktop_ai_conversation_review_profile(
                            product=product,
                            table_name=table_name,
                            direction=direction,
                            role_hint=role_hint,
                            created_at=created_at,
                            conversation_hint=conversation_hint,
                            content=content,
                        ),
                        "coverage_status": "desktop-ai-sqlite-message-row-candidate",
                        "validation_required": True,
                        "commercial_grade_ready": False,
                        "commercial_grade_blockers": [
                            "desktop-ai-app-schema-version-not-validated",
                            "service-export-diff-required",
                            "conversation-thread-pairing-not-complete",
                        ],
                        "risk_flags": desktop_ai_conversation_risk_flags(direction, content),
                    },
                )
    if rows_dropped:
        yield limit_record(
            path,
            "대화 행을",
            citation,
            rows_read=emitted,
            limit_kind="desktop-ai-messages",
            row_limit=DESKTOP_AI_MESSAGE_ROW_LIMIT,
            table_limit=DESKTOP_AI_TABLE_LIMIT,
            table_count=sqlite_profile.get("table_count"),
            message_table_limit=DESKTOP_AI_MESSAGE_TABLE_LIMIT,
        )


def infer_desktop_ai_product(path: Path) -> str:
    lowered = str(path).lower().replace("\\", "/").replace("_", " ")
    if not any(marker in lowered for marker in DESKTOP_AI_APP_STORAGE_MARKERS):
        return ""
    for term, product in DESKTOP_AI_APP_PATH_TERMS.items():
        if term in lowered:
            return product
    return ""


def desktop_ai_app_role(path: Path) -> str:
    suffix = path.suffix.lower()
    lowered_name = path.name.lower()
    if suffix in {".sqlite", ".sqlite3", ".db"}:
        return "application-database"
    if suffix in {".ldb", ".localstorage"} or "leveldb" in str(path).lower():
        return "browser-engine-storage"
    if suffix == ".log":
        return "application-log"
    if suffix == ".json":
        return "configuration-or-export-fragment"
    if "conversation" in lowered_name or "chat" in lowered_name or "message" in lowered_name:
        return "possible-prompt-history"
    return "application-cache-or-metadata"


def desktop_ai_sqlite_profile(path: Path, database_copy: DatabaseCopy) -> dict[str, object]:
    if path.suffix.lower() not in {".sqlite", ".sqlite3", ".db"}:
        return {"database_open_status": "not-sqlite-extension"}
    # Evidence SQLite is only ever read from a private snapshot copy
    # (immutable working copy), never opened in place.
    snapshot_stack = contextlib.ExitStack()
    try:
        connection = snapshot_stack.enter_context(open_sqlite_snapshot(path.resolve(), database_copy=database_copy))
        connection.row_factory = sqlite3.Row
    except sqlite3.Error as exc:
        snapshot_stack.close()
        return {"database_open_status": "open-failed", "error": str(exc)}
    tables: list[dict[str, object]] = []
    message_candidates: list[dict[str, object]] = []
    with snapshot_stack:
        try:
            table_names = sqlite_table_names(connection)
        except sqlite3.Error as exc:
            return {"database_open_status": "schema-read-failed", "error": str(exc)}
        for table_name in table_names[:DESKTOP_AI_TABLE_LIMIT]:
            try:
                columns = sqlite_table_columns(connection, table_name)
            except sqlite3.Error:
                columns = []
            row_count = sqlite_count_rows(connection, table_name)
            table_profile = {"name": table_name, "columns": columns, "row_count": row_count}
            tables.append(table_profile)
            normalized_columns = {normalize_key(column) for column in columns}
            if is_core_data_table(columns):
                # WHY: the Core Data SQLite schema prefixes every attribute column with Z (ZROLE, ZCONTENT).
                normalized_columns |= {column.removeprefix("z") for column in normalized_columns}
            if normalized_columns.intersection({"role", "author", "sender", "content", "text", "message", "prompt", "answer", "response"}):
                message_candidates.append(table_profile)
    return {
        "database_open_status": "opened",
        "table_count": len(table_names),
        "bounded_table_count": len(tables),
        "tables": tables,
        "message_table_candidates": message_candidates,
        "truncated_tables": len(table_names) > DESKTOP_AI_TABLE_LIMIT,
    }


def desktop_ai_app_risk_flags(path: Path, sqlite_profile: Mapping[str, object]) -> list[str]:
    flags = ["desktop-ai-app-artifact", "ai-service-usage"]
    role = desktop_ai_app_role(path)
    if role in {"application-database", "possible-prompt-history"}:
        flags.append("possible-ai-prompt-history")
    if sqlite_profile.get("message_table_candidates"):
        flags.append("ai-message-table-candidate")
    return flags


def desktop_ai_message_direction(role_hint: str, content_column: str) -> str:
    normalized_role = normalize_key(role_hint)
    normalized_column = normalize_key(content_column)
    if normalized_role in {"user", "human", "client", "prompt"} or normalized_column == "prompt":
        return "user-prompt-candidate"
    if normalized_role in {"assistant", "ai", "bot", "model", "system"}:
        return "assistant-response-candidate" if normalized_role != "system" else "system-message-candidate"
    if normalized_column in {"answer", "response", "completion"}:
        return "assistant-response-candidate"
    return "message-candidate"


def desktop_ai_conversation_review_profile(
    *,
    product: str,
    table_name: str,
    direction: str,
    role_hint: str,
    created_at: str,
    conversation_hint: str,
    content: str,
) -> dict[str, object]:
    return {
        "profile_version": "desktop-ai-conversation-review-profile-v1",
        "product_hint": product,
        "source_table": table_name,
        "direction": direction,
        "role_hint": role_hint,
        "created_at_present": bool(created_at),
        "conversation_id_present": bool(conversation_hint),
        "content_length": len(content),
        "url_candidates": [match.group(0) for match in URL_RE.finditer(content)][:10],
        "email_candidates": [match.group(0) for match in EMAIL_RE.finditer(content)][:10],
        "sensitive_term_hits": [
            term
            for term in ("password", "passwd", "otp", "secret", "token", "api key", "apikey", "seed", "credential")
            if term in content.lower()
        ],
        "values_are_candidates": True,
        "source_viewer_hint": (
            "Open the desktop AI SQLite row and compare it with a service export before reporting prompt/answer content."
        ),
        "not_proof_of": [
            "complete-service-side-transcript",
            "message-delivery-or-read-state",
            "conversation-thread-completeness",
        ],
        "report_blockers": [
            "desktop-app-version-schema-fixture-required",
            "service-export-diff-required",
            "thread-pairing-validation-required",
        ],
    }


def desktop_ai_conversation_risk_flags(direction: str, content: str) -> list[str]:
    lowered = content.lower()
    flags = ["desktop-ai-conversation-candidate", "ai-service-usage"]
    if direction == "user-prompt-candidate":
        flags.append("ai-user-prompt-candidate")
    elif direction == "assistant-response-candidate":
        flags.append("ai-assistant-response-candidate")
    if first_regex_match(content, URL_RE):
        flags.append("ai-message-url-candidate")
    if first_regex_match(content, EMAIL_RE):
        flags.append("ai-message-email-candidate")
    if any(term in lowered for term in ("password", "passwd", "otp", "secret", "token", "api key", "apikey", "seed")):
        flags.append("possible-sensitive-ai-content")
    return flags
