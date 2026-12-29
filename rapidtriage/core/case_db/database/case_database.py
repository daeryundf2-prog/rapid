"""The case database: cases, run imports, search, reviews and the report export."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from ...evidence_text import EvidenceConnection, json_text, plain_text
from ...search_sources import RUN_SEARCH_SOURCES
from ...submission import REPORT_MAX_ITEMS
from ..audit_events import insert_audit_event
from ..audit_trail import record_audit_heads
from ..base import (
    CaseDatabaseBusy,
    CaseDatabaseError,
    CaseRecord,
    available_citation_prefix,
    case_record_from_row,
    default_citation_prefix,
    normalize_identifier,
    now_iso,
)
from ..case_memory import (
    write_pending_mark_memory,
)
from ..citations import next_citation_id_for_connection
from ..constants import (
    CASE_SEARCH_CURSOR_VERSION,
)
from ..fts import (
    case_db_fts_optimization_assessment,
    case_db_search_index_health,
    rebuild_case_db_search_indexes,
)
from ..given_case_id import record_given_case_id, stored_case_id
from ..helpers import (
    count_rows,
)
from ..review import (
    acquisition_metadata_to_dict,
    build_case_search_review_workflow_summary,
    review_mark_to_dict,
    saved_search_to_dict,
)
from ..review_verdict import CarriedReviewOrigin
from ..run_attribution import (
    mixed_evidence_warning,
    stopped_import_warning,
    unread_import_warning,
)
from ..run_search_rows import (
    SHARED_VALUES_MISSED,
    outdated_import_warning,
    run_imports,
    upgrade_case_imports,
)
from ..schema import (
    apply_schema,
    assert_supported_existing_schema_version,
    ensure_case_exists,
    get_schema_version,
    list_tables,
    refuse_newer_case_database,
    register_case_db_functions,
)
from ..search import (
    build_case_search_execution_plan,
    build_case_search_result_window_manifest,
    case_search_cursor_scope,
    case_search_reportability_decision,
    case_search_scan_candidate_limit,
    decode_case_search_cursor,
    encode_case_search_cursor,
)
from ..search.case_search import collect_case_matches, count_case_matches
from ..search.coverage import partial_search_warning
from ..search.row_filter import build_case_row_filter, checked_search_conditions
from .report_export import build_report_export, load_report_sources
from .review_marks import write_review_marks
from .run_import import ImportProgress, RunImports

CASE_SEARCH_STABLE_WINDOW = 500

# Seconds a connection waits for another writer's lock before "database is
# locked": concurrent console users serialise on the write lock (R4).
CASE_DB_BUSY_TIMEOUT_SECONDS = 30.0


def _keyword_list(keywords: Iterable[str] | str) -> list[str]:
    """Stripped, non-blank search keywords; a bare string is one keyword, never its characters."""
    return [plain_text(keyword.strip()) for keyword in ([keywords] if isinstance(keywords, str) else keywords) if keyword.strip()]


def _search_index_counts(plan: Mapping[str, object]) -> dict[str, object]:
    health = plan.get("search_index_health") or {}
    summary = health.get("summary")
    return {
        "search_index_health_status": str(health.get("status") or "unknown"),
        "search_index_missing_rows": int(summary.get("missing_index_rows", 0)) if isinstance(summary, Mapping) else 0,
    }


class CaseDatabase(RunImports):
    def __init__(self, path: Path, *, bulk_load: bool = False):
        """``bulk_load`` is for building a fresh, disposable DB (the run
        persist step): no WAL, no fsync. A crash leaves a DB the caller
        deletes and rebuilds, never a case DB an examiner relies on."""
        self.path = path.expanduser().resolve()
        self.bulk_load = bulk_load
        # Link maps filled by an import (reset per ``import_run_outputs``) so
        # the ``_import_*`` steps also work when called on their own.
        self._file_ids: dict[str, int | None] = {}
        self._folded_ids: dict[str, int | None] = {}
        self._resolved_path_keys: dict[str, str] = {}
        self._artifact_ids: dict[tuple[str, int], int] = {}
        self._hash_record_count = 0
        self._unread_outputs: set[str] = set()
        self._import_progress: ImportProgress | None = None
        self._import_connection: sqlite3.Connection | None = None

    @contextmanager
    def atomic_run_import(self) -> Iterator[tuple[CaseDatabase, sqlite3.Connection]]:
        """Bind an importer to one durable SQLite transaction across every import phase."""
        assert_supported_existing_schema_version(self.path)
        with self.connect(preserve_journal_mode=True) as connection:
            apply_schema(connection, compressed_artifacts=self.bulk_load)
            connection.commit()
            connection.execute("BEGIN IMMEDIATE")
            importer = CaseDatabase(self.path, bulk_load=True)
            importer._import_connection = connection
            yield importer, connection

    @contextmanager
    def connect(self, *, preserve_journal_mode: bool = False) -> Iterator[sqlite3.Connection]:
        if self._import_connection is not None:
            yield self._import_connection
            return
        refuse_newer_case_database(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(
            self.path, timeout=CASE_DB_BUSY_TIMEOUT_SECONDS, factory=EvidenceConnection
        )
        connection.row_factory = sqlite3.Row
        # SQL functions of the compressed artifact layout (view/triggers).
        register_case_db_functions(connection)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA temp_store = MEMORY")
        connection.execute("PRAGMA cache_size = -262144" if self.bulk_load else "PRAGMA cache_size = -65536")
        if not preserve_journal_mode:
            try:
                if self.bulk_load:
                    connection.execute("PRAGMA journal_mode = MEMORY")
                    connection.execute("PRAGMA synchronous = OFF")
                else:
                    connection.execute("PRAGMA journal_mode = WAL")
            except sqlite3.DatabaseError:
                pass
        try:
            yield connection
            try:
                connection.execute("PRAGMA optimize")
            except sqlite3.DatabaseError:
                pass
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def write_transaction(self) -> Iterator[sqlite3.Connection]:
        """``connect()`` with the schema applied, then ``BEGIN IMMEDIATE``.

        For read-modify-write of review state: the write lock is taken before
        the first read, so concurrent writers serialise instead of acting on a
        stale read (lost tags, duplicate marks).
        """
        with self.connect() as connection:
            try:
                apply_schema(connection)
                # apply_schema may have written (migrations); end that transaction first.
                connection.commit()
                connection.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc):
                    raise
                raise CaseDatabaseBusy(str(exc)) from exc
            yield connection

    def initialize(self) -> dict[str, object]:
        assert_supported_existing_schema_version(self.path)
        with self.connect() as connection:
            # A fresh bulk-load DB (run persist) gets the compressed artifact layout.
            apply_schema(connection, compressed_artifacts=self.bulk_load)
            return {
                "path": str(self.path),
                "schema_version": get_schema_version(connection),
                "tables": list_tables(connection),
                "large_sqlite_fts_optimization": case_db_fts_optimization_assessment(connection),
            }

    def search_index_health(self, case_id: str) -> dict[str, object]:
        with self.connect() as connection:
            apply_schema(connection)
            normalized_case_id = stored_case_id(connection, case_id)
            ensure_case_exists(connection, normalized_case_id)
            return case_db_search_index_health(connection, normalized_case_id)

    def rebuild_search_indexes(self, case_id: str) -> dict[str, object]:
        with self.connect() as connection:
            apply_schema(connection)
            normalized_case_id = stored_case_id(connection, case_id)
            ensure_case_exists(connection, normalized_case_id)
            payload = rebuild_case_db_search_indexes(connection, normalized_case_id)
            upgrades = upgrade_case_imports(connection, normalized_case_id)
            payload["actions"] = [*payload["actions"], *upgrades]
            if any(action["status"] == "error" for action in upgrades):
                payload["status"] = "partial"
            insert_audit_event(
                connection,
                citation_id=next_citation_id_for_connection(connection, normalized_case_id, "audit"),
                case_id=normalized_case_id,
                actor="local-user",
                action="search-index.rebuilt",
                target_type="case",
                target_id=normalized_case_id,
                timestamp=now_iso(),
                params_json=json_text(
                    {
                        "before_status": payload["before"]["status"],
                        "after_status": payload["after"]["status"],
                        "actions": payload["actions"],
                    },
                    sort_keys=True,
                ),
                result="ok" if payload["status"] == "rebuilt" else "partial",
            )
            return payload

    def schema_version(self) -> int:
        with self.connect() as connection:
            return get_schema_version(connection)

    def create_case(
        self,
        *,
        case_id: str,
        name: str | None = None,
        description: str = "",
        examiner: str = "",
        organization: str = "",
        case_root: Path | None = None,
        citation_prefix: str | None = None,
        status: str = "open",
    ) -> CaseRecord:
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        timestamp = now_iso()
        record = CaseRecord(
            case_id=normalized_case_id,
            name=(name or normalized_case_id).strip(),
            description=description.strip(),
            examiner=examiner.strip(),
            organization=organization.strip(),
            case_root=str(case_root.expanduser().resolve()) if case_root else "",
            citation_prefix=(citation_prefix or default_citation_prefix(normalized_case_id)).strip(),
            status=status.strip() or "open",
            created_at=timestamp,
            updated_at=timestamp,
        )
        with self.connect() as connection:
            apply_schema(connection)
            if not connection.in_transaction:
                connection.execute("BEGIN IMMEDIATE")
            # WHY: Case IDs differing only by case can send a verdict to the wrong case.
            same = next((row[0] for row in connection.execute("SELECT case_id FROM case_record") if row[0].casefold() == record.case_id.casefold()), None)
            if same is not None:
                raise CaseDatabaseError(f"case already exists: {same}")
            if not citation_prefix:
                record = replace(record, citation_prefix=available_citation_prefix(connection, record.citation_prefix))
            try:
                connection.execute(
                    """
                    INSERT INTO case_record (
                        case_id, name, description, examiner, organization,
                        case_root, citation_prefix, status, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.case_id,
                        record.name,
                        record.description,
                        record.examiner,
                        record.organization,
                        record.case_root,
                        record.citation_prefix,
                        record.status,
                        record.created_at,
                        record.updated_at,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                if "case_record.citation_prefix" in str(exc):
                    raise CaseDatabaseError(f"citation prefix already exists: {record.citation_prefix}") from exc
                raise CaseDatabaseError(f"case already exists: {record.case_id}") from exc
            record_given_case_id(connection, record.case_id, case_id)
        return record

    def get_case(self, case_id: str) -> CaseRecord:
        with self.connect() as connection:
            case_id = stored_case_id(connection, case_id)
            row = connection.execute("SELECT * FROM case_record WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            raise CaseDatabaseError(f"case not found: {case_id}")
        return case_record_from_row(row)

    def list_cases(self) -> list[CaseRecord]:
        with self.connect() as connection:
            rows = connection.execute("SELECT * FROM case_record ORDER BY updated_at DESC, case_id ASC").fetchall()
        return [case_record_from_row(row) for row in rows]

    def case_storage_summary(self, case_id: str) -> dict[str, object]:
        with self.connect() as connection:
            apply_schema(connection)
            normalized_case_id = stored_case_id(connection, case_id)
            case_row = connection.execute(
                "SELECT case_id FROM case_record WHERE case_id = ?",
                (normalized_case_id,),
            ).fetchone()
            counts = {
                "evidence_source_count": count_rows(connection, "evidence_source", normalized_case_id),
                "file_record_count": count_rows(connection, "file_record", normalized_case_id),
                "indexed_document_count": count_rows(connection, "indexed_document", normalized_case_id),
                "artifact_count": count_rows(connection, "artifact", normalized_case_id),
                "event_count": count_rows(connection, "event", normalized_case_id),
                "review_mark_count": count_rows(connection, "review_mark", normalized_case_id),
                "saved_search_count": count_rows(connection, "saved_search", normalized_case_id),
            }
        return {
            "case_id": normalized_case_id,
            "exists": case_row is not None,
            "summary": counts,
        }

    def next_citation_id(self, case_id: str, kind: str) -> str:
        with self.connect() as connection:
            apply_schema(connection)
            case_id = stored_case_id(connection, case_id)
            return next_citation_id_for_connection(connection, case_id, kind)

    def add_audit_event(
        self,
        *,
        case_id: str,
        action: str,
        target_type: str = "",
        target_id: str = "",
        actor: str = "local-user",
        tool_name: str = "rapidtriage",
        tool_version: str = "",
        params_json: str = "{}",
        result: str = "ok",
        error: str = "",
    ) -> str:
        with self.connect() as connection:
            case_id = stored_case_id(connection, case_id)
            citation_id = next_citation_id_for_connection(connection, case_id, "audit")
            timestamp = now_iso()
            insert_audit_event(
                connection,
                citation_id=citation_id,
                case_id=case_id,
                actor=actor,
                action=action,
                target_type=target_type,
                target_id=target_id,
                timestamp=timestamp,
                tool_name=tool_name,
                tool_version=tool_version,
                params_json=params_json,
                result=result,
                error=error,
            )
            connection.execute(
                "UPDATE case_record SET updated_at = ? WHERE case_id = ?",
                (timestamp, case_id),
            )
        return citation_id

    def search_case(
        self,
        *,
        case_id: str,
        keywords: Iterable[str] | str,
        limit: int = 100,
        cursor: str = "",
        sources: Iterable[str] | None = None,
        metadata_filters: Iterable[str] | None = None,
        review_status: str | None = None,
        verification_status: str | None = None,
    ) -> dict[str, object]:
        normalized_keywords = _keyword_list(keywords)
        if not normalized_keywords:
            raise CaseDatabaseError("at least one keyword is required")
        source_filter, metadata_filter, review_status, verification_status = checked_search_conditions(
            sources, metadata_filters, review_status, verification_status
        )
        with self.connect() as connection:
            apply_schema(connection)
            if not connection.in_transaction:
                connection.execute("BEGIN")
            normalized_case_id = stored_case_id(connection, case_id)
            revision = connection.execute(
                "SELECT max(id) FROM review_mark_history WHERE case_id = ?", (normalized_case_id,)
            ).fetchone()[0] if review_status or verification_status else None
            cursor_scope = case_search_cursor_scope(
                case_id=normalized_case_id,
                review_revision=revision,
                keywords=normalized_keywords,
                sources=source_filter,
                metadata_filter=metadata_filter,
                review_status=review_status,
                verification_status=verification_status,
            )
            page_offset, pinned_scan_limit = (
                decode_case_search_cursor(cursor, expected_scope=cursor_scope) if cursor else (0, None)
            )
            page_size = max(0, int(limit))
            retrieval_limit = page_offset + page_size + 1 if page_size else 0
            # WHY: matches are ranked by review priority within whole windows of each source. A later page adds windows and
            # leaves the order of the evidence rows before them as it was, so no page repeats or skips one.
            windows = -(-retrieval_limit // CASE_SEARCH_STABLE_WINDOW)
            query_limit = windows * CASE_SEARCH_STABLE_WINDOW if retrieval_limit else limit
            scan_candidate_limit = pinned_scan_limit or case_search_scan_candidate_limit(retrieval_limit or limit)
            if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (normalized_case_id,)).fetchone() is None:
                raise CaseDatabaseError(f"case not found: {normalized_case_id}")
            large_case_search_plan = build_case_search_execution_plan(
                connection,
                normalized_case_id,
                source_filter=source_filter,
                limit=limit,
                cursor_offset=page_offset,
                retrieval_limit=retrieval_limit,
                scan_candidate_limit=scan_candidate_limit,
                keywords=normalized_keywords,
            )
            row_filter = build_case_row_filter(
                connection,
                normalized_case_id,
                metadata_filter=metadata_filter,
                review_status=review_status,
                verification_status=verification_status,
            )
            matches, document_errors = collect_case_matches(
                connection,
                normalized_case_id,
                normalized_keywords,
                source_filter=source_filter,
                row_filter=row_filter,
                review_status=review_status,
                verification_status=verification_status,
                query_limit=query_limit,
                scan_candidate_limit=scan_candidate_limit,
                window=CASE_SEARCH_STABLE_WINDOW,
            )
            warnings = [
                warning
                for warning in (
                    mixed_evidence_warning(connection, normalized_case_id, self.path),
                    stopped_import_warning(connection, normalized_case_id),
                    unread_import_warning(connection, normalized_case_id),
                    outdated_import_warning(connection, run_imports(connection, normalized_case_id), self.path, SHARED_VALUES_MISSED),
                    partial_search_warning(large_case_search_plan, row_filter.cut_sources),
                    f"이전 결과에서 한 판정 {row_filter.earlier_count}건은 지금 결과와 같은 증거에서 나왔다는 것이 확인되지 않아 찾지 않았습니다. "
                    "보고 화면의 '다시 확인할 이전 판정'에 있습니다" if row_filter.earlier_count else "",
                )
                if warning
            ]
            total_returnable_count = len(matches)
            has_more = False
            next_cursor = ""
            if page_size:
                has_more = total_returnable_count > page_offset + page_size
                matches = matches[page_offset : page_offset + page_size]
                if has_more:
                    next_cursor = encode_case_search_cursor(
                        offset=page_offset + page_size,
                        scope=cursor_scope,
                        scan_candidate_limit=scan_candidate_limit,
                    )

        counts = count_case_matches(matches, normalized_keywords)
        review_workflow_summary = build_case_search_review_workflow_summary(
            matches,
            review_status_filter=review_status,
            verification_status_filter=verification_status,
        )
        result_window_manifest = build_case_search_result_window_manifest(
            case_id=normalized_case_id,
            keywords=normalized_keywords,
            source_filter=source_filter,
            metadata_filter=metadata_filter,
            review_status=review_status,
            verification_status=verification_status,
            cursor_scope=cursor_scope,
            page_offset=page_offset,
            page_size=page_size,
            retrieval_limit=retrieval_limit,
            scan_candidate_limit=scan_candidate_limit,
            total_returnable_count=total_returnable_count,
            returned_matches=matches,
            source_counts=counts["source_counts"],
            keyword_counts=counts["keyword_counts"],
            priority_counts=counts["priority_counts"],
            has_more=has_more,
            next_cursor=next_cursor,
            large_case_search_plan=large_case_search_plan,
            review_workflow_summary=review_workflow_summary,
        )
        reportability_decision = case_search_reportability_decision(
            result_window_manifest=result_window_manifest,
            large_case_search_plan=large_case_search_plan,
            returned_matches=matches,
        )
        return {
            "command": "case-search",
            "generated_at": now_iso(),
            "database": str(self.path),
            "case_id": normalized_case_id,
            "keywords": normalized_keywords,
            "options": {
                "limit": limit,
                "cursor": cursor,
                "page_offset": page_offset,
                "page_size": page_size,
                "retrieval_limit": retrieval_limit,
                "cursor_scope_hash": cursor_scope,
                "sources": sorted(source_filter),
                "metadata": dict(metadata_filter),
                "review_status": review_status,
                "verification_status": verification_status,
                "scan_candidate_limit": scan_candidate_limit,
            },
            "summary": {
                "match_count": len(matches),
                "returned_count": len(matches),
                "total_returnable_count": total_returnable_count,
                # WHY: rows of earlier imports that a later import holds with the same values are left out; the evidence is shown once.
                "same_row_in_later_import_count": row_filter.superseded_count,
                "has_more": has_more,
                "next_cursor": next_cursor,
                **counts,
                "document_error_count": len(document_errors),
                **_search_index_counts(large_case_search_plan),
                "cursor_api": {
                    "profile_version": CASE_SEARCH_CURSOR_VERSION,
                    "offset": page_offset,
                    "page_size": page_size,
                    "has_more": has_more,
                    "next_cursor": next_cursor,
                    "scope_hash": cursor_scope,
                    "stable_scope_fields": [
                        "case_id",
                        "keywords",
                        "sources",
                        "metadata",
                        "review_status",
                        "verification_status",
                    ],
                    "commercial_gap_ids": ["#78", "#79"],
                },
                "case_search_result_window_manifest_hash": result_window_manifest["manifest_hash"],
            },
            "documents": {
                "errors": document_errors,
            },
            "warnings": warnings,
            "large_case_search_plan": large_case_search_plan,
            "review_workflow_summary": review_workflow_summary,
            "case_search_result_window_manifest": result_window_manifest,
            "reportability_decision": reportability_decision,
            "matches": matches,
        }

    def save_search(
        self,
        *,
        case_id: str,
        name: str,
        keywords: Iterable[str] | str,
        sources: Iterable[str] | None = None,
        metadata_filters: Iterable[str] | None = None,
        review_status: str | None = None,
        verification_status: str | None = None,
        limit: int = 100,
        created_by: str = "",
    ) -> dict[str, object]:
        normalized_keywords = _keyword_list(keywords)
        if not normalized_keywords:
            raise CaseDatabaseError("at least one keyword is required")
        normalized_name = name.strip()
        if not normalized_name:
            raise CaseDatabaseError("saved search name is required")
        timestamp = now_iso()
        # WHY: the console saves the scope of a run search, where browser artifacts are a source of their own.
        source_filter, metadata_filter, review_status, verification_status = checked_search_conditions(
            sources, metadata_filters, review_status, verification_status, allowed_sources=RUN_SEARCH_SOURCES
        )
        filters = {
            "keywords": normalized_keywords,
            "sources": sorted(source_filter),
            "metadata": dict(metadata_filter),
            "review_status": review_status,
            "verification_status": verification_status,
            "limit": limit,
        }
        with self.connect() as connection:
            apply_schema(connection)
            normalized_case_id = stored_case_id(connection, case_id)
            if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (normalized_case_id,)).fetchone() is None:
                raise CaseDatabaseError(f"case not found: {normalized_case_id}")
            row = connection.execute(
                """
                SELECT id, citation_id, created_at FROM saved_search
                WHERE case_id = ? AND name = ?
                LIMIT 1
                """,
                (normalized_case_id, normalized_name),
            ).fetchone()
            if row is None:
                citation_id = next_citation_id_for_connection(connection, normalized_case_id, "search")
                connection.execute(
                    """
                    INSERT INTO saved_search (
                        citation_id, case_id, name, keywords_json, filters_json,
                        created_by, created_at, updated_at, last_run_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citation_id,
                        normalized_case_id,
                        normalized_name,
                        json_text(normalized_keywords),
                        json_text(filters, sort_keys=True),
                        created_by,
                        timestamp,
                        timestamp,
                        timestamp,
                    ),
                )
            else:
                # Same name again replaces the query; the original author stays and the
                # change is an audit event naming who made it (no updated_by column).
                citation_id = str(row["citation_id"])
                connection.execute(
                    """
                    UPDATE saved_search
                    SET keywords_json = ?, filters_json = ?,
                        updated_at = ?, last_run_at = ?
                    WHERE id = ?
                    """,
                    (
                        json_text(normalized_keywords),
                        json_text(filters, sort_keys=True),
                        timestamp,
                        timestamp,
                        row["id"],
                    ),
                )
            connection.execute(
                "UPDATE case_record SET updated_at = ? WHERE case_id = ?",
                (timestamp, normalized_case_id),
            )
        if row is not None:
            self.add_audit_event(
                case_id=normalized_case_id,
                action="search.saved.update",
                target_type="saved_search",
                target_id=citation_id,
                actor=created_by or "local-user",
                params_json=json_text({"name": normalized_name, "filters": filters}, sort_keys=True),
            )
        return self.get_saved_search(normalized_case_id, name=normalized_name)

    def list_saved_searches(self, case_id: str) -> list[dict[str, object]]:
        with self.connect() as connection:
            apply_schema(connection)
            normalized_case_id = stored_case_id(connection, case_id)
            rows = connection.execute(
                "SELECT * FROM saved_search WHERE case_id = ? ORDER BY updated_at DESC, name ASC",
                (normalized_case_id,),
            ).fetchall()
        return [saved_search_to_dict(row) for row in rows]

    def get_saved_search(self, case_id: str, *, name: str) -> dict[str, object]:
        with self.connect() as connection:
            normalized_case_id = stored_case_id(connection, case_id)
            row = connection.execute(
                """
                SELECT * FROM saved_search
                WHERE case_id = ? AND name = ?
                LIMIT 1
                """,
                (normalized_case_id, name),
            ).fetchone()
        if row is None:
            raise CaseDatabaseError(f"saved search not found: {name}")
        return saved_search_to_dict(row)

    def mark_review(
        self,
        *,
        case_id: str,
        target_type: str,
        target_id: str,
        status: str | None = None,
        verification_status: str | None = None,
        tags: Iterable[str] | None = None,
        add_tags: Iterable[str] | None = None,
        note: str | None = None,
        include_in_report: bool | None = None,
        reviewer: str | None = None,
        assignee: str | None = None,
        priority: str | None = None,
        due_at: str | None = None,
        source_citation_package: Mapping[str, object] | None = None,
        carry_origin: CarriedReviewOrigin | None = None,
    ) -> dict[str, object]:
        """Create or update the case's one mark on a target (``tags`` replaces, ``add_tags`` merges).

        The read of the current mark and the write run in one ``BEGIN IMMEDIATE``
        transaction, so concurrent marks on the same target neither lose tags nor
        insert a second mark. The returned mark carries its new ``version`` and the
        ``previous_version`` it replaced.
        """
        with self.write_transaction() as connection:
            return write_review_marks(
                connection,
                stored_case_id(connection, case_id),
                [{"target_type": target_type, "target_id": target_id}],
                status=status,
                verification_status=verification_status,
                tags=tags,
                add_tags=add_tags,
                note=note,
                include_in_report=include_in_report,
                reviewer=reviewer,
                assignee=assignee,
                priority=priority,
                due_at=due_at,
                source_citation_package=source_citation_package,
                carry_origin=carry_origin,
            )[0]

    def mark_reviews_batch(
        self,
        *,
        case_id: str,
        targets: Iterable[Mapping[str, object]],
        status: str | None = None,
        verification_status: str | None = None,
        tags: Iterable[str] | None = None,
        add_tags: Iterable[str] | None = None,
        keep_tags: bool = False,
        note: str | None = None,
        include_in_report: bool | None = None,
        reviewer: str | None = None,
        assignee: str | None = None,
        priority: str | None = None,
        due_at: str | None = None,
    ) -> dict[str, object]:
        """One mark per target in one write transaction (all targets or none).

        Omitted ``tags`` clear the targets' tags unless ``keep_tags`` (the console keeps them and
        merges ``add_tags``); an undo target (``undo_of_version``) always gets back the tags it had
        before the undone version. A target may carry ``expected_version`` (or the older
        ``expected_updated_at``): when any stored mark changed since,
        :class:`ReviewConflictError` lists every conflict and nothing is written.
        """
        checked: list[dict[str, object]] = []
        for target in targets:
            target_type = str(target.get("target_type") or "").strip()
            target_id = str(target.get("target_id") or "").strip()
            if not target_type or not target_id:
                raise CaseDatabaseError("every batch target requires target_type and target_id")
            checked.append({**target, "target_type": target_type, "target_id": target_id})
        with self.write_transaction() as connection:
            normalized_case_id = stored_case_id(connection, case_id)
            marks = write_review_marks(
                connection,
                normalized_case_id,
                checked,
                status=status,
                verification_status=verification_status,
                tags=tags,
                add_tags=add_tags,
                note=note,
                include_in_report=include_in_report,
                reviewer=reviewer,
                assignee=assignee,
                priority=priority,
                due_at=due_at,
                clear_omitted_tags=not keep_tags,
            )
            # WHY: the action API's mark may carry a decision note: written in this SQLite transaction, so a
            # failed mark leaves no note and a failed note leaves no mark.
            write_pending_mark_memory(connection, normalized_case_id, checked)
        return {
            "command": "case-review-batch",
            "generated_at": now_iso(),
            "database": str(self.path),
            "case_id": normalized_case_id,
            "updated_count": len(marks),
            "marks": marks,
        }

    def get_review_mark(self, case_id: str, *, target_type: str, target_id: str) -> dict[str, object]:
        with self.connect() as connection:
            normalized_case_id = stored_case_id(connection, case_id)
            row = connection.execute(
                """
                SELECT * FROM review_mark
                WHERE case_id = ? AND target_type = ? AND target_id = ?
                LIMIT 1
                """,
                (normalized_case_id, target_type, target_id),
            ).fetchone()
        if row is None:
            raise CaseDatabaseError(f"review mark not found: {target_type}:{target_id}")
        return review_mark_to_dict(row)

    def list_review_marks(self, case_id: str) -> list[dict[str, object]]:
        with self.connect() as connection:
            normalized_case_id = stored_case_id(connection, case_id)
            rows = connection.execute(
                "SELECT * FROM review_mark WHERE case_id = ? ORDER BY updated_at DESC, id DESC",
                (normalized_case_id,),
            ).fetchall()
        return [review_mark_to_dict(row) for row in rows]

    def record_acquisition_metadata(
        self,
        *,
        case_id: str,
        evidence_source_citation_id: str = "",
        operator: str = "",
        acquisition_started_at: str = "",
        acquisition_completed_at: str = "",
        source_identifier: str = "",
        write_blocker: str = "",
        acquisition_tool: str = "",
        acquisition_tool_version: str = "",
        whole_source_sha256: str = "",
        notes: str = "",
    ) -> dict[str, object]:
        timestamp = now_iso()
        with self.connect() as connection:
            apply_schema(connection)
            normalized_case_id = stored_case_id(connection, case_id)
            case = connection.execute(
                "SELECT case_id FROM case_record WHERE case_id = ?",
                (normalized_case_id,),
            ).fetchone()
            if case is None:
                raise CaseDatabaseError(f"case not found: {normalized_case_id}")
            normalized_evidence_citation = evidence_source_citation_id.strip()
            if normalized_evidence_citation:
                evidence = connection.execute(
                    """
                    SELECT citation_id FROM evidence_source
                    WHERE case_id = ? AND citation_id = ?
                    LIMIT 1
                    """,
                    (normalized_case_id, normalized_evidence_citation),
                ).fetchone()
                if evidence is None:
                    raise CaseDatabaseError(f"evidence source not found: {normalized_evidence_citation}")
            citation_id = next_citation_id_for_connection(connection, normalized_case_id, "acquisition")
            connection.execute(
                """
                INSERT INTO acquisition_metadata (
                    citation_id, case_id, evidence_source_citation_id, operator,
                    acquisition_started_at, acquisition_completed_at, source_identifier,
                    write_blocker, acquisition_tool, acquisition_tool_version,
                    whole_source_sha256, notes, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    citation_id,
                    normalized_case_id,
                    normalized_evidence_citation,
                    operator.strip(),
                    acquisition_started_at.strip(),
                    acquisition_completed_at.strip(),
                    source_identifier.strip(),
                    write_blocker.strip(),
                    acquisition_tool.strip(),
                    acquisition_tool_version.strip(),
                    whole_source_sha256.strip().lower(),
                    notes.strip(),
                    timestamp,
                ),
            )
            audit_citation_id = next_citation_id_for_connection(connection, normalized_case_id, "audit")
            insert_audit_event(
                connection,
                citation_id=audit_citation_id,
                case_id=normalized_case_id,
                actor=operator.strip() or "local-user",
                action="acquisition.metadata.recorded",
                target_type="acquisition_metadata",
                target_id=citation_id,
                timestamp=timestamp,
                params_json=json_text(
                    {
                        "evidence_source_citation_id": normalized_evidence_citation,
                        "source_identifier": source_identifier.strip(),
                        "write_blocker_recorded": bool(write_blocker.strip()),
                        "whole_source_sha256_recorded": bool(whole_source_sha256.strip()),
                    },
                    sort_keys=True,
                ),
            )
            connection.execute(
                "UPDATE case_record SET updated_at = ? WHERE case_id = ?",
                (timestamp, normalized_case_id),
            )
            row = connection.execute(
                "SELECT * FROM acquisition_metadata WHERE citation_id = ?",
                (citation_id,),
            ).fetchone()
        return acquisition_metadata_to_dict(row)

    def list_acquisition_metadata(self, case_id: str) -> list[dict[str, object]]:
        with self.connect() as connection:
            apply_schema(connection)
            normalized_case_id = stored_case_id(connection, case_id)
            rows = connection.execute(
                """
                SELECT * FROM acquisition_metadata
                WHERE case_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (normalized_case_id,),
            ).fetchall()
        return [acquisition_metadata_to_dict(row) for row in rows]

    def export_reviewed_items(
        self,
        *,
        case_id: str,
        include_all: bool = False,
        max_items: int = REPORT_MAX_ITEMS,
        include_case_memory: bool = False,
    ) -> dict[str, object]:
        bounded_limit = max(1, min(int(max_items or REPORT_MAX_ITEMS), REPORT_MAX_ITEMS))
        with self.connect() as connection:
            apply_schema(connection)
            normalized_case_id = stored_case_id(connection, case_id)
            connection.commit()
            # WHY: one read transaction, so another writer cannot make the custody, audit and item sections of one evidence report describe different moments.
            connection.execute("BEGIN")
            sources = load_report_sources(
                connection,
                normalized_case_id,
                include_all=include_all,
                item_limit=bounded_limit,
                include_case_memory=include_case_memory,
            )
        export = build_report_export(
            normalized_case_id,
            sources,
            database=str(self.path),
            options={"include_all": include_all, "max_items": bounded_limit},
        )
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            record_audit_heads(connection, reason="report-export", case_id=normalized_case_id)
        return export


def open_case_database(path: Path) -> CaseDatabase:
    database = CaseDatabase(path)
    database.initialize()
    return database
