"""SQLite-backed case database."""

from __future__ import annotations

import itertools
import json
import os
import re
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import NamedTuple

from ..artifact_profiles import iter_artifact_output_row_views
from ..artifact_store import read_jsonl_artifacts, validate_artifact_record
from ..case_json_store import record_case_json_commit
from ..docs import OFFICE_SEARCH_TEXT_KINDS, OFFICE_SEARCH_TEXT_VERSION
from ..json_stream import JsonStreamError, iter_array_items
from ..recovery import (
    is_deleted_candidate_kind,
    is_recovered_candidate_kind,
    recovery_record_from_payload,
)
from ..review_reporting_controls import build_review_reporting_contract
from ..search import load_run_summary
from ..submission import RELEVANT_LEFT_OUT_SQL, REPORT_MAX_ITEMS
from ..submission_qc_controls import build_submission_qc_contract
from ..textnorm import normalize_nfc
from .base import (
    CaseDatabaseError,
    CaseRecord,
    default_citation_prefix,
    normalize_identifier,
    now_iso,
)
from .bulk_import import (
    bulk_import_run_artifacts,
    bulk_import_run_events,
)
from .case_memory import (
    case_memory_markdown,
    case_memory_report,
    write_pending_mark_memory,
)
from .constants import (
    ACQUISITION_HASH_GAP_ID,
    CASE_SEARCH_CURSOR_VERSION,
    CHAIN_OF_CUSTODY_GAP_ID,
    CITATION_KIND_PREFIXES,
    CITATION_WIDTH,
    CLOCK_SKEW_ANALYSIS_GAP_ID,
    COURT_EXHIBIT_EXPORT_GAP_ID,
    EVIDENCE_CONTAMINATION_WARNING_GAP_ID,
    IMMUTABLE_AUDIT_GAP_ID,
    LEGAL_LIMITATION_GAP_ID,
    PARSER_CONFIDENCE_GAP_ID,
    REPORT_REPRODUCIBILITY_GAP_ID,
    REVIEW_TARGET_TYPES,
    SOURCE_PROVENANCE_GAP_ID,
    TIMEZONE_NORMALIZATION_GAP_ID,
    VALIDATION_WARNING_UX_GAP_ID,
    WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID,
)
from .fts import (
    case_db_fts_optimization_assessment,
    case_db_search_index_health,
    rebuild_case_db_search_indexes,
    sync_fts_row_nfc,
)
from .helpers import (
    artifact_details,
    artifact_summary,
    artifact_title,
    count_rows,
    hash_existing_file,
    indexed_artifact_data,
    indicator_artifact_row,
    ioc_scanner_artifact_row,
    metadata_matches,
    normalize_path_for_db,
    optional_float,
    optional_int,
    optional_str,
    parse_metadata_filters,
    path_size,
    read_json_path,
    read_output,
    safe_extract_text,
    vsc_artifact_row,
    worker_artifact_row,
    worker_record_index_text,
)
from .integrity import (
    build_acquisition_hash_workflow,
    build_acquisition_metadata_record,
    build_audit_integrity_chain,
    build_clock_skew_analysis,
    build_custody_workflow,
    build_evidence_contamination_warnings,
    build_report_reproducibility_manifest,
    build_timezone_validation,
)
from .report_bulk_action import (
    BulkActionChangedError,
    bulk_action_marks,
    bulk_action_marks_changed,
    last_bulk_action,
    mark_bulk_action_undone,
    record_bulk_action,
    record_bulk_action_marks,
)
from .reporting import (
    attach_report_citation_profile,
    attach_report_warning_display_profile,
    build_case_db_report_generation_package,
    build_court_exhibit_package_manifest,
    build_evidence_selection_version_history,
    build_functional_reporting_profiles,
    build_report_citation_index,
    build_report_citation_manager,
    build_report_citation_workflow_summary,
    build_report_quality_matrix,
    build_report_warning_display_summary,
    build_review_export_items,
    build_synthetic_media_summary,
)
from .review import (
    acquisition_metadata_to_dict,
    build_case_search_review_workflow_summary,
    normalize_review_priority,
    normalize_review_status,
    normalize_source_citation_package,
    normalize_tags,
    normalize_verification_status,
    review_history_snapshot,
    review_mark_to_dict,
    review_targets_present,
    saved_search_to_dict,
    source_citation_package_hash,
)
from .review_conflict import (
    ACTIVE_MARK_SQL,
    EXPECTED_UPDATED_AT_KEY,
    EXPECTED_VERSION_KEY,
    RelevantCountChangedError,
    ReviewConflictError,
    history_versions,
    review_conflicts,
    stored_mark_states,
)
from .review_schema import (
    apply_review_schema,
    mark_tag_names,
    migrate_string_tags,
    normalize_tag_name,
    resolve_tag_names,
    storable_tag_name,
    tag_names_for_ids,
)
from .review_undo import UNDO_OF_VERSION_KEY, check_undo_versions, undo_detail
from .review_verdict import CarriedReviewOrigin, verdict_changed
from .run_attribution import RUN_IMPORTED_ACTION, run_import_attribution
from .schema import (
    apply_schema,
    artifact_fts_is_external,
    assert_supported_existing_schema_version,
    ensure_case_exists,
    get_schema_version,
    insert_document_trigram_row,
    list_tables,
    register_case_db_functions,
    register_schema_extension,
)
from .search import (
    CASE_SEARCH_HIT_TYPE_LABELS,
    attach_review_marks,
    build_case_search_execution_plan,
    build_case_search_result_window_manifest,
    case_document_extraction_error_count,
    case_document_extraction_errors,
    case_search_cursor_scope,
    case_search_hit_type,
    case_search_reportability_decision,
    case_search_scan_candidate_limit,
    case_search_source_requested,
    decode_case_search_cursor,
    encode_case_search_cursor,
    enrich_case_search_matches,
    search_artifacts,
    search_events,
    search_file_records,
    search_indexed_documents,
)
from .trusted_diffs import (
    build_forensic_integrity_matrix,
)

__all__ = [
    "CaseDatabase",
    "append_review_history",
    "case_record_from_row",
    "next_citation_id_for_connection",
    "open_case_database",
    "review_changed_fields",
]

def recorded_candidate_hashes(row: Mapping[str, object]) -> dict[str, str]:
    """Hashes a file candidate already carries (``hashes`` map or top-level keys)."""
    nested = row.get("hashes")
    source = nested if isinstance(nested, Mapping) else row
    return {
        algorithm: str(source[algorithm])
        for algorithm in ("md5", "sha1", "sha256")
        if isinstance(source.get(algorithm), str) and source.get(algorithm)
    }


# Run-output imports commit every N rows so one 280k-row output is not one
# transaction (bounded journal/page-cache growth; a failure keeps the rows
# committed so far).
IMPORT_COMMIT_INTERVAL = 20000
CASE_SEARCH_STABLE_WINDOW = 500


# Rows between two ``import_run_output`` progress callbacks of one phase.
IMPORT_PROGRESS_INTERVAL = 1000

ImportProgress = Callable[[str, int], None]
"""``(phase, rows imported in that phase)``; phase is files/docs/artifacts/indicators/timeline."""


# Distinct unresolved paths remembered by ``_file_id_for`` per import.
RESOLVED_PATH_CACHE_LIMIT = 200_000


class CitationAllocator:
    """Citation ids for a bulk import from one ``citation_sequence`` read.

    ``next_citation_id_for_connection`` costs four statements per row (a
    fifth of a 280k-row import); this reads the sequence and prefix on the
    first id, counts in Python and writes the sequence back on ``flush``
    (before each periodic commit and on exit, before the connection's own
    commit). Ids are identical to per-row allocation.
    """

    def __init__(self, connection: sqlite3.Connection, case_id: str, kind: str) -> None:
        self._connection = connection
        self._case_id = case_id
        self._kind = kind.strip().lower()
        self._stem = ""
        self._last: int | None = None
        self._flushed: int | None = None

    def __enter__(self) -> CitationAllocator:
        return self

    def __exit__(self, exc_type: object, *_exc: object) -> None:
        if exc_type is None:
            self.flush()

    def next(self) -> str:
        if self._last is None:
            first = next_citation_id_for_connection(self._connection, self._case_id, self._kind)
            self._stem, _, number = first.rpartition("-")
            self._last = int(number)
            self._flushed = self._last + 1
        else:
            self._last += 1
        return f"{self._stem}-{self._last:0{CITATION_WIDTH}d}"

    def flush(self) -> None:
        if self._last is None or self._last + 1 == self._flushed:
            return
        self._connection.execute(
            "UPDATE citation_sequence SET next_value = MAX(next_value, ?) WHERE case_id = ? AND kind = ?",
            (self._last + 1, self._case_id, self._kind),
        )
        self._flushed = self._last + 1


# WHY: the bulk INSERT and UPDATE name the same ``review_mark`` schema columns in one order (the first
# four name the mark; an update sets the rest).
_WRITTEN_MARK_COLUMNS = (
    "citation_id",
    "case_id",
    "target_type",
    "target_id",
    "status",
    "verification_status",
    "tags_json",
    "tag_ids_json",
    "note",
    "include_in_report",
    "reviewer",
    "assignee",
    "priority",
    "due_at",
    "source_citation_package_json",
    "created_at",
    "updated_at",
    "status_by",
    "status_at",
)


class WrittenMark(NamedTuple):
    """One mark a review write stored: its ``review_mark`` row, the version it replaced (0 = none) and its new one."""

    row: dict[str, object]
    previous_version: int
    version: int


def written_mark_dict(written: WrittenMark) -> dict[str, object]:
    """A written mark as the API returns it, with its version token and the one it replaced (F14 / P3-1)."""
    mark = review_mark_to_dict(written.row)
    mark.update(
        status_by=str(written.row["status_by"] or ""),
        status_at=str(written.row["status_at"] or ""),
        version=written.version,
        previous_version=written.previous_version,
    )
    return mark


# Seconds a connection waits for another writer's lock before "database is
# locked": concurrent console users serialise on the write lock (R4).
CASE_DB_BUSY_TIMEOUT_SECONDS = 30.0

# Key added to imported artifact rows: which run output row they came from.
ARTIFACT_SOURCE_LOCATOR_KEY = "source_locator"


def iter_output_member(
    outputs: Mapping[str, object],
    name: str,
    member: str,
    *,
    on_error: Callable[[str, str], None] | None = None,
) -> Iterator[object]:
    """Stream the ``member`` array of a run output file (bounded memory).

    ``on_error(name, reason)`` is told when a recorded output is missing or cannot be read to its end."""
    raw_path = outputs.get(name)
    if not raw_path:
        return
    path = Path(str(raw_path)).expanduser()
    if not path.is_file():
        if on_error is not None:
            on_error(name, "file not found")
        return
    try:
        yield from iter_array_items(path, member)
    except (JsonStreamError, OSError) as exc:
        if on_error is not None:
            on_error(name, f"{type(exc).__name__}: {exc}")


def _keyword_list(keywords: Iterable[str] | str) -> list[str]:
    """Stripped, non-blank search keywords; a bare string is one keyword, never its characters."""
    return [keyword.strip() for keyword in ([keywords] if isinstance(keywords, str) else keywords) if keyword.strip()]


class CaseDatabase:
    def __init__(self, path: Path, *, bulk_load: bool = False):
        """``bulk_load`` is for building a fresh, disposable DB (the run
        persist step): no WAL, no fsync. A crash leaves a DB the caller
        deletes and rebuilds, never a case DB an examiner relies on."""
        self.path = path.expanduser().resolve()
        self.bulk_load = bulk_load
        # Link maps filled by an import (reset per ``import_run_outputs``) so
        # the ``_import_*`` steps also work when called on their own.
        self._file_ids: dict[str, int] = {}
        self._resolved_path_keys: dict[str, str] = {}
        self._artifact_ids: dict[tuple[str, int], int] = {}
        self._hash_record_count = 0
        self._unreadable_outputs: dict[str, str] = {}
        self._import_progress: ImportProgress | None = None
        self._import_connection: sqlite3.Connection | None = None

    def _note_unreadable_output(self, name: str, reason: str) -> None:
        self._unreadable_outputs.setdefault(name, reason)

    def _report_import(self, phase: str, count: int, *, force: bool = False) -> None:
        if self._import_progress is not None and (force or count % IMPORT_PROGRESS_INTERVAL == 0):
            self._import_progress(phase, count)

    def _commit_periodically(self, connection: sqlite3.Connection, count: int, citations: CitationAllocator) -> None:
        if self._import_connection is None and count % IMPORT_COMMIT_INTERVAL == 0:
            citations.flush()
            connection.commit()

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
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=CASE_DB_BUSY_TIMEOUT_SECONDS)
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
            apply_schema(connection)
            # apply_schema may have written (migrations); end that transaction first.
            connection.commit()
            connection.execute("BEGIN IMMEDIATE")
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
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
            apply_schema(connection)
            ensure_case_exists(connection, normalized_case_id)
            return case_db_search_index_health(connection, normalized_case_id)

    def rebuild_search_indexes(self, case_id: str) -> dict[str, object]:
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
            apply_schema(connection)
            ensure_case_exists(connection, normalized_case_id)
            payload = rebuild_case_db_search_indexes(connection, normalized_case_id)
            connection.execute(
                """
                INSERT INTO audit_event (
                    citation_id, case_id, actor, action, target_type, target_id,
                    timestamp, tool_name, tool_version, params_json, result, error
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_citation_id_for_connection(connection, normalized_case_id, "audit"),
                    normalized_case_id,
                    "local-user",
                    "search-index.rebuilt",
                    "case",
                    normalized_case_id,
                    now_iso(),
                    "rapidtriage",
                    "",
                    json.dumps(
                        {
                            "before_status": payload["before"]["status"],
                            "after_status": payload["after"]["status"],
                            "actions": payload["actions"],
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                    "ok" if payload["after"]["status"] == "healthy" else "partial",
                    "",
                ),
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
                raise CaseDatabaseError(f"case already exists: {record.case_id}") from exc
        return record

    def get_case(self, case_id: str) -> CaseRecord:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM case_record WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            raise CaseDatabaseError(f"case not found: {case_id}")
        return case_record_from_row(row)

    def list_cases(self) -> list[CaseRecord]:
        with self.connect() as connection:
            rows = connection.execute("SELECT * FROM case_record ORDER BY updated_at DESC, case_id ASC").fetchall()
        return [case_record_from_row(row) for row in rows]

    def case_storage_summary(self, case_id: str) -> dict[str, object]:
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
            apply_schema(connection)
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
            citation_id = next_citation_id_for_connection(connection, case_id, "audit")
            timestamp = now_iso()
            connection.execute(
                """
                INSERT INTO audit_event (
                    citation_id, case_id, actor, action, target_type, target_id,
                    timestamp, tool_name, tool_version, params_json, result, error
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    citation_id,
                    case_id,
                    actor,
                    action,
                    target_type,
                    target_id,
                    timestamp,
                    tool_name,
                    tool_version,
                    params_json,
                    result,
                    error,
                ),
            )
            connection.execute(
                "UPDATE case_record SET updated_at = ? WHERE case_id = ?",
                (timestamp, case_id),
            )
        return citation_id

    def import_run_output(
        self,
        run_summary: Mapping[str, object] | Path,
        *,
        case_id: str,
        case_name: str | None = None,
        document_texts: Iterable[tuple[str, str, str | None]] | None = None,
        hash_files: bool = True,
        on_progress: ImportProgress | None = None,
        source_allowed: Callable[[str], bool] | None = None,
        api_run_id: str | None = None,
        actor: str = "local-user",
        input_fingerprint: str | None = None,
    ) -> dict[str, object]:
        """Import a run's outputs (files, docs, artifacts, indicators, timeline).

        ``on_progress(phase, rows)`` is called as each phase starts and every
        ``IMPORT_PROGRESS_INTERVAL`` rows (the run's persist step takes minutes).

        Large outputs are streamed (artifact JSONL, timeline events), so
        memory stays bounded. ``document_texts`` optionally supplies the
        ``(path, text, extraction_error)`` already extracted by the run's docs
        stage, in docs-candidate order, instead of extracting every document
        again. ``hash_files=False`` skips re-hashing the evidence source and
        every file candidate (hashes the run already recorded are kept); the
        run pipeline's persist step uses it so a 100+ GB image is not read
        again just to build the search index. ``actor`` is recorded on the
        ``run.imported`` audit event (the web server passes its actor).

        ``source_allowed(path)`` (API imports under server roots) gates every
        evidence path the summary names: a refused path is never opened, so it is
        neither hashed (recorded hashes only) nor text-extracted.
        """
        summary = load_run_summary(run_summary)
        outputs = summary.get("outputs")
        if not isinstance(outputs, Mapping):
            raise CaseDatabaseError("run summary does not include outputs")
        source = summary.get("source")
        source_payload = source if isinstance(source, Mapping) else {}
        root_text = str(summary.get("root") or source_payload.get("analysis_root") or "")
        # WHY: Path("") is the server's working directory, which is not the evidence folder of the case.
        case_root = Path(root_text).expanduser().resolve() if root_text else None

        with self.connect() as connection:
            apply_schema(connection)
            case_row = connection.execute("SELECT case_id FROM case_record WHERE case_id = ?", (case_id,)).fetchone()
        if case_row is None:
            self.create_case(case_id=case_id, name=case_name, case_root=case_root)

        evidence_source_id = self._insert_evidence_source(
            case_id, summary, hash_source=hash_files, source_allowed=source_allowed
        )
        # Parser-quality r1: rows link to each other (file_record <- artifact /
        # indexed_document / event, artifact <- event) through these maps.
        self._file_ids = {}
        self._resolved_path_keys = {}
        self._artifact_ids = {}
        self._hash_record_count = 0
        self._unreadable_outputs = {}
        self._import_progress = on_progress
        counts = {
            "evidence_source_count": 1,
            "file_record_count": self._import_files(
                case_id, evidence_source_id, outputs, hash_files=hash_files, source_allowed=source_allowed
            ),
            "indexed_document_count": self._import_docs(
                case_id, evidence_source_id, outputs, document_texts=document_texts, source_allowed=source_allowed
            ),
            "artifact_count": self._import_artifacts(case_id, evidence_source_id, outputs),
            "indicator_count": self._import_indicators(case_id, evidence_source_id, outputs),
            "event_count": self._import_timeline(case_id, evidence_source_id, outputs),
        }
        counts["hash_record_count"] = self._hash_record_count
        counts.update(getattr(self, "_indicator_disclosure", {}) or {})
        counts["artifact_table_row_count"] = int(counts["artifact_count"]) + int(counts["indicator_count"])
        counts.update(self._link_counts(evidence_source_id))
        # WHY: rows of a cut or missing output are not in the case DB; without this the import read as complete and a
        # search of the evidence as exhaustive.
        unreadable = dict(sorted(self._unreadable_outputs.items()))
        if unreadable:
            counts["unreadable_outputs"] = unreadable
        attribution = run_import_attribution(evidence_source_id, outputs)
        if api_run_id is not None:
            attribution["api_run_id"] = api_run_id
        audit_id = self.add_audit_event(
            case_id=case_id,
            action=RUN_IMPORTED_ACTION,
            target_type="run-summary",
            target_id=str(summary.get("outputs", {}).get("summary") or ""),
            actor=actor,
            params_json=json.dumps(
                {
                    "counts": counts,
                    **attribution,
                    **({"input_fingerprint": input_fingerprint} if input_fingerprint is not None else {}),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
            result="partial" if unreadable else "ok",
            error="; ".join(f"{name}: {reason}" for name, reason in unreadable.items()),
        )
        return {
            "case_id": case_id,
            "audit_citation_id": audit_id,
            "summary": counts,
        }

    def import_vsc_compare(
        self,
        vsc_compare_json: Mapping[str, object] | Path,
        *,
        case_id: str,
        case_name: str | None = None,
    ) -> dict[str, object]:
        payload = read_json_path(vsc_compare_json) if isinstance(vsc_compare_json, Path) else dict(vsc_compare_json)
        if str(payload.get("tool") or "") != "rapidtriage-vsc-compare":
            raise CaseDatabaseError("VSC compare JSON must come from rapidtriage vsc-compare")
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        root_text = str(payload.get("current_root") or "")
        case_root = Path(root_text).expanduser().resolve() if root_text else None

        with self.connect() as connection:
            apply_schema(connection)
            case_row = connection.execute("SELECT case_id FROM case_record WHERE case_id = ?", (normalized_case_id,)).fetchone()
        if case_row is None:
            self.create_case(case_id=normalized_case_id, name=case_name, case_root=case_root)

        source_payload = {
            "source": {
                "source_path": str(vsc_compare_json) if isinstance(vsc_compare_json, Path) else str(payload.get("current_root") or ""),
                "analysis_root": str(payload.get("current_root") or ""),
                "type": "vsc-compare",
            },
            "mode": "vsc-compare",
            "root": str(payload.get("current_root") or ""),
        }
        evidence_source_id = self._insert_evidence_source(normalized_case_id, source_payload)
        artifact_count = self._import_vsc_artifacts(normalized_case_id, evidence_source_id, payload)
        audit_id = self.add_audit_event(
            case_id=normalized_case_id,
            action="vsc-compare.imported",
            target_type="vsc-compare",
            target_id=str(vsc_compare_json) if isinstance(vsc_compare_json, Path) else "",
            params_json=json.dumps({"artifact_count": artifact_count}, ensure_ascii=False, sort_keys=True),
        )
        return {
            "case_id": normalized_case_id,
            "audit_citation_id": audit_id,
            "summary": {
                "evidence_source_count": 1,
                "artifact_count": artifact_count,
            },
        }

    def import_worker_jsonl(
        self,
        worker_jsonl: Path,
        *,
        case_id: str,
        case_name: str | None = None,
    ) -> dict[str, object]:
        jsonl_path = worker_jsonl.expanduser().resolve()
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
            apply_schema(connection)
            case_row = connection.execute(
                "SELECT case_id FROM case_record WHERE case_id = ?",
                (normalized_case_id,),
            ).fetchone()
        if case_row is None:
            self.create_case(case_id=normalized_case_id, name=case_name, case_root=jsonl_path.parent)

        source_payload = {
            "source": {
                "source_path": str(jsonl_path),
                "analysis_root": str(jsonl_path.parent),
                "type": "worker-jsonl",
            },
            "mode": "worker-jsonl",
            "root": str(jsonl_path.parent),
        }
        evidence_source_id = self._insert_evidence_source(normalized_case_id, source_payload)
        counts = self._import_worker_jsonl_records(normalized_case_id, evidence_source_id, jsonl_path)
        audit_id = self.add_audit_event(
            case_id=normalized_case_id,
            action="worker-jsonl.imported",
            target_type="worker-jsonl",
            target_id=str(jsonl_path),
            params_json=json.dumps({"counts": counts}, ensure_ascii=False, sort_keys=True),
        )
        return {
            "case_id": normalized_case_id,
            "audit_citation_id": audit_id,
            "summary": {
                "evidence_source_count": 1,
                **counts,
            },
        }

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
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        source_filter = {source.strip() for source in (sources or []) if source.strip()}
        metadata_filter = parse_metadata_filters(metadata_filters or [])
        cursor_scope = case_search_cursor_scope(
            case_id=normalized_case_id,
            keywords=normalized_keywords,
            sources=source_filter,
            metadata_filter=metadata_filter,
            review_status=review_status,
            verification_status=verification_status,
        )
        page_offset = decode_case_search_cursor(cursor, expected_scope=cursor_scope) if cursor else 0
        page_size = max(0, int(limit))
        retrieval_limit = page_offset + page_size + 1 if page_size else 0
        # Matches are re-ranked by review priority across sources, so every
        # page must be cut from the same candidate pool: fetch at least a
        # fixed window per source (a per-page limit made page 2 re-rank a
        # different pool and repeat page 1's row).
        query_limit = max(retrieval_limit, CASE_SEARCH_STABLE_WINDOW) if retrieval_limit else limit
        scan_candidate_limit = case_search_scan_candidate_limit(retrieval_limit or limit)
        with self.connect() as connection:
            apply_schema(connection)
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
            matches: list[dict[str, object]] = []
            document_errors: list[dict[str, object]] = []
            document_error_count = 0
            if case_search_source_requested(source_filter, "documents"):
                matches.extend(search_indexed_documents(connection, normalized_case_id, normalized_keywords, query_limit))
                document_errors = case_document_extraction_errors(connection, normalized_case_id)
                document_error_count = case_document_extraction_error_count(connection, normalized_case_id)
            if case_search_source_requested(source_filter, "files"):
                matches.extend(search_file_records(connection, normalized_case_id, normalized_keywords, query_limit, scan_candidate_limit))
            if case_search_source_requested(source_filter, "artifacts", "indicators"):
                matches.extend(search_artifacts(connection, normalized_case_id, normalized_keywords, query_limit, scan_candidate_limit))
            if case_search_source_requested(source_filter, "timeline"):
                matches.extend(search_events(connection, normalized_case_id, normalized_keywords, query_limit, scan_candidate_limit))
            matches = attach_review_marks(connection, normalized_case_id, matches)
            if source_filter:
                matches = [match for match in matches if str(match.get("source") or "") in source_filter]
            if metadata_filter:
                matches = [match for match in matches if metadata_matches(match.get("metadata"), metadata_filter)]
            if review_status:
                matches = [
                    match
                    for match in matches
                    if str((match.get("review") or {}).get("status") or "unreviewed") == review_status
                ]
            if verification_status:
                matches = [
                    match
                    for match in matches
                    if str((match.get("review") or {}).get("verification_status") or "unverified") == verification_status
                ]
            matches = enrich_case_search_matches(matches, normalized_keywords)
            for match in matches:
                # One record can hit as its raw row, a detection, a summary and a timeline event.
                match["hit_type"] = case_search_hit_type(match)
                match["hit_type_label"] = CASE_SEARCH_HIT_TYPE_LABELS[match["hit_type"]]
            total_returnable_count = len(matches)
            has_more = False
            next_cursor = ""
            if page_size:
                has_more = total_returnable_count > page_offset + page_size
                matches = matches[page_offset : page_offset + page_size]
                if has_more:
                    next_cursor = encode_case_search_cursor(offset=page_offset + page_size, scope=cursor_scope)

        source_counts: dict[str, int] = {}
        keyword_counts: dict[str, int] = {keyword.lower(): 0 for keyword in normalized_keywords}
        priority_counts: dict[str, int] = {}
        hit_type_counts: dict[str, int] = {}
        for match in matches:
            source = str(match.get("source") or "unknown")
            source_counts[source] = source_counts.get(source, 0) + 1
            hit_type_counts[str(match["hit_type"])] = hit_type_counts.get(str(match["hit_type"]), 0) + 1
            priority_level = str((match.get("review_priority") or {}).get("level") or "low")
            priority_counts[priority_level] = priority_counts.get(priority_level, 0) + 1
            for keyword in match.get("matched_keywords", []):
                keyword_counts[str(keyword).lower()] = keyword_counts.get(str(keyword).lower(), 0) + 1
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
            source_counts=source_counts,
            keyword_counts=keyword_counts,
            priority_counts=priority_counts,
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
                "has_more": has_more,
                "next_cursor": next_cursor,
                "source_counts": source_counts,
                "hit_type_counts": hit_type_counts,
                "keyword_counts": keyword_counts,
                "priority_counts": priority_counts,
                "document_error_count": document_error_count,
                "search_index_health_status": str(
                    (large_case_search_plan.get("search_index_health") or {}).get("status") or "unknown"
                )
                if isinstance(large_case_search_plan.get("search_index_health"), Mapping)
                else "unknown",
                "search_index_missing_rows": int(
                    ((large_case_search_plan.get("search_index_health") or {}).get("summary") or {}).get(
                        "missing_index_rows",
                        0,
                    )
                )
                if isinstance((large_case_search_plan.get("search_index_health") or {}).get("summary"), Mapping)
                else 0,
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
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        normalized_keywords = _keyword_list(keywords)
        if not normalized_keywords:
            raise CaseDatabaseError("at least one keyword is required")
        normalized_name = name.strip()
        if not normalized_name:
            raise CaseDatabaseError("saved search name is required")
        timestamp = now_iso()
        filters = {
            "keywords": normalized_keywords,
            "sources": [source.strip() for source in (sources or []) if source.strip()],
            "metadata": dict(parse_metadata_filters(metadata_filters or [])),
            "review_status": review_status,
            "verification_status": verification_status,
            "limit": limit,
        }
        with self.connect() as connection:
            apply_schema(connection)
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
                        json.dumps(normalized_keywords, ensure_ascii=False),
                        json.dumps(filters, ensure_ascii=False, sort_keys=True),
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
                        json.dumps(normalized_keywords, ensure_ascii=False),
                        json.dumps(filters, ensure_ascii=False, sort_keys=True),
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
                params_json=json.dumps({"name": normalized_name, "filters": filters}, ensure_ascii=False, sort_keys=True),
            )
        return self.get_saved_search(normalized_case_id, name=normalized_name)

    def list_saved_searches(self, case_id: str) -> list[dict[str, object]]:
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
            apply_schema(connection)
            rows = connection.execute(
                "SELECT * FROM saved_search WHERE case_id = ? ORDER BY updated_at DESC, name ASC",
                (normalized_case_id,),
            ).fetchall()
        return [saved_search_to_dict(row) for row in rows]

    def get_saved_search(self, case_id: str, *, name: str) -> dict[str, object]:
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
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
        expected_updated_at: str | None = None,
        expected_version: int | None = None,
        carry_origin: CarriedReviewOrigin | None = None,
    ) -> dict[str, object]:
        """Create or update the case's one mark on a target (``tags`` replaces, ``add_tags`` merges).

        The read of the current mark and the write run in one ``BEGIN IMMEDIATE``
        transaction, so concurrent marks on the same target neither lose tags nor
        insert a second mark. ``expected_version`` (the mark's version token the caller
        last read; ``0`` = no mark) refuses the write with :class:`ReviewConflictError`
        when the stored mark changed since (F14); ``expected_updated_at`` is the older
        clock-text form of the same check. ``None`` skips the check. The returned mark
        carries its new ``version`` and the ``previous_version`` it replaced.
        """
        target: dict[str, object] = {"target_type": target_type, "target_id": target_id}
        if expected_updated_at is not None:
            target[EXPECTED_UPDATED_AT_KEY] = expected_updated_at
        if expected_version is not None:
            target[EXPECTED_VERSION_KEY] = expected_version
        with self.write_transaction() as connection:
            written = self._write_review_marks(
                connection,
                normalize_identifier(case_id, fallback="case"),
                [target],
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
            )
            return written_mark_dict(written[0])

    def _write_review_marks(
        self,
        connection: sqlite3.Connection,
        normalized_case_id: str,
        targets: list[dict[str, object]],
        *,
        status: str | None,
        verification_status: str | None,
        tags: Iterable[str] | None,
        add_tags: Iterable[str] | None,
        note: str | None,
        include_in_report: bool | None,
        reviewer: str | None,
        assignee: str | None,
        priority: str | None,
        due_at: str | None,
        source_citation_package: Mapping[str, object] | None = None,
        carry_origin: CarriedReviewOrigin | None = None,
        clear_omitted_tags: bool = False,
    ) -> list[WrittenMark]:
        """Every target's mark inside the caller's write transaction; all-or-nothing on a conflict.

        Every ``expected_updated_at`` is checked before the first write, so a conflict
        on any target writes nothing (the transaction rolls back on the raise). Omitted
        ``tags`` keep each mark's tags, or clear them with ``clear_omitted_tags`` (never on
        an undo target: it stores the tags it had before the undone version).

        Set-based: the stored marks, history versions and target rows are read in chunks before the
        first write, and marks, history versions and audit rows are written with one statement each
        (a 40,000-mark write takes seconds, not minutes, inside one ``BEGIN IMMEDIATE``). A target
        named twice is written twice in order, the second write seeing the first.
        """
        if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (normalized_case_id,)).fetchone() is None:
            raise CaseDatabaseError(f"case not found: {normalized_case_id}")
        status = normalize_review_status(status) if status is not None else None
        if verification_status is not None:
            verification_status = normalize_verification_status(verification_status)
        add_tags = normalize_tags(add_tags or [])
        tags = normalize_tags(tags) if tags is not None else None
        if carry_origin and tags is not None:
            # WHY: a replay copies the examiner's old marks; a tag too long for a case_tag row is shortened as the
            # schema migration does, not a reason to leave the verdict behind.
            tags = normalize_tags(storable_tag_name(tag) for tag in tags)
        # WHY: a tag no case_tag row can hold (over 60 characters, control characters) was dropped without a word while
        # the verdict was saved; refuse it before anything is written.
        for tag in (*add_tags, *(tags or ())):
            normalize_tag_name(tag)
        conflicts = review_conflicts(connection, normalized_case_id, targets)
        if conflicts:
            raise ReviewConflictError(conflicts)
        # Z writes undo only the mark's current version (re-review P3-D1) and put back exactly the
        # state before it (audit 2026-11-29 #2): else 422, nothing written. ``restores`` holds the
        # exact prior values each undo target stores.
        restores = check_undo_versions(
            connection,
            normalized_case_id,
            targets,
            {
                "status": status,
                "include_in_report": include_in_report,
                "verification_status": verification_status,
                "note": note,
                "tags": tags,
                "add_tags": add_tags,
            },
        )
        apply_review_schema(connection)
        keys = [(str(target["target_type"]), str(target["target_id"])) for target in targets]
        typed = [key for key in keys if key[0] in REVIEW_TARGET_TYPES]
        present = review_targets_present(connection, normalized_case_id, typed)
        stored, versions = stored_mark_states(connection, normalized_case_id, typed)
        # WHY: tag names -> (live tag ids, canonical names), resolved once per batch: a name resolves to
        # the same tag for every verdict target.
        resolved_tags: dict[tuple[str, ...], tuple[list[int], list[str]]] = {}
        inserts: list[tuple[object, ...]] = []
        updates: list[tuple[object, ...]] = []
        history_rows: list[tuple[str, tuple[object, ...]]] = []
        audits: list[tuple[object, ...]] = []
        written: list[WrittenMark] = []
        with (
            CitationAllocator(connection, normalized_case_id, "review") as review_citations,
            CitationAllocator(connection, normalized_case_id, "audit") as audit_citations,
        ):
            for target, key in zip(targets, keys):
                target_type, target_id = key
                timestamp = now_iso()
                if target_type not in REVIEW_TARGET_TYPES:
                    raise CaseDatabaseError(
                        f"unsupported review target type {target_type!r}; expected one of: {', '.join(REVIEW_TARGET_TYPES)}"
                    )
                if key not in present:
                    raise CaseDatabaseError(
                        f"review target not found: {target_type}:{target_id} in case {normalized_case_id}; "
                        "run 'rapidtriage case-search' to find the exact target id before marking a review"
                    )
                existing = stored.get(key)
                previous_review = review_history_snapshot(existing) if existing is not None else {}
                previous_version = versions.get(key, 0) if existing is not None else 0
                version = versions.get(key, 0) + 1
                is_undo = key in restores
                restore = restores.get(key, {})
                effective_status = str(
                    restore.get("status", status if status is not None else previous_review.get("status", "unreviewed"))
                )
                effective_verification = str(
                    restore.get(
                        "verification_status",
                        verification_status
                        if verification_status is not None
                        else previous_review.get("verification_status", "unverified"),
                    )
                )
                if "tags" in restore:
                    base_tags = restore["tags"]
                elif tags is not None:
                    base_tags = tags
                elif clear_omitted_tags and not is_undo:
                    base_tags = []
                else:
                    base_tags = previous_review.get("tags", [])
                tag_key = tuple(normalize_tags([*base_tags, *add_tags]))
                effective_note = str(restore.get("note", note if note is not None else previous_review.get("note", "")))
                effective_include = bool(
                    restore.get(
                        "include_in_report",
                        include_in_report
                        if include_in_report is not None
                        else previous_review.get("include_in_report", False),
                    )
                )
                effective_reviewer = str(reviewer if reviewer is not None else previous_review.get("reviewer", ""))
                effective_assignee = str(assignee if assignee is not None else previous_review.get("assignee", ""))
                effective_priority = normalize_review_priority(
                    str(priority if priority is not None else previous_review.get("priority", "normal"))
                )
                effective_due_at = str(due_at if due_at is not None else previous_review.get("due_at", ""))
                effective_source_citation_package = normalize_source_citation_package(
                    source_citation_package
                    if source_citation_package is not None
                    else previous_review.get("source_citation_package", {})
                )
                package_hash = source_citation_package_hash(effective_source_citation_package)
                # P2-1: who set the verdict (status) and when, apart from the last writer of any field.
                effective_actor = "rapidtriage-replay" if carry_origin else effective_reviewer or "local-user"
                if carry_origin:
                    status_by, status_at = carry_origin.status_by, carry_origin.status_at
                elif verdict_changed(previous_review, effective_status):
                    status_by, status_at = effective_actor, timestamp
                elif existing is not None:
                    status_by, status_at = str(existing["status_by"] or ""), str(existing["status_at"] or "")
                else:
                    status_by, status_at = "", ""
                # Review tags (AXIOM E3): the canonical case_tag ids; tags_json keeps the canonical names.
                if tag_key not in resolved_tags:
                    tag_ids = resolve_tag_names(connection, normalized_case_id, tag_key, actor=effective_actor)
                    resolved_tags[tag_key] = (tag_ids, tag_names_for_ids(connection, tag_ids))
                mark_tag_ids, tag_names = resolved_tags[tag_key]
                citation_id = str(existing["citation_id"]) if existing is not None else review_citations.next()
                row: dict[str, object] = {
                    **(existing or {}),
                    "citation_id": citation_id,
                    "case_id": normalized_case_id,
                    "target_type": target_type,
                    "target_id": target_id,
                    "status": effective_status,
                    "verification_status": effective_verification,
                    "tags_json": json.dumps(tag_names, ensure_ascii=False),
                    "tag_ids_json": json.dumps(mark_tag_ids),
                    "note": effective_note,
                    "include_in_report": 1 if effective_include else 0,
                    "reviewer": effective_reviewer,
                    "assignee": effective_assignee,
                    "priority": effective_priority,
                    "due_at": effective_due_at,
                    "source_citation_package_json": json.dumps(
                        effective_source_citation_package, ensure_ascii=False, sort_keys=True
                    ),
                    "created_at": existing["created_at"] if existing is not None else timestamp,
                    "updated_at": timestamp,
                    "status_by": status_by,
                    "status_at": status_at,
                }
                values = tuple(row[column] for column in _WRITTEN_MARK_COLUMNS)
                if existing is None:
                    inserts.append(values)
                else:
                    updates.append((*values[4:], normalized_case_id, target_type, target_id))
                current_review = {
                    "citation_id": citation_id,
                    "case_id": normalized_case_id,
                    "target_type": target_type,
                    "target_id": target_id,
                    "status": effective_status,
                    "verification_status": effective_verification,
                    "tags": list(tag_names),
                    "note": effective_note,
                    "include_in_report": effective_include,
                    "reviewer": effective_reviewer,
                    "assignee": effective_assignee,
                    "priority": effective_priority,
                    "due_at": effective_due_at,
                    "source_citation_package": effective_source_citation_package,
                    "source_citation_package_hash": package_hash,
                    "updated_at": timestamp,
                }
                if carry_origin:
                    current_review["carried_from"] = asdict(carry_origin)
                history_rows.append(
                    review_history_row(
                        case_id=normalized_case_id,
                        review_citation_id=citation_id,
                        target_type=target_type,
                        target_id=target_id,
                        version=version,
                        previous_review=previous_review,
                        current_review=current_review,
                        actor=effective_actor,
                        changed_at=timestamp,
                        kind="carry" if carry_origin else "",
                        # A Z write names the verdict version it undoes (re-review P2).
                        undo=undo_detail(
                            connection, normalized_case_id, target_type, target_id, target.get(UNDO_OF_VERSION_KEY)
                        ),
                    )
                )
                audits.append(
                    (
                        audit_citations.next(),
                        normalized_case_id,
                        effective_actor,
                        "review.carried" if carry_origin else "review.marked",
                        target_type,
                        target_id,
                        timestamp,
                        "rapidtriage",
                        "",
                        json.dumps(
                            {
                                "status": effective_status,
                                "verification_status": effective_verification,
                                "tags": tag_names,
                                "include_in_report": effective_include,
                                "assignee": effective_assignee,
                                "priority": effective_priority,
                                "due_at": effective_due_at,
                                "source_citation_package_hash": package_hash,
                                "source_citation_package_attached": bool(effective_source_citation_package),
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        "ok",
                        "",
                    )
                )
                # WHY: a later write to the same target in this batch sees this one, so its verdict
                # version follows on from it.
                stored[key] = row
                versions[key] = version
                written.append(WrittenMark(row, previous_version, version))
        connection.executemany(
            f"INSERT INTO review_mark ({', '.join(_WRITTEN_MARK_COLUMNS)}) "
            f"VALUES ({', '.join(['?'] * len(_WRITTEN_MARK_COLUMNS))})",
            inserts,
        )
        connection.executemany(
            f"UPDATE review_mark SET {', '.join(f'{column} = ?' for column in _WRITTEN_MARK_COLUMNS[4:])} "
            "WHERE case_id = ? AND target_type = ? AND target_id = ?",
            updates,
        )
        insert_review_history_rows(connection, history_rows)
        connection.executemany(
            """
            INSERT INTO audit_event (
                citation_id, case_id, actor, action, target_type, target_id,
                timestamp, tool_name, tool_version, params_json, result, error
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            audits,
        )
        return written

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
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.write_transaction() as connection:
            written = self._write_review_marks(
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
            "updated_count": len(written),
            "marks": [written_mark_dict(mark) for mark in written],
        }

    def _set_marks_in_report(
        self,
        connection: sqlite3.Connection,
        case_id: str,
        targets: list[dict[str, object]],
        *,
        include: bool,
        reviewer: str | None,
    ) -> list[WrittenMark]:
        """Only ``include_in_report`` (and the writer) of ``targets`` change, like a console mark."""
        return self._write_review_marks(
            connection,
            case_id,
            targets,
            status=None,
            verification_status=None,
            tags=None,
            add_tags=None,
            note=None,
            include_in_report=include,
            reviewer=reviewer,
            assignee=None,
            priority=None,
            due_at=None,
        )

    def include_relevant_in_report(
        self,
        case_id: str,
        *,
        reviewer: str | None,
        action_id: str,
        expected_count: int | None = None,
        before_commit: Callable[[], None] | None = None,
        commit_token: str | None = None,
    ) -> int:
        """Every active ``relevant`` mark left out of the report goes into it, in one write transaction.

        The targets are read after ``BEGIN IMMEDIATE``, so the count checked against
        ``expected_count`` (what the examiner was shown) is the set written:
        :class:`RelevantCountChangedError` when they differ, nothing written. Each mark is written
        like a console ``include_in_report`` mark (history version, audit row, reviewer) and recorded
        under ``action_id`` for :meth:`undo_report_bulk_include`; the write is logged for
        :meth:`last_report_bulk_include`. ``before_commit`` runs after the writes inside the
        transaction; its raise rolls them back. ``commit_token`` is recorded in the same transaction
        (``case_json_store``: the case JSON write that commits with it). Returns the number of marks written.
        """
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.write_transaction() as connection:
            targets = [
                {"target_type": str(row[0]), "target_id": str(row[1])}
                for row in connection.execute(
                    "SELECT target_type, target_id FROM review_mark WHERE case_id = ? "
                    f"AND {RELEVANT_LEFT_OUT_SQL} AND {ACTIVE_MARK_SQL} ORDER BY id",
                    (normalized_case_id,),
                )
            ]
            if expected_count is not None and len(targets) != expected_count:
                raise RelevantCountChangedError(expected_count, len(targets))
            if targets:
                written = self._set_marks_in_report(
                    connection, normalized_case_id, targets, include=True, reviewer=reviewer
                )
                record_bulk_action_marks(
                    connection,
                    normalized_case_id,
                    action_id,
                    ((str(mark.row["target_type"]), str(mark.row["target_id"]), mark.version) for mark in written),
                )
            record_bulk_action(
                connection, normalized_case_id, action_id, created_at=now_iso(), reviewer=reviewer, marks=len(targets)
            )
            if commit_token is not None:
                record_case_json_commit(connection, commit_token, now_iso())
            if before_commit is not None:
                before_commit()
        return len(targets)

    def undo_report_bulk_include(
        self,
        case_id: str,
        *,
        reviewer: str | None,
        action_id: str,
        before_commit: Callable[[], None] | None = None,
        commit_token: str | None = None,
    ) -> int:
        """Take the marks bulk write ``action_id`` put into the report back out, in one write transaction.

        Only while every one of them is still at the version that write gave it: else
        :class:`BulkActionChangedError` and nothing is written (a second undo is refused the same way).
        The write is logged as undone. ``before_commit`` and ``commit_token`` as in
        :meth:`include_relevant_in_report`. Returns the number of marks written.
        """
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.write_transaction() as connection:
            changed = bulk_action_marks_changed(connection, normalized_case_id, action_id)
            if changed:
                raise BulkActionChangedError(changed)
            targets = bulk_action_marks(connection, normalized_case_id, action_id)
            if targets:
                self._set_marks_in_report(connection, normalized_case_id, targets, include=False, reviewer=reviewer)
            mark_bulk_action_undone(connection, normalized_case_id, action_id, undone_at=now_iso(), marks=len(targets))
            if commit_token is not None:
                record_case_json_commit(connection, commit_token, now_iso())
            if before_commit is not None:
                before_commit()
        return len(targets)

    def last_report_bulk_include(self, case_id: str) -> dict[str, object] | None:
        """The case's newest '관련 있음 N건 보고서에 포함' write while not undone (``report_bulk_action.last_bulk_action``)."""
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
            apply_schema(connection)
            return last_bulk_action(connection, normalized_case_id)

    def get_review_mark(self, case_id: str, *, target_type: str, target_id: str) -> dict[str, object]:
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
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
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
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
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        source_sha256 = whole_source_sha256.strip().lower()
        if source_sha256 and not re.fullmatch(r"[0-9a-f]{64}", source_sha256):
            raise CaseDatabaseError("whole_source_sha256 must be 64 hexadecimal digits")
        timestamp = now_iso()
        with self.connect() as connection:
            apply_schema(connection)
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
            connection.execute(
                """
                INSERT INTO audit_event (
                    citation_id, case_id, actor, action, target_type, target_id,
                    timestamp, tool_name, tool_version, params_json, result, error
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_citation_id,
                    normalized_case_id,
                    operator.strip() or "local-user",
                    "acquisition.metadata.recorded",
                    "acquisition_metadata",
                    citation_id,
                    timestamp,
                    "rapidtriage",
                    "",
                    json.dumps(
                        {
                            "evidence_source_citation_id": normalized_evidence_citation,
                            "source_identifier": source_identifier.strip(),
                            "write_blocker_recorded": bool(write_blocker.strip()),
                            "whole_source_sha256_recorded": bool(whole_source_sha256.strip()),
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                    "ok",
                    "",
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
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self.connect() as connection:
            apply_schema(connection)
            if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (normalized_case_id,)).fetchone() is None:
                raise CaseDatabaseError(f"case not found: {normalized_case_id}")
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
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        bounded_limit = max(1, min(int(max_items or REPORT_MAX_ITEMS), REPORT_MAX_ITEMS))
        with self.connect() as connection:
            apply_schema(connection)
            case = connection.execute(
                "SELECT * FROM case_record WHERE case_id = ?",
                (normalized_case_id,),
            ).fetchone()
            if case is None:
                raise CaseDatabaseError(f"case not found: {normalized_case_id}")
            review_rows = connection.execute(
                """
                SELECT *
                FROM review_mark
                WHERE case_id = ?
                  AND (? OR include_in_report = 1)
                ORDER BY include_in_report DESC, updated_at DESC, id DESC
                LIMIT ?
                """,
                (normalized_case_id, 1 if include_all else 0, bounded_limit),
            ).fetchall()
            items = build_review_export_items(
                connection, normalized_case_id, [review_mark_to_dict(row) for row in review_rows]
            )
            # WHY: the export lists at most ``max_items`` verdict marks, but its tallies describe every selected mark and
            # it says how many were left out, so a cut list never reads as the whole selection.
            status_counts: dict[str, int] = {}
            verification_counts: dict[str, int] = {}
            matched_count = 0
            for status, verification, count in connection.execute(
                """
                SELECT COALESCE(NULLIF(status, ''), 'unreviewed'), COALESCE(NULLIF(verification_status, ''), 'unverified'),
                       COUNT(*)
                FROM review_mark
                WHERE case_id = ?
                  AND (? OR include_in_report = 1)
                GROUP BY 1, 2
                """,
                (normalized_case_id, 1 if include_all else 0),
            ):
                status_counts[str(status)] = status_counts.get(str(status), 0) + int(count)
                verification_counts[str(verification)] = verification_counts.get(str(verification), 0) + int(count)
                matched_count += int(count)
            items = [attach_report_citation_profile(item) for item in items]
            items = [attach_report_warning_display_profile(item) for item in items]
            custody_workflow = build_custody_workflow(connection, normalized_case_id)
            acquisition_hash_workflow = build_acquisition_hash_workflow(connection, normalized_case_id)
            audit_integrity = build_audit_integrity_chain(connection, normalized_case_id)
            acquisition_metadata = build_acquisition_metadata_record(connection, normalized_case_id)
            timezone_validation = build_timezone_validation(connection, normalized_case_id)
            clock_skew_analysis = build_clock_skew_analysis(connection, normalized_case_id)
            contamination_warnings = build_evidence_contamination_warnings(connection, normalized_case_id)
            synthetic_media_summary = build_synthetic_media_summary(connection, normalized_case_id)
            # WHY: opt-in appendix "분석 메모(참고)": the notes and their verdict checks (the run report
            # also re-reads the cited rows from the run output; the case DB alone cannot).
            case_memory = case_memory_report(connection, normalized_case_id) if include_case_memory else None
        validation_warning_count = sum(
            len(assessment.get("warnings") or [])
            for item in items
            for assessment in [item.get("validation_assessment") if isinstance(item.get("validation_assessment"), Mapping) else {}]
        )
        warning_ux_summary = build_report_warning_display_summary(items)
        legal_limitation_count = sum(
            len(item.get("legal_limitations") or [])
            for item in items
            if isinstance(item.get("legal_limitations"), list)
        )
        citation_index = build_report_citation_index(items)
        report_citation_summary = build_report_citation_workflow_summary(items)
        report_generation_package = build_case_db_report_generation_package(
            case_id=normalized_case_id,
            items=items,
            matched_count=matched_count,
            citation_index=citation_index,
            status_counts=status_counts,
            verification_counts=verification_counts,
            synthetic_media_summary=synthetic_media_summary,
        )
        reproducibility = build_report_reproducibility_manifest(items, citation_index)
        forensic_integrity_matrix = build_forensic_integrity_matrix(
            custody_workflow=custody_workflow,
            acquisition_hash_workflow=acquisition_hash_workflow,
            audit_integrity=audit_integrity,
            reproducibility=reproducibility,
            items=items,
        )
        court_exhibit_package = build_court_exhibit_package_manifest(
            case_id=normalized_case_id,
            items=items,
            citation_index=citation_index,
            report_generation_package=report_generation_package,
            custody_workflow=custody_workflow,
            acquisition_hash_workflow=acquisition_hash_workflow,
            audit_integrity=audit_integrity,
            reproducibility=reproducibility,
        )
        report_quality_matrix = build_report_quality_matrix(
            items=items,
            court_exhibit_package=court_exhibit_package,
        )
        functional_profiles = build_functional_reporting_profiles(
            items=items,
            citation_index=citation_index,
            validation_warning_count=validation_warning_count,
            legal_limitation_count=legal_limitation_count,
            report_generation_package=report_generation_package,
            court_exhibit_package=court_exhibit_package,
        )
        summary = {
            "exported_item_count": len(items),
            "matched_item_count": matched_count,
            "max_items": bounded_limit,
            "truncated": matched_count > len(items),
            "review_status_counts": status_counts,
            "verification_status_counts": verification_counts,
            "review_workflow_gap_ids": ["#51"],
            "review_assignment_enabled": True,
            "functional_priority_gap_ids": ["#21", "#22", "#23", "#24"],
            "functional_priority_status": functional_profiles["status"],
            "report_citation_gap_ids": ["#64"],
            "evidence_selection_gap_ids": ["#65"],
            "forensic_integrity_gap_ids": [
                CHAIN_OF_CUSTODY_GAP_ID,
                ACQUISITION_HASH_GAP_ID,
                IMMUTABLE_AUDIT_GAP_ID,
                REPORT_REPRODUCIBILITY_GAP_ID,
                SOURCE_PROVENANCE_GAP_ID,
                WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID,
                TIMEZONE_NORMALIZATION_GAP_ID,
                CLOCK_SKEW_ANALYSIS_GAP_ID,
                EVIDENCE_CONTAMINATION_WARNING_GAP_ID,
            ],
            "parser_confidence_gap_ids": [PARSER_CONFIDENCE_GAP_ID],
            "validation_warning_ux_gap_ids": [VALIDATION_WARNING_UX_GAP_ID],
            "legal_limitation_gap_ids": [LEGAL_LIMITATION_GAP_ID],
            "report_quality_gap_ids": [
                PARSER_CONFIDENCE_GAP_ID,
                VALIDATION_WARNING_UX_GAP_ID,
                LEGAL_LIMITATION_GAP_ID,
                COURT_EXHIBIT_EXPORT_GAP_ID,
            ],
            "acquisition_metadata_gap_ids": [WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID],
            "timezone_validation_gap_ids": [TIMEZONE_NORMALIZATION_GAP_ID],
            "clock_skew_gap_ids": [CLOCK_SKEW_ANALYSIS_GAP_ID],
            "contamination_warning_gap_ids": [EVIDENCE_CONTAMINATION_WARNING_GAP_ID],
            "citation_count": len(citation_index),
            "report_citation_profile_summary": report_citation_summary,
            "report_citation_ready_count": report_citation_summary["ready_for_report_export_count"],
            "report_citation_blocker_count": report_citation_summary["blocker_count"],
            "report_generation_manifest_hash": report_generation_package["manifest"]["manifest_hash"],
            "report_generation_hash_bundle_sha256": report_generation_package["hash_bundle_sha256"],
            "court_exhibit_manifest_hash": court_exhibit_package["manifest"]["manifest_hash"],
            "court_exhibit_package_hash": court_exhibit_package["package_hash"],
            "court_exhibit_count": court_exhibit_package["manifest"]["exhibit_count"],
            "report_quality_matrix_hash": report_quality_matrix["matrix_hash"],
            "forensic_integrity_matrix_hash": forensic_integrity_matrix["matrix_hash"],
            "custody_event_count": custody_workflow["summary"]["custody_event_count"],
            "acquisition_hash_count": acquisition_hash_workflow["summary"]["hash_count"],
            "audit_chain_event_count": audit_integrity["summary"]["event_count"],
            "validation_warning_count": validation_warning_count,
            "warning_ux_summary": warning_ux_summary,
            "warning_ux_profile_count": warning_ux_summary["profile_count"],
            "legal_limitation_count": legal_limitation_count,
            "acquisition_metadata_missing_count": acquisition_metadata["summary"]["missing_required_field_count"],
            "timezone_missing_count": timezone_validation["summary"]["missing_timezone_count"],
            "clock_skew_warning_count": clock_skew_analysis["summary"]["warning_count"],
            "contamination_warning_count": contamination_warnings["summary"]["warning_count"],
            "synthetic_media_artifact_count": synthetic_media_summary["artifact_count"],
            "synthetic_media_high_band_count": synthetic_media_summary["high_band_count"],
            "synthetic_media_scan_error_count": synthetic_media_summary["scan_error_count"],
        }
        history_rows = [
            history
            for item in items
            if isinstance(item.get("review_history"), list)
            for history in item.get("review_history", [])
            if isinstance(history, Mapping)
        ]
        review_reporting_qc_contract = build_review_reporting_contract(
            review_marks=[
                item.get("review") if isinstance(item.get("review"), Mapping) else {}
                for item in items
            ],
            citation_index=citation_index,
            history_rows=history_rows,
        )
        submission_qc_contract = build_submission_qc_contract(
            court_exhibit_package=court_exhibit_package,
            custody_workflow=custody_workflow,
            acquisition_metadata=acquisition_metadata,
            audit_integrity=audit_integrity,
            report_generation_package=report_generation_package,
            items=items,
        )
        summary["review_reporting_qc_gap_ids"] = ["#61", "#62", "#63", "#64", "#65"]
        summary["review_reporting_qc_contract_hash"] = review_reporting_qc_contract["contract_hash"]
        summary["submission_qc_gap_ids"] = ["#66", "#67", "#68", "#69", "#70"]
        summary["submission_qc_contract_hash"] = submission_qc_contract["contract_hash"]
        return {
            "command": "case-db-report-export",
            "generated_at": now_iso(),
            "database": str(self.path),
            "case": case_record_from_row(case).to_dict(),
            "options": {
                "include_all": include_all,
                "max_items": bounded_limit,
            },
            "summary": summary,
            "citation_index": citation_index,
            "functional_reporting_profiles": functional_profiles,
            "report_generation_package": report_generation_package,
            "court_exhibit_package": court_exhibit_package,
            "report_quality_matrix": report_quality_matrix,
            "report_citation_manager": build_report_citation_manager(citation_index),
            "evidence_selection_version_history": build_evidence_selection_version_history(items),
            "review_reporting_qc_contract": review_reporting_qc_contract,
            "submission_qc_contract": submission_qc_contract,
            "custody_workflow": custody_workflow,
            "acquisition_hash_workflow": acquisition_hash_workflow,
            "audit_integrity": audit_integrity,
            "reproducibility": reproducibility,
            "forensic_integrity_matrix": forensic_integrity_matrix,
            "acquisition_metadata": acquisition_metadata,
            "timezone_validation": timezone_validation,
            "clock_skew_analysis": clock_skew_analysis,
            "contamination_warnings": contamination_warnings,
            "synthetic_media_summary": synthetic_media_summary,
            **({"case_memory": {**case_memory, "markdown": case_memory_markdown(case_memory)}} if case_memory is not None else {}),
            "items": items,
        }

    def _insert_evidence_source(
        self,
        case_id: str,
        summary: Mapping[str, object],
        *,
        hash_source: bool = True,
        source_allowed: Callable[[str], bool] | None = None,
    ) -> int:
        source = summary.get("source")
        source_payload = source if isinstance(source, Mapping) else {}
        source_path = str(source_payload.get("source_path") or summary.get("root") or "")
        analysis_root = str(source_payload.get("analysis_root") or summary.get("root") or "")
        timestamp = now_iso()
        readable = bool(source_path) and (source_allowed is None or source_allowed(source_path))
        size = path_size(source_path) if readable else None
        # WHY: this digest is the custody record of the evidence source, so it is always of the bytes on disk now; the
        # metadata-keyed cache would repeat an older digest after a same-size rewrite that kept the file time.
        hashes = hash_existing_file(source_path, fresh=True) if hash_source and readable else {}
        with self.connect() as connection:
            citation_id = next_citation_id_for_connection(connection, case_id, "evidence")
            cursor = connection.execute(
                """
                INSERT INTO evidence_source (
                    citation_id, case_id, display_name, source_type, original_path, staged_path,
                    size_bytes, hash_md5, hash_sha1, hash_sha256, detected_format,
                    adapter_name, adapter_version, status, added_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    citation_id,
                    case_id,
                    Path(source_path).name if source_path else str(summary.get("mode") or "run-output"),
                    str(source_payload.get("type") or "run-output"),
                    source_path,
                    analysis_root,
                    size,
                    hashes.get("md5"),
                    hashes.get("sha1"),
                    hashes.get("sha256"),
                    str(source_payload.get("type") or ""),
                    "run-output-import",
                    "1",
                    "imported",
                    timestamp,
                ),
            )
            return int(cursor.lastrowid)

    def _import_files(
        self,
        case_id: str,
        evidence_source_id: int,
        outputs: Mapping[str, object],
        *,
        hash_files: bool = True,
        source_allowed: Callable[[str], bool] | None = None,
    ) -> int:
        # Candidates first, then the lightweight inventory of every other
        # scanned file (parser-quality r2): events/artifacts link to both;
        # inventory rows are never hashed here (only recorded hashes).
        rows = itertools.chain(
            ((row, False) for row in iter_output_member(outputs, "files", "candidates", on_error=self._note_unreadable_output)),
            ((row, True) for row in iter_output_member(outputs, "files", "inventory", on_error=self._note_unreadable_output)),
        )
        count = 0
        self._report_import("files", 0, force=True)
        with self.connect() as connection, CitationAllocator(connection, case_id, "file") as citations:
            for row, inventory_only in rows:
                if not isinstance(row, Mapping):
                    continue
                path = str(row.get("path") or "")
                if inventory_only and normalize_path_for_db(path) in self._file_ids:
                    continue
                rehash = hash_files and not inventory_only and (source_allowed is None or source_allowed(path))
                hashes = hash_existing_file(path) if rehash else recorded_candidate_hashes(row)
                recovery = recovery_record_from_payload(row)
                candidate_kind = str(recovery.get("candidate_kind") or "")
                times = file_record_times(row)
                deleted = row.get("is_deleted") is True or is_deleted_candidate_kind(candidate_kind)
                cursor = connection.execute(
                    """
                    INSERT INTO file_record (
                        citation_id, case_id, evidence_source_id, path, normalized_path, extension,
                        mime_type, size_bytes, created_at, modified_at, accessed_at, changed_at,
                        hash_md5, hash_sha1, hash_sha256, is_deleted, is_recovered, source_offset
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        path,
                        normalize_path_for_db(path),
                        str(row.get("extension") or ""),
                        file_record_mime_type(row),
                        optional_int(row.get("size")),
                        times["created_at"],
                        times["modified_at"],
                        times["accessed_at"],
                        times["changed_at"],
                        hashes.get("md5"),
                        hashes.get("sha1"),
                        hashes.get("sha256"),
                        1 if deleted else 0,
                        1 if is_recovered_candidate_kind(candidate_kind) else 0,
                        optional_int(recovery.get("source_offset")),
                    ),
                )
                file_id = int(cursor.lastrowid)
                self._file_ids.setdefault(normalize_path_for_db(path), file_id)
                for algorithm, value in hashes.items():
                    connection.execute(
                        """
                        INSERT INTO hash_record (
                            citation_id, case_id, target_type, target_id, hash_scope, algorithm, value, calculated_at
                        )
                        VALUES (?, ?, 'file_record', ?, 'file-content', ?, ?, ?)
                        """,
                        (
                            next_citation_id_for_connection(connection, case_id, "hash"),
                            case_id,
                            str(file_id),
                            algorithm,
                            value,
                            now_iso(),
                        ),
                    )
                    self._hash_record_count += 1
                sync_fts_row_nfc(
                    connection,
                    "file_record_fts",
                    int(cursor.lastrowid),
                    {"path": path, "extension": str(row.get("extension") or "")},
                )
                count += 1
                self._commit_periodically(connection, count, citations)
                self._report_import("files", count)
        return count

    def _import_docs(
        self,
        case_id: str,
        evidence_source_id: int,
        outputs: Mapping[str, object],
        *,
        document_texts: Iterable[tuple[str, str, str | None]] | None = None,
        source_allowed: Callable[[str], bool] | None = None,
    ) -> int:
        rows = iter_output_member(outputs, "docs", "candidates", on_error=self._note_unreadable_output)
        texts = iter(document_texts) if document_texts is not None else None
        count = 0
        office_text_imported = False
        self._report_import("docs", 0, force=True)
        with self.connect() as connection, CitationAllocator(connection, case_id, "indexed_document") as citations:
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                path = Path(str(row.get("path") or ""))
                kind = str(row.get("kind") or "")
                supplied = next(texts, None) if texts is not None else None
                if supplied is not None and supplied[0] == str(path):
                    body, extraction_error = supplied[1], supplied[2]
                else:
                    if supplied is not None:
                        texts = None  # out of step: extract the rest directly
                    if source_allowed is not None and not source_allowed(str(path)):
                        body, extraction_error = "", "document outside the run's allowed roots was not read"
                    else:
                        body, extraction_error = safe_extract_text(path, kind)
                # indexed_document is the content table of indexed_document_fts
                # (external content): store NFC so the index, snippet() and
                # 'rebuild' all see the same composed text (NFD Korean names).
                body = normalize_nfc(body)
                if body and kind in OFFICE_SEARCH_TEXT_KINDS:
                    office_text_imported = True
                title = normalize_nfc(path.name)
                cursor = connection.execute(
                    """
                    INSERT INTO indexed_document (
                        citation_id, case_id, evidence_source_id, file_record_id, source_type, field_name,
                        title, body, language, indexed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        self._file_id_for(str(path)),
                        "document",
                        kind,
                        title,
                        body,
                        "",
                        now_iso(),
                    ),
                )
                connection.execute(
                    "INSERT INTO indexed_document_fts(rowid, title, body) VALUES (?, ?, ?)",
                    (int(cursor.lastrowid), title, body),
                )
                insert_document_trigram_row(connection, int(cursor.lastrowid), title, body)
                if extraction_error:
                    connection.execute(
                        """
                        INSERT INTO audit_event (
                            citation_id, case_id, actor, action, target_type, target_id,
                            timestamp, tool_name, tool_version, params_json, result, error
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            next_citation_id_for_connection(connection, case_id, "audit"),
                            case_id,
                            "case-db-import",
                            "document-text-extraction",
                            "indexed_document",
                            str(cursor.lastrowid),
                            now_iso(),
                            "rapidtriage",
                            "",
                            json.dumps({"path": str(path), "kind": kind}, ensure_ascii=False, sort_keys=True),
                            "failed",
                            extraction_error,
                        ),
                    )
                count += 1
                self._commit_periodically(connection, count, citations)
                self._report_import("docs", count)
            if office_text_imported:
                connection.execute(
                    "INSERT INTO schema_info (key, value) VALUES (?, ?)",
                    (f"office_text_revision:{evidence_source_id}", OFFICE_SEARCH_TEXT_VERSION),
                )
        return count

    def _import_artifacts(self, case_id: str, evidence_source_id: int, outputs: Mapping[str, object]) -> int:
        count = 0
        self._report_import("artifacts", 0, force=True)
        with self.connect() as connection, CitationAllocator(connection, case_id, "artifact") as citations:
            if artifact_fts_is_external(connection):
                # Compressed layout (fresh run-persist DB): batched load.
                return bulk_import_run_artifacts(
                    connection,
                    citations,
                    case_id=case_id,
                    evidence_source_id=evidence_source_id,
                    outputs=outputs,
                    file_id_for=self._file_id_for,
                    artifact_ids=self._artifact_ids,
                    on_rows=lambda rows: self._report_import("artifacts", rows, force=True),
                    on_unreadable=self._note_unreadable_output,
                )
            for output_name, raw_path in sorted(outputs.items()):
                name = str(output_name)
                if not name.startswith("artifacts_"):
                    continue
                try:
                    views = iter_artifact_output_row_views(Path(str(raw_path)))
                    first = next(views, None)
                except (OSError, ValueError) as exc:
                    self._note_unreadable_output(name, f"{type(exc).__name__}: {exc}")
                    continue
                if first is None:
                    continue
                for row_index, row, varying_row in itertools.chain((first,), views):
                    artifact_type = str(row.get("artifact_type") or name.removeprefix("artifacts_"))
                    details = artifact_details(row)
                    title = artifact_title(row)
                    summary = artifact_summary(row)
                    # Store/index what varies per row (per-type boilerplate stays
                    # in the output's artifact_type_profiles) plus a locator back
                    # to the run output row (``/artifacts/<row_index>``).
                    stored = indexed_artifact_data(row, varying_row, {"output_name": name, "row_index": row_index})
                    data_json = json.dumps(stored, ensure_ascii=False, sort_keys=True, default=str)
                    cursor = connection.execute(
                        """
                        INSERT INTO artifact (
                            citation_id, case_id, evidence_source_id, file_record_id, artifact_type, parser_name,
                            parser_version, title, summary, data_json, confidence, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            citations.next(),
                            case_id,
                            evidence_source_id,
                            self._file_id_for(str(row.get("path") or details.get("source_path") or "")),
                            artifact_type,
                            str(details.get("parser") or row.get("provider") or name),
                            str(details.get("parser_version") or ""),
                            title,
                            summary,
                            data_json,
                            None,
                            now_iso(),
                        ),
                    )
                    sync_artifact_fts_nfc(connection, int(cursor.lastrowid), title, summary, data_json)
                    self._artifact_ids[(name, int(row_index))] = int(cursor.lastrowid)
                    count += 1
                    self._commit_periodically(connection, count, citations)
                    self._report_import("artifacts", count)
        return count

    def _file_id_for(self, path: str) -> int | None:
        if not path:
            return None
        found = self._file_ids.get(normalize_path_for_db(path))
        if found is not None:
            return found
        # Files rows carry resolved paths; an event/artifact path may still use
        # an unresolved alias (macOS /var -> /private/var, Windows 8.3 short
        # names such as RUNNER~1). Resolve once per distinct path.
        resolved = self._resolved_path_keys.get(path)
        if resolved is None:
            try:
                resolved = normalize_path_for_db(os.path.realpath(path))
            except (OSError, ValueError):
                resolved = ""
            if len(self._resolved_path_keys) < RESOLVED_PATH_CACHE_LIMIT:
                self._resolved_path_keys[path] = resolved
        return self._file_ids.get(resolved) if resolved else None

    def _link_counts(self, evidence_source_id: int) -> dict[str, int]:
        with self.connect() as connection:
            def count(sql: str) -> int:
                row = connection.execute(sql, (evidence_source_id,)).fetchone()
                return int(row[0]) if row else 0

            return {
                "event_with_artifact_id_count": count("SELECT count(*) FROM event WHERE evidence_source_id = ? AND artifact_id IS NOT NULL"),
                "event_with_file_record_id_count": count("SELECT count(*) FROM event WHERE evidence_source_id = ? AND file_record_id IS NOT NULL"),
                "artifact_with_file_record_id_count": count("SELECT count(*) FROM artifact WHERE evidence_source_id = ? AND file_record_id IS NOT NULL"),
                "indexed_document_with_file_record_id_count": count(
                    "SELECT count(*) FROM indexed_document WHERE evidence_source_id = ? AND file_record_id IS NOT NULL"
                ),
            }

    def _import_timeline(self, case_id: str, evidence_source_id: int, outputs: Mapping[str, object]) -> int:
        rows = iter_output_member(outputs, "timeline", "events", on_error=self._note_unreadable_output)
        count = 0
        self._report_import("timeline", 0, force=True)
        with self.connect() as connection, CitationAllocator(connection, case_id, "event") as citations:
            if self.bulk_load:
                return bulk_import_run_events(
                    connection,
                    citations,
                    case_id=case_id,
                    evidence_source_id=evidence_source_id,
                    rows=rows,
                    file_id_for=self._file_id_for,
                    artifact_ids=self._artifact_ids,
                    on_rows=lambda done: self._report_import("timeline", done, force=True),
                )
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                timestamp = str(row.get("timestamp") or "")
                if not timestamp:
                    continue
                details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
                source_record = details.get("source_record") if isinstance(details.get("source_record"), Mapping) else {}
                artifact_id = None
                if source_record.get("output") and source_record.get("row_index") is not None:
                    artifact_id = self._artifact_ids.get(
                        (str(source_record.get("output")), int(source_record.get("row_index") or 0))
                    )
                event_path = str(row.get("path") or "")
                file_record_id = self._file_id_for(event_path) or self._file_id_for(
                    str(details.get("target_path") or details.get("source_path") or "")
                )
                cursor = connection.execute(
                    """
                    INSERT INTO event (
                        citation_id, case_id, evidence_source_id, artifact_id, file_record_id, event_type, timestamp,
                        timestamp_kind, timezone, action, target, description, source, confidence
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        artifact_id,
                        file_record_id,
                        str(row.get("event_type") or ""),
                        timestamp,
                        str(row.get("timestamp_kind") or ""),
                        str(row.get("timezone") or ""),
                        str(row.get("event_type") or ""),
                        str(row.get("path") or ""),
                        str(row.get("summary") or ""),
                        str(row.get("source") or ""),
                        None,
                    ),
                )
                sync_fts_row_nfc(
                    connection,
                    "event_fts",
                    int(cursor.lastrowid),
                    {
                        "event_type": str(row.get("event_type") or ""),
                        "target": str(row.get("path") or ""),
                        "description": str(row.get("summary") or ""),
                        "source": str(row.get("source") or ""),
                    },
                )
                count += 1
                self._commit_periodically(connection, count, citations)
                self._report_import("timeline", count)
        return count

    def _import_indicators(self, case_id: str, evidence_source_id: int, outputs: Mapping[str, object]) -> int:
        self._report_import("indicators", 0, force=True)
        payload = read_output(outputs, "indicators")
        if outputs.get("indicators") and not payload:
            self._note_unreadable_output("indicators", "missing or not readable JSON")
        indicator_rows = payload.get("indicators") if isinstance(payload, Mapping) else None
        scanner_rows = payload.get("ioc_scanner_hits") if isinstance(payload, Mapping) else None
        indicator_summary = payload.get("summary") if isinstance(payload, Mapping) and isinstance(payload.get("summary"), Mapping) else {}
        # Reconciles the DB artifact table with the run summary counts
        # (indicator rows live in ``artifact`` next to parser rows).
        self._indicator_disclosure = {
            "indicator_row_count": len(indicator_rows) if isinstance(indicator_rows, list) else 0,
            "ioc_scanner_row_count": len(scanner_rows) if isinstance(scanner_rows, list) else 0,
            "indicator_total_before_cap": int(indicator_summary.get("total_before_cap") or 0),
        }
        if not isinstance(indicator_rows, list) and not isinstance(scanner_rows, list):
            return 0
        count = 0
        with self.connect() as connection, CitationAllocator(connection, case_id, "artifact") as citations:
            for index, row in enumerate(indicator_rows if isinstance(indicator_rows, list) else []):
                if not isinstance(row, Mapping):
                    continue
                artifact = indicator_artifact_row(row, index=index)
                details = artifact_details(artifact)
                title = artifact_title(artifact)
                summary = artifact_summary(artifact)
                data_json = json.dumps(artifact, ensure_ascii=False, sort_keys=True)
                cursor = connection.execute(
                    """
                    INSERT INTO artifact (
                        citation_id, case_id, evidence_source_id, artifact_type, parser_name,
                        parser_version, title, summary, data_json, confidence, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        str(artifact.get("artifact_type") or "indicator"),
                        str(details.get("parser") or "rapidtriage-indicators"),
                        str(details.get("parser_version") or "1"),
                        title,
                        summary,
                        data_json,
                        None,
                        now_iso(),
                    ),
                )
                sync_artifact_fts_nfc(connection, int(cursor.lastrowid), title, summary, data_json)
                count += 1
                self._commit_periodically(connection, count, citations)
            for index, row in enumerate(scanner_rows if isinstance(scanner_rows, list) else []):
                if not isinstance(row, Mapping):
                    continue
                artifact = ioc_scanner_artifact_row(row, index=index)
                details = artifact_details(artifact)
                title = artifact_title(artifact)
                summary = artifact_summary(artifact)
                data_json = json.dumps(artifact, ensure_ascii=False, sort_keys=True)
                cursor = connection.execute(
                    """
                    INSERT INTO artifact (
                        citation_id, case_id, evidence_source_id, artifact_type, parser_name,
                        parser_version, title, summary, data_json, confidence, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        str(artifact.get("artifact_type") or "indicator-ioc-scanner-hit"),
                        str(details.get("parser") or "rapidtriage-indicators"),
                        str(details.get("parser_version") or "1"),
                        title,
                        summary,
                        data_json,
                        None,
                        now_iso(),
                    ),
                )
                sync_artifact_fts_nfc(connection, int(cursor.lastrowid), title, summary, data_json)
                count += 1
                self._commit_periodically(connection, count, citations)
        return count

    def _import_vsc_artifacts(self, case_id: str, evidence_source_id: int, payload: Mapping[str, object]) -> int:
        comparisons = payload.get("comparisons")
        if not isinstance(comparisons, list):
            return 0
        count = 0
        with self.connect() as connection:
            for comparison in comparisons:
                if not isinstance(comparison, Mapping):
                    continue
                snapshot_label = str(comparison.get("snapshot_label") or "")
                snapshot_root = str(comparison.get("snapshot_root") or "")
                records = comparison.get("records")
                if not isinstance(records, list):
                    continue
                for index, record in enumerate(records):
                    if not isinstance(record, Mapping):
                        continue
                    artifact = vsc_artifact_row(record, snapshot_label=snapshot_label, snapshot_root=snapshot_root, index=index)
                    details = artifact_details(artifact)
                    title = artifact_title(artifact)
                    summary = artifact_summary(artifact)
                    data_json = json.dumps(artifact, ensure_ascii=False, sort_keys=True)
                    cursor = connection.execute(
                        """
                        INSERT INTO artifact (
                            citation_id, case_id, evidence_source_id, artifact_type, parser_name,
                            parser_version, title, summary, data_json, confidence, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            next_citation_id_for_connection(connection, case_id, "artifact"),
                            case_id,
                            evidence_source_id,
                            str(artifact.get("artifact_type") or "vsc-change"),
                            str(details.get("parser") or "rapidtriage-vsc-compare"),
                            str(details.get("parser_version") or "1"),
                            title,
                            summary,
                            data_json,
                            None,
                            now_iso(),
                        ),
                    )
                    sync_artifact_fts_nfc(connection, int(cursor.lastrowid), title, summary, data_json)
                    count += 1
        return count

    def _import_worker_jsonl_records(self, case_id: str, evidence_source_id: int, jsonl_path: Path) -> dict[str, int]:
        artifact_count = 0
        indexed_document_count = 0
        rejected_count = 0
        with self.connect() as connection:
            for index, record in enumerate(read_jsonl_artifacts(jsonl_path), start=1):
                validation_errors = validate_artifact_record(record)
                if validation_errors:
                    rejected_count += 1
                    continue
                artifact = worker_artifact_row(record, source_jsonl=str(jsonl_path), index=index)
                title = artifact_title(artifact)
                summary = artifact_summary(artifact)
                data_json = json.dumps(artifact, ensure_ascii=False, sort_keys=True)
                cursor = connection.execute(
                    """
                    INSERT INTO artifact (
                        citation_id, case_id, evidence_source_id, artifact_type, parser_name,
                        parser_version, title, summary, data_json, confidence, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_citation_id_for_connection(connection, case_id, "artifact"),
                        case_id,
                        evidence_source_id,
                        str(artifact.get("artifact_type") or "worker-artifact"),
                        str(record.get("parser") or "rapid-worker"),
                        str(record.get("parser_version") or ""),
                        title,
                        summary,
                        data_json,
                        optional_float(record.get("confidence")),
                        now_iso(),
                    ),
                )
                sync_artifact_fts_nfc(connection, int(cursor.lastrowid), title, summary, data_json)
                artifact_id = int(cursor.lastrowid)
                index_body = normalize_nfc(worker_record_index_text(artifact))
                doc_cursor = connection.execute(
                    """
                    INSERT INTO indexed_document (
                        citation_id, case_id, evidence_source_id, artifact_id, source_type,
                        field_name, title, body, language, indexed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_citation_id_for_connection(connection, case_id, "indexed_document"),
                        case_id,
                        evidence_source_id,
                        artifact_id,
                        "worker-artifact",
                        str(record.get("artifact_type") or ""),
                        normalize_nfc(title),
                        index_body,
                        "",
                        now_iso(),
                    ),
                )
                connection.execute(
                    "INSERT INTO indexed_document_fts(rowid, title, body) VALUES (?, ?, ?)",
                    (int(doc_cursor.lastrowid), normalize_nfc(title), index_body),
                )
                insert_document_trigram_row(connection, int(doc_cursor.lastrowid), normalize_nfc(title), index_body)
                artifact_count += 1
                indexed_document_count += 1
        return {
            "artifact_count": artifact_count,
            "indexed_document_count": indexed_document_count,
            "rejected_count": rejected_count,
        }


def next_citation_id_for_connection(connection: sqlite3.Connection, case_id: str, kind: str) -> str:
    normalized_kind = kind.strip().lower()
    prefix = CITATION_KIND_PREFIXES.get(normalized_kind)
    if prefix is None:
        supported = ", ".join(sorted(CITATION_KIND_PREFIXES))
        raise CaseDatabaseError(f"unsupported citation kind: {kind} (supported: {supported})")
    case = connection.execute(
        "SELECT citation_prefix FROM case_record WHERE case_id = ?",
        (case_id,),
    ).fetchone()
    if case is None:
        raise CaseDatabaseError(f"case not found: {case_id}")
    connection.execute(
        """
        INSERT INTO citation_sequence (case_id, kind, next_value)
        VALUES (?, ?, 1)
        ON CONFLICT(case_id, kind) DO NOTHING
        """,
        (case_id, normalized_kind),
    )
    row = connection.execute(
        "SELECT next_value FROM citation_sequence WHERE case_id = ? AND kind = ?",
        (case_id, normalized_kind),
    ).fetchone()
    value = int(row["next_value"])
    connection.execute(
        "UPDATE citation_sequence SET next_value = ? WHERE case_id = ? AND kind = ?",
        (value + 1, case_id, normalized_kind),
    )
    return f"{case['citation_prefix']}-{prefix}-{value:0{CITATION_WIDTH}d}"


def review_history_row(
    *,
    case_id: str,
    review_citation_id: str,
    target_type: str,
    target_id: str,
    version: int,
    previous_review: Mapping[str, object],
    current_review: Mapping[str, object],
    actor: str,
    changed_at: str,
    undo: Mapping[str, object] | None = None,
    kind: str = "",
) -> tuple[str, tuple[object, ...]]:
    """Columns and values of one history version; ``undo`` (``review_undo.undo_detail``) marks a Z write.

    ``previous_review`` / ``current_review`` are :func:`review.review_history_snapshot` fields.
    """
    changed_fields = review_changed_fields(previous_review, current_review)
    values: tuple[object, ...] = (
        case_id,
        review_citation_id,
        target_type,
        target_id,
        version,
        changed_at,
        actor,
        json.dumps(changed_fields, ensure_ascii=False, sort_keys=True),
        json.dumps(previous_review, ensure_ascii=False, sort_keys=True),
        json.dumps(current_review, ensure_ascii=False, sort_keys=True),
    )
    columns = (
        "case_id, review_citation_id, target_type, target_id, version, "
        "changed_at, actor, changed_fields_json, previous_json, current_json"
    )
    if kind:
        columns += ", kind"
        values = (*values, kind)
    elif undo:
        columns += ", kind, undone_version, undone_reviewer, restored_version, restored_reviewer, restored_at"
        values = (
            *values,
            str(undo["kind"]),
            undo["undone_version"],
            str(undo["undone_reviewer"]),
            undo["restored_version"],
            str(undo["restored_reviewer"]),
            str(undo["restored_at"]),
        )
    return columns, values


def insert_review_history_rows(connection: sqlite3.Connection, rows: Iterable[tuple[str, tuple[object, ...]]]) -> None:
    """Insert :func:`review_history_row` versions in order: one statement per run of rows with the same columns."""
    for columns, run in itertools.groupby(rows, key=lambda row: row[0]):
        batch = [values for _, values in run]
        connection.executemany(
            f"INSERT INTO review_mark_history ({columns}) VALUES ({', '.join(['?'] * len(batch[0]))})", batch
        )


def append_review_history(connection: sqlite3.Connection, case_id: str, entries: Iterable[Mapping[str, object]]) -> None:
    """Append each target's next history version: one version read and one insert per column set, for all entries.

    ``entries`` are :func:`review_history_row` keyword arguments without ``case_id`` / ``version``, in
    write order; two entries of one target get consecutive versions. WHY: one path for every history
    write, batched like the console's review batch (no ``MAX(version)`` query per written mark).
    """
    pending = list(entries)
    versions = history_versions(
        connection, case_id, ((str(entry["target_type"]), str(entry["target_id"])) for entry in pending)
    )
    rows: list[tuple[str, tuple[object, ...]]] = []
    for entry in pending:
        key = (str(entry["target_type"]), str(entry["target_id"]))
        versions[key] = versions.get(key, 0) + 1
        rows.append(review_history_row(case_id=case_id, version=versions[key], **entry))
    insert_review_history_rows(connection, rows)


def review_changed_fields(previous_review: Mapping[str, object], current_review: Mapping[str, object]) -> list[str]:
    tracked = (
        "status",
        "verification_status",
        "tags",
        "note",
        "include_in_report",
        "reviewer",
        "assignee",
        "priority",
        "due_at",
        "source_citation_package",
    )
    return [
        field
        for field in tracked
        if previous_review.get(field) != current_review.get(field)
    ]


REVIEW_MARK_TARGET_INDEX = "idx_review_mark_case_target"
REVIEW_MARK_MERGE_ACTOR = "rapidtriage-migration"


def _review_mark_target_index_is_unique(connection: sqlite3.Connection) -> bool:
    row = connection.execute(
        "SELECT \"unique\" FROM pragma_index_list('review_mark') WHERE name = ?", (REVIEW_MARK_TARGET_INDEX,)
    ).fetchone()
    return row is not None and bool(row[0])


def ensure_unique_review_mark_targets(connection: sqlite3.Connection) -> None:
    """One review mark per (case, target): merge legacy duplicates, then make the index UNIQUE (R4).

    Schema extension, a no-op once the index is unique. Without an open caller
    transaction it runs under its own ``BEGIN IMMEDIATE``, so two connections
    opening an old DB at once do not merge the same duplicates twice.
    """
    if _review_mark_target_index_is_unique(connection):
        return
    own_transaction = not connection.in_transaction
    if own_transaction:
        connection.execute("BEGIN IMMEDIATE")
    try:
        if not _review_mark_target_index_is_unique(connection):
            merge_duplicate_review_marks(connection)
            connection.execute(f"DROP INDEX IF EXISTS {REVIEW_MARK_TARGET_INDEX}")
            connection.execute(
                f"CREATE UNIQUE INDEX {REVIEW_MARK_TARGET_INDEX} ON review_mark(case_id, target_type, target_id)"
            )
    except BaseException:
        if own_transaction:
            connection.rollback()
        raise
    if own_transaction:
        connection.commit()


def merge_duplicate_review_marks(connection: sqlite3.Connection) -> int:
    """Merge every target's extra review marks into its first one; returns the removed row count.

    The first mark (lowest id) keeps its citation id; status, note, reviewer,
    tags and the other fields come from the most recently updated mark. After
    a race every later edit went to the first mark only, so the other marks
    hold stale state: a union of their tags would bring back tags an examiner
    removed. Tags are taken by id (``tag_ids_json``, the canonical link) and
    limited to live ``case_tag`` rows, so the merge never creates a tag or
    revives a deleted one. The removed marks' history stays in the append-only
    ``review_mark_history``; a ``review.duplicates-merged`` audit event per
    target names the removed citation ids, the kept tags and the dropped ones.
    """
    groups = connection.execute(
        "SELECT case_id, target_type, target_id FROM review_mark "
        "GROUP BY case_id, target_type, target_id HAVING COUNT(*) > 1"
    ).fetchall()
    if not groups:
        return 0
    # Tag ids for every mark: a DB from before tag ids gets them from its string tags first.
    apply_review_schema(connection)
    migrate_string_tags(connection)
    timestamp = now_iso()
    removed_count = 0
    for case_id, target_type, target_id in groups:
        rows = connection.execute(
            "SELECT * FROM review_mark WHERE case_id = ? AND target_type = ? AND target_id = ? ORDER BY id",
            (case_id, target_type, target_id),
        ).fetchall()
        kept, extra = rows[0], rows[1:]
        newest = max(rows, key=lambda row: (str(row["updated_at"]), int(row["id"])))
        tag_ids = _live_tag_ids(connection, case_id, newest["tag_ids_json"])
        tags = tag_names_for_ids(connection, tag_ids)
        kept_names = {tag.casefold() for tag in tags}
        dropped_tags = [
            tag
            for tag in normalize_tags(tag for row in rows for tag in mark_tag_names(row["tags_json"]))
            if tag.casefold() not in kept_names
        ]
        connection.execute(
            """
            UPDATE review_mark
            SET status = ?, verification_status = ?, tags_json = ?, tag_ids_json = ?, note = ?, include_in_report = ?,
                reviewer = ?, assignee = ?, priority = ?, due_at = ?, source_citation_package_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                newest["status"],
                newest["verification_status"],
                json.dumps(tags, ensure_ascii=False),
                json.dumps(tag_ids),
                newest["note"],
                newest["include_in_report"],
                newest["reviewer"],
                newest["assignee"],
                newest["priority"],
                newest["due_at"],
                newest["source_citation_package_json"],
                newest["updated_at"],
                int(kept["id"]),
            ),
        )
        connection.executemany("DELETE FROM review_mark WHERE id = ?", [(int(row["id"]),) for row in extra])
        citation_id = str(kept["citation_id"])
        removed = [str(row["citation_id"]) for row in extra]
        merged = connection.execute("SELECT * FROM review_mark WHERE id = ?", (int(kept["id"]),)).fetchone()
        append_review_history(
            connection,
            case_id,
            [
                {
                    "review_citation_id": citation_id,
                    "target_type": target_type,
                    "target_id": target_id,
                    "previous_review": review_history_snapshot(kept),
                    "current_review": review_history_snapshot(merged),
                    "actor": REVIEW_MARK_MERGE_ACTOR,
                    "changed_at": timestamp,
                }
            ],
        )
        connection.execute(
            """
            INSERT INTO audit_event (
                citation_id, case_id, actor, action, target_type, target_id,
                timestamp, tool_name, tool_version, params_json, result, error
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_citation_id_for_connection(connection, case_id, "audit"),
                case_id,
                REVIEW_MARK_MERGE_ACTOR,
                "review.duplicates-merged",
                target_type,
                target_id,
                timestamp,
                "rapidtriage",
                "",
                json.dumps(
                    {
                        "dropped_tags": dropped_tags,
                        "kept_citation_id": citation_id,
                        "removed_citation_ids": removed,
                        "tags": tags,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                "ok",
                "",
            ),
        )
        removed_count += len(extra)
    return removed_count


def _live_tag_ids(connection: sqlite3.Connection, case_id: str, raw_tag_ids: object) -> list[int]:
    """Ids in a mark's ``tag_ids_json`` that are live ``case_tag`` rows of the case, in mark order."""
    rows = connection.execute(
        "SELECT j.value FROM json_each(CASE WHEN json_valid(?1) THEN ?1 ELSE '[]' END) AS j "
        "JOIN case_tag ON case_tag.id = j.value AND case_tag.case_id = ?2 AND case_tag.deleted_at = '' "
        "WHERE j.type = 'integer' ORDER BY j.key",
        (str(raw_tag_ids or "[]"), case_id),
    ).fetchall()
    return list(dict.fromkeys(int(row[0]) for row in rows))


register_schema_extension(ensure_unique_review_mark_targets)


_FILE_TIME_ORIGINS_WITH_EVIDENCE_TIMES = {"filesystem", "listing"}


def file_record_times(row: Mapping[str, object]) -> dict[str, str | None]:
    """Filesystem times of a files.json candidate (never acquisition-copy times).

    ``fs_*`` win; a legacy candidate without provenance keeps ``modified_at``;
    an acquisition copy's host time stays out of ``file_record``.
    """
    origin = str(row.get("modified_at_origin") or "")
    legacy = "modified_at_origin" not in row and "time_origin" not in row
    modified = row.get("fs_modified_at")
    if not modified and (legacy or origin in _FILE_TIME_ORIGINS_WITH_EVIDENCE_TIMES):
        modified = row.get("modified_at")
    return {
        "created_at": optional_str(row.get("fs_created_at")),
        "modified_at": optional_str(modified),
        "accessed_at": optional_str(row.get("fs_accessed_at")),
        "changed_at": optional_str(row.get("fs_changed_at")),
    }


def file_record_mime_type(row: Mapping[str, object]) -> str:
    import mimetypes

    signature = row.get("file_signature") if isinstance(row.get("file_signature"), Mapping) else {}
    detected = str(signature.get("detected") or "")
    by_signature = {
        "pdf": "application/pdf",
        "jpeg": "image/jpeg",
        "png": "image/png",
        "gif": "image/gif",
        "windows-pe": "application/vnd.microsoft.portable-executable",
        "ole-cfb": "application/x-ole-storage",
        "zip-ooxml": "application/zip",
        "sqlite": "application/vnd.sqlite3",
    }
    if detected in by_signature:
        return by_signature[detected]
    guessed, _encoding = mimetypes.guess_type(str(row.get("name") or row.get("path") or ""), strict=False)
    return guessed or ""


def open_case_database(path: Path) -> CaseDatabase:
    database = CaseDatabase(path)
    database.initialize()
    return database


def case_record_from_row(row: sqlite3.Row) -> CaseRecord:
    return CaseRecord(
        case_id=str(row["case_id"]),
        name=str(row["name"]),
        description=str(row["description"]),
        examiner=str(row["examiner"]),
        organization=str(row["organization"]),
        case_root=str(row["case_root"]),
        citation_prefix=str(row["citation_prefix"]),
        status=str(row["status"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


def sync_artifact_fts_nfc(
    connection: sqlite3.Connection,
    artifact_id: int,
    title: str,
    summary: str,
    data_json: str,
) -> None:
    """NFC the artifact_fts row the insert trigger copied from ``artifact``."""
    sync_fts_row_nfc(
        connection,
        "artifact_fts",
        artifact_id,
        {"title": title, "summary": summary, "metadata": data_json},
    )
