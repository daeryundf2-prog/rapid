"""SQLite source preview: bounded table previews, profiles and their manifest."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.evidence_text import quote_path as quote
from ....core.source_reader.sqlite_tables import (
    is_sqlite_text_type,
    quote_sqlite_identifier,
)
from ..constants import (
    SOURCE_VIEWER_VERSION,
    SQLITE_FTS_TRUSTED_DIFF_BLOCKER,
    SQLITE_PREVIEW_COLUMN_LIMIT,
    SQLITE_PREVIEW_ROW_LIMIT,
    SQLITE_PREVIEW_TABLE_LIMIT,
    SQLITE_TABLE_PAGE_MAX_ROWS,
    SQLITE_VIEWER_TRUSTED_DIFF_BLOCKER,
    SQLITE_VIEWER_TRUSTED_TOOLS,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..helpers import optional_int_for_api, stable_payload_sha256
from ..viewer_core import (
    source_viewer_component_assessment,
    viewer_workflow_commercial_uplift_evidence,
)
from .database import (
    list_sqlite_tables,
    select_sqlite_rows,
    sqlite_database_metadata,
    sqlite_preview_value,
    sqlite_primary_key_columns,
)
from .fts_optimization import sqlite_fts_optimization_metadata
from .report_grade import (
    build_sqlite_viewer_report_grade_validation_plan,
    sqlite_viewer_core_accuracy_gates,
)
from .row_locator import (
    sqlite_row_entry,
    sqlite_row_manifest_entry,
    sqlite_table_query_hash,
)
from .viewer_snapshot import (
    SqliteViewerBudget,
    _sqlite_interrupted,
    open_sqlite_viewer_snapshot,
)

# WHY: a preview row count is optional evidence context; a slow COUNT on one table or VIEW must not spend the request budget.
SQLITE_VIEWER_COUNT_SECONDS = 3.0
# WHY: some SQLite versions (seen on 3.38.4) never return the first rows of an endless VIEW; that must not hide the evidence in the other tables.
SQLITE_VIEWER_ROWS_SECONDS = 3.0


def build_sqlite_preview(source_path: Path, *, run_id: str | None = None) -> dict[str, object]:
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_viewer_snapshot(source_path, provenance=provenance) as (connection, budget):
            database_metadata = sqlite_database_metadata(connection, source_path)
            database_metadata["sqlite_snapshot"] = provenance
            tables = list_sqlite_tables(connection)
            previews = [
                preview_sqlite_table(connection, table, source_path=source_path, budget=budget)
                for table in tables[:SQLITE_PREVIEW_TABLE_LIMIT]
            ]
            table_page_profile = sqlite_table_page_profile(run_id=run_id, source_path=source_path, tables=previews)
            sqlite_manifest = build_sqlite_preview_manifest(
                source_path=source_path,
                database_metadata=database_metadata,
                tables=previews,
                table_page_profile=table_page_profile,
            )
            validation_plan = build_sqlite_viewer_report_grade_validation_plan(
                context="sqlite-preview",
                source_path=source_path,
                database_metadata=database_metadata,
                tables=previews,
                preview_manifest=sqlite_manifest,
                pagination_api=True,
                restricted_where_contains=True,
            )
            core_accuracy_gates = sqlite_viewer_core_accuracy_gates(
                source_path=source_path,
                database_metadata=database_metadata,
                tables=previews,
                preview_manifest=sqlite_manifest,
                validation_plan=validation_plan,
            )
    except sqlite3.DatabaseError as exc:
        return {
            "preview_type": "binary",
            "message": f"SQLite preview failed: {exc}",
            "sqlite": {"tables": [], "table_count": 0, "error": str(exc)},
        }
    return {
        "preview_type": "sqlite",
        "message": "SQLite table preview is available.",
        "viewer_metadata": {
            "source_format": "sqlite",
            "strategy": "read-only-table-preview",
            "preview_status": "available",
            "parser": "rapidtriage.source-viewer.sqlite",
            "parser_version": SOURCE_VIEWER_VERSION,
            "table_limit": SQLITE_PREVIEW_TABLE_LIMIT,
            "row_limit": SQLITE_PREVIEW_ROW_LIMIT,
            "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite"], VIEWER_WORKFLOW_GAP_IDS["sqlite_performance"]],
        },
        "sqlite": {
            "table_count": len(tables),
            "database_metadata": database_metadata,
            "sidecar_state_profile": database_metadata.get("sidecar_state_profile", {}),
            "tables": previews,
            "table_profiles": build_sqlite_table_profiles(previews),
            "table_page_profile": table_page_profile,
            "sqlite_preview_manifest": sqlite_manifest,
            "sqlite_preview_manifest_hash": sqlite_manifest["manifest_hash"],
            "sqlite_viewer_report_grade_validation_plan": validation_plan,
            "sqlite_viewer_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
            "large_sqlite_fts_optimization": sqlite_fts_optimization_metadata(database_metadata, previews),
            "table_limit": SQLITE_PREVIEW_TABLE_LIMIT,
            "row_limit": SQLITE_PREVIEW_ROW_LIMIT,
            "column_limit": SQLITE_PREVIEW_COLUMN_LIMIT,
            "truncated": len(tables) > SQLITE_PREVIEW_TABLE_LIMIT,
            "sqlite_viewer_assessment": source_viewer_component_assessment(
                VIEWER_WORKFLOW_GAP_IDS["sqlite"],
                "sqlite-table-viewer",
                [
                    "interactive-table-pagination-ui-is-api-backed-baseline-only",
                    "foreign-key-relationship-graph-not-yet-rendered",
                    "wal/journal-replay-and-deleted-row-recovery-not-implemented-in-viewer",
                ],
            ),
            "core_accuracy_gates": core_accuracy_gates,
            "trusted_sqlite_viewer_diff": {
                "status": "missing",
                "blocker_id": SQLITE_VIEWER_TRUSTED_DIFF_BLOCKER,
                "required_tools": sorted(SQLITE_VIEWER_TRUSTED_TOOLS),
            },
            "commercial_uplift_evidence": viewer_workflow_commercial_uplift_evidence(
                item_number=54,
                component="sqlite-table-specialized-viewer",
                core_accuracy_gates=core_accuracy_gates,
                blockers=[
                    "interactive-table-pagination-ui-needs-browser-e2e-validation",
                    "where-builder-is-restricted-contains-filter-not-arbitrary-sql",
                    "deleted-row-and-wal-recovery-not-implemented-in-viewer",
                    "export-selected-rows-workflow-not-implemented",
                    SQLITE_VIEWER_TRUSTED_DIFF_BLOCKER,
                ],
                source_refs=[
                    f"source_path:{source_path}",
                    f"table_count:{len(tables)}",
                    f"sqlite_viewer_report_grade_validation_plan_sha256:{validation_plan['validation_plan_sha256']}",
                ],
                controls={
                    "table_limit": SQLITE_PREVIEW_TABLE_LIMIT,
                    "row_limit": SQLITE_PREVIEW_ROW_LIMIT,
                    "column_limit": SQLITE_PREVIEW_COLUMN_LIMIT,
                    "opened_readonly": True,
                    "deleted_row_recovery": False,
                    "table_pagination_api": True,
                    "where_builder_api": True,
                    "where_builder_ui": False,
                    "max_table_page_rows": SQLITE_TABLE_PAGE_MAX_ROWS,
                    "sqlite_preview_manifest_hash": sqlite_manifest["manifest_hash"],
                    "sqlite_viewer_report_grade_validation_plan_present": True,
                    "sqlite_viewer_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
                    "sqlite_viewer_report_grade_ready_slot_count": validation_plan["ready_slot_count"],
                    "sqlite_viewer_report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
                    "sqlite_preview_table_hash_count": sqlite_manifest["table_hash_count"],
                    "sqlite_preview_row_hash_count": sqlite_manifest["row_hash_count"],
                    "sqlite_sidecar_state_profile": database_metadata.get("sidecar_state_profile", {}),
                    "sqlite_sidecar_review_required": bool(
                        isinstance(database_metadata.get("sidecar_state_profile"), Mapping)
                        and database_metadata["sidecar_state_profile"].get("requires_wal_review")
                    ),
                },
            ),
            "sqlite_fts_optimization_assessment": source_viewer_component_assessment(
                VIEWER_WORKFLOW_GAP_IDS["sqlite_performance"],
                "large-sqlite-fts-optimization",
                [
                    "sqlite-source-preview-does-not-materialize-full-external-index",
                    "very-large-wal/journal-and-deleted-row-analysis-requires-dedicated-parser",
                    SQLITE_FTS_TRUSTED_DIFF_BLOCKER,
                ],
            ),
            "review_features": [
                "read-only-uri-open",
                "schema-sql",
                "column-type-and-pk-details",
                "bounded-row-preview",
                "api-table-pagination",
                "restricted-where-contains-filter",
                "text-column-keyword-search",
                "table-profile-summary",
                "wal-shm-journal-sidecar-status",
                "large-sqlite-optimization-metadata",
            ],
        },
    }


def preview_sqlite_table(
    connection: sqlite3.Connection, table: str, *, source_path: Path | None = None, budget: SqliteViewerBudget
) -> dict[str, object]:
    """Columns, row count and first rows of one table; ``rows_status`` says when they could not be read."""
    preview: dict[str, object] = {
        "name": table,
        "columns": [],
        "column_details": [],
        "column_count": 0,
        "row_count": None,
        "row_count_status": "error",
        "rows": [],
        "rows_status": "read",
        "schema_sql": "",
        "object_type": "table",
        "indexes": [],
        "primary_key_columns": [],
        "truncated_columns": False,
        "truncated_rows": False,
        "truncated_indexes": False,
    }
    try:
        _read_sqlite_table(connection, table, preview, source_path=source_path, budget=budget)
    except sqlite3.DatabaseError as exc:
        preview["rows_status"] = "time-budget-exceeded" if _sqlite_interrupted(exc) else "error"
        preview["row_count_status"] = preview["rows_status"]
        preview["rows_error"] = str(exc)
    return preview


def _read_sqlite_table(
    connection: sqlite3.Connection,
    table: str,
    preview: dict[str, object],
    *,
    source_path: Path | None,
    budget: SqliteViewerBudget,
) -> None:
    quoted = quote_sqlite_identifier(table)
    schema_row = connection.execute(
        "SELECT type, sql FROM sqlite_master WHERE name = ? ORDER BY type LIMIT 1",
        (table,),
    ).fetchone()
    if schema_row is not None:
        preview.update(schema_sql=str(schema_row["sql"] or ""), object_type=str(schema_row["type"] or "table"))
    column_rows = connection.execute(f"PRAGMA table_info({quoted})").fetchall()
    column_details = [
        {
            "cid": optional_int_for_api(row["cid"]),
            "name": str(row["name"]),
            "type": str(row["type"] or ""),
            "notnull": bool(row["notnull"]),
            "default_value": sqlite_preview_value(row["dflt_value"]),
            "primary_key_position": optional_int_for_api(row["pk"]) or 0,
        }
        for row in column_rows
    ]
    columns = [str(column["name"]) for column in column_details]
    index_rows = connection.execute(f"PRAGMA index_list({quoted})").fetchall()
    indexes = [
        {
            "name": str(row["name"]),
            "unique": bool(row["unique"]),
            "origin": str(row["origin"] or ""),
            "partial": bool(row["partial"]) if "partial" in row.keys() else False,
        }
        for row in index_rows[:8]
    ]
    selected_columns = columns[:SQLITE_PREVIEW_COLUMN_LIMIT]
    primary_key_columns = sqlite_primary_key_columns(column_rows)
    preview.update(
        columns=selected_columns,
        column_details=column_details[:SQLITE_PREVIEW_COLUMN_LIMIT],
        column_count=len(columns),
        indexes=indexes,
        primary_key_columns=primary_key_columns,
        truncated_columns=len(columns) > SQLITE_PREVIEW_COLUMN_LIMIT,
        truncated_indexes=len(index_rows) > 8,
    )
    if selected_columns:
        query_hash = sqlite_table_query_hash(
            table=table,
            columns=selected_columns,
            offset=0,
            limit=SQLITE_PREVIEW_ROW_LIMIT,
            where_column=None,
            where_contains=None,
            order_by=None,
            descending=False,
        )
        with budget.statement_limit(SQLITE_VIEWER_ROWS_SECONDS):
            row_cursor, rowid_available = select_sqlite_rows(
                connection, selected_columns, f"{quoted} LIMIT ?", (SQLITE_PREVIEW_ROW_LIMIT,)
            )
            preview["rows"] = [
                sqlite_row_entry(
                    row,
                    source_path=source_path,
                    table=table,
                    columns=selected_columns,
                    primary_key_columns=primary_key_columns,
                    row_number=index,
                    rowid_available=rowid_available,
                    offset=0,
                    limit=SQLITE_PREVIEW_ROW_LIMIT,
                    query_hash=query_hash,
                    source_context="preview",
                )
                for index, row in enumerate(row_cursor, start=1)
            ]
    try:
        with budget.statement_limit(SQLITE_VIEWER_COUNT_SECONDS):
            count = connection.execute(f"SELECT COUNT(*) AS count FROM {quoted}").fetchone()["count"]
    except sqlite3.DatabaseError as exc:
        preview["row_count_status"] = "time-budget-exceeded" if _sqlite_interrupted(exc) else "error"
    else:
        preview.update(row_count=count, row_count_status="counted", truncated_rows=count > SQLITE_PREVIEW_ROW_LIMIT)


def sqlite_table_page_profile(*, run_id: str | None, source_path: Path, tables: Sequence[Mapping[str, object]]) -> dict[str, object]:
    quoted_path = quote(str(source_path))
    table_links = []
    for table in tables:
        name = str(table.get("name") or "")
        if not name:
            continue
        table_links.append(
            {
                "table": name,
                "first_page_url": (
                    f"/api/runs/{run_id}/source-sqlite-table?path={quoted_path}&table={quote(name)}&offset=0&limit={SQLITE_PREVIEW_ROW_LIMIT}"
                    if run_id
                    else None
                ),
                "where_contains_url_template": (
                    f"/api/runs/{run_id}/source-sqlite-table?path={quoted_path}&table={quote(name)}&where_column={{column}}&where_contains={{keyword}}"
                    if run_id
                    else None
                ),
            }
        )
    return {
        "profile_version": "sqlite-table-page-profile-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite"]],
        "endpoint": "/api/runs/{run_id}/source-sqlite-table",
        "table_links": table_links,
        "max_page_rows": SQLITE_TABLE_PAGE_MAX_ROWS,
        "supports_offset_pagination": True,
        "supports_restricted_where_contains": True,
        "supports_validated_order_by": True,
        "executes_arbitrary_sql": False,
        "report_use_warning": "Use trusted sqlite3/schema diff and source hashes before treating a page result as report-grade evidence.",
    }


def build_sqlite_preview_manifest(
    *,
    source_path: Path,
    database_metadata: Mapping[str, object],
    tables: Sequence[Mapping[str, object]],
    table_page_profile: Mapping[str, object],
) -> dict[str, object]:
    table_entries: list[dict[str, object]] = []
    row_hash_count = 0
    for table in tables[:SQLITE_PREVIEW_TABLE_LIMIT]:
        table_rows = table.get("rows")
        row_entries = [
            sqlite_row_manifest_entry(row)
            for row in (table_rows if isinstance(table_rows, list) else [])
            if isinstance(row, Mapping)
        ]
        row_hash_count += len(row_entries)
        table_core = {
            "name": str(table.get("name") or ""),
            "object_type": str(table.get("object_type") or "table"),
            "row_count": table.get("row_count"),
            "column_count": table.get("column_count"),
            "schema_sha256": hashlib.sha256(str(table.get("schema_sql") or "").encode("utf-8", errors="replace")).hexdigest(),
            "columns_sha256": stable_payload_sha256(
                [
                    column
                    for column in table.get("column_details", [])
                    if isinstance(column, Mapping)
                ]
            ),
            "indexes_sha256": stable_payload_sha256(
                [
                    index
                    for index in table.get("indexes", [])
                    if isinstance(index, Mapping)
                ]
            ),
            "sample_rows_sha256": stable_payload_sha256(row_entries),
            "row_hashes": row_entries[:SQLITE_PREVIEW_ROW_LIMIT],
            "truncated_rows": bool(table.get("truncated_rows")),
            "truncated_columns": bool(table.get("truncated_columns")),
        }
        if table.get("rows_status", "read") != "read":
            # WHY: the hash of no rows would otherwise present an unread evidence table as an empty one.
            table_core["rows_status"] = table["rows_status"]
        table_entries.append({**table_core, "table_hash": stable_payload_sha256(table_core)})
    manifest_core: dict[str, object] = {
        "manifest_version": "sqlite-preview-source-manifest-v1",
        "item_number": 54,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite"]],
        "path": str(source_path),
        "name": source_path.name,
        "database": {
            "page_size": database_metadata.get("page_size"),
            "page_count": database_metadata.get("page_count"),
            "freelist_count": database_metadata.get("freelist_count"),
            "journal_mode": str(database_metadata.get("journal_mode") or ""),
            "estimated_database_bytes": database_metadata.get("estimated_database_bytes"),
            "sidecar_state_profile_hash": str(
                database_metadata.get("sidecar_state_profile", {}).get("profile_hash")
                if isinstance(database_metadata.get("sidecar_state_profile"), Mapping)
                else ""
            ),
        },
        "table_count": len(tables),
        "bounded_table_count": len(table_entries),
        "table_hash_count": sum(1 for table in table_entries if table.get("table_hash")),
        "row_hash_count": row_hash_count,
        "table_page_profile_version": str(table_page_profile.get("profile_version") or ""),
        "table_page_link_count": len(table_page_profile.get("table_links") or []),
        "source_viewer_locator": {
            "viewer": "source-sqlite",
            "path": str(source_path),
            "open_action": "open-sqlite-table-in-read-only-viewer",
            "default_endpoint": table_page_profile.get("endpoint"),
        },
        "tables": table_entries,
        "blockers": [
            "deleted-row-and-wal-recovery-not-implemented-in-viewer",
            "trusted-sqlite-query-schema-diff-required-before-court-use",
            "browser-e2e-pagination-proof-not-attached",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def build_sqlite_table_profiles(previews: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    profiles: list[dict[str, object]] = []
    for table in previews:
        column_details = table.get("column_details") if isinstance(table.get("column_details"), list) else []
        text_columns = [
            str(column.get("name"))
            for column in column_details
            if isinstance(column, Mapping) and is_sqlite_text_type(str(column.get("type") or ""))
        ]
        blob_columns = [
            str(column.get("name"))
            for column in column_details
            if isinstance(column, Mapping) and "BLOB" in str(column.get("type") or "").upper()
        ]
        timestamp_candidates = [
            str(column.get("name"))
            for column in column_details
            if isinstance(column, Mapping) and any(token in str(column.get("name") or "").lower() for token in ("time", "date", "created", "modified"))
        ]
        profiles.append(
            {
                "name": str(table.get("name") or ""),
                "object_type": str(table.get("object_type") or "table"),
                "row_count": table.get("row_count"),
                "column_count": table.get("column_count"),
                "primary_key_columns": list(table.get("primary_key_columns") or []),
                "text_columns": text_columns[:20],
                "blob_columns": blob_columns[:20],
                "timestamp_column_candidates": timestamp_candidates[:20],
                "searchable_text_column_count": len(text_columns),
                "has_indexes": bool(table.get("indexes")),
                "truncated_rows": bool(table.get("truncated_rows")),
                "review_hint": "Use source-search for table text hits, then verify row/column values against the original SQLite file.",
            }
        )
    return profiles
