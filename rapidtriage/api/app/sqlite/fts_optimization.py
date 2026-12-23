"""Large SQLite / FTS optimization evidence of the source preview."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ....core.forensic_accuracy import build_accuracy_gate
from ....core.independent_reference import not_validated
from ....core.source_reader.sqlite_tables import is_sqlite_text_type
from ....core.validation_state import move_unrecorded_slots
from ..constants import (
    FUNCTIONAL_SCALE_BATCH_ID,
    LARGE_SQLITE_FTS_REPORT_GRADE_BLOCKERS,
    LARGE_SQLITE_FTS_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    SQLITE_FTS_TRUSTED_DIFF_BLOCKER,
    SQLITE_FTS_TRUSTED_TOOLS,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..helpers import ascii_json_sha256, optional_int_for_api


def sqlite_fts_optimization_metadata(
    database_metadata: Mapping[str, object],
    previews: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    counted_rows = [table["row_count"] for table in previews if isinstance(table.get("row_count"), int)]
    uncounted_table_count = len(previews) - len(counted_rows)
    total_preview_rows = None if uncounted_table_count else sum(counted_rows)
    text_column_count = 0
    for table in previews:
        for column in table.get("column_details", []) if isinstance(table.get("column_details"), list) else []:
            if isinstance(column, Mapping) and is_sqlite_text_type(str(column.get("type") or "")):
                text_column_count += 1
    query_plan_profile = sqlite_preview_query_plan_profile(previews)
    optimization_manifest = sqlite_fts_optimization_manifest(
        database_metadata=database_metadata,
        preview_table_count=len(previews),
        preview_row_count=total_preview_rows,
        uncounted_table_count=uncounted_table_count,
        searchable_text_column_count=text_column_count,
        query_plan_profile=query_plan_profile,
    )
    validation_plan = build_large_sqlite_fts_report_grade_validation_plan(
        database_metadata=database_metadata,
        query_plan_profile=query_plan_profile,
        optimization_manifest=optimization_manifest,
        preview_table_count=len(previews),
        preview_row_count=total_preview_rows,
        uncounted_table_count=uncounted_table_count,
        searchable_text_column_count=text_column_count,
        scope="source-preview-sqlite",
    )
    return {
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite_performance"]],
        "functional_priority_profile": sqlite_fts_functional_profile(
            database_metadata=database_metadata,
            preview_table_count=len(previews),
            preview_row_count=total_preview_rows,
            searchable_text_column_count=text_column_count,
            optimization_manifest=optimization_manifest,
            validation_plan=validation_plan,
        ),
        "status": "bounded-read-only-preview-with-fts-aware-guidance",
        "page_size": database_metadata.get("page_size"),
        "page_count": database_metadata.get("page_count"),
        "estimated_database_bytes": database_metadata.get("estimated_database_bytes"),
        "preview_table_count": len(previews),
        "preview_row_count": total_preview_rows,
        "uncounted_table_count": uncounted_table_count,
        "searchable_text_column_count": text_column_count,
        "query_plan_profile": query_plan_profile,
        "sqlite_fts_optimization_manifest": optimization_manifest,
        "sqlite_fts_optimization_manifest_hash": optimization_manifest["manifest_hash"],
        "large_sqlite_fts_report_grade_validation_plan": validation_plan,
        "large_sqlite_fts_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "core_accuracy_gates": large_sqlite_fts_core_accuracy_gates(
            database_metadata=database_metadata,
            previews=previews,
            searchable_text_column_count=text_column_count,
            preview_row_count=total_preview_rows,
            query_plan_profile=query_plan_profile,
            optimization_manifest=optimization_manifest,
            validation_plan=validation_plan,
        ),
        "trusted_large_sqlite_fts_diff": {
            "status": "missing",
            "blocker_id": SQLITE_FTS_TRUSTED_DIFF_BLOCKER,
            "required_tools": sorted(SQLITE_FTS_TRUSTED_TOOLS),
        },
        "recommended_large_case_strategy": [
            "Use indexed case search for imported artifacts/documents instead of loading huge SQLite tables in the browser.",
            "Use current-file source-search for targeted keyword hits, then verify row/table context in the source viewer.",
            "Keep row previews bounded and paginate/cursor through API results for case-scale review.",
        ],
        "ready_for_court_report": False,
    }


def build_large_sqlite_fts_report_grade_validation_plan(
    *,
    database_metadata: Mapping[str, object],
    query_plan_profile: Mapping[str, object],
    optimization_manifest: Mapping[str, object],
    preview_table_count: int,
    preview_row_count: int | None,
    uncounted_table_count: int,
    searchable_text_column_count: int,
    scope: str,
) -> dict[str, object]:
    manifest_hash = str(optimization_manifest.get("manifest_hash") or "")
    query_plan_hash = str(query_plan_profile.get("plan_hash") or "")
    query_plan_row_head_hash = str(query_plan_profile.get("plan_row_head_hash") or "")
    page_profile = {
        "page_size": optional_int_for_api(database_metadata.get("page_size")) or 0,
        "page_count": optional_int_for_api(database_metadata.get("page_count")) or 0,
        "estimated_database_bytes": optional_int_for_api(database_metadata.get("estimated_database_bytes")) or 0,
        "journal_mode": str(database_metadata.get("journal_mode") or ""),
    }
    page_profile_hash = ascii_json_sha256(page_profile)
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "optimization-manifest",
            "status": "ready",
            "evidence_ref": "sqlite_fts_optimization_manifest_hash",
            "evidence_hash": manifest_hash,
            "description": "Source SQLite preview emits optimization manifest metadata.",
        },
        {
            "slot_id": "query-plan-row-hashes",
            "status": "ready",
            "evidence_ref": "query_plan_row_head_hash",
            "evidence_hash": query_plan_row_head_hash,
            "description": "Bounded preview query plans are row-hashed.",
        },
        {
            "slot_id": "query-plan-profile",
            "status": "ready",
            "evidence_ref": "query_plan_hash",
            "evidence_hash": query_plan_hash,
            "description": "SQLite source viewer exposes a deterministic query-plan profile hash.",
        },
        {
            "slot_id": "bounded-row-preview",
            "status": "ready",
            "evidence_ref": "preview_row_count",
            "evidence_hash": hashlib.sha256(str(preview_row_count).encode("ascii")).hexdigest(),
            "description": "Preview rows are bounded and counted without full-table materialization.",
        },
        {
            "slot_id": "searchable-text-column-inventory",
            "status": "ready",
            "evidence_ref": "searchable_text_column_count",
            "evidence_hash": hashlib.sha256(str(searchable_text_column_count).encode("ascii")).hexdigest(),
            "description": "Searchable text columns are counted for FTS handoff decisions.",
        },
        {
            "slot_id": "database-page-profile",
            "status": "ready",
            "evidence_ref": "database_page_profile_hash",
            "evidence_hash": page_profile_hash,
            "description": "Database page size/count and journal mode are preserved for performance review.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "trusted-query-plan-manifest",
            "status": "blocked",
            "blocker": SQLITE_FTS_TRUSTED_DIFF_BLOCKER,
            "required_evidence": "trusted sqlite query-plan manifest diff for source viewer and Case DB",
        },
        {
            "slot_id": "10m-row-query-plan-regression",
            "status": "blocked",
            "blocker": "10m-row-query-plan-regression-required",
            "required_evidence": "10M-row query-plan and latency regression on release hardware",
        },
        {
            "slot_id": "deleted-row-wal-replay",
            "status": "blocked",
            "blocker": "deleted-row-wal-replay-validation-required",
            "required_evidence": "WAL/deleted-row replay corpus and expected row-state oracle",
        },
        {
            "slot_id": "large-source-db-corpus",
            "status": "blocked",
            "blocker": "large-source-db-corpus-required",
            "required_evidence": "multi-GB source SQLite corpus with FTS, indexes, WAL, and corrupt-page cases",
        },
        {
            "slot_id": "browser-pagination-query-plan-e2e",
            "status": "blocked",
            "blocker": "browser-pagination-query-plan-e2e-required",
            "required_evidence": "browser E2E proving SQLite pages remain bounded/cursor-paged",
        },
        {
            "slot_id": "index-maintenance-vacuum-regression",
            "status": "blocked",
            "blocker": "index-maintenance-vacuum-regression-required",
            "required_evidence": "index maintenance, PRAGMA optimize, vacuum, and rebuild regression logs",
        },
    ]
    move_unrecorded_slots(ready_slots, blocking_slots)
    plan_core = {
        "profile_version": LARGE_SQLITE_FTS_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 74,
        "gap_id": VIEWER_WORKFLOW_GAP_IDS["sqlite_performance"],
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite_performance"]],
        "scope": scope,
        "sqlite_fts_optimization_manifest_hash": manifest_hash,
        "query_plan_hash": query_plan_hash,
        "query_plan_row_head_hash": query_plan_row_head_hash,
        "database_page_profile_hash": page_profile_hash,
        "preview_table_count": preview_table_count,
        "preview_row_count": preview_row_count,
        "uncounted_table_count": uncounted_table_count,
        "searchable_text_column_count": searchable_text_column_count,
        "bounded_preview_query": bool(query_plan_profile.get("bounded_preview_query")),
        "arbitrary_sql_allowed": bool(query_plan_profile.get("arbitrary_sql_allowed")),
        "wal_journal_replay_supported": bool(optimization_manifest.get("wal_journal_replay_supported")),
        "ten_million_row_regression_attached": bool(
            optimization_manifest.get("ten_million_row_regression_attached")
        ),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(LARGE_SQLITE_FTS_REPORT_GRADE_BLOCKERS),
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as bounded SQLite/FTS triage evidence only until trusted query-plan, WAL/deleted-row, and 10M-row regression evidence are attached.",
    }
    validation_plan_sha256 = ascii_json_sha256(plan_core)
    return {
        **plan_core,
        "validation_plan_sha256": validation_plan_sha256,
        "validation_plan_hash": validation_plan_sha256,
    }


def sqlite_fts_optimization_manifest(
    *,
    database_metadata: Mapping[str, object],
    preview_table_count: int,
    preview_row_count: int | None,
    uncounted_table_count: int,
    searchable_text_column_count: int,
    query_plan_profile: Mapping[str, object],
) -> dict[str, object]:
    manifest_core = {
        "profile_version": "sqlite-fts-optimization-manifest-v1",
        "item_number": 32,
        "gap_id": "#32",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite_performance"]],
        "page_size": database_metadata.get("page_size"),
        "page_count": database_metadata.get("page_count"),
        "freelist_count": database_metadata.get("freelist_count"),
        "journal_mode": str(database_metadata.get("journal_mode") or ""),
        "estimated_database_bytes": database_metadata.get("estimated_database_bytes"),
        "preview_table_count": preview_table_count,
        "preview_row_count": preview_row_count,
        "uncounted_table_count": uncounted_table_count,
        "searchable_text_column_count": searchable_text_column_count,
        "query_plan_hash": str(query_plan_profile.get("plan_hash") or ""),
        "query_plan_row_head_hash": str(query_plan_profile.get("plan_row_head_hash") or ""),
        "query_plan_row_hash_count": int(query_plan_profile.get("plan_row_hash_count") or 0),
        "bounded_preview_query": bool(query_plan_profile.get("bounded_preview_query")),
        "arbitrary_sql_allowed": bool(query_plan_profile.get("arbitrary_sql_allowed")),
        "wal_journal_replay_supported": False,
        "ten_million_row_regression_attached": False,
        "recommended_engine": "case-db-fts-for-indexed-case-search-source-sqlite-preview-for-verification",
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": ascii_json_sha256(manifest_core),
    }


def sqlite_preview_query_plan_profile(previews: Sequence[Mapping[str, object]]) -> dict[str, object]:
    plans = []
    for table in previews:
        if not isinstance(table, Mapping):
            continue
        indexes = table.get("indexes") if isinstance(table.get("indexes"), list) else []
        row_count = optional_int_for_api(table.get("row_count"))
        uses_index = bool(indexes)
        plan = {
            "table": str(table.get("name") or ""),
            "row_count": row_count,
            "preview_query": "SELECT bounded_columns FROM table LIMIT ?",
            "count_query": "SELECT COUNT(*) FROM table",
            "uses_declared_index": uses_index,
            "bounded_rows": True,
            "full_table_materialization": False,
        }
        plans.append(
            {
                **plan,
                "row_hash": ascii_json_sha256(plan),
            }
        )
    row_hashes = [str(plan["row_hash"]) for plan in plans if plan.get("row_hash")]
    plan_hash = hashlib.sha256(json.dumps(plans, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    return {
        "profile_version": "sqlite-preview-query-plan-profile-v1",
        "plan_count": len(plans),
        "plan_hash": plan_hash,
        "plan_row_hash_count": len(row_hashes),
        "plan_row_head_hash": hashlib.sha256("\n".join(row_hashes).encode("utf-8", "surrogatepass")).hexdigest(),
        "plans": plans[:20],
        "bounded_preview_query": True,
        "arbitrary_sql_allowed": False,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite_performance"]],
        "commercial_claim_allowed": False,
    }


def sqlite_fts_functional_profile(
    *,
    database_metadata: Mapping[str, object],
    preview_table_count: int,
    preview_row_count: int | None,
    searchable_text_column_count: int,
    optimization_manifest: Mapping[str, object],
    validation_plan: Mapping[str, object],
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_SCALE_BATCH_ID,
        "item_number": 32,
        "gap_id": "#32",
        "component": "sqlite-fts-optimization",
        "status": "implemented-source-viewer-bounded-preview-validation-required",
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": {
            "page_size": database_metadata.get("page_size"),
            "page_count": database_metadata.get("page_count"),
            "estimated_database_bytes": database_metadata.get("estimated_database_bytes"),
            "preview_table_count": preview_table_count,
            "preview_row_count": preview_row_count,
            "searchable_text_column_count": searchable_text_column_count,
            "bounded_row_preview": True,
            "case_db_fts_recommended_for_large_search": True,
            "optimization_manifest_hash": str(optimization_manifest.get("manifest_hash") or ""),
            "query_plan_hash": str(optimization_manifest.get("query_plan_hash") or ""),
            "query_plan_row_head_hash": str(optimization_manifest.get("query_plan_row_head_hash") or ""),
            "query_plan_row_hash_count": int(optimization_manifest.get("query_plan_row_hash_count") or 0),
            "large_sqlite_fts_report_grade_validation_plan_hash": str(
                validation_plan.get("validation_plan_sha256") or ""
            ),
            "large_sqlite_fts_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "large_sqlite_fts_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "wal_journal_replay_supported": bool(optimization_manifest.get("wal_journal_replay_supported")),
        },
        "blockers": [
            SQLITE_FTS_TRUSTED_DIFF_BLOCKER,
            "source-sqlite-wal-journal-replay-not-implemented-in-viewer",
            "large-table-query-plan-benchmark-not-attached",
        ],
        "validation_evidence": [
            "source-preview-emits-functional-sqlite-fts-profile",
            "unit-test-asserts-sqlite-viewer-profile-contract",
        ],
    }


def large_sqlite_fts_core_accuracy_gates(
    *,
    database_metadata: Mapping[str, object],
    previews: Sequence[Mapping[str, object]],
    searchable_text_column_count: int,
    preview_row_count: int | None,
    query_plan_profile: Mapping[str, object] | None = None,
    optimization_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "SQLite performance pragmas applied",
        "table profile emitted",
        "searchable text columns counted",
        "bounded row preview preserved",
        "bounded query plan profile emitted",
        "query plan row hashes emitted",
        "SQLite/FTS optimization manifest hash emitted",
        "large corpus optimization limitation warning",
    ]
    evidence_refs = [
        f"page_size:{database_metadata.get('page_size', '')}",
        f"page_count:{database_metadata.get('page_count', '')}",
        f"preview_table_count:{len(previews)}",
        f"preview_row_count:{preview_row_count}",
        f"searchable_text_column_count:{searchable_text_column_count}",
    ]
    if query_plan_profile:
        evidence_refs.append(f"query_plan_hash:{query_plan_profile.get('plan_hash', '')}")
    if optimization_manifest:
        evidence_refs.append(f"optimization_manifest_hash:{optimization_manifest.get('manifest_hash', '')}")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        satisfied.append("large SQLite/FTS report-grade validation plan emitted")
        satisfied.append("large SQLite/FTS report-grade ready slots emitted")
        evidence_refs.append(
            f"large_sqlite_fts_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256')}"
        )
        evidence_refs.append(f"large_sqlite_fts_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}")
        evidence_refs.append(
            f"large_sqlite_fts_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}"
        )
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted large SQLite/FTS query-plan diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            74,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def build_large_sqlite_fts_trusted_diff(
    rapid_metadata: Mapping[str, object],
    trusted_metadata: Mapping[str, object],
    *,
    trusted_tool: str = "sqlite-query-plan-manifest",
) -> dict[str, object]:
    rapid = large_sqlite_fts_diff_value(rapid_metadata)
    trusted = large_sqlite_fts_diff_value(trusted_metadata)
    mismatched = [
        {"field": key, "rapid": rapid.get(key), "trusted": trusted.get(key)}
        for key in sorted(set(rapid).union(trusted))
        if rapid.get(key) != trusted.get(key)
    ]
    status = "pass" if trusted_metadata and not mismatched else "fail"
    return {
        "profile": "large-sqlite-fts-trusted-query-plan-diff-v1",
        "item_number": 74,
        "trusted_tool": trusted_tool,
        "status": status,
        "mismatched": mismatched,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite_performance"]],
        "commercial_claim_allowed": status == "pass",
    }


def large_sqlite_fts_diff_value(item: Mapping[str, object]) -> dict[str, object]:
    query_plan = item.get("query_plan_profile")
    query_plan_profile = query_plan if isinstance(query_plan, Mapping) else {}
    return {
        "page_size": int(item.get("page_size") or 0),
        "page_count": int(item.get("page_count") or 0),
        "preview_table_count": int(item.get("preview_table_count") or 0),
        "searchable_text_column_count": int(item.get("searchable_text_column_count") or 0),
        "preview_row_count": optional_int_for_api(item.get("preview_row_count")),
        "query_plan_hash": str(query_plan_profile.get("plan_hash") or ""),
    }
