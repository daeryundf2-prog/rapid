"""Case DB rows of marks, saved searches and acquisition metadata as payloads."""

from __future__ import annotations

import json
import sqlite3

from ...review_reporting_controls import build_review_reporting_contract
from ..helpers import parse_json_object
from .values import (
    build_source_review_handoff,
    normalize_source_citation_package,
    source_citation_package_hash,
)
from .workflow import review_workflow_assessment


def review_mark_to_dict(row: sqlite3.Row) -> dict[str, object]:
    try:
        tags = json.loads(str(row["tags_json"] or "[]"))
    except json.JSONDecodeError:
        tags = []
    assignee = str(row["assignee"] or "") if "assignee" in row.keys() else ""
    priority = str(row["priority"] or "normal") if "priority" in row.keys() else "normal"
    due_at = str(row["due_at"] or "") if "due_at" in row.keys() else ""
    source_citation_package = (
        normalize_source_citation_package(parse_json_object(row["source_citation_package_json"]))
        if "source_citation_package_json" in row.keys()
        else {}
    )
    review_mark = {
        "citation_id": str(row["citation_id"]),
        "case_id": str(row["case_id"]),
        "target_type": str(row["target_type"]),
        "target_id": str(row["target_id"]),
        "status": str(row["status"]),
        "verification_status": str(row["verification_status"]),
        "tags": tags if isinstance(tags, list) else [],
        "note": str(row["note"] or ""),
        "include_in_report": bool(row["include_in_report"]),
        "reviewer": str(row["reviewer"] or ""),
        "assignee": assignee,
        "priority": priority,
        "due_at": due_at,
        "source_citation_package": source_citation_package,
        "source_citation_package_hash": source_citation_package_hash(source_citation_package),
        "source_review_handoff": build_source_review_handoff(source_citation_package),
        "review_workflow": review_workflow_assessment(assignee=assignee, priority=priority, due_at=due_at),
        "evidence_selection_versioning": {
            "commercial_gap_ids": ["#65"],
            "status": "versioned-review-mark",
            "include_in_report": bool(row["include_in_report"]),
            "ready_for_court_report": False,
        },
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }
    review_mark["review_reporting_qc_contract"] = build_review_reporting_contract(review_marks=[review_mark])
    return review_mark


def saved_search_to_dict(row: sqlite3.Row) -> dict[str, object]:
    try:
        keywords = json.loads(str(row["keywords_json"] or "[]"))
    except json.JSONDecodeError:
        keywords = []
    try:
        filters = json.loads(str(row["filters_json"] or "{}"))
    except json.JSONDecodeError:
        filters = {}
    return {
        "citation_id": str(row["citation_id"]),
        "case_id": str(row["case_id"]),
        "name": str(row["name"]),
        "keywords": keywords if isinstance(keywords, list) else [],
        "filters": filters if isinstance(filters, dict) else {},
        "created_by": str(row["created_by"] or ""),
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
        "last_run_at": str(row["last_run_at"] or ""),
    }


def acquisition_metadata_to_dict(row: sqlite3.Row | None) -> dict[str, object]:
    if row is None:
        return {}
    return {
        "citation_id": str(row["citation_id"]),
        "case_id": str(row["case_id"]),
        "evidence_source_citation_id": str(row["evidence_source_citation_id"] or ""),
        "operator": str(row["operator"] or ""),
        "acquisition_started_at": str(row["acquisition_started_at"] or ""),
        "acquisition_completed_at": str(row["acquisition_completed_at"] or ""),
        "source_identifier": str(row["source_identifier"] or ""),
        "write_blocker": str(row["write_blocker"] or ""),
        "acquisition_tool": str(row["acquisition_tool"] or ""),
        "acquisition_tool_version": str(row["acquisition_tool_version"] or ""),
        "whole_source_sha256": str(row["whole_source_sha256"] or ""),
        "notes": str(row["notes"] or ""),
        "created_at": str(row["created_at"]),
    }
