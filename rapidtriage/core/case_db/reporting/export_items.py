"""One reviewed target as a report export item."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping

from ..audit_trail import (
    build_legal_limitations_assessment,
    build_report_item_legal_limitations,
    build_report_item_validation_assessment,
)
from ..constants import (
    LEGAL_LIMITATION_GAP_ID,
    PARSER_CONFIDENCE_GAP_ID,
    VALIDATION_WARNING_UX_GAP_ID,
)
from ..review import (
    build_source_review_handoff,
    load_review_target_match,
    normalize_source_citation_package,
    source_citation_package_hash,
)
from ..search import (
    enrich_case_search_matches,
    merge_source_citation_package_into_reference,
)
from ..trusted_diffs import build_report_item_provenance
from .selection_history import load_review_history


def build_review_export_item(
    connection: sqlite3.Connection,
    case_id: str,
    review: Mapping[str, object],
) -> dict[str, object]:
    target_type = str(review.get("target_type") or "")
    target_id = str(review.get("target_id") or "")
    match = load_review_target_match(connection, case_id, target_type=target_type, target_id=target_id)
    if match is None:
        match = {
            "source": "unknown",
            "citation_id": "",
            "target_type": target_type,
            "target_id": target_id,
            "title": f"{target_type}:{target_id}",
            "kind": target_type,
            "path": "",
            "preview": "Target no longer exists in the case database.",
            "metadata": {},
        }
    enriched = enrich_case_search_matches([match], [])[0]
    source_citation_package = (
        normalize_source_citation_package(review.get("source_citation_package"))
        if isinstance(review.get("source_citation_package"), Mapping)
        else {}
    )
    source_reference = merge_source_citation_package_into_reference(
        enriched.get("source_reference") if isinstance(enriched.get("source_reference"), Mapping) else {},
        source_citation_package,
    )
    enriched_for_report = dict(enriched)
    enriched_for_report["source_reference"] = source_reference
    return {
        "review_citation_id": str(review.get("citation_id") or ""),
        "target_citation_id": str(enriched.get("citation_id") or ""),
        "target_type": target_type,
        "target_id": target_id,
        "source": str(enriched.get("source") or ""),
        "kind": str(enriched.get("kind") or ""),
        "title": str(enriched.get("title") or ""),
        "path": str(enriched.get("path") or ""),
        "preview": str(enriched.get("preview") or ""),
        "review": dict(review),
        "review_history": load_review_history(connection, case_id, target_type=target_type, target_id=target_id),
        "source_citation_package": source_citation_package,
        "source_citation_package_hash": source_citation_package_hash(source_citation_package),
        "source_review_handoff": build_source_review_handoff(source_citation_package),
        "source_reference": source_reference,
        "functional_priority_gap_ids": ["#21", "#22", "#23", "#24"],
        "commercial_gap_ids": ["#64", "#65", PARSER_CONFIDENCE_GAP_ID, VALIDATION_WARNING_UX_GAP_ID, LEGAL_LIMITATION_GAP_ID],
        "report_citation_status": "citation-linked-validation-required",
        "evidence_selection_status": "versioned-review-selection",
        "provenance": build_report_item_provenance(enriched_for_report, review),
        "validation_assessment": build_report_item_validation_assessment(enriched_for_report),
        "legal_limitations": build_report_item_legal_limitations(enriched_for_report),
        "legal_limitations_assessment": build_legal_limitations_assessment(enriched_for_report),
        "review_priority": enriched.get("review_priority") or {},
        "metadata": enriched.get("metadata") or {},
    }
