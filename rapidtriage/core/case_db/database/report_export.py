"""Report export of the reviewed items: sources read from the case DB, then the packages over them."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence

from ..acquisition import (
    build_acquisition_metadata_record,
    build_evidence_contamination_warnings,
)
from ..audit_trail import (
    build_audit_integrity_chain,
    build_report_reproducibility_manifest,
)
from ..base import (
    CaseDatabaseError,
    case_record_from_row,
    now_iso,
)
from ..case_memory import (
    case_memory_markdown,
    case_memory_report,
)
from ..custody import build_acquisition_hash_workflow, build_custody_workflow
from ..reporting import (
    attach_report_citation_profile,
    attach_report_warning_display_profile,
    build_case_db_report_generation_package,
    build_court_exhibit_package_manifest,
    build_report_citation_index,
    build_report_citation_workflow_summary,
    build_report_warning_display_summary,
    build_review_export_item,
    build_synthetic_media_summary,
)
from ..review import (
    review_mark_to_dict,
)
from ..time_analysis import build_clock_skew_analysis, build_timezone_validation


def load_report_sources(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    include_all: bool,
    item_limit: int,
    include_case_memory: bool,
) -> dict[str, object]:
    """The case row, its reviewed items and the whole-case workflows the export is built from."""
    case = connection.execute(
        "SELECT * FROM case_record WHERE case_id = ?",
        (case_id,),
    ).fetchone()
    if case is None:
        raise CaseDatabaseError(f"case not found: {case_id}")
    review_rows = connection.execute(
        """
        SELECT *
        FROM review_mark
        WHERE case_id = ?
          AND (? OR include_in_report = 1)
        ORDER BY include_in_report DESC, updated_at DESC, id DESC
        LIMIT ?
        """,
        (case_id, 1 if include_all else 0, item_limit),
    ).fetchall()
    selected_count = connection.execute(
        "SELECT COUNT(*) FROM review_mark WHERE case_id = ? AND (? OR include_in_report = 1)",
        (case_id, 1 if include_all else 0),
    ).fetchone()[0]
    items = [
        build_review_export_item(connection, case_id, review_mark_to_dict(row))
        for row in review_rows
    ]
    items = [attach_report_citation_profile(item) for item in items]
    items = [attach_report_warning_display_profile(item) for item in items]
    return {
        "case": case,
        "items": items,
        "omitted_item_count": int(selected_count) - len(items),
        "custody_workflow": build_custody_workflow(connection, case_id),
        "acquisition_hash_workflow": build_acquisition_hash_workflow(connection, case_id),
        "audit_integrity": build_audit_integrity_chain(connection, case_id),
        "acquisition_metadata": build_acquisition_metadata_record(connection, case_id),
        "timezone_validation": build_timezone_validation(connection, case_id),
        "clock_skew_analysis": build_clock_skew_analysis(connection, case_id),
        "contamination_warnings": build_evidence_contamination_warnings(connection, case_id),
        "synthetic_media_summary": build_synthetic_media_summary(connection, case_id),
        # WHY: opt-in appendix "분석 메모(참고)": the notes and their verdict checks (the run report
        # also re-reads the cited rows from the run output; the case DB alone cannot).
        "case_memory": case_memory_report(connection, case_id) if include_case_memory else None,
    }


def build_report_export(
    case_id: str,
    sources: Mapping[str, object],
    *,
    database: str,
    options: Mapping[str, object],
) -> dict[str, object]:
    """The ``case-db-report-export`` payload over what :func:`load_report_sources` read."""
    items = sources["items"]
    custody_workflow = sources["custody_workflow"]
    acquisition_hash_workflow = sources["acquisition_hash_workflow"]
    audit_integrity = sources["audit_integrity"]
    acquisition_metadata = sources["acquisition_metadata"]
    synthetic_media_summary = sources["synthetic_media_summary"]
    case_memory = sources["case_memory"]
    counts = _review_counts(items)
    citation_index = build_report_citation_index(items)
    report_citation_summary = build_report_citation_workflow_summary(items)
    report_generation_package = build_case_db_report_generation_package(
        case_id=case_id,
        items=items,
        citation_index=citation_index,
        status_counts=counts["review_status_counts"],
        verification_counts=counts["verification_status_counts"],
        synthetic_media_summary=synthetic_media_summary,
        omitted_item_count=int(sources["omitted_item_count"]),
    )
    reproducibility = build_report_reproducibility_manifest(items, citation_index)
    court_exhibit_package = build_court_exhibit_package_manifest(
        case_id=case_id,
        items=items,
        citation_index=citation_index,
        report_generation_package=report_generation_package,
        custody_workflow=custody_workflow,
        acquisition_hash_workflow=acquisition_hash_workflow,
        audit_integrity=audit_integrity,
        reproducibility=reproducibility,
    )
    warning_ux_summary = counts["warning_ux_summary"]
    return {
        "command": "case-db-report-export",
        "generated_at": now_iso(),
        "database": database,
        "case": case_record_from_row(sources["case"]).to_dict(),
        "options": options,
        "summary": {
            "exported_item_count": len(items),
            # WHY: marked evidence beyond max_items is not in this export; the counts say so.
            "selected_item_count": len(items) + int(sources["omitted_item_count"]),
            "omitted_item_count": sources["omitted_item_count"],
            "review_status_counts": counts["review_status_counts"],
            "verification_status_counts": counts["verification_status_counts"],
            "citation_count": len(citation_index),
            "report_citation_profile_summary": report_citation_summary,
            "report_citation_ready_count": report_citation_summary["ready_for_report_export_count"],
            "report_citation_blocker_count": report_citation_summary["blocker_count"],
            "report_generation_manifest_hash": report_generation_package["manifest"]["manifest_hash"],
            "report_generation_hash_bundle_sha256": report_generation_package["hash_bundle_sha256"],
            "court_exhibit_manifest_hash": court_exhibit_package["manifest"]["manifest_hash"],
            "court_exhibit_package_hash": court_exhibit_package["package_hash"],
            "court_exhibit_count": court_exhibit_package["manifest"]["exhibit_count"],
            "custody_event_count": custody_workflow["summary"]["custody_event_count"],
            "acquisition_hash_count": acquisition_hash_workflow["summary"]["hash_count"],
            "audit_chain_event_count": audit_integrity["summary"]["event_count"],
            "validation_warning_count": counts["validation_warning_count"],
            "warning_ux_summary": warning_ux_summary,
            "warning_ux_profile_count": warning_ux_summary["profile_count"],
            "legal_limitation_count": counts["legal_limitation_count"],
            "acquisition_metadata_missing_count": acquisition_metadata["summary"]["missing_required_field_count"],
            "timezone_missing_count": sources["timezone_validation"]["summary"]["missing_timezone_count"],
            "clock_skew_warning_count": sources["clock_skew_analysis"]["summary"]["warning_count"],
            "contamination_warning_count": sources["contamination_warnings"]["summary"]["warning_count"],
            "synthetic_media_artifact_count": synthetic_media_summary["artifact_count"],
            "synthetic_media_high_band_count": synthetic_media_summary["high_band_count"],
            "synthetic_media_scan_error_count": synthetic_media_summary["scan_error_count"],
        },
        "citation_index": citation_index,
        "report_generation_package": report_generation_package,
        "court_exhibit_package": court_exhibit_package,
        "custody_workflow": custody_workflow,
        "acquisition_hash_workflow": acquisition_hash_workflow,
        "audit_integrity": audit_integrity,
        "reproducibility": reproducibility,
        "acquisition_metadata": acquisition_metadata,
        "timezone_validation": sources["timezone_validation"],
        "clock_skew_analysis": sources["clock_skew_analysis"],
        "contamination_warnings": sources["contamination_warnings"],
        "synthetic_media_summary": synthetic_media_summary,
        **({"case_memory": {**case_memory, "markdown": case_memory_markdown(case_memory)}} if case_memory is not None else {}),
        "items": items,
    }


def _review_counts(items: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """Review state, validation warning and legal limitation counts of the exported items."""
    status_counts: dict[str, int] = {}
    verification_counts: dict[str, int] = {}
    for item in items:
        review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
        status = str(review.get("status") or "unreviewed")
        verification = str(review.get("verification_status") or "unverified")
        status_counts[status] = status_counts.get(status, 0) + 1
        verification_counts[verification] = verification_counts.get(verification, 0) + 1
    return {
        "review_status_counts": status_counts,
        "verification_status_counts": verification_counts,
        "validation_warning_count": sum(
            len(assessment.get("warnings") or [])
            for item in items
            for assessment in [item.get("validation_assessment") if isinstance(item.get("validation_assessment"), Mapping) else {}]
        ),
        "warning_ux_summary": build_report_warning_display_summary(items),
        "legal_limitation_count": sum(
            len(item.get("legal_limitations") or [])
            for item in items
            if isinstance(item.get("legal_limitations"), list)
        ),
    }
