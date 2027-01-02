"""Report export of the reviewed items: sources read from the case DB, then the packages over them."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence

from ...review_reporting_controls import build_review_reporting_contract
from ...submission_qc_controls import build_submission_qc_contract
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
from ..constants import (
    ACQUISITION_HASH_GAP_ID,
    CHAIN_OF_CUSTODY_GAP_ID,
    CLOCK_SKEW_ANALYSIS_GAP_ID,
    COURT_EXHIBIT_EXPORT_GAP_ID,
    EVIDENCE_CONTAMINATION_WARNING_GAP_ID,
    IMMUTABLE_AUDIT_GAP_ID,
    LEGAL_LIMITATION_GAP_ID,
    PARSER_CONFIDENCE_GAP_ID,
    REPORT_REPRODUCIBILITY_GAP_ID,
    SOURCE_PROVENANCE_GAP_ID,
    TIMEZONE_NORMALIZATION_GAP_ID,
    VALIDATION_WARNING_UX_GAP_ID,
    WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID,
)
from ..custody import build_acquisition_hash_workflow, build_custody_workflow
from ..earlier_decisions import earlier_decisions, earlier_targets
from ..reporting import (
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
    build_review_export_item,
    build_synthetic_media_summary,
)
from ..review import (
    review_mark_to_dict,
)
from ..review_conflict import ACTIVE_MARK_SQL
from ..time_analysis import build_clock_skew_analysis, build_timezone_validation
from ..trusted_diffs import build_forensic_integrity_matrix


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
    # WHY: evidence: a mark on earlier results of the run is not proven to be on this evidence.
    apart = earlier_targets(connection, case_id)
    waiting = {(item.target_type, item.target_id) for item in earlier_decisions(connection, case_id) if not item.notes_only}
    marked = connection.execute(
        f"SELECT id, target_type, target_id FROM review_mark WHERE case_id = ? AND {ACTIVE_MARK_SQL} "
        "AND (? OR include_in_report = 1) "
        "ORDER BY include_in_report DESC, updated_at DESC, id DESC",
        (case_id, 1 if include_all else 0),
    ).fetchall()
    selected = [int(row["id"]) for row in marked if (str(row["target_type"]), str(row["target_id"])) not in apart]
    items = [
        build_review_export_item(
            connection, case_id, review_mark_to_dict(connection.execute("SELECT * FROM review_mark WHERE id = ?", (mark_id,)).fetchone())
        )
        for mark_id in selected[:item_limit]
    ]
    items = [attach_report_citation_profile(item) for item in items]
    items = [attach_report_warning_display_profile(item) for item in items]
    return {
        "case": case,
        "items": items,
        "omitted_item_count": len(selected) - len(items),
        "earlier_decision_count": sum((str(row["target_type"]), str(row["target_id"])) in waiting for row in marked),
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
    forensic_integrity_matrix = build_forensic_integrity_matrix(
        custody_workflow=custody_workflow,
        acquisition_hash_workflow=acquisition_hash_workflow,
        audit_integrity=audit_integrity,
        reproducibility=reproducibility,
        items=items,
    )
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
    report_quality_matrix = build_report_quality_matrix(
        items=items,
        court_exhibit_package=court_exhibit_package,
    )
    functional_profiles = build_functional_reporting_profiles(
        items=items,
        citation_index=citation_index,
        validation_warning_count=counts["validation_warning_count"],
        legal_limitation_count=counts["legal_limitation_count"],
        report_generation_package=report_generation_package,
        court_exhibit_package=court_exhibit_package,
    )
    review_reporting_qc_contract = build_review_reporting_contract(
        review_marks=[
            item.get("review") if isinstance(item.get("review"), Mapping) else {}
            for item in items
        ],
        citation_index=citation_index,
        history_rows=[
            history
            for item in items
            if isinstance(item.get("review_history"), list)
            for history in item.get("review_history", [])
            if isinstance(history, Mapping)
        ],
    )
    submission_qc_contract = build_submission_qc_contract(
        court_exhibit_package=court_exhibit_package,
        custody_workflow=custody_workflow,
        acquisition_metadata=acquisition_metadata,
        audit_integrity=audit_integrity,
        report_generation_package=report_generation_package,
        items=items,
    )
    summary = {
        **_export_summary(
            sources,
            counts,
            citation_index=citation_index,
            report_citation_summary=report_citation_summary,
            report_generation_package=report_generation_package,
            court_exhibit_package=court_exhibit_package,
            report_quality_matrix=report_quality_matrix,
            forensic_integrity_matrix=forensic_integrity_matrix,
            functional_profiles=functional_profiles,
        ),
        "review_reporting_qc_gap_ids": ["#61", "#62", "#63", "#64", "#65"],
        "review_reporting_qc_contract_hash": review_reporting_qc_contract["contract_hash"],
        "submission_qc_gap_ids": ["#66", "#67", "#68", "#69", "#70"],
        "submission_qc_contract_hash": submission_qc_contract["contract_hash"],
    }
    return {
        "command": "case-db-report-export",
        "generated_at": now_iso(),
        "database": database,
        "case": case_record_from_row(sources["case"]).to_dict(),
        "options": options,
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


def _export_summary(
    sources: Mapping[str, object],
    counts: Mapping[str, object],
    *,
    citation_index: Sequence[Mapping[str, object]],
    report_citation_summary: Mapping[str, object],
    report_generation_package: Mapping[str, object],
    court_exhibit_package: Mapping[str, object],
    report_quality_matrix: Mapping[str, object],
    forensic_integrity_matrix: Mapping[str, object],
    functional_profiles: Mapping[str, object],
) -> dict[str, object]:
    warning_ux_summary = counts["warning_ux_summary"]
    synthetic_media_summary = sources["synthetic_media_summary"]
    return {
        "exported_item_count": len(sources["items"]),
        # WHY: marked evidence beyond max_items is not in this export; the counts say so.
        "selected_item_count": len(sources["items"]) + int(sources["omitted_item_count"]),
        "omitted_item_count": sources["omitted_item_count"],
        "earlier_decision_count": sources["earlier_decision_count"],
        "review_status_counts": counts["review_status_counts"],
        "verification_status_counts": counts["verification_status_counts"],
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
        "custody_event_count": sources["custody_workflow"]["summary"]["custody_event_count"],
        "acquisition_hash_count": sources["acquisition_hash_workflow"]["summary"]["hash_count"],
        "audit_chain_event_count": sources["audit_integrity"]["summary"]["event_count"],
        "validation_warning_count": counts["validation_warning_count"],
        "warning_ux_summary": warning_ux_summary,
        "warning_ux_profile_count": warning_ux_summary["profile_count"],
        "legal_limitation_count": counts["legal_limitation_count"],
        "acquisition_metadata_missing_count": sources["acquisition_metadata"]["summary"]["missing_required_field_count"],
        "timezone_missing_count": sources["timezone_validation"]["summary"]["missing_timezone_count"],
        "clock_skew_warning_count": sources["clock_skew_analysis"]["summary"]["warning_count"],
        "contamination_warning_count": sources["contamination_warnings"]["summary"]["warning_count"],
        "synthetic_media_artifact_count": synthetic_media_summary["artifact_count"],
        "synthetic_media_high_band_count": synthetic_media_summary["high_band_count"],
        "synthetic_media_scan_error_count": synthetic_media_summary["scan_error_count"],
    }
