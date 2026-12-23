"""Report generation, court exhibit and report quality packages."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ...report_markdown import markdown_code, markdown_line
from ..constants import COURT_EXHIBIT_EXPORT_GAP_ID
from ..helpers import nested_mapping_str, stable_payload_sha256


def build_report_quality_matrix(
    *,
    items: Sequence[Mapping[str, object]],
    court_exhibit_package: Mapping[str, object],
) -> dict[str, object]:
    rows = []
    for item in items:
        validation = item.get("validation_assessment") if isinstance(item.get("validation_assessment"), Mapping) else {}
        legal = item.get("legal_limitations_assessment") if isinstance(item.get("legal_limitations_assessment"), Mapping) else {}
        citation = item.get("report_citation_profile") if isinstance(item.get("report_citation_profile"), Mapping) else {}
        row_core = {
            "review_citation_id": str(item.get("review_citation_id") or ""),
            "target_citation_id": str(item.get("target_citation_id") or ""),
            "parser_confidence_manifest_hash": str(validation.get("parser_confidence_manifest_hash") or ""),
            "validation_warning_manifest_hash": str(validation.get("validation_warning_manifest_hash") or ""),
            "legal_limitation_manifest_hash": str(legal.get("legal_limitation_manifest_hash") or ""),
            "report_citation_profile_hash": str(citation.get("profile_hash") or ""),
            "reportability_score": validation.get("reportability_score"),
            "validation_required": bool(validation.get("validation_required")),
            "limitation_count": int(legal.get("limitation_count") or 0),
            "ready_for_report_export": bool(citation.get("ready_for_report_export")),
        }
        rows.append({**row_core, "row_hash": stable_payload_sha256(row_core)})
    court_manifest = court_exhibit_package.get("manifest") if isinstance(court_exhibit_package.get("manifest"), Mapping) else {}
    matrix_core = {
        "profile_version": "report-quality-matrix-v1",
        "item_numbers": [91, 92, 93, 94],
        "row_count": len(rows),
        "rows": rows,
        "court_exhibit_manifest_hash": str(court_manifest.get("manifest_hash") or ""),
        "court_exhibit_package_hash": str(court_exhibit_package.get("package_hash") or ""),
        "court_exhibit_readiness_matrix_hash": str(court_manifest.get("exhibit_readiness_matrix_hash") or ""),
        "all_item_manifests_present": all(
            row["parser_confidence_manifest_hash"]
            and row["validation_warning_manifest_hash"]
            and row["legal_limitation_manifest_hash"]
            for row in rows
        ) if rows else None,
        "commercial_claim_allowed": False,
        "blockers": [
            "trusted-parser-confidence-calibration-diff-required",
            "trusted-validation-warning-checklist-diff-required",
            "trusted-legal-limitation-wording-diff-required",
            "signed-or-notarized-court-exhibit-manifest-required",
        ],
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}


def build_case_db_report_generation_package(
    *,
    case_id: str,
    items: Sequence[Mapping[str, object]],
    citation_index: Sequence[Mapping[str, object]],
    status_counts: Mapping[str, int],
    verification_counts: Mapping[str, int],
    item_preview_limit: int = 200,
    synthetic_media_summary: Mapping[str, object] | None = None,
    omitted_item_count: int = 0,
) -> dict[str, object]:
    markdown_document, markdown_truncated = render_case_db_report_markdown(
        case_id=case_id,
        items=items,
        citation_index=citation_index,
        status_counts=status_counts,
        verification_counts=verification_counts,
        item_preview_limit=item_preview_limit,
        synthetic_media_summary=synthetic_media_summary,
        omitted_item_count=omitted_item_count,
    )
    item_row_hashes = [
        stable_payload_sha256({"row_type": "case-db-report-generation-item", "row": item})
        for item in items
    ]
    citation_row_hashes = [
        stable_payload_sha256({"row_type": "case-db-report-generation-citation", "row": citation})
        for citation in citation_index
    ]
    hash_bundle = {
        "profile_version": "case-db-report-generation-hash-bundle-v1",
        "item_number": 22,
        "case_id": case_id,
        "markdown_sha256": hashlib.sha256(markdown_document.encode("utf-8", "backslashreplace")).hexdigest(),
        "item_row_hashes": item_row_hashes,
        "citation_row_hashes": citation_row_hashes,
    }
    manifest_core = {
        "profile_version": "case-db-report-generation-manifest-v1",
        "item_number": 22,
        "case_id": case_id,
        "selected_item_count": len(items),
        "citation_count": len(citation_index),
        "markdown_truncated": markdown_truncated,
        "markdown_preview_limit": item_preview_limit,
        "status_counts": dict(sorted(status_counts.items())),
        "verification_status_counts": dict(sorted(verification_counts.items())),
        "formats": {
            "json_export": True,
            "markdown_document": True,
            "html_docx_pdf_available_via_api_export": True,
            "standalone_file_write": False,
        },
        "hash_bundle_sha256": stable_payload_sha256(hash_bundle),
        "large_data_controls": {
            "bounded_markdown_items": True,
            "markdown_item_limit": item_preview_limit,
            "full_item_rows_preserved_in_json": True,
            "citation_index_preserved_in_json": True,
        },
        "blockers": [
            "docx-pdf-layout-render-validation-not-attached",
            "external-report-template-approval-required-before-court-use",
            "end-to-end-report-package-hash-validation-required",
        ],
        "commercial_gap_ids": ["#22"],
        "commercial_claim_allowed": False,
    }
    manifest = {
        **manifest_core,
        "manifest_hash": stable_payload_sha256(manifest_core),
    }
    return {
        "component": "case-db-report-generation-package",
        "status": "implemented-usable-validation-required",
        "commercial_gap_ids": ["#22"],
        "markdown_document": markdown_document,
        "markdown_truncated": markdown_truncated,
        "synthetic_media_summary": dict(synthetic_media_summary or {}),
        "manifest": manifest,
        "hash_bundle": hash_bundle,
        "hash_bundle_sha256": manifest["hash_bundle_sha256"],
        "ready_for_case_export": bool(items),
        "ready_for_court_report": False,
        "blockers": manifest["blockers"],
    }


def render_case_db_report_markdown(
    *,
    case_id: str,
    items: Sequence[Mapping[str, object]],
    citation_index: Sequence[Mapping[str, object]],
    status_counts: Mapping[str, int],
    verification_counts: Mapping[str, int],
    item_preview_limit: int,
    synthetic_media_summary: Mapping[str, object] | None = None,
    omitted_item_count: int = 0,
) -> tuple[str, bool]:
    lines = [
        "# RapidForensic Case DB Report Export",
        "",
        f"- Case ID: `{case_id}`",
        f"- Selected report candidates: {len(items)}",
        *([f"- Items left out by the item limit: {omitted_item_count}"] if omitted_item_count else []),
        f"- Citation rows: {len(citation_index)}",
        f"- Review status counts: `{json.dumps(dict(sorted(status_counts.items())), ensure_ascii=False, sort_keys=True)}`",
        f"- Verification status counts: `{json.dumps(dict(sorted(verification_counts.items())), ensure_ascii=False, sort_keys=True)}`",
        "",
        "## Report Candidates",
        "",
    ]
    for index, item in enumerate(items[:item_preview_limit], start=1):
        profile = item.get("report_citation_profile") if isinstance(item.get("report_citation_profile"), Mapping) else {}
        review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
        blockers = profile.get("blockers") if isinstance(profile.get("blockers"), list) else []
        lines.extend(
            [
                f"### {index}. {markdown_line(item.get('title') or item.get('target_citation_id') or 'report candidate')}",
                "",
                f"- Review citation: `{item.get('review_citation_id', '')}`",
                f"- Source citation: `{item.get('target_citation_id', '')}`",
                f"- Source path: {markdown_code(profile.get('source_path') or item.get('path') or '')}",
                f"- Review status: `{review.get('status', '')}` / verification `{review.get('verification_status', '')}`",
                f"- Parser: `{profile.get('parser', '')}` version `{profile.get('parser_version', '')}` confidence `{profile.get('parser_confidence', '')}`",
                f"- Source hash: `{profile.get('source_hash_status', 'missing')}`; locator: `{profile.get('source_locator_status', 'missing')}`",
                f"- Legal limitation: `{profile.get('legal_limitation_status', 'missing')}`",
                f"- Blockers: {', '.join(str(blocker) for blocker in blockers[:8]) or 'none'}",
                "",
            ]
        )
    truncated = len(items) > item_preview_limit
    if truncated:
        lines.extend(
            [
                f"> Markdown preview is bounded to {item_preview_limit} items for large-case safety.",
                "> The full selected item rows remain available in the JSON report export.",
                "",
            ]
        )
    if synthetic_media_summary is not None:
        lines.extend(
            [
                "## Synthetic-Media Summary",
                "",
                f"- Artifact rows: {synthetic_media_summary.get('artifact_count', 0)}",
                f"- Scanned files: {synthetic_media_summary.get('scanned_file_count', 0)}",
                f"- High-band review hits: {synthetic_media_summary.get('high_band_count', 0)}",
                f"- Scan errors: {synthetic_media_summary.get('scan_error_count', 0)}",
                f"- Provider unavailable: `{bool(synthetic_media_summary.get('provider_unavailable'))}`",
                f"- Band counts: `{json.dumps(synthetic_media_summary.get('band_counts') or {}, ensure_ascii=False, sort_keys=True)}`",
                f"- Score semantics: `{synthetic_media_summary.get('score_semantics', '')}`",
                f"- Guidance: {synthetic_media_summary.get('score_guidance', '')}",
                "",
            ]
        )
    lines.extend(
        [
            "## Citation Index",
            "",
        ]
    )
    for citation in citation_index[:item_preview_limit]:
        lines.append(
            f"- `{citation.get('citation_id', '')}` {citation.get('role', '')}: {markdown_line(citation.get('copy_safe_citation', ''))}"
        )
    if len(citation_index) > item_preview_limit:
        truncated = True
        lines.append(f"- ... truncated after {item_preview_limit} citation rows; full citation index remains in JSON.")
    lines.append("")
    return "\n".join(lines), truncated


def build_court_exhibit_package_manifest(
    *,
    case_id: str,
    items: Sequence[Mapping[str, object]],
    citation_index: Sequence[Mapping[str, object]],
    report_generation_package: Mapping[str, object],
    custody_workflow: Mapping[str, object],
    acquisition_hash_workflow: Mapping[str, object],
    audit_integrity: Mapping[str, object],
    reproducibility: Mapping[str, object],
) -> dict[str, object]:
    exhibits = []
    for index, item in enumerate(items, start=1):
        citation_profile = item.get("report_citation_profile") if isinstance(item.get("report_citation_profile"), Mapping) else {}
        provenance = item.get("provenance") if isinstance(item.get("provenance"), Mapping) else {}
        exhibit = {
            "exhibit_id": f"EXH-{index:06d}",
            "review_citation_id": str(item.get("review_citation_id") or ""),
            "source_citation_id": str(item.get("target_citation_id") or ""),
            "title": str(item.get("title") or item.get("target_citation_id") or ""),
            "target_type": str(item.get("target_type") or ""),
            "target_id": str(item.get("target_id") or ""),
            "source_path": str(citation_profile.get("source_path") or item.get("path") or ""),
            "source_hash_status": str(citation_profile.get("source_hash_status") or "missing"),
            "parser_identity_status": str(citation_profile.get("parser_identity_status") or "missing"),
            "source_locator_status": str(citation_profile.get("source_locator_status") or "missing"),
            "report_citation_profile_hash": str(citation_profile.get("profile_hash") or ""),
            "provenance_manifest_hash": str(provenance.get("provenance_manifest_hash") or ""),
            "ready_for_report_export": bool(citation_profile.get("ready_for_report_export")),
            "ready_for_court_report": False,
        }
        exhibits.append({**exhibit, "exhibit_row_hash": stable_payload_sha256(exhibit)})
    package_inputs = {
        "report_generation_manifest_hash": nested_mapping_str(report_generation_package, "manifest", "manifest_hash"),
        "report_generation_hash_bundle_sha256": str(report_generation_package.get("hash_bundle_sha256") or ""),
        "custody_manifest_hash": nested_mapping_str(custody_workflow, "custody_event_manifest", "manifest_hash"),
        "acquisition_hash_manifest_hash": nested_mapping_str(acquisition_hash_workflow, "acquisition_hash_manifest", "manifest_hash"),
        "audit_chain_manifest_hash": nested_mapping_str(audit_integrity, "audit_hash_chain_manifest", "manifest_hash"),
        "reproducibility_manifest_hash": nested_mapping_str(reproducibility, "report_replay_manifest", "manifest_hash"),
    }
    exhibit_readiness_matrix = build_case_db_court_exhibit_readiness_matrix(exhibits)
    package_hash = stable_payload_sha256(
        {
            "case_id": case_id,
            "exhibits": exhibits,
            "citation_index": citation_index,
            "package_inputs": package_inputs,
        }
    )
    manifest_core = {
        "profile_version": "court-exhibit-package-manifest-v1",
        "item_number": 94,
        "functional_item_number": 23,
        "case_id": case_id,
        "exhibit_count": len(exhibits),
        "citation_count": len(citation_index),
        "package_inputs": package_inputs,
        "package_hash": package_hash,
        "exhibit_readiness_matrix": exhibit_readiness_matrix,
        "exhibit_readiness_matrix_hash": exhibit_readiness_matrix["matrix_hash"],
        "external_signature": {
            "slot_present": True,
            "status": "not-attached",
            "required_before_court_use": True,
        },
        "large_data_controls": {
            "bounded_by_case_export_limit": True,
            "exhibit_manifest_rows": len(exhibits),
            "full_binary_evidence_embedded": False,
            "source_paths_and_hash_status_only": True,
        },
        "blockers": [
            "external-signature-or-notarization-evidence-not-attached",
            "independent-court-exhibit-package-review-not-attached",
            "source-file-copy-bundle-not-written-by-case-db-export",
        ],
        "commercial_gap_ids": ["#23", COURT_EXHIBIT_EXPORT_GAP_ID],
        "commercial_claim_allowed": False,
    }
    manifest = {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}
    return {
        "component": "court-exhibit-package-manifest",
        "status": "implemented-package-manifest-validation-required",
        "commercial_gap_ids": ["#23", COURT_EXHIBIT_EXPORT_GAP_ID],
        "manifest": manifest,
        "exhibits": exhibits,
        "court_exhibit_readiness_matrix": exhibit_readiness_matrix,
        "court_exhibit_readiness_matrix_hash": exhibit_readiness_matrix["matrix_hash"],
        "package_hash": package_hash,
        "ready_for_internal_handoff": bool(exhibits),
        "ready_for_court_report": False,
        "blockers": manifest["blockers"],
    }


def build_case_db_court_exhibit_readiness_matrix(exhibits: Sequence[Mapping[str, object]]) -> dict[str, object]:
    rows = []
    for exhibit in exhibits:
        checks = {
            "exhibit_id": bool(exhibit.get("exhibit_id")),
            "review_citation_id": bool(exhibit.get("review_citation_id")),
            "source_citation_id": bool(exhibit.get("source_citation_id")),
            "source_path": bool(exhibit.get("source_path")),
            "source_hash_status_present": str(exhibit.get("source_hash_status") or "") == "present",
            "parser_identity_present": str(exhibit.get("parser_identity_status") or "") == "present",
            "source_locator_present": str(exhibit.get("source_locator_status") or "") == "present",
            "provenance_manifest_hash": bool(exhibit.get("provenance_manifest_hash")),
            "report_citation_profile_hash": bool(exhibit.get("report_citation_profile_hash")),
            "exhibit_row_hash": bool(exhibit.get("exhibit_row_hash")),
        }
        row_core = {
            "exhibit_id": str(exhibit.get("exhibit_id") or ""),
            "checks": checks,
            "missing_checks": [key for key, present in checks.items() if not present],
            "ready_for_report_export": bool(exhibit.get("ready_for_report_export")),
            "ready_for_court_report": False,
        }
        rows.append({**row_core, "row_hash": stable_payload_sha256(row_core)})
    matrix_core = {
        "profile_version": "court-exhibit-readiness-matrix-v1",
        "item_number": 94,
        "row_count": len(rows),
        "rows": rows,
        "ready_for_report_export_count": sum(1 for row in rows if row.get("ready_for_report_export")),
        "ready_for_court_report_count": 0,
        "commercial_claim_allowed": False,
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}
