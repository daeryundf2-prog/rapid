"""SRUDB.dat inventory records."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..._walk import iter_evidence_paths
from ..common import build_forensic_review
from ..ese import build_ese_string_pivots, probe_ese_database
from ..srum_ese import analyze_srudb_native
from .constants import EXECUTION_NATIVE_CAPABILITIES, PARSER_VERSION, PROVIDER_NAME
from .review import (
    execution_analyst_review_profile,
    execution_commercial_uplift_evidence,
    execution_core_accuracy_gates,
)
from .srum_candidates import build_srum_database_pivot_records
from .srum_evidence import (
    srum_database_evidence,
    srum_ese_validation_profile,
    srum_execution_caveat,
    srum_report_citation_manifest,
)
from .validation import execution_report_grade_assessment, execution_validation_matrix


def collect_srum_dat_inventory(root: Path) -> Iterable[ArtifactRecord]:
    seen: set[Path] = set()
    canonical_path = root / "Windows" / "System32" / "sru" / "SRUDB.dat"
    if canonical_path.is_file():
        inventory = build_srum_database_inventory_record(canonical_path)
        yield inventory
        yield from build_srum_database_pivot_records(canonical_path, inventory.details)
        seen.add(canonical_path.resolve())
    for path in sorted(iter_evidence_paths(root, "SRUDB.dat"), key=lambda item: str(item).lower()):
        if not path.is_file():
            continue
        resolved = path.resolve()
        if resolved in seen:
            continue
        inventory = build_srum_database_inventory_record(path)
        yield inventory
        yield from build_srum_database_pivot_records(path, inventory.details)
        seen.add(resolved)


def build_srum_database_inventory_record(path: Path) -> ArtifactRecord:
    stat_result = path.stat()
    ese_header = probe_ese_database(path)
    pivots = build_ese_string_pivots(path)
    native_srudb = analyze_srudb_native(path, ese_header=ese_header)
    native_validation = native_srudb["native_srudb_validation"]
    table_candidates = native_srudb["native_srum_table_candidates"]
    row_candidates = native_srudb["native_srum_row_candidates"]
    validation_checks = {
        "ese_header_readable": bool(ese_header.get("header_readable")),
        "ese_signature_valid": bool(ese_header.get("signature_valid")),
        "native_srudb_page_size_plausible": bool(dict(native_validation).get("page_size_plausible")),
        "native_srudb_file_size_page_aligned": bool(dict(native_validation).get("file_size_page_aligned")),
        "has_path_pivots": bool(pivots.get("path_candidates")),
        "has_url_pivots": bool(pivots.get("url_candidates")),
        "has_native_srum_table_candidates": bool(table_candidates),
        "has_native_srum_row_candidates": bool(row_candidates),
        "row_level_decoding_available": bool(dict(native_validation).get("row_level_decoding_available")),
        "native_table_catalog_decoding_available": bool(dict(native_validation).get("catalog_decoded")),
        "requires_srum_parser": not bool(dict(native_validation).get("row_level_decoding_available")),
    }
    report_grade = execution_report_grade_assessment(
        execution_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#10"],
        extra_blockers=[
            "native-ese-catalog-decoding-required",
            "native-ese-page-row-decoding-required",
            "native-srum-row-decoding-required",
            "large-known-answer-validation-required",
        ],
    )
    core_accuracy_gates = execution_core_accuracy_gates(
        "srum-database-file",
        {
            "source_path": str(path.resolve()),
            "source_hashes": file_hashes(path),
            "source_format": "ese-srum",
            "ese_header": ese_header,
            "native_srudb_validation": native_validation,
            "table_candidate_count": len(table_candidates),
            "row_candidate_count": len(row_candidates),
            "validation_checks": validation_checks,
        },
    )
    srum_manifest = srum_report_citation_manifest(
        source_path=str(path.resolve()),
        source_hashes=file_hashes(path),
        artifact_type="srum-database-file",
        artifact_scope="database",
        source_format="ese-srum",
        source_index=0,
        table_family="srudb",
        app_id="",
        timestamp="",
        counters={
            "table_candidate_count": len(table_candidates),
            "row_candidate_count": len(row_candidates),
            "page_size": ese_header.get("page_size", 0),
        },
        source_offset=0,
        row_cluster_evidence={},
        report_grade=report_grade,
    )
    core_accuracy_gates = execution_core_accuracy_gates(
        "srum-database-file",
        {
            "source_path": str(path.resolve()),
            "source_hashes": file_hashes(path),
            "source_format": "ese-srum",
            "ese_header": ese_header,
            "native_srudb_validation": native_validation,
            "table_candidate_count": len(table_candidates),
            "row_candidate_count": len(row_candidates),
            "validation_checks": validation_checks,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": srum_execution_caveat("database"),
        },
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="srum-database-file",
        path=str(path.resolve()),
        supported=False,
        details={
            "parser": "windows-srum-ese-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": (
                "ese-catalog-and-rows-decoded"
                if dict(native_validation).get("ese_decode_complete")
                else str(dict(native_validation).get("validation_status") or "ese-partial-decode-pages-unreadable")
                if dict(native_validation).get("row_level_decoding_available")
                else "ese-header-string-scan"
                if ese_header.get("header_readable")
                else "detected"
            ),
            "reportability": "inventory-only",
            "source_path": str(path.resolve()),
            "source_format": "ese-srum",
            "source_hashes": file_hashes(path),
            "size": stat_result.st_size,
            "modified_at": stat_result.st_mtime,
            "ese_header": ese_header,
            "native_srudb_validation": native_validation,
            "native_srum_table_candidates": table_candidates,
            "native_srum_table_candidate_count": len(table_candidates),
            "native_srum_row_candidate_count": len(row_candidates),
            "native_srum_row_candidates": row_candidates[:20],
            "native_ese_catalog": native_srudb["native_ese_catalog"],
            "srum_database_evidence": srum_database_evidence(
                ese_header,
                native_validation,
                table_candidates,
                row_candidates,
                pivots,
            ),
            "srum_ese_validation_profile": srum_ese_validation_profile(
                artifact_scope="database",
                validation_checks=validation_checks,
                report_grade=report_grade,
                evidence_fields={
                    "ese_signature_valid": bool(ese_header.get("signature_valid")),
                    "table_candidate_count": len(table_candidates),
                    "row_candidate_count": len(row_candidates),
                    "page_size": ese_header.get("page_size", 0),
                },
            ),
            "srum_report_citation_manifest": srum_manifest,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": srum_execution_caveat("database"),
            "parser_confidence": 0.65 if ese_header.get("signature_valid") else 0.35,
            "evidence_strength": "application-resource-usage-database-presence",
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_validation_matrix": execution_validation_matrix(validation_checks),
            "execution_report_grade_assessment": report_grade,
            "core_accuracy_gates": core_accuracy_gates,
            "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                "srum-database-file",
                {
                    "source_path": str(path.resolve()),
                    "source_hashes": file_hashes(path),
                    "source_format": "ese-srum",
                    "source_index": 0,
                    "execution_validation_matrix": execution_validation_matrix(validation_checks),
                    "execution_report_grade_assessment": report_grade,
                    "native_srudb_validation": native_validation,
                },
            ),
            "execution_analyst_review_profile": execution_analyst_review_profile(
                artifact_type="srum-database-file",
                source_format="ese-srum",
                validation_checks=validation_checks,
                report_grade=report_grade,
                risk_flags=[],
                evidence_fields={
                    "native_srum_table_candidate_count": len(table_candidates),
                    "native_srum_row_candidate_count": len(row_candidates),
                    "path_candidates": pivots.get("path_candidates", []),
                    "url_candidates": pivots.get("url_candidates", []),
                },
            ),
            "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
            "forensic_review": build_forensic_review(
                gap_id="#10",
                artifact_goal="SRUM application/network/resource usage",
                primary_evidence=[
                    f"tables={len(table_candidates)}",
                    f"row_candidates={len(row_candidates)}",
                    f"page_size={ese_header.get('page_size', 0)}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                commercial_grade_ready=False,
                caveats=["Native SRUDB rows are not fully decoded from ESE pages."],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            **pivots,
            "recommended_parsers": ["SrumECmd", "ESEDatabaseView", "libesedb/esedbexport"],
            "note": "SRUDB.dat is inventoried directly with bounded ESE header/string pivots; use a dedicated SRUM parser for full table decoding and timeline-grade rows.",
        },
    )
