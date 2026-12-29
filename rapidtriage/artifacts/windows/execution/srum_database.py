"""SRUDB.dat inventory records."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_damaged_start
from ..._coverage import unread_page_rows
from ..._shared import file_hashes, mapping_field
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
from .srum_schema_rows import srum_schema_row_coverage
from .validation import execution_report_grade_assessment, execution_validation_matrix

# WHY: each emitted SRUM row candidate becomes its own pivot artifact row (srum_candidates.py); the inventory
# keeps the first ones and states how many evidence candidates it left out.
SRUM_ROW_CANDIDATE_EMIT_LIMIT = 20


def collect_srum_dat_inventory(root: Path) -> Iterable[ArtifactRecord]:
    seen: set[Path] = set()
    canonical_path = root / "Windows" / "System32" / "sru" / "SRUDB.dat"
    if canonical_path.is_file():
        yield from _database_rows(canonical_path)
        seen.add(canonical_path.resolve())
    for path in sorted(iter_evidence_paths(root, "SRUDB.dat"), key=lambda item: str(item).lower()):
        if not path.is_file():
            continue
        resolved = path.resolve()
        if resolved in seen:
            continue
        yield from _database_rows(path)
        seen.add(resolved)


def _database_rows(path: Path) -> Iterable[ArtifactRecord]:
    inventory = build_srum_database_inventory_record(path)
    yield inventory
    if not mapping_field(inventory.details, "ese_header").get("signature_valid"):
        note_damaged_start(path)
    yield from build_srum_database_pivot_records(path, inventory.details)
    catalog = mapping_field(inventory.details, "native_ese_catalog")
    unreadable, cut, damaged = (int(catalog.get(f"{state}_page_count") or 0) for state in ("unreadable", "cut", "damaged"))
    yield from unread_page_rows(PROVIDER_NAME, path, unreadable, cut_pages=cut, damaged_pages=damaged)


def build_srum_database_inventory_record(path: Path) -> ArtifactRecord:
    stat_result = path.stat()
    ese_header = probe_ese_database(path)
    pivots = build_ese_string_pivots(path)
    native_srudb = analyze_srudb_native(path, ese_header=ese_header)
    native_validation = native_srudb["native_srudb_validation"]
    table_candidates = native_srudb["native_srum_table_candidates"]
    row_candidates = native_srudb["native_srum_row_candidates"]
    source_path = str(path.resolve())
    source_hashes = file_hashes(path)
    rows_decoded = bool(native_validation["row_level_decoding_available"])
    execution_caveat = srum_execution_caveat("database")
    validation_checks = {
        "ese_header_readable": bool(ese_header.get("header_readable")),
        "ese_signature_valid": bool(ese_header.get("signature_valid")),
        "native_srudb_page_size_plausible": bool(native_validation["page_size_plausible"]),
        "native_srudb_file_size_page_aligned": bool(native_validation["file_size_page_aligned"]),
        "has_path_pivots": bool(pivots.get("path_candidates")),
        "has_url_pivots": bool(pivots.get("url_candidates")),
        "has_native_srum_table_candidates": bool(table_candidates),
        "has_native_srum_row_candidates": bool(row_candidates),
        "row_level_decoding_available": rows_decoded,
        "native_table_catalog_decoding_available": bool(native_validation["catalog_decoded"]),
        "requires_srum_parser": not rows_decoded,
    }
    validation_matrix = execution_validation_matrix(validation_checks)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#10"],
        extra_blockers=[
            "native-ese-catalog-decoding-required",
            "native-ese-page-row-decoding-required",
            "native-srum-row-decoding-required",
            "large-known-answer-validation-required",
        ],
    )
    srum_manifest = srum_report_citation_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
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
            "source_path": source_path,
            "source_hashes": source_hashes,
            "source_format": "ese-srum",
            "ese_header": ese_header,
            "native_srudb_validation": native_validation,
            "table_candidate_count": len(table_candidates),
            "row_candidate_count": len(row_candidates),
            "validation_checks": validation_checks,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": execution_caveat,
        },
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="srum-database-file",
        path=source_path,
        supported=False,
        details={
            "parser": "windows-srum-ese-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": (
                "ese-catalog-and-rows-decoded"
                if native_validation["ese_decode_complete"]
                else str(native_validation["validation_status"])
                if rows_decoded
                else "ese-header-string-scan"
                if ese_header.get("header_readable")
                else "detected"
            ),
            "reportability": "inventory-only",
            "source_path": source_path,
            "source_format": "ese-srum",
            "source_hashes": source_hashes,
            "size": stat_result.st_size,
            **file_modified(path, stat_result).fields("modified_at"),
            "ese_header": ese_header,
            "native_srudb_validation": native_validation,
            "native_srum_table_candidates": table_candidates,
            "native_srum_table_candidate_count": len(table_candidates),
            "native_srum_row_candidate_count": len(row_candidates),
            "native_srum_row_candidates": row_candidates[:SRUM_ROW_CANDIDATE_EMIT_LIMIT],
            "native_srum_row_candidates_emitted": min(len(row_candidates), SRUM_ROW_CANDIDATE_EMIT_LIMIT),
            "native_srum_row_candidates_truncated": len(row_candidates) > SRUM_ROW_CANDIDATE_EMIT_LIMIT,
            "native_ese_catalog": native_srudb["native_ese_catalog"],
            **srum_schema_row_coverage(native_srudb["native_ese_catalog"]),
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
            "execution_caveat": execution_caveat,
            "parser_confidence": 0.65 if ese_header.get("signature_valid") else 0.35,
            "evidence_strength": "application-resource-usage-database-presence",
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
            "execution_report_grade_assessment": report_grade,
            "core_accuracy_gates": core_accuracy_gates,
            "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                "srum-database-file",
                {
                    "source_path": source_path,
                    "source_hashes": source_hashes,
                    "source_format": "ese-srum",
                    "source_index": 0,
                    "execution_validation_matrix": validation_matrix,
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
