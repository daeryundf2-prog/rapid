"""SRUDB.dat inventory records."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..._walk import iter_evidence_paths
from ..ese import build_ese_string_pivots, probe_ese_database
from ..srum_ese import analyze_srudb_native
from .constants import PARSER_VERSION, PROVIDER_NAME
from .srum_candidates import build_srum_database_pivot_records
from .srum_evidence import (
    srum_database_evidence,
    srum_execution_caveat,
)
from .srum_schema_rows import srum_schema_row_coverage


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
            "modified_at": stat_result.st_mtime,
            "ese_header": ese_header,
            "native_srudb_validation": native_validation,
            "native_srum_table_candidates": table_candidates,
            "native_srum_table_candidate_count": len(table_candidates),
            "native_srum_row_candidate_count": len(row_candidates),
            "native_srum_row_candidates": row_candidates[:20],
            "native_ese_catalog": native_srudb["native_ese_catalog"],
            **srum_schema_row_coverage(native_srudb["native_ese_catalog"]),
            "srum_database_evidence": srum_database_evidence(
                ese_header,
                native_validation,
                table_candidates,
                row_candidates,
                pivots,
            ),
            "execution_caveat": execution_caveat,
            "parser_confidence": 0.65 if ese_header.get("signature_valid") else 0.35,
            "evidence_strength": "application-resource-usage-database-presence",
            "validation_required": True,
            "validation_checks": validation_checks,
            **pivots,
            "recommended_parsers": ["SrumECmd", "ESEDatabaseView", "libesedb/esedbexport"],
            "note": "SRUDB.dat is inventoried directly with bounded ESE header/string pivots; use a dedicated SRUM parser for full table decoding and timeline-grade rows.",
        },
    )
