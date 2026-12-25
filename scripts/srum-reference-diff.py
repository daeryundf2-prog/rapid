#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["dissect.esedb>=3.10"]
# ///
# --- How to run ---
#   uv run scripts/srum-reference-diff.py --srudb <SRUDB.dat> --output <report.json> --json
#
# Compares RapidTriage's native ESE decode (ese_native.py: header,
# catalog, page/tag/node walk, fixed/variable/tagged record fields)
# against dissect.esedb's independent row decode on the same SRUDB.dat.
#
# Metrics: per-table row counts, canonical row-multiset equality
# (field-level agreement per decoded row), and SruDbIdMapTable
# IdIndex -> identity recall. Rows are compared as canonical JSON
# multisets because neither side exposes a stable cross-parser key.
#
# Engineering measurement only; dissect.esedb is not in the
# recognized trusted-tool list, so results stay
# engineering_check_only. A dirty-shutdown database without log
# replay may be missing tail rows on both sides.
# ------------------
from __future__ import annotations

import sys as _sys

if hasattr(_sys.stdout, "reconfigure"):
    _sys.stdout.reconfigure(encoding="utf-8")
if hasattr(_sys.stderr, "reconfigure"):
    _sys.stderr.reconfigure(encoding="utf-8")

import argparse
import hashlib
import sys
from functools import partial
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.artifacts.windows.srum_ese import decode_srudb_ese_catalog
from scripts.ese_row_diff import (
    Row,
    compare_table_rows,
    rapid_tables,
    trusted_tables,
)
from scripts.reference_rows import read_side, write_report


def add_identity(idmap: dict[int, str], table_name: str, row: Row) -> None:
    if table_name == "SruDbIdMapTable" and row.get("IdType") == 0:
        blob_value = row.get("IdBlob")
        if isinstance(blob_value, bytes):
            text = blob_value.decode("utf-16le", errors="ignore").strip("\x00").strip()
            if text:
                idmap[int(row.get("IdIndex") or 0)] = text


def rapid_side(path: Path) -> dict[str, object]:
    idmap: dict[int, str] = {}
    return {**rapid_tables(path, partial(add_identity, idmap)), "idmap": idmap}


def trusted_side(path: Path) -> dict[str, object]:
    idmap: dict[int, str] = {}
    return {**trusted_tables(path, partial(add_identity, idmap)), "idmap": idmap}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--srudb", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    digest = hashlib.sha256(args.srudb.read_bytes()).hexdigest()

    errors: list[str] = []
    catalog, rapid = read_side(
        "rapid",
        lambda: (decode_srudb_ese_catalog(args.srudb), rapid_side(args.srudb)),
        ({}, {"tables": {}, "idmap": {}, "limitations": [], "errors": []}),
        errors,
    )
    trusted = read_side(
        "trusted", lambda: trusted_side(args.srudb), {"tables": {}, "idmap": {}, "table_errors": []}, errors
    )

    table_reports, matched_rows, trusted_total, rapid_total = compare_table_rows(rapid["tables"], trusted["tables"])

    rapid_idmap = rapid["idmap"]
    trusted_idmap = trusted["idmap"]
    idmap_keys = set(trusted_idmap) | set(rapid_idmap)
    idmap_matched = sum(1 for key in idmap_keys if trusted_idmap.get(key) == rapid_idmap.get(key))
    idmap_only_trusted = sorted(key for key in idmap_keys if key in trusted_idmap and key not in rapid_idmap)[:50]
    idmap_only_rapid = sorted(key for key in idmap_keys if key in rapid_idmap and key not in trusted_idmap)[:50]

    report = {
        "schema_version": "srum-reference-diff-v2",
        "release_evidence_status": "engineering_check_only",
        "report_use_warning": (
            "RapidTriage native ESE decode vs dissect.esedb row decode. "
            "Neither side replays ESE transaction logs, so tail rows "
            "written after the last checkpoint may be absent on both sides. "
            "dissect.esedb is an engineering reference, not a recognized trusted tool."
        ),
        "srudb": str(args.srudb),
        "srudb_sha256": digest,
        "file_size": args.srudb.stat().st_size,
        "rapid_decode": {
            "catalog": catalog,
            "limitations": rapid.get("limitations") or [],
            "errors": rapid.get("errors") or [],
        },
        "trusted_table_errors": trusted.get("table_errors") or [],
        "tables": table_reports,
        "table_count_rapid": len(rapid["tables"]),
        "table_count_trusted": len(trusted["tables"]),
        "total_rows_trusted": trusted_total,
        "total_rows_rapid": rapid_total,
        "total_rows_matched": matched_rows,
        "row_field_agreement": round(matched_rows / trusted_total, 6) if trusted_total else None,
        "idmap": {
            "trusted_entries": len(trusted_idmap),
            "rapid_entries": len(rapid_idmap),
            "matched_entries": idmap_matched,
            "recall": round(idmap_matched / len(trusted_idmap), 6) if trusted_idmap else None,
            "precision": round(idmap_matched / len(rapid_idmap), 6) if rapid_idmap else None,
            "only_trusted_idindex_sample": idmap_only_trusted,
            "only_rapid_idindex_sample": idmap_only_rapid,
        },
        "errors": errors,
    }
    return write_report(
        report, args.output, args.json,
        f"tables={report['table_count_rapid']}/{report['table_count_trusted']} "
        f"rows={rapid_total}/{trusted_total} matched={matched_rows} "
        f"agreement={report['row_field_agreement']} "
        f"idmap_recall={report['idmap']['recall']}",
    )


if __name__ == "__main__":
    raise SystemExit(main())
