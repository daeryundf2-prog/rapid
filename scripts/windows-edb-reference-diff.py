#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["dissect.esedb>=3.10"]
# ///
# --- How to run ---
#   uv run scripts/windows-edb-reference-diff.py --edb <Windows.edb> --output <report.json> --json
#
# Compares RapidTriage's native ESE decode (ese_native.py: header,
# catalog, page/tag/node walk, fixed/variable/tagged record fields)
# against dissect.esedb's independent row decode on the same
# Windows.edb search index.
#
# Metrics: per-table row counts and canonical row-multiset equality
# (field-level agreement per decoded row). Rows are compared as
# canonical JSON multisets because neither side exposes a stable
# cross-parser key.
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
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.core.audit import compute_sha256
from scripts.ese_row_diff import compare_table_rows, rapid_tables, trusted_tables
from scripts.reference_rows import read_side, write_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edb", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    digest = compute_sha256(args.edb)

    errors: list[str] = []
    rapid = read_side("rapid", lambda: rapid_tables(args.edb), {"tables": {}, "limitations": [], "errors": []}, errors)
    trusted = read_side("trusted", lambda: trusted_tables(args.edb), {"tables": {}, "table_errors": []}, errors)

    table_reports, matched_rows, trusted_total, rapid_total = compare_table_rows(rapid["tables"], trusted["tables"])

    report = {
        "schema_version": "windows-edb-reference-diff-v1",
        "release_evidence_status": "engineering_check_only",
        "report_use_warning": (
            "RapidTriage native ESE decode vs dissect.esedb row decode. "
            "Neither side replays ESE transaction logs, so tail rows "
            "written after the last checkpoint may be absent on both sides. "
            "dissect.esedb is an engineering reference, not a recognized trusted tool."
        ),
        "edb": str(args.edb),
        "edb_sha256": digest,
        "file_size": args.edb.stat().st_size,
        "rapid_decode": {
            "limitations": rapid.get("limitations") or [],
            "errors": rapid.get("errors") or [],
            "page_size": rapid.get("page_size"),
            "page_count": rapid.get("page_count"),
        },
        "trusted_table_errors": trusted.get("table_errors") or [],
        "tables": table_reports,
        "table_count_rapid": len(rapid["tables"]),
        "table_count_trusted": len(trusted["tables"]),
        "total_rows_trusted": trusted_total,
        "total_rows_rapid": rapid_total,
        "total_rows_matched": matched_rows,
        "row_field_agreement": round(matched_rows / trusted_total, 6) if trusted_total else None,
        "errors": errors,
    }
    return write_report(
        report, args.output, args.json,
        f"tables={report['table_count_rapid']}/{report['table_count_trusted']} "
        f"rows={rapid_total}/{trusted_total} matched={matched_rows} "
        f"agreement={report['row_field_agreement']}",
    )


if __name__ == "__main__":
    raise SystemExit(main())
