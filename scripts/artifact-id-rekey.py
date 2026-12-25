#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
# --- How to run ---
#   python scripts/artifact-id-rekey.py <run dir>/artifacts/rapidtriage-artifacts-<kind>.json [...] > rekey.json
#
# ------------------
"""Read-only re-key table for ``artifact_record.artifact_id`` across the scheme changes
content-sha256-v2 -> -v3 -> -v4 -> -v5 (docs/rapidtriage-output-schemas.md).

For every stored row it recomputes the id under each scheme and lists the rows whose ids differ
(rows that carry decoder-engine provenance keys, ``native_*_engine*``, the host times of an
extracted copy, a parser version or statements of the program about the row), with the schemes the stored id matches. Outputs written by builds between PR #113
and the v3 bump say ``content-sha256-v2`` but hold v3 ids; ``stored_matches`` tells them apart.
Rows are read from the JSONL file next to the output (``records_file``) when it is there, so a
copied run folder is read, not the folder it was copied from. The report goes to stdout only.
Exit codes: 0 done, 2 input error.
"""

from __future__ import annotations

import sys as _sys

if hasattr(_sys.stdout, "reconfigure"):
    _sys.stdout.reconfigure(encoding="utf-8")
if hasattr(_sys.stderr, "reconfigure"):
    _sys.stderr.reconfigure(encoding="utf-8")

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.core.artifact_profiles import (
    iter_artifact_output_rows,
    iter_payload_records,
    read_artifact_output_head,
    resolve_records_path,
)
from rapidtriage.core.artifact_store import (
    ARTIFACT_ID_SCHEMES,
    rekey_artifact_ids,
)

SCHEMA_VERSION = "rapidtriage-artifact-id-rekey-v1"


def rekey_output(path: Path) -> dict[str, object]:
    head = read_artifact_output_head(path)
    adjacent = path.resolve().parent / str(head["records_file"]) if head.get("records_file") else None
    if adjacent is not None and adjacent.is_file():
        records, rows_source = adjacent, iter_payload_records({**head, "records_path": str(adjacent)}, payload_path=path)
    else:
        records, rows_source = resolve_records_path(head, path), iter_artifact_output_rows(path)
    contract = head.get("artifact_record_contract") if isinstance(head.get("artifact_record_contract"), dict) else {}
    matches: Counter[str] = Counter()
    changed: list[dict[str, object]] = []
    rows = 0
    for entry in rekey_artifact_ids(rows_source):
        rows += 1
        matches["+".join(entry["stored_matches"]) or "none"] += 1
        if len({entry[scheme] for scheme in ARTIFACT_ID_SCHEMES}) > 1:
            changed.append(entry)
    return {
        "path": str(path),
        # The JSONL file the rows came from (null: the rows are inline in the output).
        "records_read": str(records) if records is not None else None,
        "recorded_scheme": contract.get("artifact_id_scheme"),
        "row_count": rows,
        "stored_matches_counts": dict(sorted(matches.items())),
        "changed_count": len(changed),
        "changed": changed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Re-key table of artifact ids across content-sha256-v2, -v3, -v4 and -v5.")
    parser.add_argument("outputs", nargs="+", type=Path, help="per-kind artifacts output files (rapidtriage-artifacts-<kind>.json)")
    args = parser.parse_args(argv)
    missing = [str(path) for path in args.outputs if not path.is_file()]
    if missing:
        print(f"not a file: {', '.join(missing)}", file=sys.stderr)
        return 2
    report = {
        "schema_version": SCHEMA_VERSION,
        "schemes": list(ARTIFACT_ID_SCHEMES),
        "outputs": [rekey_output(path) for path in args.outputs],
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
