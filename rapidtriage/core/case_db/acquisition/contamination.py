"""Evidence contamination warnings of the case's evidence sources."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Mapping
from pathlib import Path

from ..helpers import stable_payload_sha256
from ..review import acquisition_metadata_to_dict


def attach_contamination_warning_row_hash(warning: Mapping[str, object]) -> dict[str, object]:
    row = dict(warning)
    row["contamination_warning_row_hash"] = stable_payload_sha256(
        {
            "type": row.get("type"),
            "citation_id": row.get("citation_id"),
            "path": row.get("path"),
            "metadata_citation_id": row.get("metadata_citation_id"),
            "write_blocker": row.get("write_blocker"),
        }
    )
    return row


def _source_warnings(row: sqlite3.Row, metadata: Mapping[str, object]) -> list[dict[str, object]]:
    """Contamination signs of one evidence source: its acquisition metadata, permissions and layout."""
    citation_id = str(row["citation_id"])
    original = Path(str(row["original_path"] or "")).expanduser()
    staged = Path(str(row["staged_path"] or "")).expanduser()
    warnings: list[dict[str, object]] = []

    def warn(warning_type: str, path: Path, **extra: str) -> None:
        warnings.append(
            attach_contamination_warning_row_hash(
                {"type": warning_type, "citation_id": citation_id, "path": str(path), **extra}
            )
        )

    if not metadata:
        warn("acquisition-metadata-missing-for-evidence-source", original)
    elif not str(metadata.get("write_blocker") or "").strip():
        warn(
            "write-blocker-missing-for-evidence-source",
            original,
            metadata_citation_id=str(metadata.get("citation_id") or ""),
        )
    try:
        if str(row["original_path"] or ""):
            # WHY: exists() is False for an unplugged or deleted source, so without this stat the evidence would pass every check below unseen.
            original.stat()
        if original.exists() and os.access(original, os.W_OK):
            warn("writable-source-permission", original)
        if original.exists() and original.is_dir() and (original / "rapidtriage-run-summary.json").exists():
            warn("rapidtriage-output-inside-evidence-root", original)
        if original.exists() and original.is_dir() and staged.exists() and is_relative_to(staged.resolve(), original.resolve()):
            warn("staged-output-under-evidence-root", staged)
        if original.exists() and original.is_file() and original.stat().st_size == 0:
            warn("zero-byte-source", original)
    except OSError:
        warn("source-path-stat-failed", original)
    return warnings


def build_evidence_contamination_warnings(connection: sqlite3.Connection, case_id: str) -> dict[str, object]:
    rows = connection.execute(
        """
        SELECT citation_id, original_path, staged_path
        FROM evidence_source
        WHERE case_id = ?
        ORDER BY id ASC
        """,
        (case_id,),
    ).fetchall()
    metadata_rows = connection.execute(
        """
        SELECT * FROM acquisition_metadata
        WHERE case_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (case_id,),
    ).fetchall()
    metadata_records = [acquisition_metadata_to_dict(row) for row in metadata_rows]
    metadata_by_source = {
        str(record.get("evidence_source_citation_id") or ""): record
        for record in metadata_records
        if str(record.get("evidence_source_citation_id") or "")
    }
    warnings = [
        warning
        for row in rows
        for warning in _source_warnings(row, metadata_by_source.get(str(row["citation_id"]), {}))
    ]
    return {
        "status": "warnings-present" if warnings else "no-obvious-contamination",
        "summary": {"warning_count": len(warnings)},
        "warnings": warnings,
        "validation_assessment": {
            "write_blocker_integration": "not-connected",
            "review_required": bool(warnings),
            "checks": [
                "rapidtriage-output-inside-evidence-root",
                "staged-output-under-evidence-root",
                "zero-byte-source",
                "source-path-stat-failed",
                "writable-source-permission",
                "acquisition-metadata-missing-for-evidence-source",
                "write-blocker-missing-for-evidence-source",
            ],
        },
        "guidance": "Use write-blocked sources and keep RapidTriage outputs outside evidence roots whenever possible.",
    }


def is_relative_to(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False
