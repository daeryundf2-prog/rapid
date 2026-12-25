"""Chain of custody: evidence sources, handling events and their hashes."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping, Sequence

from ..constants import AUDIT_HEAD_ACTION
from ..helpers import optional_int, stable_payload_sha256


def build_custody_workflow(connection: sqlite3.Connection, case_id: str) -> dict[str, object]:
    evidence_rows = connection.execute(
        """
        SELECT citation_id, display_name, source_type, original_path, staged_path,
               size_bytes, hash_sha256, status, added_at
        FROM evidence_source
        WHERE case_id = ?
        ORDER BY id ASC
        """,
        (case_id,),
    ).fetchall()
    audit_rows = connection.execute(
        """
        SELECT citation_id, actor, action, target_type, target_id, timestamp, result
        FROM audit_event
        WHERE case_id = ? AND action != ?
        ORDER BY timestamp ASC, id ASC
        """,
        # WHY: a recorded head is no evidence handling; audit_integrity.recorded_heads lists it.
        (case_id, AUDIT_HEAD_ACTION),
    ).fetchall()
    evidence_sources = [
        {
            "citation_id": str(row["citation_id"]),
            "display_name": str(row["display_name"] or ""),
            "source_type": str(row["source_type"] or ""),
            "original_path": str(row["original_path"] or ""),
            "staged_path": str(row["staged_path"] or ""),
            "size_bytes": optional_int(row["size_bytes"]),
            "sha256": str(row["hash_sha256"] or ""),
            "status": str(row["status"] or ""),
            "added_at": str(row["added_at"] or ""),
        }
        for row in evidence_rows
    ]
    evidence_sources = [attach_custody_row_hash(item, row_type="evidence_source") for item in evidence_sources]
    custody_events = [
        {
            "citation_id": str(row["citation_id"]),
            "actor": str(row["actor"] or ""),
            "action": str(row["action"] or ""),
            "target_type": str(row["target_type"] or ""),
            "target_id": str(row["target_id"] or ""),
            "timestamp": str(row["timestamp"] or ""),
            "result": str(row["result"] or ""),
        }
        for row in audit_rows
    ]
    custody_events = [attach_custody_row_hash(item, row_type="custody_event") for item in custody_events]
    event_stage_counts = custody_event_stage_counts(custody_events)
    return {
        "status": "case-db-custody-export",
        "summary": {
            "evidence_source_count": len(evidence_sources),
            "custody_event_count": len(custody_events),
        },
        "evidence_sources": evidence_sources,
        "custody_events": custody_events,
        "event_stage_counts": event_stage_counts,
        "missing_stage_names": [stage for stage, count in event_stage_counts.items() if count == 0],
        "custody_manifest_hash": stable_payload_sha256(
            {
                "evidence_source_hashes": [item["custody_row_hash"] for item in evidence_sources],
                "custody_event_hashes": [item["custody_row_hash"] for item in custody_events],
            }
        ),
        "limitations": [
            "This is a Case DB custody export; acquisition device/write-blocker metadata must be recorded separately when available.",
            "Original evidence images are not copied into report exports.",
        ],
    }


def attach_custody_row_hash(row: Mapping[str, object], *, row_type: str) -> dict[str, object]:
    output = dict(row)
    # WHY: every field of an exported evidence record is hashed (its size, name and time too), so none can change under an unchanged digest.
    source_fields = ("display_name", "source_type", "staged_path", "size_bytes", "added_at")
    hash_core = {
        **({field: row.get(field) for field in source_fields} if row_type == "evidence_source" else {}),
        "row_type": row_type,
        "citation_id": str(row.get("citation_id") or ""),
        "actor": str(row.get("actor") or ""),
        "action": str(row.get("action") or ""),
        "target_type": str(row.get("target_type") or ""),
        "target_id": str(row.get("target_id") or ""),
        "timestamp": str(row.get("timestamp") or ""),
        "sha256": str(row.get("sha256") or ""),
        "status": str(row.get("status") or ""),
        "original_path": str(row.get("original_path") or ""),
        "result": str(row.get("result") or ""),
    }
    output["custody_row_hash"] = hashlib.sha256(
        json.dumps(hash_core, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")
    ).hexdigest()
    return output


def custody_event_stage_counts(custody_events: Sequence[Mapping[str, object]]) -> dict[str, int]:
    stages = {"acquisition": 0, "transfer": 0, "review": 0, "export": 0, "report": 0}
    for event in custody_events:
        # WHY: only the recorded action says what happened; a target path such as "C:/Users/mark/export" is no evidence of a stage.
        text = str(event.get("action") or "").lower()
        if any(token in text for token in ("acquisition", "acquire", "evidence_source", "import", "ingest")):
            stages["acquisition"] += 1
        if any(token in text for token in ("transfer", "handoff", "receipt", "custody")):
            stages["transfer"] += 1
        if any(token in text for token in ("review", "mark", "tag", "note")):
            stages["review"] += 1
        if any(token in text for token in ("export", "bundle", "exhibit")):
            stages["export"] += 1
        if any(token in text for token in ("report", "citation")):
            stages["report"] += 1
    return stages
