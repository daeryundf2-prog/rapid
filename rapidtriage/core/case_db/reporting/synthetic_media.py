"""Roll-up of synthetic-media (deepfake-lens) artifacts for the report."""

from __future__ import annotations

import sqlite3

from ....artifacts.synthetic_media import (
    SYNTHETIC_MEDIA_SCORE_GUIDANCE,
    SYNTHETIC_MEDIA_SCORE_SEMANTICS,
)
from ..helpers import (
    artifact_details,
    optional_float,
    parse_json_object,
    stable_payload_sha256,
)
from ..schema import artifact_data_select_sql, artifact_row_data_json


def build_synthetic_media_summary(
    connection: sqlite3.Connection,
    case_id: str,
) -> dict[str, object]:
    """Aggregate synthetic-media (deepfake-lens) artifacts for report roll-up.

    Scores are prioritization signals only: this summary orders review work and
    must never be presented as proof that media is or is not synthetic.
    """
    rows = connection.execute(
        f"""
        SELECT citation_id, artifact_type, {artifact_data_select_sql(connection)}
        FROM artifact
        WHERE case_id = ? AND artifact_type LIKE 'synthetic-media-%'
        ORDER BY id ASC
        """,
        (case_id,),
    ).fetchall()
    artifact_type_counts: dict[str, int] = {}
    band_counts: dict[str, int] = {}
    scan_status_counts: dict[str, int] = {}
    scores: list[float] = []
    high_band_citations: set[str] = set()
    limitations: set[str] = set()
    next_checks: set[str] = set()
    scanned_file_count = 0
    scan_error_count = 0
    provider_unavailable = False
    for row in rows:
        artifact_type = str(row["artifact_type"] or "")
        artifact_type_counts[artifact_type] = artifact_type_counts.get(artifact_type, 0) + 1
        details = artifact_details(parse_json_object(artifact_row_data_json(row)))
        scan_status = str(details.get("scan_status") or "")
        if scan_status:
            scan_status_counts[scan_status] = scan_status_counts.get(scan_status, 0) + 1
        if artifact_type == "synthetic-media-scan-status":
            provider_unavailable = True
            continue
        if artifact_type == "synthetic-media-scan-summary":
            continue
        if artifact_type == "synthetic-media-scan-error" or scan_status == "error":
            scan_error_count += 1
            continue
        scanned_file_count += 1
        score = optional_float(details.get("score"))
        if score is not None:
            scores.append(score)
        band = str(details.get("band") or "").lower()
        if band:
            band_counts[band] = band_counts.get(band, 0) + 1
        if band in {"high", "critical"} or (score is not None and score >= 70):
            citation_id = str(row["citation_id"] or "")
            if citation_id:
                high_band_citations.add(citation_id)
        for key, bucket in (("limitations", limitations), ("next_checks", next_checks)):
            values = details.get(key)
            if isinstance(values, list):
                for item in values:
                    if isinstance(item, str) and item:
                        bucket.add(item)
    summary_core = {
        "profile_version": "synthetic-media-summary-v1",
        "artifact_count": len(rows),
        "scanned_file_count": scanned_file_count,
        "scan_error_count": scan_error_count,
        "provider_unavailable": provider_unavailable,
        "artifact_type_counts": dict(sorted(artifact_type_counts.items())),
        "band_counts": dict(sorted(band_counts.items())),
        "scan_status_counts": dict(sorted(scan_status_counts.items())),
        "scored_file_count": len(scores),
        "max_score": max(scores) if scores else None,
        "high_band_count": len(high_band_citations),
        "high_band_citations": sorted(high_band_citations),
        "limitations": sorted(limitations)[:10],
        "next_checks": sorted(next_checks)[:10],
        "score_semantics": SYNTHETIC_MEDIA_SCORE_SEMANTICS,
        "score_guidance": SYNTHETIC_MEDIA_SCORE_GUIDANCE,
        "validation_required": bool(scores or scan_error_count),
        "commercial_claim_allowed": False,
    }
    return {**summary_core, "summary_hash": stable_payload_sha256(summary_core)}
