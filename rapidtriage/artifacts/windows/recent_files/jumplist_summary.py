"""Evidence summary, structure checks and confidence of Jump List rows."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from .cfb import CFB_SIGNATURE


def jumplist_evidence(
    path: Path,
    artifact_type: str,
    data: bytes,
    stream_summaries: Sequence[dict[str, object]],
    destinations: Sequence[dict[str, object]],
    destlist_metadata: dict[str, object],
) -> dict[str, object]:
    return {
        "container": {
            "application_id_hash": path.stem.split(".", 1)[0],
            "kind": "automatic" if artifact_type == "jumplist-automatic" else "custom",
            "container_hint": "ole-compound-file" if data.startswith(CFB_SIGNATURE) else "custom-binary",
            "ole_stream_count": len(stream_summaries),
            "stream_names": [str(item.get("name") or "") for item in stream_summaries],
        },
        "destlist": {
            "parse_status": destlist_metadata.get("destlist_parse_status", ""),
            "declared_entry_count": destlist_metadata.get("destlist_declared_entry_count", 0),
            "candidate_count": destlist_metadata.get("destlist_entry_candidate_count", 0),
            "unlinked_entry_candidate_count": destlist_metadata.get("destlist_unlinked_entry_candidate_count", 0),
            "deleted_or_unlinked_entry_review_status": destlist_metadata.get(
                "destlist_deleted_or_unlinked_entry_review_status",
                "",
            ),
            "unlinked_entry_candidates": list(destlist_metadata.get("destlist_unlinked_entry_candidates") or [])[:10],
            "validation_checks": dict(destlist_metadata.get("destlist_validation_checks") or {}),
        },
        "destinations": [
            {
                "target_path": str(destination.get("target_path") or ""),
                "stream_path": str(destination.get("stream_path") or ""),
                "lnk_offset": destination.get("lnk_offset", 0),
                "has_tracker_data": bool(destination.get("has_tracker_data")),
                "destlist_entry_offset_candidate": destination.get("destlist_entry_offset_candidate"),
                "destlist_layout_candidate": destination.get("destlist_layout_candidate", ""),
                "destlist_validation_status": destination.get("destlist_validation_status", ""),
                "filetime_candidates": list(destination.get("destlist_filetime_candidates") or [])[:4],
            }
            for destination in destinations[:50]
        ],
        "review_guidance": [
            "compare target_path with DestList path candidate and LNK stream path",
            "verify application ID mapping before attributing the source application",
            "treat deleted DestList entries as unsupported until slack recovery is validated",
        ],
    }


def jumplist_validation_checks(
    data: bytes,
    ole_streams: Sequence[dict[str, object]],
    destinations: Sequence[dict[str, object]],
    destlist_metadata: dict[str, object],
) -> dict[str, object]:
    destlist_checks = destlist_metadata.get("destlist_validation_checks")
    return {
        "is_ole_compound": data.startswith(CFB_SIGNATURE),
        "ole_streams_recovered": len(ole_streams),
        "embedded_lnk_destinations_recovered": len(destinations),
        "has_destlist_stream": bool(destlist_checks.get("has_destlist_stream")) if isinstance(destlist_checks, dict) else False,
        "destlist_candidate_decoding_available": destlist_metadata.get("destlist_parse_status") == "parsed-candidate",
        "requires_external_validation": True,
    }


def jumplist_parser_confidence(destinations: Sequence[dict[str, object]], destlist_metadata: dict[str, object]) -> float:
    confidence = 0.45
    if destinations:
        confidence += 0.2
    if destlist_metadata.get("destlist_parse_status") == "parsed-candidate":
        confidence += 0.1
    return min(confidence, 0.78)
