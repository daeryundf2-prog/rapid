"""Where a report item comes from: source path, locator, hashes, parser and review state."""

from __future__ import annotations

from collections.abc import Mapping

from ..helpers import stable_payload_sha256


def build_report_item_provenance(enriched: Mapping[str, object], review: Mapping[str, object]) -> dict[str, object]:
    source_reference = enriched.get("source_reference") if isinstance(enriched.get("source_reference"), Mapping) else {}
    metadata = enriched.get("metadata") if isinstance(enriched.get("metadata"), Mapping) else {}
    hashes = source_reference.get("source_hashes") if isinstance(source_reference.get("source_hashes"), Mapping) else {}
    record_hashes = source_reference.get("record_hashes") if isinstance(source_reference.get("record_hashes"), Mapping) else {}
    provenance = {
        "target_citation_id": str(enriched.get("citation_id") or ""),
        "review_citation_id": str(review.get("citation_id") or ""),
        "source_path": str(source_reference.get("path") or enriched.get("path") or ""),
        "source_citation_package_hash": str(source_reference.get("source_citation_package_hash") or ""),
        "source_read_citation_id": str(source_reference.get("source_read_citation_id") or ""),
        "source_read_citation_text": str(source_reference.get("source_read_citation_text") or ""),
        "source_locator": dict(source_reference.get("source_locator"))
        if isinstance(source_reference.get("source_locator"), Mapping)
        else {},
        "source_viewer_locator": dict(source_reference.get("source_viewer_locator"))
        if isinstance(source_reference.get("source_viewer_locator"), Mapping)
        else {},
        "source_locator_hash": str(source_reference.get("source_locator_hash") or ""),
        "row_citation_hash": str(source_reference.get("row_citation_hash") or ""),
        "parser_manifest_hashes": dict(source_reference.get("parser_manifest_hashes"))
        if isinstance(source_reference.get("parser_manifest_hashes"), Mapping)
        else {},
        "hashes": dict(hashes),
        "record_hashes": dict(record_hashes),
        "parser": str(source_reference.get("parser") or metadata.get("parser") or ""),
        "parser_version": str(source_reference.get("parser_version") or metadata.get("parser_version") or ""),
        "parser_confidence": source_reference.get("parser_confidence") or metadata.get("parser_confidence"),
        "record_offset": source_reference.get("record_offset"),
        "source_index": source_reference.get("source_index"),
        "review_status": str(review.get("status") or ""),
        "verification_status": str(review.get("verification_status") or ""),
        "reportability": str(source_reference.get("reportability") or metadata.get("reportability") or ""),
        "evidence_strength": str(source_reference.get("evidence_strength") or metadata.get("evidence_strength") or ""),
    }
    return {**provenance, "provenance_row_hash": stable_payload_sha256(provenance)}
