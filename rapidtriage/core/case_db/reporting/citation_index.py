"""Report citation index: the review decision and the source record of every report item."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..helpers import stable_payload_sha256
from ..review import build_source_review_handoff, source_citation_package_hash
from .candidate_citations import citation_source_reference_has_hash


def build_report_citation_index(items: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    citations: dict[str, dict[str, object]] = {}
    for item in items:
        review_id = str(item.get("review_citation_id") or "")
        target_id = str(item.get("target_citation_id") or "")
        if review_id:
            citations[review_id] = {
                "citation_id": review_id,
                "role": "review-decision",
                "target_type": str(item.get("target_type") or ""),
                "target_id": str(item.get("target_id") or ""),
                "title": str(item.get("title") or ""),
                "copy_safe_citation": copy_safe_report_citation(
                    citation_id=review_id,
                    role="review-decision",
                    item=item,
                ),
                "source_viewer_locator": report_citation_source_viewer_locator(
                    citation_id=review_id,
                    role="review-decision",
                    item=item,
                ),
                "report_use": "cite-review-decision-with-source-record",
            }
        if target_id:
            source_reference = item.get("source_reference") if isinstance(item.get("source_reference"), Mapping) else {}
            source_package = item.get("source_citation_package") if isinstance(item.get("source_citation_package"), Mapping) else {}
            citations[target_id] = {
                "citation_id": target_id,
                "role": "source-record",
                "target_type": str(item.get("target_type") or ""),
                "target_id": str(item.get("target_id") or ""),
                "title": str(item.get("title") or ""),
                "path": str(item.get("path") or ""),
                "source_reference": source_reference,
                "source_citation_package_hash": source_citation_package_hash(source_package),
                "source_review_handoff": build_source_review_handoff(source_package),
                "source_hash_status": "present" if citation_source_reference_has_hash(source_reference) else "missing",
                "parser_version_status": "present" if source_reference.get("parser_version") else "missing",
                "copy_safe_citation": copy_safe_report_citation(
                    citation_id=target_id,
                    role="source-record",
                    item=item,
                ),
                "source_viewer_locator": report_citation_source_viewer_locator(
                    citation_id=target_id,
                    role="source-record",
                    item=item,
                ),
                "report_use": "cite-source-record-with-review-decision",
            }
    return [attach_citation_row_hash(citations[key]) for key in sorted(citations)]


def attach_citation_row_hash(citation: Mapping[str, object]) -> dict[str, object]:
    row = dict(citation)
    row_core = {
        "citation_id": str(row.get("citation_id") or ""),
        "role": str(row.get("role") or ""),
        "target_type": str(row.get("target_type") or ""),
        "target_id": str(row.get("target_id") or ""),
        "path": str(row.get("path") or ""),
        "source_hash_status": str(row.get("source_hash_status") or ""),
        "parser_version_status": str(row.get("parser_version_status") or ""),
        "copy_safe_citation": str(row.get("copy_safe_citation") or ""),
    }
    row["citation_row_hash"] = stable_payload_sha256(row_core)
    return row


def report_citation_source_viewer_locator(*, citation_id: str, role: str, item: Mapping[str, object]) -> dict[str, object]:
    source_reference = item.get("source_reference") if isinstance(item.get("source_reference"), Mapping) else {}
    upstream_locator = (
        dict(source_reference.get("source_viewer_locator"))
        if isinstance(source_reference.get("source_viewer_locator"), Mapping)
        else {}
    )
    return {
        "viewer": "report-citation-source",
        "open_action": "open-report-citation",
        "citation_id": citation_id,
        "role": role,
        "target_type": str(item.get("target_type") or ""),
        "target_id": str(item.get("target_id") or ""),
        "path": str(source_reference.get("path") or item.get("path") or ""),
        "parser": str(source_reference.get("parser") or ""),
        "parser_version": str(source_reference.get("parser_version") or ""),
        "upstream_source_viewer_locator": upstream_locator,
        "parser_manifest_hashes": dict(source_reference.get("parser_manifest_hashes"))
        if isinstance(source_reference.get("parser_manifest_hashes"), Mapping)
        else {},
    }


def copy_safe_report_citation(*, citation_id: str, role: str, item: Mapping[str, object]) -> str:
    source_reference = item.get("source_reference") if isinstance(item.get("source_reference"), Mapping) else {}
    hashes = source_reference.get("source_hashes") if isinstance(source_reference.get("source_hashes"), Mapping) else {}
    record_hashes = source_reference.get("record_hashes") if isinstance(source_reference.get("record_hashes"), Mapping) else {}
    sha256 = str(hashes.get("sha256") or record_hashes.get("sha256") or "")
    parser = str(source_reference.get("parser") or "")
    parser_version = str(source_reference.get("parser_version") or "")
    parts = [
        f"citation_id={citation_id}",
        f"role={role}",
        f"target={item.get('target_type', '')}:{item.get('target_id', '')}",
        f"title={item.get('title', '')}",
        f"path={source_reference.get('path') or item.get('path') or ''}",
    ]
    if sha256:
        parts.append(f"sha256={sha256}")
    if parser or parser_version:
        parts.append(f"parser={parser} {parser_version}".strip())
    return "; ".join(str(part) for part in parts if str(part).strip())
