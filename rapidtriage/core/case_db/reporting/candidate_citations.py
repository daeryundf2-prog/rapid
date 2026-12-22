"""Citation readiness of each report candidate."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..helpers import stable_payload_sha256


def attach_report_citation_profile(item: Mapping[str, object]) -> dict[str, object]:
    enriched = dict(item)
    enriched["report_citation_profile"] = build_report_candidate_citation_profile(enriched)
    return enriched


def build_report_candidate_citation_profile(item: Mapping[str, object]) -> dict[str, object]:
    review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
    source_reference = item.get("source_reference") if isinstance(item.get("source_reference"), Mapping) else {}
    metadata = item.get("metadata") if isinstance(item.get("metadata"), Mapping) else {}
    validation = item.get("validation_assessment") if isinstance(item.get("validation_assessment"), Mapping) else {}
    legal_limitations = item.get("legal_limitations") if isinstance(item.get("legal_limitations"), Sequence) and not isinstance(item.get("legal_limitations"), (str, bytes, bytearray)) else []
    review_citation_id = str(item.get("review_citation_id") or "")
    target_citation_id = str(item.get("target_citation_id") or "")
    source_path = str(source_reference.get("path") or metadata.get("source_path") or item.get("path") or "")
    parser = str(source_reference.get("parser") or metadata.get("parser") or "")
    parser_version = str(source_reference.get("parser_version") or metadata.get("parser_version") or "")
    parser_confidence = (
        validation.get("parser_confidence")
        if "parser_confidence" in validation
        else source_reference.get("parser_confidence") or metadata.get("parser_confidence")
    )
    locator_fields = {
        "record_offset": source_reference.get("record_offset") if source_reference.get("record_offset") is not None else metadata.get("record_offset"),
        "source_index": source_reference.get("source_index") if source_reference.get("source_index") is not None else metadata.get("source_index"),
        "line": source_reference.get("line") if source_reference.get("line") is not None else metadata.get("line"),
        "row_id": source_reference.get("row_id") if source_reference.get("row_id") is not None else metadata.get("row_id"),
        "table": source_reference.get("table") or metadata.get("table") or "",
    }
    has_locator = any(value not in (None, "") for value in locator_fields.values())
    has_source_hash = citation_source_reference_has_hash(source_reference)
    has_parser_identity = bool(parser and parser_version)
    has_confidence = parser_confidence is not None and str(parser_confidence) != ""
    review_status = str(review.get("status") or "unreviewed")
    verification_status = str(review.get("verification_status") or "unverified")
    blockers: list[str] = []
    if not review_citation_id:
        blockers.append("report-candidate-review-citation-missing")
    if not target_citation_id:
        blockers.append("report-candidate-source-citation-missing")
    if not source_path:
        blockers.append("report-candidate-source-path-missing")
    if not has_source_hash:
        blockers.append("report-candidate-source-hash-missing")
    if not has_parser_identity:
        blockers.append("report-candidate-parser-id-version-missing")
    if not has_locator:
        blockers.append("report-candidate-source-pointer-missing")
    if review_status == "unreviewed":
        blockers.append("report-candidate-review-status-unset")
    if verification_status in {"", "unverified"}:
        blockers.append("report-candidate-source-verification-unset")
    if not has_confidence:
        blockers.append("report-candidate-parser-confidence-missing")
    if not legal_limitations:
        blockers.append("report-candidate-legal-limitation-missing")
    blockers.append("trusted-citation-index-diff-is-required-before-commercial-claim")
    profile_core = {
        "profile_version": "report-candidate-citation-profile-v1",
        "item_number": 21,
        "gap_id": "#21",
        "review_citation_id": review_citation_id,
        "target_citation_id": target_citation_id,
        "citation_pair_available": bool(review_citation_id and target_citation_id),
        "target_type": str(item.get("target_type") or ""),
        "target_id": str(item.get("target_id") or ""),
        "source_path": source_path,
        "source_hash_status": "present" if has_source_hash else "missing",
        "parser": parser,
        "parser_version": parser_version,
        "parser_identity_status": "present" if has_parser_identity else "missing",
        "source_locator_status": "present" if has_locator else "missing",
        "source_locator": locator_fields,
        "review_status": review_status,
        "verification_status": verification_status,
        "include_in_report": bool(review.get("include_in_report")),
        "parser_confidence": parser_confidence,
        "parser_confidence_status": "present" if has_confidence else "missing",
        "legal_limitation_status": "present" if legal_limitations else "missing",
        "legal_limitation_count": len(legal_limitations),
        "ready_for_report_export": bool(
            review_citation_id
            and target_citation_id
            and source_path
            and has_parser_identity
            and review_status != "unreviewed"
            and legal_limitations
        ),
        "ready_for_court_report": False,
        "blockers": blockers,
        "required_before_final_report": [
            "verify source hash or record hash against the original evidence source",
            "verify parser ID/version/confidence and known limitations",
            "confirm source locator opens the same row/offset/table in the source viewer",
            "attach trusted citation-index diff and reviewer sign-off before exhibit packaging",
        ],
    }
    return {
        **profile_core,
        "profile_hash": stable_payload_sha256(profile_core),
    }


def build_report_citation_workflow_summary(items: Sequence[Mapping[str, object]]) -> dict[str, object]:
    profiles = [
        item.get("report_citation_profile")
        for item in items
        if isinstance(item.get("report_citation_profile"), Mapping)
    ]
    unique_blockers = sorted(
        {
            str(blocker)
            for profile in profiles
            for blocker in profile.get("blockers", [])
            if str(blocker)
        }
    )
    return {
        "profile_version": "report-citation-workflow-summary-v1",
        "item_number": 21,
        "gap_id": "#21",
        "report_candidate_count": len(items),
        "profile_count": len(profiles),
        "ready_for_report_export_count": sum(1 for profile in profiles if profile.get("ready_for_report_export")),
        "source_path_count": sum(1 for profile in profiles if profile.get("source_path")),
        "source_hash_present_count": sum(1 for profile in profiles if profile.get("source_hash_status") == "present"),
        "parser_identity_count": sum(1 for profile in profiles if profile.get("parser_identity_status") == "present"),
        "source_locator_count": sum(1 for profile in profiles if profile.get("source_locator_status") == "present"),
        "confidence_count": sum(1 for profile in profiles if profile.get("parser_confidence_status") == "present"),
        "legal_limitation_count": sum(1 for profile in profiles if profile.get("legal_limitation_status") == "present"),
        "blocker_count": sum(len(profile.get("blockers", [])) for profile in profiles),
        "unique_blockers": unique_blockers,
        "commercial_claim_allowed": False,
    }


def citation_source_reference_has_hash(source_reference: Mapping[str, object]) -> bool:
    source_hashes = source_reference.get("source_hashes") if isinstance(source_reference.get("source_hashes"), Mapping) else {}
    record_hashes = source_reference.get("record_hashes") if isinstance(source_reference.get("record_hashes"), Mapping) else {}
    return bool(source_hashes.get("sha256") or record_hashes.get("sha256"))
