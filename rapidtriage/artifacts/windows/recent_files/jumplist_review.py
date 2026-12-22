"""Evidence summary, accuracy gates, depth manifest and reportability of Jump List rows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.forensic_accuracy import build_accuracy_gate
from .cfb import CFB_SIGNATURE
from .constants import (
    JUMPLIST_CAPABILITIES,
    JUMPLIST_COMMERCIAL_BLOCKERS,
    PARSER_VERSION,
    QC_PREP_JUMPLIST_ITEM,
)
from .values import recent_stable_sha256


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
                "destlist_entry_citation_hash": (
                    destination.get("destlist_entry_citation", {}).get("citation_hash")
                    if isinstance(destination.get("destlist_entry_citation"), Mapping)
                    else ""
                ),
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


def jumplist_destlist_depth_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    report_grade = (
        details.get("recent_report_grade_assessment")
        if isinstance(details.get("recent_report_grade_assessment"), Mapping)
        else {}
    )
    evidence = details.get("jumplist_evidence") if isinstance(details.get("jumplist_evidence"), Mapping) else {}
    container = evidence.get("container") if isinstance(evidence.get("container"), Mapping) else {}
    destlist = evidence.get("destlist") if isinstance(evidence.get("destlist"), Mapping) else {}
    destinations = [item for item in details.get("destinations") or [] if isinstance(item, Mapping)]
    destlist_checks = (
        details.get("destlist_validation_checks")
        if isinstance(details.get("destlist_validation_checks"), Mapping)
        else {}
    )
    reportability = jumplist_reportability_decision(report_grade, details)
    source = {
        "source_path": str(details.get("source_path") or ""),
        "source_sha256": str(hashes.get("sha256") or ""),
        "artifact_type": str(details.get("artifact_type") or ""),
        "application_id_hash": str(details.get("application_id_hash") or ""),
        "jumplist_kind": str(details.get("jumplist_kind") or ""),
    }
    container_identity = {
        "container_hint": str(details.get("container_hint") or ""),
        "ole_parse_status": str(details.get("ole_parse_status") or ""),
        "ole_stream_count": int(details.get("ole_stream_count") or 0),
        "stream_names": list(container.get("stream_names") or [])[:50],
        "destination_count": int(details.get("destination_count") or 0),
        "destination_stream_count": int(details.get("destination_stream_count") or 0),
    }
    manifest_payload = {
        "manifest_version": "jumplist-destlist-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-011-015",
        "item_number": 14,
        "qc_prep_item_number": QC_PREP_JUMPLIST_ITEM,
        "qc_prep_item_goal": "Deepen JumpList DestList, CFB/OLE stream, AppID mapping, deleted entry recovery, and embedded LNK linkage.",
        "gap_id": "#14",
        "artifact_type": str(details.get("artifact_type") or ""),
        "qc_prep_contract": {
            "implemented": [
                "CFB/OLE stream inventory with bounded stream limits",
                "DestList header and entry candidate parsing",
                "embedded LNK destination extraction and linkage candidates",
                "AppID hash provenance and deleted/unlinked entry warning",
                "trusted JLECmd/LECmd-style DestList diff helper",
            ],
            "usable_outputs": ["jumplist-automatic", "jumplist-custom"],
            "validated_by_current_tests": [
                "DestList linked destination fixture",
                "unlinked/deleted entry review-only candidate fixture",
                "trusted JumpList diff pass",
                "DestList offset mismatch blocking",
            ],
            "not_report_grade_until": [
                "OS-version-specific DestList field semantics are validated",
                "AppID hash mapping database is attached",
                "deleted/unlinked entry recovery is known-answer validated",
                "embedded LNK and DestList entries are diffed against trusted parser output",
            ],
        },
        "source": source,
        "container_identity": container_identity,
        "container_identity_hash": recent_stable_sha256(container_identity),
        "destlist_decoding": {
            "parse_status": str(details.get("destlist_parse_status") or ""),
            "stream_count": int(details.get("destlist_stream_count") or 0),
            "declared_entry_count_candidates": list(details.get("destlist_declared_entry_count_candidates") or [])[:10],
            "entry_candidate_count": int(details.get("destlist_entry_candidate_count") or 0),
            "unlinked_entry_candidate_count": int(details.get("destlist_unlinked_entry_candidate_count") or 0),
            "deleted_or_unlinked_entry_review_status": str(
                details.get("destlist_deleted_or_unlinked_entry_review_status") or ""
            ),
            "has_destlist_stream": bool(destlist_checks.get("has_destlist_stream")),
            "declared_count_matches_candidates": bool(destlist_checks.get("declared_count_matches_candidates")),
            "report_grade": bool(destlist_checks.get("report_grade")),
            "os_version_semantics_validated": False,
            "deleted_entry_recovery_validated": bool(JUMPLIST_CAPABILITIES["destlist_deleted_entry_recovery"]),
            "account_metadata_decoded": bool(JUMPLIST_CAPABILITIES["destlist_account_metadata_decode"]),
        },
        "destination_linkage": {
            "destination_count": len(destinations),
            "linked_lnk_stream_count": sum(1 for item in destinations if item.get("stream_path")),
            "target_paths": [str(item.get("target_path") or "") for item in destinations if item.get("target_path")][:50],
            "linked_destlist_candidate_count": sum(
                1 for item in destinations if str(item.get("destlist_validation_status") or "") == "candidate-linked-lnk-stream"
            ),
            "destination_preview": [
                {
                    "target_path": str(item.get("target_path") or ""),
                    "stream_path": str(item.get("stream_path") or ""),
                    "destlist_entry_index_candidate": item.get("destlist_entry_index_candidate", ""),
                    "destlist_entry_offset_candidate": item.get("destlist_entry_offset_candidate", ""),
                    "destlist_layout_candidate": str(item.get("destlist_layout_candidate") or ""),
                    "destlist_validation_status": str(item.get("destlist_validation_status") or ""),
                    "destlist_entry_citation_hash": (
                        item.get("destlist_entry_citation", {}).get("citation_hash")
                        if isinstance(item.get("destlist_entry_citation"), Mapping)
                        else ""
                    ),
                    "has_tracker_data": bool(item.get("has_tracker_data")),
                }
                for item in destinations[:25]
            ],
        },
        "appid_mapping": {
            "application_id_hash": str(details.get("application_id_hash") or ""),
            "application_name_mapping_available": bool(JUMPLIST_CAPABILITIES["appid_hash_mapping"]),
            "blocker": "application-id-hash-to-application-name-map-not-bundled",
        },
        "citation_refs": [
            {
                "kind": "jumplist-source-container",
                "source_path": str(details.get("source_path") or ""),
                "source_sha256": str(hashes.get("sha256") or ""),
            },
            {
                "kind": "jumplist-cfb-stream-inventory",
                "ole_stream_count": int(details.get("ole_stream_count") or 0),
                "stream_names": list(container.get("stream_names") or [])[:50],
            },
            {
                "kind": "jumplist-destlist-candidates",
                "parse_status": str(destlist.get("parse_status") or details.get("destlist_parse_status") or ""),
                "candidate_count": int(destlist.get("candidate_count") or details.get("destlist_entry_candidate_count") or 0),
                "unlinked_entry_candidate_count": int(destlist.get("unlinked_entry_candidate_count") or 0),
            },
            {
                "kind": "jumplist-embedded-lnk-destinations",
                "destination_count": len(destinations),
            },
            {
                "kind": "jumplist-appid-hash",
                "application_id_hash": str(details.get("application_id_hash") or ""),
                "mapping_available": bool(JUMPLIST_CAPABILITIES["appid_hash_mapping"]),
            },
        ],
        "reportability": {
            "allowed_use": reportability["allowed_use"],
            "decision": reportability["decision"],
            "report_grade_ready": bool(report_grade.get("report_grade_ready")),
            "commercial_grade_ready": False,
            "destlist_semantics_final": False,
            "deleted_entries_recovered": False,
            "blockers": reportability["blockers"],
        },
        "required_before_commercial_grade": [
            "validate OS-version-specific DestList header and entry field semantics",
            "attach AppID hash to application-name mapping provenance",
            "validate deleted/unlinked entry recovery against slack/known-answer corpus",
            "diff embedded LNK and DestList entries against JLECmd/LECmd output",
        ],
    }
    manifest_payload["manifest_sha256"] = recent_stable_sha256(manifest_payload)
    return manifest_payload


def jumplist_analyst_review_profile(details: Mapping[str, object]) -> dict[str, object]:
    report_grade = (
        details.get("recent_report_grade_assessment")
        if isinstance(details.get("recent_report_grade_assessment"), Mapping)
        else {}
    )
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    destinations = [item for item in details.get("destinations") or [] if isinstance(item, Mapping)]
    source_values = {
        "application_id_hash": str(details.get("application_id_hash") or ""),
        "jumplist_kind": str(details.get("jumplist_kind") or ""),
        "destination_count": int(details.get("destination_count") or 0),
        "destlist_parse_status": str(details.get("destlist_parse_status") or ""),
        "target_paths": [str(item.get("target_path") or "") for item in destinations if item.get("target_path")][:25],
    }
    failed_checks = sorted(str(key) for key, value in validation_checks.items() if not bool(value))
    blockers = sorted(
        set(str(item) for item in report_grade.get("blockers", []) if str(item))
        | set(JUMPLIST_COMMERCIAL_BLOCKERS)
    )
    return {
        "profile_version": "jumplist-analyst-review-profile-v1",
        "artifact_type": str(details.get("artifact_type") or ""),
        "severity": "medium" if destinations else "info",
        "summary": "JumpList recent-destination pivot with OLE stream, DestList, and embedded LNK context.",
        "evidence_interpretation": "recent destination/container evidence; DestList fields remain candidate-level until version validation",
        "not_proof_of": ["file opened by a specific user without account/context validation", "final DestList semantics", "deleted entry recovery"],
        "analyst_questions": [
            "Which application does the AppID hash map to, and is that mapping documented?",
            "Do embedded LNK targets match DestList entry candidates?",
            "Does JLECmd/LECmd confirm the same destinations and MRU/pin semantics?",
        ],
        "primary_pivots": ["application_id_hash", "jumplist_kind", "destination_count", "destlist_parse_status", "target_paths"],
        "source_field_values": {key: value for key, value in source_values.items() if value not in ("", None, [], {})},
        "correlation_targets": ["LNK viewer", "MFT", "USN", "ShellBags", "Windows Search", "Application activity"],
        "risk_tags": ["recent-destination", "destlist-validation-required"],
        "validation_required": bool(report_grade.get("status") != "report-grade-ready" or failed_checks),
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "report_guidance": (
            "Use JumpList rows as recent-destination review leads. Final MRU, pin, account, or deleted-entry claims require "
            "dedicated parser diff and OS-version-specific DestList validation."
        ),
    }


def jumplist_core_accuracy_gates(details: dict[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), dict) else {}
    destlist_metadata = (
        details.get("destlist_metadata") if isinstance(details.get("destlist_metadata"), dict) else {}
    )
    destinations = [item for item in details.get("destinations") or [] if isinstance(item, dict)]
    trusted_diff = (
        details.get("jumplist_trusted_diff")
        if isinstance(details.get("jumplist_trusted_diff"), Mapping)
        else {}
    )
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"app_id_hash:{details.get('application_id_hash', '')}",
    ]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    satisfied: list[str] = []
    if details.get("ole_streams") or checks.get("has_ole_stream_inventory"):
        satisfied.append("CFB stream inventory")
    if destlist_metadata.get("destlist_header_candidates") or destlist_metadata.get("destlist_entry_candidates"):
        satisfied.append("DestList header/entry layout")
    if destinations and any(destination.get("stream_path") or destination.get("target_path") for destination in destinations):
        satisfied.append("embedded LNK linkage")
    if details.get("application_id_hash"):
        satisfied.append("AppID mapping provenance")
    if (destlist_metadata.get("destlist_unlinked_entry_candidate_count") or 0) or checks.get(
        "deleted_or_unlinked_entry_review_available"
    ):
        satisfied.append("deleted/unlinked entry candidate review")
    if not JUMPLIST_CAPABILITIES["destlist_deleted_entry_recovery"]:
        satisfied.append("deleted-entry warning")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted JumpList DestList diff pass")
    return [build_accuracy_gate(14, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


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
        "destlist_report_grade": False,
        "requires_external_validation": True,
    }


def jumplist_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("recent_validation_matrix") if isinstance(details.get("recent_validation_matrix"), list) else []
    report_grade = (
        details.get("recent_report_grade_assessment")
        if isinstance(details.get("recent_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    trusted_diff = (
        details.get("jumplist_trusted_diff")
        if isinstance(details.get("jumplist_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    reportability_decision = jumplist_reportability_decision(report_grade, details)
    return {
        "batch_id": "commercial-uplift-011-015",
        "item_numbers": [14],
        "qc_prep_item_numbers": [QC_PREP_JUMPLIST_ITEM],
        "implementation_track": "native-parser-depth",
        "objective": "Expose JumpList DestList validation, OLE/LNK provenance, deleted-entry blockers, and AppID gaps for #14 / QC-prep #29.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"artifact_type:{details.get('artifact_type', '')}",
            f"app_id_hash:{details.get('application_id_hash', '')}",
        ],
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "jumplist_trusted_diff": trusted_diff,
        "large_data_controls": {
            "bounded_ole_stream_inventory": True,
            "ole_stream_count": int(details.get("ole_stream_count") or 0),
            "destination_count": int(details.get("destination_count") or 0),
            "destlist_parse_status": str(details.get("destlist_parse_status") or ""),
            "deleted_entry_recovery_required_for_commercial_claims": True,
        },
        "next_internal_step": "Finish OS-version DestList field validation, deleted-entry recovery, and AppID mapping corpus checks.",
        "external_evidence_required": True,
    }


def jumplist_reportability_decision(
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    blockers.add("jumplist-destlist-version-semantics-validation-required")
    blockers.add("jumplist-deleted-entry-recovery-validation-required")
    blockers.add("jumplist-destlist-trusted-diff-required")
    return {
        "profile_version": "jumplist-reportability-decision-v1",
        "commercial_gap_id": "#14",
        "qc_prep_item_number": QC_PREP_JUMPLIST_ITEM,
        "decision": "do-not-report-destlist-semantics-as-final",
        "allowed_use": "recent-destination-triage-pivot",
        "blockers": sorted(blockers),
        "source_location_available": bool(details.get("application_id_hash") or details.get("source_hashes")),
        "required_before_report": [
            "DestList OS-version field semantics validated",
            "AppID hash mapping database attached",
            "deleted entry recovery or explicit limitation documented",
            "embedded LNK stream and DestList entry cross-tool diff attached",
        ],
    }


def jumplist_parser_confidence(destinations: Sequence[dict[str, object]], destlist_metadata: dict[str, object]) -> float:
    confidence = 0.45
    if destinations:
        confidence += 0.2
    if destlist_metadata.get("destlist_parse_status") == "parsed-candidate":
        confidence += 0.1
    return min(confidence, 0.78)


def jumplist_commercial_blockers(destlist_metadata: dict[str, object]) -> list[str]:
    blockers = list(JUMPLIST_COMMERCIAL_BLOCKERS)
    if destlist_metadata.get("destlist_parse_status") != "parsed-candidate":
        blockers.insert(0, "destlist-stream-not-present-or-unrecoverable")
    return blockers
