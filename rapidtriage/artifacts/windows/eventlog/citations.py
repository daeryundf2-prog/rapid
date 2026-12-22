"""Report citation manifests of native EVTX rows."""

from __future__ import annotations

from collections.abc import Mapping

from ..._shared import sha256_text
from .constants import PARSER_VERSION
from .values import stable_eventlog_json_sha256


def native_evtx_report_citation_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    provenance = details.get("evtx_record_provenance") if isinstance(details.get("evtx_record_provenance"), Mapping) else {}
    rendering = details.get("message_rendering") if isinstance(details.get("message_rendering"), Mapping) else {}
    report_grade = (
        details.get("evtx_report_grade_assessment")
        if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
        else {}
    )
    validation_matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    event_data_sequence = (
        details.get("binxml_event_data_sequence")
        if isinstance(details.get("binxml_event_data_sequence"), list)
        else []
    )
    rendering_provenance = rendering.get("provenance") if isinstance(rendering.get("provenance"), Mapping) else {}
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "evtx-record",
            "ref_id": "evtx-record-source",
            "source_path": details.get("source_path", ""),
            "source_sha256": hashes.get("sha256", ""),
            "record_id": details.get("record_id", ""),
            "event_id": details.get("event_id", ""),
            "record_offset": details.get("evtx_record_offset", 0),
            "record_size": details.get("evtx_record_size", 0),
            "record_sha256": details.get("evtx_record_sha256", ""),
            "source_viewer_locator": {
                "viewer": "evtx-record-offset",
                "record_offset": details.get("evtx_record_offset", 0),
                "record_size": details.get("evtx_record_size", 0),
                "record_id": details.get("record_id", ""),
            },
        },
        {
            "kind": "evtx-rendered-message",
            "ref_id": "evtx-rendering",
            "status": rendering.get("status", ""),
            "renderer": rendering_provenance.get("renderer", ""),
            "event_message_sha256": sha256_text(str(details.get("event_message") or "")),
            "validation_required": bool(rendering.get("validation_required")),
            "source_viewer_locator": {
                "viewer": "evtx-message-rendering",
                "record_id": details.get("record_id", ""),
                "event_id": details.get("event_id", ""),
            },
        },
    ]
    for index, row in enumerate(event_data_sequence[:20], start=1):
        if not isinstance(row, Mapping):
            continue
        citation_refs.append(
            {
                "kind": "evtx-event-data-field",
                "ref_id": f"evtx-event-data-{index}",
                "name": row.get("name", ""),
                "path": row.get("path", ""),
                "value_type": row.get("value_type", ""),
                "value_sha256": sha256_text(str(row.get("value") or "")),
                "source_viewer_locator": {
                    "viewer": "evtx-binxml-field",
                    "record_id": details.get("record_id", ""),
                    "field_path": row.get("path", ""),
                    "field_index": row.get("index", index - 1),
                },
            }
        )
    failed_checks = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("id") and not item.get("passed")
    ]
    passed_checks = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("id") and item.get("passed")
    ]
    manifest: dict[str, object] = {
        "manifest_version": "evtx-record-report-citation-manifest-v1",
        "artifact_type": "eventlog-event",
        "parser": PARSER_VERSION,
        "source": {
            "path": details.get("source_path", ""),
            "sha256": hashes.get("sha256", ""),
            "format": details.get("source_format", ""),
        },
        "row_identity": {
            "record_id": details.get("record_id", ""),
            "event_id": details.get("event_id", ""),
            "provider_name": details.get("provider_name", ""),
            "channel": details.get("channel", ""),
            "timestamp": details.get("timestamp", ""),
            "record_offset": details.get("evtx_record_offset", 0),
            "record_sha256": details.get("evtx_record_sha256", ""),
            "record_provenance_hash": stable_eventlog_json_sha256(provenance) if provenance else "",
        },
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "validation_summary": {
            "passed_matrix_ids": passed_checks,
            "failed_matrix_ids": failed_checks,
            "binxml_status": details.get("evtx_binxml_status", ""),
            "field_fidelity": details.get("evtx_field_fidelity", ""),
            "message_rendering_status": rendering.get("status", ""),
            "report_grade_status": report_grade.get("status", ""),
        },
        "reportability": {
            "allowed_use": "native-evtx-triage-search-timeline-pivot",
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "blockers": list(report_grade.get("blockers") or []),
        },
    }
    manifest["manifest_sha256"] = stable_eventlog_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def native_evtx_recovery_report_citation_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    recovery_context = (
        details.get("evtx_recovery_context")
        if isinstance(details.get("evtx_recovery_context"), Mapping)
        else {}
    )
    recovery_evidence = (
        details.get("evtx_recovery_evidence")
        if isinstance(details.get("evtx_recovery_evidence"), Mapping)
        else {}
    )
    validation_profile = (
        details.get("evtx_recovery_validation_profile")
        if isinstance(details.get("evtx_recovery_validation_profile"), Mapping)
        else {}
    )
    integrity = (
        details.get("evtx_record_integrity")
        if isinstance(details.get("evtx_record_integrity"), Mapping)
        else {}
    )
    chunk_context = (
        details.get("evtx_chunk_context")
        if isinstance(details.get("evtx_chunk_context"), Mapping)
        else {}
    )
    validation_matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    passed_checks = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("id") and item.get("passed")
    ]
    failed_checks = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("id") and not item.get("passed")
    ]
    artifact_type = (
        "eventlog-record-candidate"
        if str(details.get("parser") or "") == "windows-eventlog-evtx-native-candidate"
        else "eventlog-event"
    )
    citation_refs = [
        {
            "kind": "evtx-recovery-candidate-record",
            "ref_id": "evtx-recovery-record-offset",
            "source_path": details.get("source_path", ""),
            "source_sha256": hashes.get("sha256", ""),
            "record_offset": details.get("evtx_record_offset", 0),
            "record_size_observed": recovery_evidence.get("record_size_observed", 0),
            "declared_size": details.get("evtx_declared_size", recovery_evidence.get("declared_size", 0)),
            "available_size": details.get("evtx_available_size", recovery_evidence.get("available_size", 0)),
            "record_sha256": details.get("evtx_record_sha256", ""),
            "source_viewer_locator": {
                "viewer": "hex",
                "mode": "evtx-recovery-record-candidate",
                "offset": details.get("evtx_record_offset", 0),
                "length": recovery_evidence.get("record_size_observed", 0),
            },
        },
        {
            "kind": "evtx-recovery-chunk-context",
            "ref_id": "evtx-recovery-chunk-boundary",
            "chunk_offset": chunk_context.get("chunk_offset", 0),
            "record_relative_offset": chunk_context.get("record_relative_offset", 0),
            "free_space_offset": chunk_context.get("free_space_offset", 0),
            "last_record_offset": chunk_context.get("last_record_offset", 0),
            "chunk_boundary_status": chunk_context.get("chunk_boundary_status", ""),
            "chunk_signature_valid": bool(chunk_context.get("chunk_signature_valid")),
        },
        {
            "kind": "evtx-recovery-validation",
            "ref_id": "evtx-recovery-validation-profile",
            "candidate_class": validation_profile.get("candidate_class", ""),
            "recovery_status": recovery_context.get("status", ""),
            "allocation_status": recovery_context.get("allocation_status", ""),
            "confidence": recovery_context.get("confidence", 0),
            "confidence_band": recovery_context.get("confidence_band", ""),
            "required_independent_checks": list(validation_profile.get("required_independent_checks") or [])
            if isinstance(validation_profile.get("required_independent_checks"), list)
            else [],
        },
    ]
    manifest: dict[str, object] = {
        "manifest_version": "evtx-recovery-report-citation-manifest-v1",
        "artifact_type": artifact_type,
        "parser": PARSER_VERSION,
        "source": {
            "path": details.get("source_path", ""),
            "sha256": hashes.get("sha256", ""),
            "format": details.get("source_format", ""),
        },
        "row_identity": {
            "record_id": details.get("record_id", ""),
            "record_offset": details.get("evtx_record_offset", 0),
            "record_sha256": details.get("evtx_record_sha256", ""),
            "candidate_reason": recovery_evidence.get("candidate_reason", ""),
            "recovery_status": recovery_context.get("status", ""),
            "allocation_status": recovery_context.get("allocation_status", ""),
            "candidate_class": validation_profile.get("candidate_class", ""),
            "confidence_band": recovery_context.get("confidence_band", ""),
        },
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "validation_summary": {
            "passed_matrix_ids": passed_checks,
            "failed_matrix_ids": failed_checks,
            "record_integrity": {
                "magic_valid": bool(integrity.get("magic_valid")),
                "declared_size_valid": bool(integrity.get("declared_size_valid")),
                "trailing_size_valid": bool(integrity.get("trailing_size_valid")),
            },
            "evidence_reasons": list(recovery_evidence.get("evidence_reasons") or [])
            if isinstance(recovery_evidence.get("evidence_reasons"), list)
            else [],
            "caution_labels": list(recovery_context.get("caution_labels") or [])
            if isinstance(recovery_context.get("caution_labels"), list)
            else [],
            "required_independent_checks": list(validation_profile.get("required_independent_checks") or [])
            if isinstance(validation_profile.get("required_independent_checks"), list)
            else [],
        },
        "reportability": {
            "allowed_use": "evtx-recovery-triage-pivot-only",
            "ready_for_court_report": False,
            "validation_required": True,
            "blockers": list(
                (
                    validation_profile.get("reportability_decision")
                    if isinstance(validation_profile.get("reportability_decision"), Mapping)
                    else {}
                ).get("blockers")
                or ["deleted-corrupt-recovery-corpus-diff-required"]
            ),
        },
    }
    manifest["manifest_sha256"] = stable_eventlog_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def native_evtx_should_emit_recovery_manifest(details: Mapping[str, object]) -> bool:
    recovery_status = str(details.get("evtx_recovery_status") or "")
    allocation_status = str(details.get("evtx_allocation_status") or "")
    return recovery_status in {"slack-or-deleted-record-candidate", "corrupt-record-candidate"} or allocation_status in {
        "slack-or-deleted-candidate",
        "after-last-record-candidate",
        "record-outside-chunk-bounds",
        "record-crosses-free-space-boundary",
    }
