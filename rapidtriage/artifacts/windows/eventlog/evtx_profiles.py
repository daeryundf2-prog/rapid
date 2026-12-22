"""Provenance, parse, rendering and readiness profiles of native EVTX rows."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping

from ....core.forensic_accuracy import build_accuracy_gate
from ..._shared import counter_items
from .constants import (
    EVTX_FIELD_DECODED_STATUSES,
    MAX_NATIVE_EVTX_BINXML_TOKENS,
    MAX_NATIVE_EVTX_RECORD_SIZE,
    MAX_NATIVE_EVTX_STRINGS,
    NATIVE_EVTX_CAPABILITIES,
    NATIVE_EVTX_GRAMMAR_PROFILE_VERSION,
    NATIVE_EVTX_PARSE_SCOPE,
    NATIVE_EVTX_READER_STRATEGY,
    NATIVE_EVTX_TRIAGE_VALUE_TYPES,
    NATIVE_EVTX_VALIDATED_VALUE_TYPES,
)
from .recovery import native_evtx_report_grade_assessment
from .trusted_diff import evtx_commercial_blocker_analysis


def native_evtx_record_provenance(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    chunk = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
    integrity = details.get("evtx_record_integrity") if isinstance(details.get("evtx_record_integrity"), Mapping) else {}
    matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    return {
        "profile_version": "evtx-record-provenance-v1",
        "source_path": str(details.get("source_path") or ""),
        "source_sha256": str(hashes.get("sha256") or ""),
        "record_id": str(details.get("record_id") or ""),
        "event_id": str(details.get("event_id") or ""),
        "record_offset": int(details.get("evtx_record_offset") or 0),
        "record_size": int(details.get("evtx_record_size") or 0),
        "record_sha256": str(details.get("evtx_record_sha256") or ""),
        "record_integrity_status": str(integrity.get("status") or ""),
        "chunk_offset": int(chunk.get("chunk_offset") or 0),
        "chunk_boundary_status": str(chunk.get("chunk_boundary_status") or ""),
        "chunk_signature_valid": bool(chunk.get("chunk_signature_valid")),
        "validation_matrix_ids": [
            str(item.get("id"))
            for item in matrix
            if isinstance(item, Mapping) and item.get("id")
        ],
        "reportability_note": (
            "Record-level offsets, hashes, chunk context, and validation checks are attached so native EVTX rows "
            "can be diffed against EvtxECmd/Hayabusa/Windows exports before report use."
        ),
    }


def native_evtx_binxml_grammar_coverage_profile(binxml: Mapping[str, object]) -> dict[str, object]:
    token_rows = binxml.get("token_counts") if isinstance(binxml.get("token_counts"), list) else []
    value_rows = binxml.get("decoded_value_type_counts") if isinstance(binxml.get("decoded_value_type_counts"), list) else []
    value_fields = binxml.get("value_fields") if isinstance(binxml.get("value_fields"), list) else []
    warnings = [str(item) for item in binxml.get("warnings", []) if str(item)] if isinstance(binxml.get("warnings"), list) else []

    observed_tokens: Counter[str] = Counter()
    unsupported_tokens: Counter[str] = Counter()
    for row in token_rows:
        if not isinstance(row, Mapping):
            continue
        token_name = str(row.get("value") or row.get("token") or row.get("name") or "")
        if not token_name:
            continue
        count = int(row.get("count") or 0)
        observed_tokens[token_name] += count
        if token_name.startswith("UnknownToken"):
            unsupported_tokens[token_name] += count

    for warning in warnings:
        match = re.search(r"unsupported-(?:misc-)?token:(0x[0-9a-fA-F]+)@", warning)
        if match:
            token_name = f"UnknownToken{match.group(1).lower()}"
            unsupported_tokens[token_name] = max(unsupported_tokens[token_name], 1)

    decoded_value_types: Counter[str] = Counter()
    for row in value_rows:
        if not isinstance(row, Mapping):
            continue
        value_type = str(row.get("value") or row.get("value_type") or "")
        if value_type:
            decoded_value_types[value_type] += int(row.get("count") or 0)
    if not decoded_value_types:
        for field in value_fields:
            if isinstance(field, Mapping) and field.get("value_type"):
                decoded_value_types[str(field.get("value_type"))] += 1

    supported_value_types = NATIVE_EVTX_VALIDATED_VALUE_TYPES | NATIVE_EVTX_TRIAGE_VALUE_TYPES
    unknown_value_types = sorted(
        value_type
        for value_type in decoded_value_types
        if value_type.startswith("UnknownType")
        or value_type.startswith("unsupported-type")
        or value_type.startswith("truncated")
        or value_type.startswith("missing-")
    )
    unvalidated_value_types = sorted(
        value_type
        for value_type in decoded_value_types
        if value_type not in supported_value_types and value_type not in unknown_value_types
    )
    nested_binxml_count = sum(
        1
        for field in value_fields
        if isinstance(field, Mapping) and isinstance(field.get("nested_binxml"), Mapping)
    )
    unsupported_token_count = max(int(binxml.get("unsupported_token_count") or 0), sum(unsupported_tokens.values()))
    blockers = ["trusted-tool-record-diff-required"]
    if unsupported_token_count or unknown_value_types:
        blockers.append("full-binxml-object-model-not-implemented")
    if unvalidated_value_types:
        blockers.append("binxml-value-type-validation-required")
    if str(binxml.get("status") or "") not in EVTX_FIELD_DECODED_STATUSES:
        blockers.append("binxml-field-decode-incomplete")

    return {
        "profile_version": NATIVE_EVTX_GRAMMAR_PROFILE_VERSION,
        "parse_scope": NATIVE_EVTX_PARSE_SCOPE,
        "binxml_status": str(binxml.get("status") or ""),
        "observed_token_names": sorted(observed_tokens),
        "observed_token_count": sum(observed_tokens.values()),
        "unsupported_token_names": sorted(unsupported_tokens),
        "unsupported_token_count": unsupported_token_count,
        "decoded_value_type_counts": counter_items(decoded_value_types),
        "validated_value_types": sorted(NATIVE_EVTX_VALIDATED_VALUE_TYPES),
        "triage_value_types": sorted(NATIVE_EVTX_TRIAGE_VALUE_TYPES),
        "unknown_value_types": unknown_value_types,
        "unvalidated_value_types": unvalidated_value_types,
        "element_count": len(binxml.get("elements") or []) if isinstance(binxml.get("elements"), list) else 0,
        "value_field_count": len(value_fields),
        "template_value_count": int(binxml.get("template_value_count") or 0),
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0),
        "nested_binxml_value_count": nested_binxml_count,
        "warnings": warnings[:25],
        "commercial_blockers": sorted(set(blockers)),
        "reportability_decision": {
            "decision": "binxml-grammar-triage-profile",
            "allowed_use": "parser-coverage-review-and-row-filtering",
            "ready_for_final_report": False,
            "required_before_report": [
                "unsupported-token count is zero on the target corpus",
                "all observed value types are covered by known-answer fixtures",
                "record-level trusted-tool diff passes for the same EVTX rows",
            ],
        },
    }


def native_evtx_native_parse_profile(details: Mapping[str, object]) -> dict[str, object]:
    binxml = details.get("evtx_binxml") if isinstance(details.get("evtx_binxml"), Mapping) else {}
    grammar_profile = (
        details.get("evtx_binxml_grammar_coverage_profile")
        if isinstance(details.get("evtx_binxml_grammar_coverage_profile"), Mapping)
        else native_evtx_binxml_grammar_coverage_profile(binxml)
    )
    value_fields = binxml.get("value_fields") if isinstance(binxml.get("value_fields"), list) else []
    system_fields = details.get("binxml_system_fields") if isinstance(details.get("binxml_system_fields"), Mapping) else {}
    event_data_fields = (
        details.get("binxml_event_data_fields")
        if isinstance(details.get("binxml_event_data_fields"), Mapping)
        else {}
    )
    user_data_fields = details.get("binxml_user_data_fields") if isinstance(details.get("binxml_user_data_fields"), Mapping) else {}
    decoded_types = Counter(
        str(item.get("value_type") or "")
        for item in value_fields
        if isinstance(item, Mapping) and item.get("value_type")
    )
    status = str(details.get("evtx_binxml_status") or "")
    remaining_blockers = ["trusted-tool-record-diff-required"]
    if status not in EVTX_FIELD_DECODED_STATUSES:
        remaining_blockers.append("binxml-field-decode-incomplete")
    if not NATIVE_EVTX_CAPABILITIES.get("full_binxml_dom"):
        remaining_blockers.append("full-binxml-object-model-not-implemented")
    return {
        "profile_version": "evtx-native-binxml-parse-profile-v1",
        "parse_scope": NATIVE_EVTX_PARSE_SCOPE,
        "reader_strategy": NATIVE_EVTX_READER_STRATEGY,
        "binxml_status": status,
        "field_fidelity": str(details.get("evtx_field_fidelity") or ""),
        "scalar_value_count": len(value_fields),
        "decoded_value_type_counts": counter_items(decoded_types),
        "system_field_count": len(system_fields),
        "event_data_field_count": len(event_data_fields),
        "user_data_field_count": len(user_data_fields),
        "template_ids": list(binxml.get("template_ids") or []),
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0),
        "grammar_coverage": {
            "profile_hash": str(details.get("evtx_binxml_grammar_coverage_profile_hash") or ""),
            "observed_token_count": int(grammar_profile.get("observed_token_count") or 0),
            "unsupported_token_count": int(grammar_profile.get("unsupported_token_count") or 0),
            "unsupported_token_names": list(grammar_profile.get("unsupported_token_names") or []),
            "unknown_value_types": list(grammar_profile.get("unknown_value_types") or []),
            "unvalidated_value_types": list(grammar_profile.get("unvalidated_value_types") or []),
            "nested_binxml_value_count": int(grammar_profile.get("nested_binxml_value_count") or 0),
        },
        "promoted_field_sections": {
            "system": sorted(system_fields.keys()),
            "event_data": sorted(event_data_fields.keys()),
            "user_data": sorted(user_data_fields.keys()),
        },
        "commercial_blockers": sorted(set(remaining_blockers)),
        "reportability_decision": {
            "decision": "native-evtx-triage-row",
            "allowed_use": "record-level-search-and-timeline-pivot",
            "ready_for_final_report": False,
            "required_before_report": [
                "record-level trusted parser diff",
                "message rendering trusted diff",
                "known-answer malformed/deleted EVTX corpus pass",
            ],
        },
    }


def native_evtx_message_rendering_profile(details: Mapping[str, object]) -> dict[str, object]:
    rendering = details.get("message_rendering") if isinstance(details.get("message_rendering"), Mapping) else {}
    provenance = rendering.get("provenance") if isinstance(rendering.get("provenance"), Mapping) else {}
    provider_source = (
        provenance.get("provider_message_resource_source")
        if isinstance(provenance.get("provider_message_resource_source"), Mapping)
        else {}
    )
    provider_resolved = bool(provenance.get("provider_message_resource_resolved"))
    blockers = []
    if not provider_resolved:
        blockers.append("provider-message-resource-or-manifest-required")
    if rendering.get("validation_required"):
        blockers.append("rendered-message-trusted-diff-required")
    return {
        "profile_version": "evtx-message-rendering-profile-v1",
        "status": str(rendering.get("status") or ""),
        "renderer": str(provenance.get("renderer") or ""),
        "provider_message_resource_resolved": provider_resolved,
        "provider_message_resource_source": dict(provider_source),
        "validation_required": bool(rendering.get("validation_required")),
        "used_field_count": len(rendering.get("used_fields") or []),
        "template_ids": list(rendering.get("template_ids") or []),
        "blockers": sorted(set(blockers)),
        "analyst_wording": (
            "Treat built-in or unresolved EVTX messages as search/review aids. Use provider manifest/resource "
            "rendering plus trusted rendered-message diff before quoting the rendered text as final evidence."
        ),
    }


def native_evtx_commercial_readiness_profile(details: Mapping[str, object]) -> dict[str, object]:
    report_grade = (
        details.get("evtx_report_grade_assessment")
        if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
        else native_evtx_report_grade_assessment(details)
    )
    parse_profile = (
        details.get("evtx_native_parse_profile")
        if isinstance(details.get("evtx_native_parse_profile"), Mapping)
        else native_evtx_native_parse_profile(details)
    )
    message_profile = (
        details.get("evtx_message_rendering_profile")
        if isinstance(details.get("evtx_message_rendering_profile"), Mapping)
        else native_evtx_message_rendering_profile(details)
    )
    recovery_profile = (
        details.get("evtx_recovery_validation_profile")
        if isinstance(details.get("evtx_recovery_validation_profile"), Mapping)
        else {}
    )
    trusted_diff = (
        details.get("evtx_trusted_tool_record_diff")
        if isinstance(details.get("evtx_trusted_tool_record_diff"), Mapping)
        else {}
    )
    message_diff = (
        details.get("evtx_message_rendering_diff")
        if isinstance(details.get("evtx_message_rendering_diff"), Mapping)
        else {}
    )
    recovery_diff = (
        details.get("evtx_recovery_corpus_diff")
        if isinstance(details.get("evtx_recovery_corpus_diff"), Mapping)
        else {}
    )
    blockers = list(report_grade.get("blockers") or [])
    blocker_rows = evtx_commercial_blocker_analysis(blockers)
    engineering_blockers = [row["blocker"] for row in blocker_rows if row["owner"] == "engineering"]
    external_blockers = [row["blocker"] for row in blocker_rows if row["owner"] != "engineering"]
    return {
        "profile_version": "evtx-commercial-readiness-v1",
        "commercial_grade_ready": bool(report_grade.get("report_grade_ready")),
        "readiness_status": str(report_grade.get("status") or "validation-required"),
        "allowed_current_use": (
            "report-grade-testimony"
            if report_grade.get("report_grade_ready")
            else "triage-search-timeline-pivot"
        ),
        "commercial_gap_ids": ["#1", "#2", "#3"],
        "row_identity": {
            "source_path": str(details.get("source_path") or ""),
            "record_id": str(details.get("record_id") or ""),
            "event_id": str(details.get("event_id") or ""),
            "record_offset": int(details.get("evtx_record_offset") or 0),
            "record_sha256": str(details.get("evtx_record_sha256") or ""),
        },
        "native_binxml": {
            "status": str(parse_profile.get("binxml_status") or details.get("evtx_binxml_status") or ""),
            "field_fidelity": str(parse_profile.get("field_fidelity") or details.get("evtx_field_fidelity") or ""),
            "scalar_value_count": int(parse_profile.get("scalar_value_count") or 0),
            "template_substitution_count": int(parse_profile.get("template_substitution_count") or 0),
            "commercial_blockers": list(parse_profile.get("commercial_blockers") or []),
        },
        "message_rendering": {
            "status": str(message_profile.get("status") or ""),
            "renderer": str(message_profile.get("renderer") or ""),
            "provider_resource_resolved": bool(message_profile.get("provider_message_resource_resolved")),
            "validation_required": bool(message_profile.get("validation_required")),
            "blockers": list(message_profile.get("blockers") or []),
        },
        "recovery_validation": {
            "status": str(recovery_profile.get("recovery_status") or details.get("evtx_recovery_status") or ""),
            "allocation_status": str(details.get("evtx_allocation_status") or ""),
            "reportable_without_secondary_validation": bool(
                recovery_profile.get("reportable_without_secondary_validation")
            ),
            "confidence": float(recovery_profile.get("confidence") or 0),
            "evidence_reasons": list(recovery_profile.get("evidence_reasons") or []),
            "citation_manifest_hash": str(details.get("evtx_recovery_report_citation_manifest_hash") or ""),
        },
        "trusted_evidence": {
            "record_diff_status": str(trusted_diff.get("status") or "not-attached"),
            "message_diff_status": str(message_diff.get("status") or "not-attached"),
            "recovery_diff_status": str(recovery_diff.get("status") or "not-attached"),
        },
        "blocker_counts": {
            "total": len(set(blockers)),
            "engineering": len(set(engineering_blockers)),
            "external_or_lab": len(set(external_blockers)),
        },
        "blockers": sorted(set(blockers)),
        "blocker_analysis": blocker_rows,
        "next_engineering_actions": [
            "Extend full BinXML object-model coverage while preserving record offsets and hashes.",
            "Add provider manifest/resource DLL message rendering with locale/version provenance.",
            "Attach EvtxECmd/Hayabusa/Windows XML record-level diffs to this row family.",
            "Attach deleted/corrupt EVTX corpus expected offsets before reporting recovered candidates as fact.",
        ],
        "analyst_warning": (
            "This native EVTX row is usable for triage/search/timeline review. Do not quote it as final "
            "commercial-grade evidence until the trusted diff and corpus blockers are cleared."
        ),
    }


def native_evtx_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("evtx_validation_checks") if isinstance(details.get("evtx_validation_checks"), Mapping) else {}
    recovery = details.get("evtx_recovery_context") if isinstance(details.get("evtx_recovery_context"), Mapping) else {}
    message = details.get("message_rendering") if isinstance(details.get("message_rendering"), Mapping) else {}
    message_diff = (
        details.get("evtx_message_rendering_diff")
        if isinstance(details.get("evtx_message_rendering_diff"), Mapping)
        else {}
    )
    matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    recovery_diff = (
        details.get("evtx_recovery_corpus_diff")
        if isinstance(details.get("evtx_recovery_corpus_diff"), Mapping)
        else {}
    )
    matrix_ids = {
        str(item.get("id"))
        for item in matrix
        if isinstance(item, Mapping) and item.get("passed")
    }
    binxml_status = str(
        details.get("evtx_binxml_status") or details.get("binxml_status") or checks.get("binxml_status") or ""
    )
    event_data_sequence = (
        details.get("binxml_event_data_sequence")
        if isinstance(details.get("binxml_event_data_sequence"), list)
        else []
    )
    event_data_values_by_name = (
        details.get("binxml_event_data_values_by_name")
        if isinstance(details.get("binxml_event_data_values_by_name"), Mapping)
        else {}
    )
    trusted_diff = (
        details.get("evtx_trusted_tool_record_diff")
        if isinstance(details.get("evtx_trusted_tool_record_diff"), Mapping)
        else {}
    )
    grammar_profile = (
        details.get("evtx_binxml_grammar_coverage_profile")
        if isinstance(details.get("evtx_binxml_grammar_coverage_profile"), Mapping)
        else {}
    )
    source_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"record_id:{details.get('record_id', '')}",
        f"record_offset:{details.get('evtx_record_offset', '')}",
        f"record_sha256:{details.get('evtx_record_sha256', '')}",
    ]

    item1_checks: list[str] = []
    if details.get("record_id") and details.get("evtx_record_offset", "") != "":
        item1_checks.append("record-id and file-offset stability")
    if details.get("event_id") or details.get("provider_name") or details.get("channel") or details.get("computer"):
        item1_checks.append("timestamp/EventID/provider/channel/computer equality")
    if event_data_sequence or event_data_values_by_name:
        item1_checks.append("duplicate EventData order preservation")
    if checks.get("decoded_value_type_counts"):
        item1_checks.append("BinXML scalar type decoding diff")
    if grammar_profile:
        item1_checks.append("BinXML grammar coverage profile")
        if not grammar_profile.get("unsupported_token_count"):
            item1_checks.append("known BinXML token coverage")
        else:
            item1_checks.append("unsupported grammar warning coverage")
    if trusted_diff.get("status") == "pass":
        item1_checks.append("trusted-tool record-level diff pass")
    if (
        binxml_status
        and binxml_status not in EVTX_FIELD_DECODED_STATUSES
        and "unsupported grammar warning coverage" not in item1_checks
    ):
        item1_checks.append("unsupported grammar warning coverage")

    item2_checks: list[str] = []
    if details.get("event_message") or message.get("event_message") or message.get("normalized_template_preview"):
        item2_checks.append("message text normalization")
    if details.get("parameter_candidates") or message.get("parameter_candidates"):
        item2_checks.append("inserted parameter mapping")
    if message or details.get("message_catalog"):
        item2_checks.append("provider/template/source provenance")
    if message_diff.get("status") == "pass":
        item2_checks.append("trusted rendered-message diff pass")
    if binxml_status not in EVTX_FIELD_DECODED_STATUSES:
        item2_checks.append("unresolved template warning")
    if message.get("limitations") or details.get("evtx_validation_guidance"):
        item2_checks.append("fallback-message limitation disclosure")

    item3_checks: list[str] = []
    if "chunk-context" in matrix_ids:
        item3_checks.append("chunk-boundary containment")
    if checks.get("declared_size_valid"):
        item3_checks.append("record-size plausibility")
    if details.get("evtx_record_integrity"):
        item3_checks.append("checksum/integrity status")
    if recovery.get("caution_labels") or details.get("evtx_recovery_evidence"):
        item3_checks.append("candidate reason and confidence")
    if recovery_diff.get("status") == "pass":
        item3_checks.append("trusted recovery offset diff pass")
    if details.get("validation_required") or recovery.get("validation_required"):
        item3_checks.append("non-reportable default for unvalidated recovery")

    return [
        build_accuracy_gate(1, satisfied_checks=item1_checks, evidence_refs=source_refs),
        build_accuracy_gate(2, satisfied_checks=item2_checks, evidence_refs=source_refs),
        build_accuracy_gate(3, satisfied_checks=item3_checks, evidence_refs=source_refs),
    ]


def native_evtx_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    checks = details.get("evtx_validation_checks") if isinstance(details.get("evtx_validation_checks"), Mapping) else {}
    matrix = details.get("evtx_validation_matrix") if isinstance(details.get("evtx_validation_matrix"), list) else []
    report_grade = (
        details.get("evtx_report_grade_assessment")
        if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
        else {}
    )
    passed_matrix = [
        str(item.get("id"))
        for item in matrix
        if isinstance(item, Mapping) and item.get("passed")
    ]
    failed_matrix = [
        str(item.get("id"))
        for item in matrix
        if isinstance(item, Mapping) and not item.get("passed")
    ]
    trusted_diff = (
        details.get("evtx_trusted_tool_record_diff")
        if isinstance(details.get("evtx_trusted_tool_record_diff"), Mapping)
        else {}
    )
    message_diff = (
        details.get("evtx_message_rendering_diff")
        if isinstance(details.get("evtx_message_rendering_diff"), Mapping)
        else {}
    )
    recovery_diff = (
        details.get("evtx_recovery_corpus_diff")
        if isinstance(details.get("evtx_recovery_corpus_diff"), Mapping)
        else {}
    )
    return {
        "batch_id": "commercial-uplift-001-005",
        "item_numbers": [1, 2, 3],
        "implementation_track": "native-parser-depth",
        "objective": (
            "Expose EVTX record/message/recovery validation evidence directly on each native row so "
            "analysts can separate reviewable triage output from report-grade testimony."
        ),
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"record_id:{details.get('record_id', '')}",
            f"record_offset:{details.get('evtx_record_offset', '')}",
            f"record_sha256:{details.get('evtx_record_sha256', '')}",
        ],
        "passed_validation_matrix_ids": passed_matrix,
        "failed_validation_matrix_ids": failed_matrix,
        "binxml_status": str(details.get("evtx_binxml_status") or checks.get("binxml_status") or ""),
        "trusted_tool_record_diff": {
            "status": str(trusted_diff.get("status") or "not-attached"),
            "trusted_tool": str(trusted_diff.get("trusted_tool") or ""),
            "matched_count": int(trusted_diff.get("matched_count") or 0),
            "mismatch_count": int(trusted_diff.get("mismatch_count") or 0),
            "missing_in_trusted_count": int(trusted_diff.get("missing_in_trusted_count") or 0),
            "extra_in_trusted_count": int(trusted_diff.get("extra_in_trusted_count") or 0),
            "commercial_grade_evidence": bool(trusted_diff.get("commercial_grade_evidence")),
        },
        "message_rendering_diff": {
            "status": str(message_diff.get("status") or "not-attached"),
            "trusted_tool": str(message_diff.get("trusted_tool") or ""),
            "matched_count": int(message_diff.get("matched_count") or 0),
            "mismatch_count": int(message_diff.get("mismatch_count") or 0),
            "missing_in_trusted_count": int(message_diff.get("missing_in_trusted_count") or 0),
            "extra_in_trusted_count": int(message_diff.get("extra_in_trusted_count") or 0),
            "commercial_grade_evidence": bool(message_diff.get("commercial_grade_evidence")),
        },
        "recovery_corpus_diff": {
            "status": str(recovery_diff.get("status") or "not-attached"),
            "oracle": str(recovery_diff.get("oracle") or ""),
            "matched_count": int(recovery_diff.get("matched_count") or 0),
            "mismatch_count": int(recovery_diff.get("mismatch_count") or 0),
            "missing_in_oracle_count": int(recovery_diff.get("missing_in_oracle_count") or 0),
            "extra_in_oracle_count": int(recovery_diff.get("extra_in_oracle_count") or 0),
            "commercial_grade_evidence": bool(recovery_diff.get("commercial_grade_evidence")),
        },
        "report_grade_status": str(report_grade.get("status") or ""),
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "commercial_blocker_analysis": evtx_commercial_blocker_analysis(
            list(report_grade.get("blockers") or [])
        ),
        "large_data_controls": {
            "record_limit": None,
            "chunk_limit": None,
            "max_record_size_bytes": MAX_NATIVE_EVTX_RECORD_SIZE,
            "bounded_string_limit": MAX_NATIVE_EVTX_STRINGS,
            "bounded_binxml_token_limit": MAX_NATIVE_EVTX_BINXML_TOKENS,
            "current_reader": str(details.get("evtx_reader_strategy") or NATIVE_EVTX_READER_STRATEGY),
            "source_hash_strategy": "streaming-sha256",
            "streaming_reader_required_for_tb_claims": False,
            "remaining_large_data_proof_required": True,
        },
        "next_internal_step": (
            "Add streaming/mmap chunk iteration plus record-level diff fixtures against EvtxECmd or "
            "Windows Event Viewer XML before removing commercial blockers."
        ),
        "external_evidence_required": True,
    }
