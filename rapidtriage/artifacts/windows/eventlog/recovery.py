"""Integrity, recovery and validation state of native EVTX records."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from ..._shared import counter_items, read_u32
from .constants import (
    EVTX_FIELD_DECODED_STATUSES,
    EVTX_RECORD_HEADER_SIZE,
    EVTX_RECORD_MAGIC,
    NATIVE_EVTX_BINXML_STATUS,
    NATIVE_EVTX_REPORT_GRADE_BLOCKERS,
)
from .evtx_regions import NativeEvtxRecordCandidate


def native_evtx_record_integrity(record_blob: bytes, offset: int) -> dict[str, object]:
    declared_size = read_u32(record_blob, 4)
    trailing_size = read_u32(record_blob, len(record_blob) - 4) if len(record_blob) >= EVTX_RECORD_HEADER_SIZE + 4 else 0
    trailing_size_present = trailing_size == declared_size
    return {
        "magic_valid": record_blob.startswith(EVTX_RECORD_MAGIC),
        "declared_size": declared_size,
        "actual_size": len(record_blob),
        "declared_size_valid": declared_size == len(record_blob),
        "trailing_size": trailing_size,
        "trailing_size_valid": trailing_size_present,
        "offset": offset,
        "alignment": offset % 8,
    }


def native_evtx_candidate_integrity(candidate: NativeEvtxRecordCandidate) -> dict[str, object]:
    trailing_size = (
        read_u32(candidate.record_blob, len(candidate.record_blob) - 4)
        if len(candidate.record_blob) >= EVTX_RECORD_HEADER_SIZE + 4
        else 0
    )
    return {
        "magic_valid": candidate.record_blob.startswith(EVTX_RECORD_MAGIC),
        "declared_size": candidate.declared_size,
        "actual_size": len(candidate.record_blob),
        "available_size": candidate.available_size,
        "declared_size_valid": candidate.parseable and candidate.declared_size == len(candidate.record_blob),
        "trailing_size": trailing_size,
        "trailing_size_valid": candidate.parseable and trailing_size == candidate.declared_size,
        "offset": candidate.offset,
        "alignment": candidate.offset % 8,
        "candidate_reason": candidate.reason,
    }


def native_evtx_recovery_context(
    candidate: NativeEvtxRecordCandidate,
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    binxml_status: str,
) -> dict[str, object]:
    allocation_status = native_evtx_allocation_status(chunk_context)
    caution_labels: list[str] = []
    if allocation_status in {"slack-or-deleted-candidate", "after-last-record-candidate"}:
        caution_labels.append("slack-or-deleted-record-candidate")
    if not integrity.get("trailing_size_valid"):
        caution_labels.append("trailing-size-mismatch")
    if candidate.reason != "record-size-plausible":
        caution_labels.append(candidate.reason)
    if binxml_status == NATIVE_EVTX_BINXML_STATUS:
        caution_labels.append("binxml-not-decoded")

    if not candidate.parseable:
        status = "corrupt-record-candidate"
    elif allocation_status in {"slack-or-deleted-candidate", "after-last-record-candidate"}:
        status = "slack-or-deleted-record-candidate"
    elif not integrity.get("trailing_size_valid"):
        status = "corrupt-record-candidate"
    else:
        status = "recoverable-record"

    confidence = native_evtx_recovery_confidence_assessment(
        status=status,
        integrity=integrity,
        chunk_context=chunk_context,
        binxml_status=binxml_status,
    )
    validation_required = status != "recoverable-record" or binxml_status == NATIVE_EVTX_BINXML_STATUS
    if validation_required:
        caution_labels.append("do-not-report-without-validation")
    return {
        "status": status,
        "allocation_status": allocation_status,
        "candidate_reason": candidate.reason,
        "confidence": confidence["score"],
        "confidence_band": confidence["band"],
        "confidence_factors": confidence["factors"],
        "confidence_penalties": confidence["penalties"],
        "validation_required": validation_required,
        "caution_labels": sorted(set(caution_labels)),
    }


def native_evtx_recovery_evidence(
    candidate: NativeEvtxRecordCandidate,
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    recovery_context: Mapping[str, object],
    binxml_status: str,
) -> dict[str, object]:
    record_size = len(candidate.record_blob)
    reasons: list[str] = []
    allocation_status = str(recovery_context.get("allocation_status") or native_evtx_allocation_status(chunk_context))
    if allocation_status != "allocated-or-live-record":
        reasons.append(f"allocation:{allocation_status}")
    if candidate.reason != "record-size-plausible":
        reasons.append(f"candidate:{candidate.reason}")
    if not integrity.get("trailing_size_valid"):
        reasons.append("integrity:trailing-size-invalid")
    if binxml_status == NATIVE_EVTX_BINXML_STATUS:
        reasons.append("binxml:not-decoded")
    return {
        "record_offset": candidate.offset,
        "record_end_offset": candidate.offset + record_size,
        "record_size_observed": record_size,
        "declared_size": candidate.declared_size,
        "available_size": candidate.available_size,
        "parseable_record": candidate.parseable,
        "candidate_reason": candidate.reason,
        "binxml_status": binxml_status,
        "allocation_status": allocation_status,
        "recovery_status": str(recovery_context.get("status") or ""),
        "confidence": float(recovery_context.get("confidence") or 0),
        "confidence_band": str(recovery_context.get("confidence_band") or ""),
        "confidence_factors": list(recovery_context.get("confidence_factors") or [])
        if isinstance(recovery_context.get("confidence_factors"), list)
        else [],
        "confidence_penalties": list(recovery_context.get("confidence_penalties") or [])
        if isinstance(recovery_context.get("confidence_penalties"), list)
        else [],
        "record_relative_offset": int(chunk_context.get("record_relative_offset") or 0),
        "free_space_offset": int(chunk_context.get("free_space_offset") or 0),
        "last_record_offset": int(chunk_context.get("last_record_offset") or 0),
        "chunk_boundary_status": str(chunk_context.get("chunk_boundary_status") or ""),
        "chunk_signature_valid": bool(chunk_context.get("chunk_signature_valid")),
        "integrity": {
            "magic_valid": bool(integrity.get("magic_valid")),
            "declared_size_valid": bool(integrity.get("declared_size_valid")),
            "trailing_size_valid": bool(integrity.get("trailing_size_valid")),
        },
        "evidence_reasons": sorted(set(reasons)),
    }


def native_evtx_recovery_validation_profile(
    recovery_context: Mapping[str, object],
    recovery_evidence: Mapping[str, object],
) -> dict[str, object]:
    status = str(recovery_context.get("status") or "")
    allocation_status = str(recovery_context.get("allocation_status") or "")
    if status == "recoverable-record":
        fixture_class = "allocated-live-record"
        required_checks = [
            "record-header-size-trailer-match",
            "chunk-boundary-context-valid",
            "binxml-field-decode-review",
        ]
        reportable_without_secondary = False
    elif status == "slack-or-deleted-record-candidate":
        fixture_class = "slack-or-deleted-record"
        required_checks = [
            "second-parser-record-offset-confirmation",
            "chunk-free-space-boundary-confirmation",
            "adjacent-record-sequence-review",
            "known-answer-deleted-record-fixture-match",
        ]
        reportable_without_secondary = False
    elif status == "corrupt-record-candidate":
        fixture_class = "corrupt-or-truncated-record"
        required_checks = [
            "second-parser-corrupt-record-confirmation",
            "record-size-and-eof-boundary-review",
            "manual-hex-offset-review",
            "known-answer-corrupt-record-fixture-match",
        ]
        reportable_without_secondary = False
    else:
        fixture_class = "unknown-recovery-candidate"
        required_checks = [
            "manual-hex-offset-review",
            "second-parser-confirmation",
            "known-answer-fixture-match",
        ]
        reportable_without_secondary = False
    return {
        "profile_version": "evtx-recovery-validation-v1",
        "candidate_class": fixture_class,
        "recovery_status": status,
        "allocation_status": allocation_status,
        "confidence": float(recovery_context.get("confidence") or 0),
        "reportable_without_secondary_validation": reportable_without_secondary,
        "reportability_decision": native_evtx_recovery_reportability_decision(
            status=status,
            recovery_context=recovery_context,
            recovery_evidence=recovery_evidence,
        ),
        "required_independent_checks": required_checks,
        "evidence_reasons": list(recovery_evidence.get("evidence_reasons") or [])
        if isinstance(recovery_evidence.get("evidence_reasons"), list)
        else [],
        "known_answer_corpus_requirement": (
            "Validate this candidate class against live, slack/deleted, and corrupt/truncated EVTX fixtures "
            "before using it as standalone testimony."
        ),
    }


def native_evtx_allocation_status(chunk_context: Mapping[str, object]) -> str:
    if not chunk_context.get("chunk_signature_valid"):
        return "unknown-no-valid-chunk-header"
    boundary_status = str(chunk_context.get("chunk_boundary_status") or "")
    if boundary_status in {"record-outside-chunk-bounds", "record-crosses-free-space-boundary"}:
        return boundary_status
    relative_offset = int(chunk_context.get("record_relative_offset") or 0)
    free_space_offset = int(chunk_context.get("free_space_offset") or 0)
    last_record_offset = int(chunk_context.get("last_record_offset") or 0)
    if free_space_offset and relative_offset >= free_space_offset:
        return "slack-or-deleted-candidate"
    if last_record_offset and relative_offset > last_record_offset:
        return "after-last-record-candidate"
    return "allocated-or-live-record"


def native_evtx_recovery_confidence_assessment(
    status: str,
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    binxml_status: str,
) -> dict[str, object]:
    score = 0.35 if status == "corrupt-record-candidate" else 0.55
    factors: list[str] = []
    penalties: list[str] = []
    if integrity.get("magic_valid"):
        score += 0.05
        factors.append("record-magic-valid")
    else:
        penalties.append("record-magic-invalid")
    if integrity.get("declared_size_valid"):
        score += 0.1
        factors.append("declared-size-plausible")
    else:
        penalties.append("declared-size-invalid")
    if integrity.get("trailing_size_valid"):
        score += 0.1
        factors.append("trailing-size-valid")
    else:
        penalties.append("trailing-size-invalid")
    if chunk_context.get("chunk_signature_valid"):
        score += 0.05
        factors.append("chunk-signature-valid")
    else:
        penalties.append("chunk-signature-invalid")
    if binxml_status in EVTX_FIELD_DECODED_STATUSES:
        score += 0.1
        factors.append(f"binxml:{binxml_status}")
    elif binxml_status == "partial-tokenized":
        score += 0.05
        factors.append("binxml:partial-tokenized")
    else:
        penalties.append(f"binxml:{binxml_status}")
    final_score = min(0.9, round(score, 2))
    if final_score >= 0.75:
        band = "high-validation-required"
    elif final_score >= 0.55:
        band = "medium-validation-required"
    else:
        band = "low-validation-required"
    return {
        "score": final_score,
        "band": band,
        "factors": factors,
        "penalties": penalties,
    }


def native_evtx_recovery_reportability_decision(
    *,
    status: str,
    recovery_context: Mapping[str, object],
    recovery_evidence: Mapping[str, object],
) -> dict[str, object]:
    blockers = ["secondary-parser-validation-required", "known-answer-corpus-validation-required"]
    if status != "recoverable-record":
        blockers.append("candidate-not-live-allocated-record")
    if recovery_evidence.get("evidence_reasons"):
        blockers.append("candidate-evidence-reasons-present")
    return {
        "decision": "do-not-report-as-fact",
        "allowed_use": "triage-pivot-only",
        "confidence_band": str(recovery_context.get("confidence_band") or ""),
        "blockers": sorted(set(blockers)),
        "required_before_report": [
            "record offset confirmed by a second parser or manual hex review",
            "source EVTX hash and chunk context attached",
            "known-answer or case-specific validation note attached",
        ],
    }


def native_evtx_validation_required(binxml_status: str, recovery_context: Mapping[str, object]) -> bool:
    return bool(recovery_context.get("validation_required")) or binxml_status not in {
        "basic-rendered",
        "template-substituted-partial",
    }


def native_evtx_validation_reasons(binxml_status: str, recovery_context: Mapping[str, object]) -> list[str]:
    reasons = [
        str(item)
        for item in recovery_context.get("caution_labels", [])
        if str(item)
    ] if isinstance(recovery_context.get("caution_labels"), list) else []
    if binxml_status not in EVTX_FIELD_DECODED_STATUSES:
        reasons.append(f"binxml-status:{binxml_status or 'unknown'}")
    return sorted(set(reasons))


def native_evtx_validation_checks(
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    recovery_context: Mapping[str, object],
    binxml: Mapping[str, object],
) -> dict[str, object]:
    decoded_types = Counter(
        str(item.get("value_type") or "unknown")
        for item in binxml.get("value_fields", [])
        if isinstance(item, Mapping) and item.get("value_type")
    ) if isinstance(binxml.get("value_fields"), list) else Counter()
    checks = {
        "record_magic_valid": bool(integrity.get("magic_valid")),
        "declared_size_valid": bool(integrity.get("declared_size_valid")),
        "trailing_size_valid": bool(integrity.get("trailing_size_valid")),
        "chunk_header_present": bool(chunk_context.get("chunk_signature_valid")),
        "chunk_allocation_status": recovery_context.get("allocation_status", ""),
        "recovery_status": recovery_context.get("status", ""),
        "binxml_status": binxml.get("status", NATIVE_EVTX_BINXML_STATUS),
        "decoded_value_type_counts": (
            binxml.get("decoded_value_type_counts")
            if isinstance(binxml.get("decoded_value_type_counts"), list)
            else counter_items(decoded_types)
        ),
        "value_field_map_present": bool(binxml.get("value_field_map")),
        "template_value_count": int(binxml.get("template_value_count") or 0),
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0),
        "template_ids": list(binxml.get("template_ids") or []) if isinstance(binxml.get("template_ids"), list) else [],
    }
    checks["passes_basic_record_integrity"] = (
        checks["record_magic_valid"]
        and checks["declared_size_valid"]
        and checks["trailing_size_valid"]
    )
    checks["requires_second_parser"] = bool(recovery_context.get("validation_required")) or checks["binxml_status"] == NATIVE_EVTX_BINXML_STATUS
    return checks


def native_evtx_validation_matrix(
    integrity: Mapping[str, object],
    chunk_context: Mapping[str, object],
    recovery_context: Mapping[str, object],
    binxml: Mapping[str, object],
) -> list[dict[str, object]]:
    binxml_status = str(binxml.get("status") or NATIVE_EVTX_BINXML_STATUS) if isinstance(binxml, Mapping) else NATIVE_EVTX_BINXML_STATUS
    return [
        {
            "id": "record-magic",
            "label": "EVTX record magic",
            "passed": bool(integrity.get("magic_valid")),
            "severity": "critical",
            "detail": "Record starts with the EVTX record marker.",
        },
        {
            "id": "declared-size",
            "label": "Declared record size",
            "passed": bool(integrity.get("declared_size_valid")),
            "severity": "critical",
            "detail": f"declared={integrity.get('declared_size', 0)} observed={integrity.get('actual_size', 0)}",
        },
        {
            "id": "trailing-size",
            "label": "Trailing record size",
            "passed": bool(integrity.get("trailing_size_valid")),
            "severity": "high",
            "detail": f"trailing={integrity.get('trailing_size', 0)}",
        },
        {
            "id": "chunk-context",
            "label": "Chunk boundary context",
            "passed": bool(chunk_context.get("chunk_signature_valid")),
            "severity": "medium",
            "detail": str(chunk_context.get("chunk_boundary_status") or chunk_context.get("chunk_validation_status") or ""),
        },
        {
            "id": "allocation-region",
            "label": "Allocated/slack region",
            "passed": str(recovery_context.get("allocation_status") or "") == "allocated-or-live-record",
            "severity": "high",
            "detail": str(recovery_context.get("allocation_status") or ""),
        },
        {
            "id": "binxml-field-decode",
            "label": "BinXML field decode",
            "passed": binxml_status in EVTX_FIELD_DECODED_STATUSES,
            "severity": "high",
            "detail": binxml_status,
        },
        {
            "id": "deleted-corrupt-caution",
            "label": "Deleted/corrupt caution",
            "passed": str(recovery_context.get("status") or "") == "recoverable-record",
            "severity": "critical",
            "detail": str(recovery_context.get("status") or ""),
        },
    ]


def native_evtx_report_grade_assessment(details: Mapping[str, object]) -> dict[str, object]:
    blockers: list[str] = []
    checks = details.get("evtx_validation_checks") if isinstance(details.get("evtx_validation_checks"), Mapping) else {}
    message = details.get("message_rendering") if isinstance(details.get("message_rendering"), Mapping) else {}
    recovery = details.get("evtx_recovery_context") if isinstance(details.get("evtx_recovery_context"), Mapping) else {}
    chunk = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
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
    binxml_status = str(details.get("evtx_binxml_status") or details.get("binxml_status") or checks.get("binxml_status") or "")

    if not checks.get("passes_basic_record_integrity"):
        blockers.append("record-integrity-not-proven")
    if binxml_status not in EVTX_FIELD_DECODED_STATUSES:
        blockers.append("full-binxml-field-decoding-required")
    if not chunk.get("chunk_signature_valid"):
        blockers.append("chunk-boundary-not-validated")
    if recovery.get("status") != "recoverable-record":
        blockers.append("deleted-or-corrupt-record-independent-validation-required")
    if message and message.get("provider_resource_required") and not (
        isinstance(message.get("provenance"), Mapping)
        and message["provenance"].get("provider_message_resource_resolved")
    ):
        blockers.append("provider-message-resource-rendering-required")
    if trusted_diff.get("status") != "pass":
        blockers.append("trusted-tool-record-diff-required")
    if message_diff.get("status") != "pass":
        blockers.append("trusted-rendered-message-diff-required")
    if recovery_diff.get("status") != "pass":
        blockers.append("deleted-corrupt-recovery-corpus-diff-required")
    if details.get("validation_required"):
        blockers.append("native-record-validation-required")

    static_blockers = list(NATIVE_EVTX_REPORT_GRADE_BLOCKERS)
    if trusted_diff.get("status") == "pass" and "trusted-tool-record-diff-required" in static_blockers:
        static_blockers.remove("trusted-tool-record-diff-required")
    if message_diff.get("status") == "pass" and "trusted-rendered-message-diff-required" in static_blockers:
        static_blockers.remove("trusted-rendered-message-diff-required")
    if recovery_diff.get("status") == "pass" and "deleted-corrupt-recovery-corpus-diff-required" in static_blockers:
        static_blockers.remove("deleted-corrupt-recovery-corpus-diff-required")
    if (
        isinstance(message.get("provenance"), Mapping)
        and message["provenance"].get("provider_message_resource_resolved")
        and "provider-message-resource-rendering-not-implemented" in static_blockers
    ):
        static_blockers.remove("provider-message-resource-rendering-not-implemented")
    blockers.extend(static_blockers)
    blockers = sorted(set(blockers))
    report_grade_ready = not blockers
    if report_grade_ready:
        status = "report-grade-ready"
    elif checks.get("passes_basic_record_integrity") and binxml_status in EVTX_FIELD_DECODED_STATUSES:
        status = "triage-validated-report-grade-blocked"
    else:
        status = "validation-required"

    return {
        "report_grade_ready": report_grade_ready,
        "status": status,
        "blockers": blockers,
        "validated_strengths": [
            item["id"]
            for item in details.get("evtx_validation_matrix", [])
            if isinstance(item, Mapping) and item.get("passed")
        ],
        "commercial_gap_ids": ["#1", "#2", "#3"],
        "next_validation_step": (
            "Compare this row against an external EVTX parser export and provider message resource rendering before "
            "using native EVTX rows as report-grade testimony."
        ),
    }
