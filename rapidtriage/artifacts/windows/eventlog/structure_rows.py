"""Structure rows of an EVTX file: chunks and record candidates that are not events."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import read_u64
from .citations import native_evtx_recovery_report_citation_manifest
from .constants import (
    MAX_NATIVE_EVTX_STRINGS,
    NATIVE_EVTX_BINXML_STATUS,
    NATIVE_EVTX_CAPABILITIES,
    PARSER_VERSION,
)
from .evtx_profiles import (
    native_evtx_commercial_uplift_evidence,
    native_evtx_core_accuracy_gates,
)
from .evtx_regions import (
    NativeEvtxRecordCandidate,
    native_evtx_chunk_context,
    native_evtx_chunk_header,
    native_evtx_chunk_integrity,
    native_evtx_chunk_risk_flags,
    native_evtx_file_header,
)
from .indicators import native_evtx_indicators
from .recovery import (
    native_evtx_candidate_integrity,
    native_evtx_recovery_context,
    native_evtx_recovery_evidence,
    native_evtx_recovery_validation_profile,
    native_evtx_report_grade_assessment,
    native_evtx_validation_checks,
    native_evtx_validation_matrix,
)
from .values import event_record, extract_utf16le_strings, filetime_to_iso


def native_evtx_record_candidate_record(
    path: Path,
    source_index: int,
    source_hashes: Mapping[str, str],
    blob: bytes,
    candidate: NativeEvtxRecordCandidate,
) -> ArtifactRecord:
    record_id = read_u64(candidate.record_blob, 8) if len(candidate.record_blob) >= 16 else 0
    timestamp = filetime_to_iso(read_u64(candidate.record_blob, 16)) if len(candidate.record_blob) >= 24 else ""
    strings = extract_utf16le_strings(candidate.record_blob)
    indicators = native_evtx_indicators(strings, path)
    integrity = native_evtx_candidate_integrity(candidate)
    chunk_context = native_evtx_chunk_context(blob, candidate.offset, len(candidate.record_blob))
    recovery_context = native_evtx_recovery_context(candidate, integrity, chunk_context, NATIVE_EVTX_BINXML_STATUS)
    recovery_evidence = native_evtx_recovery_evidence(
        candidate,
        integrity,
        chunk_context,
        recovery_context,
        NATIVE_EVTX_BINXML_STATUS,
    )
    recovery_validation_profile = native_evtx_recovery_validation_profile(recovery_context, recovery_evidence)
    validation_checks = native_evtx_validation_checks(integrity, chunk_context, recovery_context, {})
    details = {
        "parser": "windows-eventlog-evtx-native-candidate",
        "parser_version": PARSER_VERSION,
        "coverage_status": "corrupt-or-deleted-candidate",
        "reportability": "triage",
        "evidence_strength": "evtx-record-candidate",
        "source_path": str(path.resolve()),
        "source_format": "evtx",
        "source_index": source_index,
        "source_hashes": dict(source_hashes),
        "record_id": str(record_id or ""),
        "timestamp": timestamp,
        "evtx_record_offset": candidate.offset,
        "evtx_declared_size": candidate.declared_size,
        "evtx_available_size": candidate.available_size,
        "evtx_record_sha256": hashlib.sha256(candidate.record_blob).hexdigest(),
        "evtx_record_integrity": integrity,
        "evtx_chunk_context": chunk_context,
        "evtx_recovery_context": recovery_context,
        "evtx_recovery_evidence": recovery_evidence,
        "evtx_recovery_validation_profile": recovery_validation_profile,
        "evtx_recovery_status": recovery_context["status"],
        "evtx_allocation_status": recovery_context["allocation_status"],
        "evtx_validation_checks": validation_checks,
        "evtx_validation_matrix": native_evtx_validation_matrix(integrity, chunk_context, recovery_context, {}),
        "evtx_native_capabilities": NATIVE_EVTX_CAPABILITIES,
        "parser_confidence": recovery_context["confidence"],
        "validation_required": True,
        "caution_labels": recovery_context["caution_labels"],
        "extracted_strings": strings[:MAX_NATIVE_EVTX_STRINGS],
        "extracted_string_count": len(strings),
        "native_indicators": indicators,
        "triage_recommendation": (
            "Treat this as a recovery candidate only. Validate with a second EVTX parser and adjacent chunk/file "
            "context before relying on it in a report."
        ),
    }
    details["evtx_report_grade_assessment"] = native_evtx_report_grade_assessment(details)
    details["core_accuracy_gates"] = native_evtx_core_accuracy_gates(details)
    details["commercial_uplift_evidence"] = native_evtx_commercial_uplift_evidence(details)
    details["evtx_recovery_report_citation_manifest"] = native_evtx_recovery_report_citation_manifest(details)
    details["evtx_recovery_report_citation_manifest_hash"] = details["evtx_recovery_report_citation_manifest"][
        "manifest_sha256"
    ]
    details["commercial_grade_ready"] = False
    details["commercial_grade_blockers"] = list(details["evtx_report_grade_assessment"]["blockers"])
    return event_record(path, "eventlog-record-candidate", details)


def native_evtx_chunk_record(
    path: Path,
    source_index: int,
    source_hashes: Mapping[str, str],
    blob: bytes,
    chunk: Mapping[str, object],
) -> ArtifactRecord:
    chunk_offset = int(chunk.get("chunk_offset") or 0)
    chunk_blob = chunk.get("chunk_blob") if isinstance(chunk.get("chunk_blob"), bytes) else b""
    header = native_evtx_chunk_header(chunk_blob, chunk_offset)
    integrity = native_evtx_chunk_integrity(chunk_blob, header)
    details = {
        "parser": "windows-eventlog-evtx-native-chunk",
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-evtx-chunk-structure",
        "reportability": "triage",
        "evidence_strength": "evtx-chunk-header",
        "source_path": str(path.resolve()),
        "source_format": "evtx",
        "source_index": source_index,
        "source_hashes": dict(source_hashes),
        "evtx_file_header": native_evtx_file_header(blob),
        "evtx_chunk_header": header,
        "evtx_chunk_integrity": integrity,
        "chunk_offset": chunk_offset,
        "chunk_size_observed": len(chunk_blob),
        "declared_chunk_count": chunk.get("declared_chunk_count", 0),
        "chunk_index": chunk.get("chunk_index", source_index),
        "parser_confidence": 0.78 if integrity.get("signature_valid") else 0.25,
        "validation_required": not integrity.get("structure_plausible", False),
        "validation_guidance": "Chunk rows validate EVTX chunk structure and slack bounds; use a second EVTX parser for report-grade message rendering.",
        "risk_flags": native_evtx_chunk_risk_flags(integrity),
        "risk_score": 35 if not integrity.get("structure_plausible", False) else 0,
        "raw_preview": f"chunk@0x{chunk_offset:x} records={header.get('first_event_record_identifier')}-{header.get('last_event_record_identifier')}",
    }
    return event_record(path, "eventlog-chunk", details)
