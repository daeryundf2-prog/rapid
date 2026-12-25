"""SRUM evidence fields, caveats, validation profile, and citation manifest."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import (
    SUSPICIOUS_COMMAND_TERMS,
)
from .values import normalize_execution_path


def srum_database_evidence(
    ese_header: Mapping[str, object],
    native_validation: Mapping[str, object],
    table_candidates: list[Mapping[str, object]],
    row_candidates: list[Mapping[str, object]],
    pivots: Mapping[str, object],
) -> dict[str, object]:
    return {
        "ese_signature_valid": bool(ese_header.get("signature_valid")),
        "page_size": int(ese_header.get("page_size") or 0),
        "validation_status": str(native_validation.get("validation_status") or ""),
        "table_candidate_count": len(table_candidates),
        "row_candidate_count": len(row_candidates),
        "path_pivot_count": len(pivots.get("path_candidates") or []),
        "url_pivot_count": len(pivots.get("url_candidates") or []),
        "schema_decode_status": "not-implemented-header-and-string-pivot-only",
        "row_level_decode_status": "not-implemented",
    }


def srum_pivot_evidence(candidate_kind: str, candidate_value: str, executable_path: str, url: str) -> dict[str, object]:
    return {
        "candidate_kind": candidate_kind,
        "candidate_value": candidate_value,
        "normalized_path": normalize_execution_path(executable_path),
        "url": url,
        "pivot_basis": "native-ese-string-pivot",
        "counter_decode_status": "not-row-decoded",
        "timestamp_decode_status": "not-row-decoded",
    }


def srum_row_evidence(candidate: Mapping[str, object]) -> dict[str, object]:
    counters = candidate.get("counter_candidates") if isinstance(candidate.get("counter_candidates"), Mapping) else {}
    field_presence = (
        candidate.get("field_presence_profile")
        if isinstance(candidate.get("field_presence_profile"), Mapping)
        else {}
    )
    return {
        "candidate_basis": str(candidate.get("candidate_basis") or "bounded-native-string-row-cluster"),
        "source_offset": int(candidate.get("source_offset") or 0),
        "source_encoding": str(candidate.get("source_encoding") or ""),
        "cluster_window_bytes": int(candidate.get("cluster_window_bytes") or 0),
        "nearby_string_count": int(candidate.get("nearby_string_count") or 0),
        "nearby_offsets": [int(value) for value in candidate.get("nearby_offsets") or []][:100],
        "table_family": str(candidate.get("table_family") or "unknown"),
        "has_app_id": bool(candidate.get("app_id")),
        "has_timestamp_candidate": bool(candidate.get("timestamp")),
        "field_presence_profile": dict(field_presence),
        "counter_candidate_names": sorted(str(key) for key in counters),
        "counter_candidate_count": len(counters),
        "row_cluster_quality": "multi-string-context" if int(candidate.get("nearby_string_count") or 0) > 1 else "single-string-context",
        "row_level_decode_status": "not-implemented-string-cluster-only",
    }


def srum_usage_evidence(
    *,
    artifact_type: str,
    app_id: str,
    user: str,
    timestamp: str,
    bytes_sent: float | str,
    bytes_received: float | str,
    cpu_time: float | str,
    energy: float | str,
    interface_luid: str,
    network_profile: str,
    counter_presence: Mapping[str, str],
) -> dict[str, object]:
    return {
        "table_family": "network-usage" if artifact_type == "srum-network-usage" else "app-resource",
        "app_id": app_id,
        "user": user,
        "timestamp": timestamp,
        "timestamp_source": "srum-export-row",
        # Presence of the column value, not truthiness: a reported 0 is a
        # present counter, an absent column is not.
        "counter_fields_present": sorted(
            [name for name, state in counter_presence.items() if state == "present"]
            + [name for name, value in (("interface_luid", interface_luid), ("network_profile", network_profile)) if value]
        ),
        "counter_fields_invalid": sorted(name for name, state in counter_presence.items() if state == "invalid"),
        "counter_values": {
            "bytes_sent": bytes_sent,
            "bytes_received": bytes_received,
            "cpu_time": cpu_time,
            "energy_usage": energy,
            "interface_luid": interface_luid,
            "network_profile": network_profile,
        },
        "counter_normalization_status": "normalized-from-source-tool-export",
        "source_tool_export_validation_required": True,
    }


def srum_execution_caveat(artifact_scope: str) -> str:
    if artifact_scope == "source-tool-export":
        return (
            "SRUM source-tool rows are triage pivots; preserve the export provenance and validate "
            "timestamp/counter semantics before testimony."
        )
    if artifact_scope == "database":
        return (
            "SRUDB.dat inventory proves database/header/string evidence only; native ESE catalog/page/row "
            "decoding is required before reporting decoded SRUM facts."
        )
    if artifact_scope == "string-pivot":
        return (
            "SRUM string pivots prove a bounded string was observed in SRUDB.dat, not a decoded usage row; "
            "validate row membership, counters, and timestamps with a trusted SRUM parser."
        )
    if artifact_scope == "table-candidate":
        return (
            "SRUM table candidates are inferred from bounded native strings, not decoded from the ESE "
            "catalog; validate table GUID/schema mapping with a trusted parser."
        )
    if artifact_scope == "row-candidate":
        return (
            "SRUM native row candidates are clustered from nearby strings, not decoded ESE row columns; "
            "validate table, counters, and timestamps with a dedicated SRUM parser."
        )
    return "SRUM evidence is a validation-required triage pivot until trusted parser evidence is attached."


def srum_candidate_risk_flags(prefix: str, value: str) -> list[str]:
    lowered = value.lower()
    return [
        f"{prefix}:{term}"
        for term in SUSPICIOUS_COMMAND_TERMS
        if term in lowered or (" " not in term and term.split()[0] in lowered)
    ]
