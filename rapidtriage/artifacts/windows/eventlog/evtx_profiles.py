"""Provenance, parse and rendering profiles of native EVTX rows."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping

from ..._shared import counter_items, mapping_field
from .constants import (
    NATIVE_EVTX_GRAMMAR_PROFILE_VERSION,
    NATIVE_EVTX_PARSE_SCOPE,
    NATIVE_EVTX_READER_STRATEGY,
    NATIVE_EVTX_TRIAGE_VALUE_TYPES,
    NATIVE_EVTX_VALIDATED_VALUE_TYPES,
)
from .values import list_field


def native_evtx_record_provenance(details: Mapping[str, object]) -> dict[str, object]:
    hashes = mapping_field(details, "source_hashes")
    chunk = mapping_field(details, "evtx_chunk_context")
    integrity = mapping_field(details, "evtx_record_integrity")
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
    }


def native_evtx_binxml_grammar_coverage_profile(
    binxml: Mapping[str, object], system_decode: Mapping[str, object] | None = None
) -> dict[str, object]:
    """Tokens and value types met while reading one record, and those the parser does not support.

    ``system_decode`` is the walk of the record's chunk template definition; the token it stopped on counts too."""
    token_rows = list_field(binxml, "token_counts")
    value_rows = list_field(binxml, "decoded_value_type_counts")
    value_fields = list_field(binxml, "value_fields")
    warnings = [str(item) for item in list_field(binxml, "warnings") if str(item)]
    definition_warnings = [
        str(item)
        for item in list_field(system_decode or {}, "warnings")
        if str(item).startswith("definition-unsupported-token:")
    ]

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
        if token_name := _unsupported_token_name(warning):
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
    unsupported_token_count += len(definition_warnings)
    unsupported_tokens.update(_unsupported_token_name(warning) for warning in definition_warnings)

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
        "element_count": len(list_field(binxml, "elements")),
        "value_field_count": len(value_fields),
        "template_value_count": int(binxml.get("template_value_count") or 0),
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0),
        "nested_binxml_value_count": nested_binxml_count,
        "warnings": [*definition_warnings, *warnings][:25],
    }


def _unsupported_token_name(warning: str) -> str:
    match = re.search(r"unsupported-(?:misc-|template-)?token:(0x[0-9a-fA-F]+)@", warning)
    return f"UnknownToken{match.group(1).lower()}" if match else ""


def native_evtx_native_parse_profile(details: Mapping[str, object]) -> dict[str, object]:
    binxml = mapping_field(details, "evtx_binxml")
    grammar_profile = (
        details.get("evtx_binxml_grammar_coverage_profile")
        if isinstance(details.get("evtx_binxml_grammar_coverage_profile"), Mapping)
        else native_evtx_binxml_grammar_coverage_profile(binxml, mapping_field(details, "evtx_system_decode"))
    )
    value_fields = list_field(binxml, "value_fields")
    system_fields = mapping_field(details, "binxml_system_fields")
    event_data_fields = mapping_field(details, "binxml_event_data_fields")
    user_data_fields = mapping_field(details, "binxml_user_data_fields")
    decoded_types = Counter(
        str(item.get("value_type") or "")
        for item in value_fields
        if isinstance(item, Mapping) and item.get("value_type")
    )
    return {
        "profile_version": "evtx-native-binxml-parse-profile-v1",
        "parse_scope": NATIVE_EVTX_PARSE_SCOPE,
        "reader_strategy": NATIVE_EVTX_READER_STRATEGY,
        "binxml_status": str(details.get("evtx_binxml_status") or ""),
        "field_fidelity": str(details.get("evtx_field_fidelity") or ""),
        "scalar_value_count": len(value_fields),
        "decoded_value_type_counts": counter_items(decoded_types),
        "system_field_count": len(system_fields),
        "event_data_field_count": len(event_data_fields),
        "user_data_field_count": len(user_data_fields),
        "template_ids": list(binxml.get("template_ids") or []),
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0),
        "grammar_coverage": {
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
    }


def native_evtx_message_rendering_profile(details: Mapping[str, object]) -> dict[str, object]:
    rendering = mapping_field(details, "message_rendering")
    provenance = mapping_field(rendering, "provenance")
    provider_source = mapping_field(provenance, "provider_message_resource_source")
    return {
        "profile_version": "evtx-message-rendering-profile-v1",
        "status": str(rendering.get("status") or ""),
        "renderer": str(provenance.get("renderer") or ""),
        "provider_message_resource_resolved": bool(provenance.get("provider_message_resource_resolved")),
        "provider_message_resource_source": dict(provider_source),
        "used_field_count": len(rendering.get("used_fields") or []),
        "template_ids": list(rendering.get("template_ids") or []),
    }
