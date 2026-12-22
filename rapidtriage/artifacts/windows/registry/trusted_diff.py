"""Diffs of key-tree and deleted-cell rows against a trusted parser or labeled corpus."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence

from ..._shared import sha256_text
from .values import mapping_or_empty

REGISTRY_TRUSTED_TOOL_HINTS = ("regipper", "regripper", "registryexplorer", "pythonregistry", "recmd", "regexport")


KEY_TREE_COMPARE_FIELDS = (
    "cell_offset",
    "parent_cell_offset",
    "subkey_names",
    "value_names",
    "linked_subkey_count",
    "linked_value_count",
    "last_written_at",
    "root_reachable",
    "parent_link_consistency",
)
DELETED_CELL_REQUIRED_FIELDS = (
    "candidate_class",
    "cell_signature",
    "cell_size",
    "hbin_offset",
    "allocation_status",
    "name",
)
DELETED_CELL_COMPARE_FIELDS = (
    *DELETED_CELL_REQUIRED_FIELDS,
    "value_type",
    "value_data_size",
    "data_preview_sha256",
    "parent_key_path",
    "parent_key_confidence",
    "allocator_context_hash",
    "allocator_neighbor_context_hash",
    "recovery_identity_hash",
)


def _rows_by_id(
    rows: Sequence[Mapping[str, object]],
    normalize: Callable[[Mapping[str, object]], tuple[str, dict[str, str]]],
) -> dict[str, dict[str, str]]:
    return {row_id: fields for row_id, fields in map(normalize, rows) if row_id}


def _field_mismatches(
    rapid_rows: Mapping[str, Mapping[str, str]],
    reference_rows: Mapping[str, Mapping[str, str]],
    compare_fields: Sequence[str],
    *,
    id_field: str,
    reference_label: str,
) -> list[dict[str, object]]:
    """Field differences of the rows both sides have, by row id."""
    mismatches: list[dict[str, object]] = []
    for row_id in sorted(set(rapid_rows) & set(reference_rows)):
        rapid = rapid_rows[row_id]
        reference = reference_rows[row_id]
        field_diffs = [
            {"field": field, "rapid": rapid[field], reference_label: reference[field]}
            for field in compare_fields
            if rapid[field] != reference[field]
        ]
        if field_diffs:
            mismatches.append({id_field: row_id, "field_diffs": field_diffs})
    return mismatches


def build_registry_key_tree_diff(
    rapid_nodes: Sequence[Mapping[str, object]],
    trusted_nodes: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    """Compare native registry key-tree rows against a trusted parser or exported .reg view."""

    tool_name = str(trusted_tool or "").strip()
    rapid_by_path = _rows_by_id(rapid_nodes, _normalize_registry_key_tree_node)
    trusted_by_path = _rows_by_id(trusted_nodes, _normalize_registry_key_tree_node)
    missing_in_trusted = sorted(rapid_by_path.keys() - trusted_by_path.keys())
    extra_in_trusted = sorted(trusted_by_path.keys() - rapid_by_path.keys())
    mismatches = _field_mismatches(
        rapid_by_path, trusted_by_path, KEY_TREE_COMPARE_FIELDS, id_field="key_path", reference_label="trusted"
    )

    status = "pass"
    if not tool_name or not rapid_by_path or not trusted_by_path:
        status = "not-enough-evidence"
    elif missing_in_trusted or extra_in_trusted or mismatches:
        status = "diffs-present"
    normalized_tool = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    trusted_tool_recognized = any(hint in normalized_tool for hint in REGISTRY_TRUSTED_TOOL_HINTS)
    commercial_grade_evidence = status == "pass" and trusted_tool_recognized
    return {
        "profile_version": "registry-key-tree-diff-v1",
        "trusted_tool": tool_name,
        "trusted_tool_recognized": trusted_tool_recognized,
        "compare_fields": ["key_path", *KEY_TREE_COMPARE_FIELDS],
        "rapid_node_count": len(rapid_by_path),
        "trusted_node_count": len(trusted_by_path),
        "matched_count": len(rapid_by_path) - len(missing_in_trusted) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing_in_trusted),
        "extra_in_trusted_count": len(extra_in_trusted),
        "status": status,
        "commercial_grade_evidence": commercial_grade_evidence,
        "missing_in_trusted": missing_in_trusted[:100],
        "extra_in_trusted": extra_in_trusted[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "key-tree-diff-passed" if status == "pass" else "do-not-use-native-key-tree-as-final",
            "allowed_use": (
                "support report-grade registry key-tree assertions with attached transaction-log/reviewer evidence"
                if commercial_grade_evidence
                else "triage-only key-tree pivot until trusted key-tree diff is clean"
            ),
            "blockers": [] if commercial_grade_evidence else ["registry-key-tree-cross-tool-diff-required"],
        },
    }


def build_registry_deleted_cell_diff(
    rapid_candidates: Sequence[Mapping[str, object]],
    oracle_candidates: Sequence[Mapping[str, object]],
    *,
    oracle: str,
) -> dict[str, object]:
    """Compare deleted/free registry cell candidates with a labeled corpus or second parser."""

    oracle_name = str(oracle or "").strip()
    rapid_by_offset = _rows_by_id(rapid_candidates, _normalize_registry_deleted_cell_candidate)
    oracle_by_offset = _rows_by_id(oracle_candidates, _normalize_registry_deleted_cell_candidate)
    missing_in_oracle = sorted(rapid_by_offset.keys() - oracle_by_offset.keys())
    extra_in_oracle = sorted(oracle_by_offset.keys() - rapid_by_offset.keys())
    mismatches = _field_mismatches(
        rapid_by_offset, oracle_by_offset, DELETED_CELL_COMPARE_FIELDS, id_field="cell_offset", reference_label="oracle"
    )

    status = "pass"
    if not oracle_name or not rapid_by_offset or not oracle_by_offset:
        status = "not-enough-evidence"
    elif missing_in_oracle or extra_in_oracle or mismatches:
        status = "diffs-present"
    recognized_oracle = bool(re.search(r"(hand|labeled|oracle|regripper|registry|recmd|python)", oracle_name, re.IGNORECASE))
    rapid_present_fields = sorted(
        field for field in DELETED_CELL_COMPARE_FIELDS if any(row[field] for row in rapid_by_offset.values())
    )
    oracle_present_fields = sorted(
        field for field in DELETED_CELL_COMPARE_FIELDS if any(row[field] for row in oracle_by_offset.values())
    )
    missing_oracle_required_fields = [
        field
        for field in DELETED_CELL_REQUIRED_FIELDS
        if field in rapid_present_fields and field not in oracle_present_fields
    ]
    commercial_grade_evidence = (
        status == "pass"
        and recognized_oracle
        and not missing_oracle_required_fields
    )
    blockers = []
    if not commercial_grade_evidence:
        blockers.append("registry-deleted-cell-cross-tool-diff-required")
    if missing_oracle_required_fields:
        blockers.append("registry-deleted-cell-oracle-field-coverage-required")
    return {
        "profile_version": "registry-deleted-cell-diff-v1",
        "oracle": oracle_name,
        "oracle_recognized": recognized_oracle,
        "compare_fields": ["cell_offset", *DELETED_CELL_COMPARE_FIELDS],
        "required_commercial_fields": ["cell_offset", *DELETED_CELL_REQUIRED_FIELDS],
        "field_coverage": {
            "rapid_present_fields": rapid_present_fields,
            "oracle_present_fields": oracle_present_fields,
            "missing_oracle_required_fields": missing_oracle_required_fields,
        },
        "rapid_candidate_count": len(rapid_by_offset),
        "oracle_candidate_count": len(oracle_by_offset),
        "matched_count": len(rapid_by_offset) - len(missing_in_oracle) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_oracle_count": len(missing_in_oracle),
        "extra_in_oracle_count": len(extra_in_oracle),
        "status": status,
        "commercial_grade_evidence": commercial_grade_evidence,
        "missing_in_oracle": missing_in_oracle[:100],
        "extra_in_oracle": extra_in_oracle[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "deleted-cell-diff-passed" if commercial_grade_evidence else "do-not-report-deleted-cell-as-fact",
            "allowed_use": (
                "support report-grade deleted-cell assertions with attached transaction-log/reviewer evidence"
                if commercial_grade_evidence
                else "triage-only deleted-cell pivot until offset oracle diff is clean"
            ),
            "blockers": blockers,
        },
    }


def _first_value(name: str, *sources: Mapping[str, object]) -> object:
    """First truthy ``name`` among the sources, else ``""``."""
    for source in sources:
        value = source.get(name)
        if value:
            return value
    return ""


def _normalize_registry_key_tree_node(node: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    node = _registry_row_payload(node)
    row_identity = mapping_or_empty(mapping_or_empty(node.get("registry_report_citation_manifest")).get("row_identity"))
    relationships = mapping_or_empty(node.get("registry_key_tree_relationships"))
    reconstruction = mapping_or_empty(node.get("registry_key_tree_reconstruction_profile"))
    key_path = str(node.get("key_path") or node.get("path") or node.get("key") or "").strip()
    if not key_path:
        key_path = str(row_identity.get("key_path") or row_identity.get("key") or "").strip()
    if not key_path:
        return "", {}
    key_path = normalize_registry_key_path(key_path)
    values = _normalize_registry_name_list(_first_value("value_names", node, row_identity))
    subkeys = _normalize_registry_name_list(_first_value("subkey_names", node, row_identity))
    cell_offset = _first_value("cell_offset", node, row_identity) or _first_value("offset", node, row_identity)
    parent_cell_offset = (
        _first_value("parent_cell_offset", node, row_identity, relationships) or node.get("parent_offset") or ""
    )
    linked_subkey_count = (
        _first_value("linked_subkey_count", node, row_identity) or reconstruction.get("decoded_subkey_count") or ""
    )
    linked_value_count = (
        _first_value("linked_value_count", node, row_identity) or reconstruction.get("decoded_value_count") or ""
    )
    root_reachable = node.get("root_reachable", row_identity.get("root_reachable", relationships.get("root_reachable", True)))
    parent_link_consistency = node.get(
        "parent_link_consistency",
        row_identity.get("parent_link_consistency", relationships.get("parent_link_consistency", "")),
    )
    return key_path, {
        "key_path": key_path,
        "cell_offset": _normalize_registry_numeric_string(str(cell_offset)),
        "parent_cell_offset": _normalize_registry_numeric_string(str(parent_cell_offset)),
        "subkey_names": "|".join(sorted(subkeys, key=str.lower)),
        "value_names": "|".join(sorted(values, key=str.lower)),
        "linked_subkey_count": str(linked_subkey_count),
        "linked_value_count": str(linked_value_count),
        "last_written_at": str(node.get("last_written_at") or node.get("last_write_time") or ""),
        "root_reachable": _normalize_registry_bool_string(root_reachable, default=True),
        "parent_link_consistency": _normalize_registry_bool_string(parent_link_consistency, default=None),
    }


def _normalize_registry_name_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[,;|]", value) if part.strip()]
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [str(item) for item in value if str(item)]
    return []


def _normalize_registry_bool_string(value: object, *, default: bool | None) -> str:
    if value is None or value == "":
        if default is None:
            return ""
        return str(default).lower()
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "y"}:
            return "true"
        if lowered in {"false", "0", "no", "n"}:
            return "false"
    return str(bool(value)).lower()


def _normalize_registry_deleted_cell_candidate(candidate: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    candidate = _registry_row_payload(candidate)
    row_identity = mapping_or_empty(mapping_or_empty(candidate.get("registry_report_citation_manifest")).get("row_identity"))
    profile = mapping_or_empty(candidate.get("registry_recovery_validation_profile"))
    evidence = mapping_or_empty(candidate.get("registry_recovery_evidence"))
    identity_profile = candidate.get("registry_recovery_identity_profile")
    if not isinstance(identity_profile, Mapping):
        identity_profile = mapping_or_empty(profile.get("recovery_identity_profile"))
    identity = mapping_or_empty(identity_profile.get("identity"))
    row_sources = (candidate, row_identity, identity)
    all_sources = (*row_sources, profile, evidence)
    offset = str(
        _first_value("cell_offset", *row_sources) or candidate.get("offset") or candidate.get("byte_offset") or ""
    ).strip()
    if not offset:
        return "", {}
    key = _normalize_registry_numeric_string(offset)
    data_preview = str(candidate.get("decoded_data_preview") or candidate.get("data_preview") or "")
    data_preview_sha256 = str(
        _first_value("decoded_data_preview_sha256", row_identity, identity, candidate)
        or candidate.get("data_preview_sha256")
        or ""
    )
    if not data_preview_sha256 and data_preview:
        data_preview_sha256 = sha256_text(data_preview)
    candidate_class = str(
        _first_value("candidate_class", candidate, profile, row_identity, identity)
        or _first_value("candidate_kind", candidate, row_identity)
        or candidate.get("cell_kind")
        or ""
    )
    if candidate_class == "deleted-or-free-value-cell":
        candidate_class = "deleted-value-cell"
    elif candidate_class == "deleted-or-free-key-cell":
        candidate_class = "deleted-key-cell"
    parent_key_path = str(
        _first_value("parent_key_path_candidate", *row_sources)
        or candidate.get("parent_key_path")
        or evidence.get("parent_path")
        or ""
    )
    parent_key_confidence = (
        _first_value("parent_key_confidence", *row_sources) or _first_value("parent_confidence", profile, evidence)
    )
    recovery_identity_hash = (
        _first_value("recovery_identity_hash", candidate, row_identity)
        or identity_profile.get("identity_hash")
        or profile.get("recovery_identity_hash")
        or ""
    )
    return key, {
        "cell_offset": key,
        "candidate_class": candidate_class,
        "cell_signature": str(_first_value("cell_signature", *all_sources)),
        "cell_size": _normalize_registry_numeric_string(str(_first_value("cell_size", *row_sources))),
        "hbin_offset": _normalize_registry_numeric_string(str(_first_value("hbin_offset", *row_sources))),
        "allocation_status": str(_first_value("allocation_status", *all_sources)),
        "name": str(_first_value("name", *row_sources) or candidate.get("value_name") or ""),
        "value_type": str(_first_value("value_type", *row_sources)),
        "value_data_size": _normalize_registry_numeric_string(str(_first_value("value_data_size", *row_sources))),
        "data_preview_sha256": data_preview_sha256,
        "parent_key_path": normalize_registry_key_path(parent_key_path),
        "parent_key_confidence": str(parent_key_confidence),
        "allocator_context_hash": str(_first_value("allocator_context_hash", *all_sources)),
        "allocator_neighbor_context_hash": str(_first_value("allocator_neighbor_context_hash", *all_sources)),
        "recovery_identity_hash": str(recovery_identity_hash),
    }


def _registry_row_payload(record: Mapping[str, object]) -> Mapping[str, object]:
    """Accept flat registry exports and RapidTriage artifact rows with nested details."""

    details = mapping_or_empty(record.get("details"))
    if not details:
        return record
    flattened = dict(details)
    for key, value in record.items():
        if key == "details":
            continue
        flattened.setdefault(key, value)
    return flattened


def _normalize_registry_numeric_string(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return text


def normalize_registry_key_path(key_path: str) -> str:
    text = re.sub(r"\\+", r"\\", str(key_path or "").strip())
    aliases = {
        "HKCU": "HKEY_CURRENT_USER",
        "HKLM": "HKEY_LOCAL_MACHINE",
        "HKU": "HKEY_USERS",
        "HKCR": "HKEY_CLASSES_ROOT",
    }
    prefix, sep, rest = text.partition("\\")
    return f"{aliases.get(prefix.upper(), prefix.upper())}{sep}{rest}".rstrip("\\")
