"""Diffs of key-tree and deleted-cell rows against a trusted parser or labeled corpus."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence

REGISTRY_TRUSTED_TOOL_HINTS = ("regipper", "regripper", "registryexplorer", "pythonregistry", "recmd", "regexport")


def build_registry_key_tree_diff(
    rapid_nodes: Sequence[Mapping[str, object]],
    trusted_nodes: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    """Compare native registry key-tree rows against a trusted parser or exported .reg view."""

    tool_name = str(trusted_tool or "").strip()
    rapid_by_path = {
        key: normalized
        for node in rapid_nodes
        for key, normalized in [_normalize_registry_key_tree_node(node)]
        if key
    }
    trusted_by_path = {
        key: normalized
        for node in trusted_nodes
        for key, normalized in [_normalize_registry_key_tree_node(node)]
        if key
    }
    missing_in_trusted = sorted(path for path in rapid_by_path if path not in trusted_by_path)
    extra_in_trusted = sorted(path for path in trusted_by_path if path not in rapid_by_path)
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_path) & set(trusted_by_path)):
        rapid = rapid_by_path[key]
        trusted = trusted_by_path[key]
        field_diffs = []
        for field in (
            "cell_offset",
            "parent_cell_offset",
            "subkey_names",
            "value_names",
            "linked_subkey_count",
            "linked_value_count",
            "last_written_at",
            "root_reachable",
            "parent_link_consistency",
        ):
            left = rapid.get(field, "")
            right = trusted.get(field, "")
            if left or right:
                if left != right:
                    field_diffs.append({"field": field, "rapid": left, "trusted": right})
        if field_diffs:
            mismatches.append({"key_path": key, "field_diffs": field_diffs})
        else:
            matched_count += 1

    status = "pass"
    if not tool_name or not rapid_by_path or not trusted_by_path:
        status = "not-enough-evidence"
    elif missing_in_trusted or extra_in_trusted or mismatches:
        status = "diffs-present"
    normalized_tool = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    trusted_tool_recognized = any(hint in normalized_tool for hint in REGISTRY_TRUSTED_TOOL_HINTS)
    return {
        "profile_version": "registry-key-tree-diff-v1",
        "trusted_tool": tool_name,
        "trusted_tool_recognized": trusted_tool_recognized,
        "compare_fields": [
            "key_path",
            "cell_offset",
            "parent_cell_offset",
            "subkey_names",
            "value_names",
            "linked_subkey_count",
            "linked_value_count",
            "last_written_at",
            "root_reachable",
            "parent_link_consistency",
        ],
        "rapid_node_count": len(rapid_by_path),
        "trusted_node_count": len(trusted_by_path),
        "matched_count": matched_count,
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing_in_trusted),
        "extra_in_trusted_count": len(extra_in_trusted),
        "status": status,
        "commercial_grade_evidence": status == "pass" and trusted_tool_recognized,
        "missing_in_trusted": missing_in_trusted[:100],
        "extra_in_trusted": extra_in_trusted[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "key-tree-diff-passed" if status == "pass" else "do-not-use-native-key-tree-as-final",
            "allowed_use": (
                "support report-grade registry key-tree assertions with attached transaction-log/reviewer evidence"
                if status == "pass" and trusted_tool_recognized
                else "triage-only key-tree pivot until trusted key-tree diff is clean"
            ),
            "blockers": [] if status == "pass" and trusted_tool_recognized else ["registry-key-tree-cross-tool-diff-required"],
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
    compare_fields = [
        "candidate_class",
        "cell_signature",
        "cell_size",
        "hbin_offset",
        "allocation_status",
        "name",
        "value_type",
        "value_data_size",
        "data_preview_sha256",
        "parent_key_path",
        "parent_key_confidence",
        "allocator_context_hash",
        "allocator_neighbor_context_hash",
        "recovery_identity_hash",
    ]
    required_commercial_fields = [
        "candidate_class",
        "cell_signature",
        "cell_size",
        "hbin_offset",
        "allocation_status",
        "name",
    ]
    rapid_by_offset = {
        key: normalized
        for candidate in rapid_candidates
        for key, normalized in [_normalize_registry_deleted_cell_candidate(candidate)]
        if key
    }
    oracle_by_offset = {
        key: normalized
        for candidate in oracle_candidates
        for key, normalized in [_normalize_registry_deleted_cell_candidate(candidate)]
        if key
    }
    missing_in_oracle = sorted(key for key in rapid_by_offset if key not in oracle_by_offset)
    extra_in_oracle = sorted(key for key in oracle_by_offset if key not in rapid_by_offset)
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_offset) & set(oracle_by_offset)):
        rapid = rapid_by_offset[key]
        oracle_row = oracle_by_offset[key]
        field_diffs = []
        for field in compare_fields:
            left = rapid.get(field, "")
            right = oracle_row.get(field, "")
            if left or right:
                if left != right:
                    field_diffs.append({"field": field, "rapid": left, "oracle": right})
        if field_diffs:
            mismatches.append({"cell_offset": key, "field_diffs": field_diffs})
        else:
            matched_count += 1

    status = "pass"
    if not oracle_name or not rapid_by_offset or not oracle_by_offset:
        status = "not-enough-evidence"
    elif missing_in_oracle or extra_in_oracle or mismatches:
        status = "diffs-present"
    recognized_oracle = bool(re.search(r"(hand|labeled|oracle|regripper|registry|recmd|python)", oracle_name, re.IGNORECASE))
    rapid_present_fields = sorted(
        field for field in compare_fields if any(row.get(field, "") for row in rapid_by_offset.values())
    )
    oracle_present_fields = sorted(
        field for field in compare_fields if any(row.get(field, "") for row in oracle_by_offset.values())
    )
    missing_oracle_required_fields = [
        field
        for field in required_commercial_fields
        if any(row.get(field, "") for row in rapid_by_offset.values())
        and not any(row.get(field, "") for row in oracle_by_offset.values())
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
        "compare_fields": ["cell_offset", *compare_fields],
        "required_commercial_fields": ["cell_offset", *required_commercial_fields],
        "field_coverage": {
            "rapid_present_fields": rapid_present_fields,
            "oracle_present_fields": oracle_present_fields,
            "missing_oracle_required_fields": missing_oracle_required_fields,
        },
        "rapid_candidate_count": len(rapid_by_offset),
        "oracle_candidate_count": len(oracle_by_offset),
        "matched_count": matched_count,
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


def _normalize_registry_key_tree_node(node: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    node = _registry_row_payload(node)
    citation_manifest = node.get("registry_report_citation_manifest")
    row_identity = (
        citation_manifest.get("row_identity")
        if isinstance(citation_manifest, Mapping) and isinstance(citation_manifest.get("row_identity"), Mapping)
        else {}
    )
    relationships = (
        node.get("registry_key_tree_relationships")
        if isinstance(node.get("registry_key_tree_relationships"), Mapping)
        else {}
    )
    reconstruction = (
        node.get("registry_key_tree_reconstruction_profile")
        if isinstance(node.get("registry_key_tree_reconstruction_profile"), Mapping)
        else {}
    )
    key_path = str(node.get("key_path") or node.get("path") or node.get("key") or "").strip()
    if not key_path and row_identity:
        key_path = str(row_identity.get("key_path") or row_identity.get("key") or "").strip()
    if not key_path:
        return "", {}
    values = _normalize_registry_name_list(node.get("value_names") or row_identity.get("value_names"))
    subkeys = _normalize_registry_name_list(node.get("subkey_names") or row_identity.get("subkey_names"))
    cell_offset = (
        node.get("cell_offset")
        or row_identity.get("cell_offset")
        or node.get("offset")
        or row_identity.get("offset")
        or ""
    )
    parent_cell_offset = (
        node.get("parent_cell_offset")
        or row_identity.get("parent_cell_offset")
        or relationships.get("parent_cell_offset")
        or node.get("parent_offset")
        or ""
    )
    linked_subkey_count = (
        node.get("linked_subkey_count")
        or row_identity.get("linked_subkey_count")
        or reconstruction.get("decoded_subkey_count")
        or ""
    )
    linked_value_count = (
        node.get("linked_value_count")
        or row_identity.get("linked_value_count")
        or reconstruction.get("decoded_value_count")
        or ""
    )
    root_reachable = node.get("root_reachable", row_identity.get("root_reachable", relationships.get("root_reachable", True)))
    parent_link_consistency = node.get(
        "parent_link_consistency",
        row_identity.get("parent_link_consistency", relationships.get("parent_link_consistency", "")),
    )
    return normalize_registry_key_path(key_path), {
        "key_path": normalize_registry_key_path(key_path),
        "cell_offset": _normalize_registry_numeric_string(str(cell_offset)) if str(cell_offset) else "",
        "parent_cell_offset": _normalize_registry_numeric_string(str(parent_cell_offset)) if str(parent_cell_offset) else "",
        "subkey_names": "|".join(sorted(subkeys, key=str.lower)),
        "value_names": "|".join(sorted(values, key=str.lower)),
        "linked_subkey_count": str(linked_subkey_count) if str(linked_subkey_count) else "",
        "linked_value_count": str(linked_value_count) if str(linked_value_count) else "",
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
    citation_manifest = candidate.get("registry_report_citation_manifest")
    row_identity = (
        citation_manifest.get("row_identity")
        if isinstance(citation_manifest, Mapping) and isinstance(citation_manifest.get("row_identity"), Mapping)
        else {}
    )
    recovery_profile = (
        candidate.get("registry_recovery_validation_profile")
        if isinstance(candidate.get("registry_recovery_validation_profile"), Mapping)
        else {}
    )
    recovery_evidence = (
        candidate.get("registry_recovery_evidence")
        if isinstance(candidate.get("registry_recovery_evidence"), Mapping)
        else {}
    )
    recovery_identity = (
        candidate.get("registry_recovery_identity_profile")
        if isinstance(candidate.get("registry_recovery_identity_profile"), Mapping)
        else recovery_profile.get("recovery_identity_profile")
        if isinstance(recovery_profile.get("recovery_identity_profile"), Mapping)
        else {}
    )
    recovery_identity_values = (
        recovery_identity.get("identity")
        if isinstance(recovery_identity.get("identity"), Mapping)
        else {}
    )
    offset = str(
        candidate.get("cell_offset")
        or row_identity.get("cell_offset")
        or recovery_identity_values.get("cell_offset")
        or candidate.get("offset")
        or candidate.get("byte_offset")
        or ""
    ).strip()
    if not offset:
        return "", {}
    key = _normalize_registry_numeric_string(offset)
    data_preview = str(candidate.get("decoded_data_preview") or candidate.get("data_preview") or "")
    data_preview_sha256 = str(
        row_identity.get("decoded_data_preview_sha256")
        or recovery_identity_values.get("decoded_data_preview_sha256")
        or candidate.get("decoded_data_preview_sha256")
        or candidate.get("data_preview_sha256")
        or ""
    )
    if not data_preview_sha256 and data_preview:
        data_preview_sha256 = hashlib.sha256(data_preview.encode("utf-8", errors="replace")).hexdigest()
    candidate_class = str(
        candidate.get("candidate_class")
        or recovery_profile.get("candidate_class")
        or row_identity.get("candidate_class")
        or recovery_identity_values.get("candidate_class")
        or candidate.get("candidate_kind")
        or row_identity.get("candidate_kind")
        or candidate.get("cell_kind")
        or ""
    )
    if candidate_class == "deleted-or-free-value-cell":
        candidate_class = "deleted-value-cell"
    elif candidate_class == "deleted-or-free-key-cell":
        candidate_class = "deleted-key-cell"
    parent_key_path = str(
        candidate.get("parent_key_path_candidate")
        or row_identity.get("parent_key_path_candidate")
        or recovery_identity_values.get("parent_key_path_candidate")
        or candidate.get("parent_key_path")
        or recovery_evidence.get("parent_path")
        or ""
    )
    return key, {
        "cell_offset": key,
        "candidate_class": candidate_class,
        "cell_signature": str(candidate.get("cell_signature") or row_identity.get("cell_signature") or recovery_identity_values.get("cell_signature") or recovery_profile.get("cell_signature") or recovery_evidence.get("cell_signature") or ""),
        "cell_size": _normalize_registry_numeric_string(str(candidate.get("cell_size") or row_identity.get("cell_size") or recovery_identity_values.get("cell_size") or "")) if str(candidate.get("cell_size") or row_identity.get("cell_size") or recovery_identity_values.get("cell_size") or "") else "",
        "hbin_offset": _normalize_registry_numeric_string(str(candidate.get("hbin_offset") or row_identity.get("hbin_offset") or recovery_identity_values.get("hbin_offset") or "")) if str(candidate.get("hbin_offset") or row_identity.get("hbin_offset") or recovery_identity_values.get("hbin_offset") or "") else "",
        "allocation_status": str(candidate.get("allocation_status") or row_identity.get("allocation_status") or recovery_identity_values.get("allocation_status") or recovery_profile.get("allocation_status") or recovery_evidence.get("allocation_status") or ""),
        "name": str(candidate.get("name") or row_identity.get("name") or recovery_identity_values.get("name") or candidate.get("value_name") or ""),
        "value_type": str(candidate.get("value_type") or row_identity.get("value_type") or recovery_identity_values.get("value_type") or ""),
        "value_data_size": _normalize_registry_numeric_string(str(candidate.get("value_data_size") or row_identity.get("value_data_size") or recovery_identity_values.get("value_data_size") or "")) if str(candidate.get("value_data_size") or row_identity.get("value_data_size") or recovery_identity_values.get("value_data_size") or "") else "",
        "data_preview_sha256": data_preview_sha256,
        "parent_key_path": normalize_registry_key_path(parent_key_path),
        "parent_key_confidence": str(candidate.get("parent_key_confidence") or row_identity.get("parent_key_confidence") or recovery_identity_values.get("parent_key_confidence") or recovery_profile.get("parent_confidence") or recovery_evidence.get("parent_confidence") or ""),
        "allocator_context_hash": str(candidate.get("allocator_context_hash") or row_identity.get("allocator_context_hash") or recovery_identity_values.get("allocator_context_hash") or recovery_profile.get("allocator_context_hash") or recovery_evidence.get("allocator_context_hash") or ""),
        "allocator_neighbor_context_hash": str(candidate.get("allocator_neighbor_context_hash") or row_identity.get("allocator_neighbor_context_hash") or recovery_identity_values.get("allocator_neighbor_context_hash") or recovery_profile.get("allocator_neighbor_context_hash") or recovery_evidence.get("allocator_neighbor_context_hash") or ""),
        "recovery_identity_hash": str(candidate.get("recovery_identity_hash") or row_identity.get("recovery_identity_hash") or recovery_identity.get("identity_hash") or recovery_profile.get("recovery_identity_hash") or ""),
    }


def _registry_row_payload(record: Mapping[str, object]) -> Mapping[str, object]:
    """Accept flat registry exports and RapidTriage artifact rows with nested details."""

    details = record.get("details") if isinstance(record.get("details"), Mapping) else {}
    if not details:
        return record
    flattened = dict(details)
    for key, value in record.items():
        if key == "details":
            continue
        flattened.setdefault(key, value)
    return flattened


def _normalize_registry_numeric_string(value: str) -> str:
    text = str(value or "").strip()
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
