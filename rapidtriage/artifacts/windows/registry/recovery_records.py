"""Artifact rows for deleted or free registry cells, keys and values."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.report_grade import as_mapping
from ..registry_depth import SECRET_PLACEHOLDER
from .citations import (
    registry_record_source_viewer_locator,
)
from .constants import PARSER_VERSION, PROVIDER_NAME
from .indicators import registry_cell_risk_flags
from .mounts import hive_hint_from_path
from .recovery import (
    _RegistryRecoveryIndex,
    is_secret_value_cell,
    nearest_preceding_key,
    registry_allocator_neighbor_context,
    registry_key_path_for_node,
    registry_recovery_evidence,
    registry_recovery_identity_profile,
    registry_value_data_preview,
    registry_value_data_state,
    registry_value_parent_map,
)
from .transaction_logs import registry_transaction_replay_profile


def build_registry_deleted_cell_record(
    path: Path,
    candidate: Mapping[str, object],
    metadata: Mapping[str, object],
    source_hashes: Mapping[str, str],
    *,
    source_path: str,
) -> ArtifactRecord:
    name = str(candidate.get("name") or "")
    risk_flags = registry_cell_risk_flags(candidate)
    recovery_evidence = registry_recovery_evidence(candidate, "deleted-or-free-cell")
    recovery_identity_profile = registry_recovery_identity_profile(candidate, recovery_evidence)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="registry-deleted-cell-candidate",
        path=source_path,
        supported=bool(metadata.get("regf_valid")),
        details={
            "parser": "windows-registry-hive-deleted-cell-recovery",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-deleted-cell-candidate",
            "reportability": "review",
            "source_path": source_path,
            "source_format": "registry-hive",
            "source_hashes": dict(source_hashes),
            "source_viewer_locator": _recovered_cell_locator(
                path,
                candidate,
                source_path=source_path,
                source_hashes=source_hashes,
                transaction_log_evidence=as_mapping(metadata.get("transaction_log_evidence")),
                key_path="",
                value_name=name if candidate.get("cell_kind") == "value" else "",
            ),
            "hive_name": path.name,
            "hive_hint": hive_hint_from_path(path),
            "parser_confidence": 0.5 if metadata.get("regf_valid") else 0.2,
            "evidence_strength": "registry-deleted-cell-candidate",
            "registry_recovery_evidence": recovery_evidence,
            "registry_recovery_identity_profile": recovery_identity_profile,
            "validation_required": True,
            "validation_guidance": "Positive-size hive cells can represent free space that still contains old nk/vk structures; validate with a dedicated registry parser before final testimony.",
            "cell_kind": candidate.get("cell_kind", ""),
            "cell_signature": candidate.get("cell_signature", ""),
            "cell_offset": candidate.get("cell_offset", 0),
            "cell_relative_offset": candidate.get("cell_relative_offset", 0),
            "cell_scan_method": candidate.get("cell_scan_method", ""),
            "hbin_offset": candidate.get("hbin_offset", 0),
            "cell_size": candidate.get("cell_size", 0),
            "allocation_status": candidate.get("allocation_status", ""),
            "name": name,
            "name_encoding": candidate.get("name_encoding", ""),
            "last_written_at": candidate.get("last_written_at", ""),
            "parent_cell_offset": candidate.get("parent_cell_offset", 0),
            "subkey_count": candidate.get("subkey_count", 0),
            "value_count": candidate.get("value_count", 0),
            "value_list_offset": candidate.get("value_list_offset", 0),
            "value_type": candidate.get("value_type", ""),
            "value_data_size": candidate.get("value_data_size", 0),
            "value_data_offset": candidate.get("value_data_offset", 0),
            "value_data_inline": candidate.get("value_data_inline", False),
            "risk_flags": risk_flags,
            "risk_score": min(100, 40 + len(risk_flags) * 20),
            "raw_preview": f"deleted/free {candidate.get('cell_kind', 'cell')} {name}".strip(),
        },
    )


def _recovered_cell_locator(
    path: Path,
    candidate: Mapping[str, object],
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    transaction_log_evidence: Mapping[str, object],
    key_path: str,
    value_name: str,
) -> dict[str, object]:
    return registry_record_source_viewer_locator(
        source_path=source_path,
        source_hashes=source_hashes,
        hive_name=path.name,
        hive_hint=hive_hint_from_path(path),
        key_path=key_path,
        value_name=value_name,
        cell_offset=candidate.get("cell_offset", 0),
        cell_relative_offset=candidate.get("cell_relative_offset", 0),
        hbin_offset=candidate.get("hbin_offset", 0),
        allocation_status=candidate.get("allocation_status", ""),
        transaction_log_evidence=transaction_log_evidence,
        deleted_or_recovered=True,
    )


def build_registry_key_recovery_records(
    path: Path,
    candidates: Sequence[Mapping[str, object]],
    metadata: Mapping[str, object],
    source_hashes: Mapping[str, str],
    *,
    mount: str | None = None,
    index: _RegistryRecoveryIndex,
) -> Iterable[ArtifactRecord]:
    path_prefix = mount or hive_hint_from_path(path)
    source_path = str(path.resolve())
    regf_valid = bool(metadata.get("regf_valid"))
    for candidate in candidates:
        if candidate.get("cell_kind") != "key-node" or candidate.get("allocation_status") != "free-or-deleted-candidate":
            continue
        key_path, path_confidence = registry_key_path_for_node(candidate, index.key_by_offset)
        recovered_key_path = f"{path_prefix}\\{key_path}" if key_path else path_prefix
        recovery_evidence = registry_recovery_evidence(
            candidate,
            "deleted-or-free-key-cell",
            path_confidence=path_confidence,
            recovered_path=recovered_key_path,
            allocator_neighbor_context=registry_allocator_neighbor_context(candidate, index),
        )
        yield _recovery_record(
            path,
            candidate,
            metadata,
            source_hashes,
            artifact_type="registry-key-recovery-candidate",
            cell_word="key",
            source_path=source_path,
            key_path=recovered_key_path,
            value_name="",
            parser_confidence=registry_key_tree_confidence(candidate, path_confidence, regf_valid),
            recovery_evidence=recovery_evidence,
            recovery_identity_profile=registry_recovery_identity_profile(
                candidate,
                recovery_evidence,
                recovered_path=recovered_key_path,
            ),
            validation_guidance="Recovered free nk cells can be stale or partially overwritten; validate with hive allocator state, transaction logs, and a second parser before testimony.",
            row_fields={
                "key_path_candidate": recovered_key_path,
                "key_path_confidence": path_confidence,
                "name": candidate.get("name", ""),
                "last_written_at": candidate.get("last_written_at", ""),
                "parent_cell_offset": candidate.get("parent_cell_offset", 0),
                "subkey_count": candidate.get("subkey_count", 0),
                "value_count": candidate.get("value_count", 0),
            },
        )


def build_registry_value_recovery_records(
    path: Path,
    blob: bytes,
    candidates: Sequence[Mapping[str, object]],
    metadata: Mapping[str, object],
    source_hashes: Mapping[str, str],
    *,
    mount: str | None = None,
    index: _RegistryRecoveryIndex,
) -> Iterable[ArtifactRecord]:
    path_prefix = mount or hive_hint_from_path(path)
    source_path = str(path.resolve())
    regf_valid = bool(metadata.get("regf_valid"))
    key_by_offset = index.key_by_offset
    value_parent_by_offset = registry_value_parent_map(blob, key_by_offset)
    for candidate in candidates:
        if candidate.get("cell_kind") != "value" or candidate.get("allocation_status") != "free-or-deleted-candidate":
            continue
        parent = value_parent_by_offset.get(int(candidate.get("cell_offset") or 0))
        parent_confidence = "key-value-list"
        if parent is None:
            parent = nearest_preceding_key(candidate, index)
            parent_confidence = "nearest-preceding-key" if parent is not None else "unknown"
        parent_path = ""
        if parent is not None:
            parent_key_path, _ = registry_key_path_for_node(parent, key_by_offset)
            parent_path = f"{path_prefix}\\{parent_key_path}" if parent_key_path else path_prefix
        parent_cell_offset = parent.get("cell_offset", 0) if parent is not None else 0
        data_state = registry_value_data_state(blob, candidate)
        decoded_data = registry_value_data_preview(blob, candidate) if data_state in {"inline", "free-cell"} else ""
        # R5 review: an old/deleted Password/ProxyPassword/… value keeps no data, no data hash.
        secret_withheld = is_secret_value_cell(candidate) and bool(decoded_data)
        if secret_withheld:
            decoded_data = SECRET_PLACEHOLDER
        recovery_evidence = registry_recovery_evidence(
            candidate,
            "deleted-or-free-value-cell",
            parent_confidence=parent_confidence,
            parent_path=parent_path,
            decoded_data_present=bool(decoded_data),
            allocator_neighbor_context=registry_allocator_neighbor_context(candidate, index),
        )
        value_fields = {
            "name": candidate.get("name", ""),
            "value_type": candidate.get("value_type", ""),
            "value_data_size": candidate.get("value_data_size", 0),
            "value_data_offset": candidate.get("value_data_offset", 0),
            "value_data_inline": candidate.get("value_data_inline", False),
        }
        parent_fields = {
            "parent_key_path_candidate": parent_path,
            "parent_key_confidence": parent_confidence,
            "parent_key_cell_offset": parent_cell_offset,
        }
        yield _recovery_record(
            path,
            candidate,
            metadata,
            source_hashes,
            artifact_type="registry-value-recovery-candidate",
            cell_word="value",
            source_path=source_path,
            key_path=parent_path,
            value_name=str(candidate.get("name") or ""),
            parser_confidence=0.54 if regf_valid else 0.22,
            recovery_evidence=recovery_evidence,
            recovery_identity_profile=registry_recovery_identity_profile(
                candidate,
                recovery_evidence,
                parent_path=parent_path,
                parent_confidence=parent_confidence,
                decoded_data_preview="" if secret_withheld else decoded_data,
            ),
            validation_guidance="Recovered free vk cells may be stale, partially overwritten, or unrelated to the nearest key; validate with a second parser and surrounding hive context.",
            row_fields={
                **value_fields,
                "value_data_state": data_state,
                "decoded_data_preview": decoded_data,
                **parent_fields,
            },
        )


def registry_key_tree_confidence(key_node: Mapping[str, object], path_confidence: str, hive_valid: bool) -> float:
    score = 0.42 if hive_valid else 0.2
    if key_node.get("allocation_status") == "allocated":
        score += 0.12
    if key_node.get("last_written_at"):
        score += 0.08
    if path_confidence == "parent-chain":
        score += 0.18
    if key_node.get("value_count"):
        score += 0.05
    return min(0.82, round(score, 2))


def _recovery_record(
    path: Path,
    candidate: Mapping[str, object],
    metadata: Mapping[str, object],
    source_hashes: Mapping[str, str],
    *,
    artifact_type: str,
    cell_word: str,
    source_path: str,
    key_path: str,
    value_name: str,
    parser_confidence: float,
    recovery_evidence: Mapping[str, object],
    recovery_identity_profile: Mapping[str, object],
    validation_guidance: str,
    row_fields: Mapping[str, object],
) -> ArtifactRecord:
    """One deleted key or value row (``cell_word``): shared fields around the kind's own."""
    hive_hint = hive_hint_from_path(path)
    candidate_kind = f"deleted-or-free-{cell_word}-cell"
    cell_offset = candidate.get("cell_offset", 0)
    allocation_status = candidate.get("allocation_status", "")
    transaction_log_evidence = as_mapping(metadata.get("transaction_log_evidence"))
    risk_flags = registry_cell_risk_flags(candidate)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=source_path,
        supported=bool(metadata.get("regf_valid")),
        details={
            "parser": f"windows-registry-hive-{cell_word}-recovery",
            "parser_version": PARSER_VERSION,
            "coverage_status": f"native-deleted-{cell_word}-candidate",
            "reportability": "review",
            "source_path": source_path,
            "source_format": "registry-hive",
            "source_hashes": dict(source_hashes),
            "source_viewer_locator": _recovered_cell_locator(
                path,
                candidate,
                source_path=source_path,
                source_hashes=source_hashes,
                transaction_log_evidence=transaction_log_evidence,
                key_path=key_path,
                value_name=value_name,
            ),
            "hive_name": path.name,
            "hive_hint": hive_hint,
            "parser_confidence": parser_confidence,
            "evidence_strength": f"registry-deleted-{cell_word}-candidate",
            "registry_recovery_evidence": recovery_evidence,
            "registry_recovery_identity_profile": recovery_identity_profile,
            "registry_transaction_log_evidence": dict(transaction_log_evidence),
            "registry_transaction_replay_profile": registry_transaction_replay_profile(
                transaction_log_evidence,
                dirty=bool(metadata.get("dirty")),
            ),
            "validation_required": True,
            "validation_guidance": validation_guidance,
            "candidate_kind": candidate_kind,
            **row_fields,
            "cell_offset": cell_offset,
            "cell_relative_offset": candidate.get("cell_relative_offset", 0),
            "cell_scan_method": candidate.get("cell_scan_method", ""),
            "hbin_offset": candidate.get("hbin_offset", 0),
            "cell_size": candidate.get("cell_size", 0),
            "allocation_status": allocation_status,
            "caution_labels": ["deleted-or-free-cell-candidate", "do-not-report-without-validation"],
            "risk_flags": risk_flags,
            "risk_score": min(100, 45 + len(risk_flags) * 20),
            "raw_preview": f"deleted/free {cell_word} {candidate.get('name', '')}".strip(),
        },
    )
