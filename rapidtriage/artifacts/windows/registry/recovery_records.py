"""Artifact rows for deleted or free registry cells, keys and values."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import sha256_text
from ..registry_depth import SECRET_PLACEHOLDER
from .analyst_review import registry_analyst_review_profile
from .citations import (
    registry_record_source_viewer_locator,
    registry_report_citation_manifest,
)
from .constants import PARSER_VERSION, PROVIDER_NAME, REGISTRY_NATIVE_CAPABILITIES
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
    registry_recovery_validation_profile,
    registry_value_data_preview,
    registry_value_parent_map,
)
from .report_grade import (
    registry_commercial_uplift_evidence,
    registry_core_accuracy_gates,
    registry_key_tree_confidence,
    registry_key_tree_validation_matrix,
    registry_native_depth_readiness_profile,
    registry_report_grade_assessment,
    registry_value_recovery_validation_matrix,
)
from .transaction_logs import registry_transaction_replay_profile


def build_registry_deleted_cell_record(
    path: Path,
    candidate: Mapping[str, object],
    metadata: Mapping[str, object],
    source_hashes: Mapping[str, str],
) -> ArtifactRecord:
    name = str(candidate.get("name") or "")
    risk_flags = registry_cell_risk_flags(candidate)
    recovery_evidence = registry_recovery_evidence(candidate, "deleted-or-free-cell")
    recovery_identity_profile = registry_recovery_identity_profile(candidate, recovery_evidence)
    recovery_profile = registry_recovery_validation_profile(
        candidate,
        recovery_evidence,
        "deleted-or-free-cell",
        validation_checks=[],
        recovery_identity_profile=recovery_identity_profile,
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="registry-deleted-cell-candidate",
        path=str(path.resolve()),
        supported=bool(metadata.get("regf_valid")),
        details={
            "parser": "windows-registry-hive-deleted-cell-recovery",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-deleted-cell-candidate",
            "reportability": "review",
            "source_path": str(path.resolve()),
            "source_format": "registry-hive",
            "source_hashes": dict(source_hashes),
            "source_viewer_locator": registry_record_source_viewer_locator(
                source_path=str(path.resolve()),
                source_hashes=source_hashes,
                hive_name=path.name,
                hive_hint=hive_hint_from_path(path),
                key_path="",
                value_name=name if candidate.get("cell_kind") == "value" else "",
                cell_offset=candidate.get("cell_offset", 0),
                cell_relative_offset=candidate.get("cell_relative_offset", 0),
                hbin_offset=candidate.get("hbin_offset", 0),
                allocation_status=candidate.get("allocation_status", ""),
                transaction_log_evidence=metadata.get("transaction_log_evidence")
                if isinstance(metadata.get("transaction_log_evidence"), Mapping)
                else {},
                deleted_or_recovered=True,
            ),
            "hive_name": path.name,
            "hive_hint": hive_hint_from_path(path),
            "parser_confidence": 0.5 if metadata.get("regf_valid") else 0.2,
            "evidence_strength": "registry-deleted-cell-candidate",
            "registry_recovery_evidence": recovery_evidence,
            "registry_recovery_validation_profile": recovery_profile,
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
    transaction_log_evidence = (
        metadata.get("transaction_log_evidence")
        if isinstance(metadata.get("transaction_log_evidence"), Mapping)
        else {}
    )
    for candidate in candidates:
        if candidate.get("cell_kind") != "key-node" or candidate.get("allocation_status") != "free-or-deleted-candidate":
            continue
        key_path, path_confidence = registry_key_path_for_node(candidate, index.key_by_offset)
        recovered_key_path = f"{path_prefix}\\{key_path}" if key_path else path_prefix
        risk_flags = registry_cell_risk_flags(candidate)
        validation_matrix = registry_key_tree_validation_matrix(
            candidate,
            path_confidence,
            [],
            [],
            bool(metadata.get("regf_valid")),
        )
        report_grade_assessment = registry_report_grade_assessment(
            validation_matrix,
            validation_required=True,
            recovery_candidate=True,
            extra_blockers=["deleted-key-parent-chain-independent-validation-required"],
            gap_ids=["#5"],
        )
        recovery_evidence = registry_recovery_evidence(
            candidate,
            "deleted-or-free-key-cell",
            path_confidence=path_confidence,
            recovered_path=recovered_key_path,
            allocator_neighbor_context=registry_allocator_neighbor_context(candidate, index),
        )
        recovery_identity_profile = registry_recovery_identity_profile(
            candidate,
            recovery_evidence,
            recovered_path=recovered_key_path,
        )
        recovery_profile = registry_recovery_validation_profile(
            candidate,
            recovery_evidence,
            "deleted-or-free-key-cell",
            validation_checks=validation_matrix,
            transaction_log_evidence=transaction_log_evidence,
            recovery_identity_profile=recovery_identity_profile,
        )
        report_citation_manifest = registry_report_citation_manifest(
            artifact_type="registry-key-recovery-candidate",
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            row_identity={
                "hive_name": path.name,
                "hive_hint": hive_hint_from_path(path),
                "key_path_candidate": f"{path_prefix}\\{key_path}" if key_path else path_prefix,
                "name": candidate.get("name", ""),
                "cell_offset": candidate.get("cell_offset", 0),
                "cell_relative_offset": candidate.get("cell_relative_offset", 0),
                "hbin_offset": candidate.get("hbin_offset", 0),
                "allocation_status": candidate.get("allocation_status", ""),
                "candidate_kind": "deleted-or-free-key-cell",
                "cell_signature": candidate.get("cell_signature", ""),
                "cell_size": candidate.get("cell_size", 0),
                "last_written_at": candidate.get("last_written_at", ""),
                "parent_cell_offset": candidate.get("parent_cell_offset", 0),
                "recovery_identity_hash": recovery_identity_profile["identity_hash"],
                "allocator_context_hash": recovery_identity_profile["allocator_context_hash"],
                "allocator_neighbor_context_hash": recovery_identity_profile["allocator_neighbor_context_hash"],
            },
            validation_matrix=validation_matrix,
            report_grade_assessment=report_grade_assessment,
            transaction_log_evidence=transaction_log_evidence,
            recovery_profile=recovery_profile,
            citation_scope="deleted-key-recovery",
        )
        core_accuracy_gates = registry_core_accuracy_gates(
            gap_ids=["#5"],
            validation_matrix=validation_matrix,
            details={
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "cell_offset": candidate.get("cell_offset", 0),
                "allocation_status": candidate.get("allocation_status", ""),
                "positive_size_free_cell": recovery_evidence.get("positive_size_free_cell", False),
                "allocator_context": recovery_evidence.get("allocator_context", {}),
                "transaction_log_evidence": transaction_log_evidence,
                "recovery_evidence": recovery_evidence,
                "recovery_profile": recovery_profile,
                "recovery_identity_profile": recovery_identity_profile,
                "allocator_neighbor_context": recovery_evidence.get("allocator_neighbor_context", {}),
            },
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="registry-key-recovery-candidate",
            path=str(path.resolve()),
            supported=bool(metadata.get("regf_valid")),
            details={
                "parser": "windows-registry-hive-key-recovery",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-deleted-key-candidate",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "registry-hive",
                "source_hashes": dict(source_hashes),
                "source_viewer_locator": registry_record_source_viewer_locator(
                    source_path=str(path.resolve()),
                    source_hashes=source_hashes,
                    hive_name=path.name,
                    hive_hint=hive_hint_from_path(path),
                    key_path=recovered_key_path,
                    cell_offset=candidate.get("cell_offset", 0),
                    cell_relative_offset=candidate.get("cell_relative_offset", 0),
                    hbin_offset=candidate.get("hbin_offset", 0),
                    allocation_status=candidate.get("allocation_status", ""),
                    transaction_log_evidence=transaction_log_evidence,
                    deleted_or_recovered=True,
                ),
                "hive_name": path.name,
                "hive_hint": hive_hint_from_path(path),
                "parser_confidence": registry_key_tree_confidence(candidate, path_confidence, bool(metadata.get("regf_valid"))),
                "evidence_strength": "registry-deleted-key-candidate",
                "registry_recovery_evidence": recovery_evidence,
                "registry_recovery_validation_profile": recovery_profile,
                "registry_recovery_identity_profile": recovery_identity_profile,
                "registry_recovery_reportability_decision": recovery_profile["reportability_decision"],
                "registry_transaction_log_evidence": dict(transaction_log_evidence),
                "registry_transaction_replay_profile": registry_transaction_replay_profile(
                    transaction_log_evidence,
                    dirty=bool(metadata.get("dirty")),
                ),
                "validation_required": True,
                "registry_validation_matrix": validation_matrix,
                "registry_report_grade_assessment": report_grade_assessment,
                "registry_report_citation_manifest": report_citation_manifest,
                "registry_report_citation_manifest_hash": report_citation_manifest["manifest_sha256"],
                "registry_native_depth_readiness_profile": registry_native_depth_readiness_profile(
                    family="deleted-cell",
                    artifact_scope="key-recovery-candidate",
                    details={
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "hive_name": path.name,
                        "hive_hint": hive_hint_from_path(path),
                        "cell_offset": candidate.get("cell_offset", 0),
                        "key_path_candidate": f"{path_prefix}\\{key_path}" if key_path else path_prefix,
                        "name": candidate.get("name", ""),
                        "allocation_status": candidate.get("allocation_status", ""),
                        "candidate_kind": "deleted-or-free-key-cell",
                        "registry_recovery_evidence": recovery_evidence,
                        "registry_recovery_validation_profile": recovery_profile,
                        "registry_validation_matrix": validation_matrix,
                        "registry_report_grade_assessment": report_grade_assessment,
                        "registry_transaction_log_evidence": dict(transaction_log_evidence),
                    },
                ),
                "registry_analyst_review_profile": registry_analyst_review_profile(
                    artifact_type="registry-key-recovery-candidate",
                    category="deleted-cell",
                    source_format="registry-hive",
                    hive_name=path.name,
                    hive_hint=hive_hint_from_path(path),
                    key_path=recovered_key_path,
                    name=str(candidate.get("name") or ""),
                    risk_flags=risk_flags,
                    validation_required=True,
                    transaction_log_evidence=transaction_log_evidence,
                    report_grade_assessment=report_grade_assessment,
                    recovery_profile=recovery_profile,
                    source_values={
                        "key_path_candidate": recovered_key_path,
                        "cell_offset": candidate.get("cell_offset", 0),
                    },
                ),
                "core_accuracy_gates": core_accuracy_gates,
                "commercial_uplift_evidence": registry_commercial_uplift_evidence(
                    gap_ids=["#5"],
                    details={
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "cell_offset": candidate.get("cell_offset", 0),
                        "registry_validation_matrix": validation_matrix,
                        "registry_report_grade_assessment": report_grade_assessment,
                        "recovery_profile": recovery_profile,
                        "recovery_identity_profile": recovery_identity_profile,
                        "transaction_log_evidence": transaction_log_evidence,
                    },
                ),
                "registry_native_capabilities": REGISTRY_NATIVE_CAPABILITIES,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": report_grade_assessment["blockers"],
                "validation_guidance": "Recovered free nk cells can be stale or partially overwritten; validate with hive allocator state, transaction logs, and a second parser before testimony.",
                "candidate_kind": "deleted-or-free-key-cell",
                "key_path_candidate": f"{path_prefix}\\{key_path}" if key_path else path_prefix,
                "key_path_confidence": path_confidence,
                "name": candidate.get("name", ""),
                "last_written_at": candidate.get("last_written_at", ""),
                "parent_cell_offset": candidate.get("parent_cell_offset", 0),
                "subkey_count": candidate.get("subkey_count", 0),
                "value_count": candidate.get("value_count", 0),
                "cell_offset": candidate.get("cell_offset", 0),
                "cell_relative_offset": candidate.get("cell_relative_offset", 0),
                "cell_scan_method": candidate.get("cell_scan_method", ""),
                "hbin_offset": candidate.get("hbin_offset", 0),
                "cell_size": candidate.get("cell_size", 0),
                "allocation_status": candidate.get("allocation_status", ""),
                "caution_labels": ["deleted-or-free-cell-candidate", "do-not-report-without-validation"],
                "risk_flags": risk_flags,
                "risk_score": min(100, 45 + len(risk_flags) * 20),
                "raw_preview": f"deleted/free key {candidate.get('name', '')}".strip(),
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
    transaction_log_evidence = (
        metadata.get("transaction_log_evidence")
        if isinstance(metadata.get("transaction_log_evidence"), Mapping)
        else {}
    )
    key_by_offset = index.key_by_offset
    value_parent_by_offset = registry_value_parent_map(blob, key_by_offset)
    for candidate in candidates:
        if candidate.get("cell_kind") != "value" or candidate.get("allocation_status") != "free-or-deleted-candidate":
            continue
        parent = value_parent_by_offset.get(int(candidate.get("cell_offset") or 0))
        parent_confidence = "key-value-list" if parent is not None else "unknown"
        if parent is None:
            parent = nearest_preceding_key(candidate, index)
            parent_confidence = "nearest-preceding-key" if parent is not None else "unknown"
        parent_path = ""
        if parent is not None:
            parent_key_path, _ = registry_key_path_for_node(parent, key_by_offset)
            parent_path = f"{path_prefix}\\{parent_key_path}" if parent_key_path else path_prefix
        decoded_data = registry_value_data_preview(blob, candidate)
        # R5 review: an old/deleted Password/ProxyPassword/… value keeps no data, no data hash.
        secret_withheld = is_secret_value_cell(candidate) and bool(decoded_data)
        if secret_withheld:
            decoded_data = SECRET_PLACEHOLDER
        validation_matrix = registry_value_recovery_validation_matrix(
            candidate,
            parent_confidence,
            bool(parent_path),
            bool(decoded_data),
            bool(metadata.get("regf_valid")),
        )
        report_grade_assessment = registry_report_grade_assessment(
            validation_matrix,
            validation_required=True,
            recovery_candidate=True,
            extra_blockers=["deleted-value-parent-data-independent-validation-required"],
            gap_ids=["#5"],
        )
        recovery_evidence = registry_recovery_evidence(
            candidate,
            "deleted-or-free-value-cell",
            parent_confidence=parent_confidence,
            parent_path=parent_path,
            decoded_data_present=bool(decoded_data),
            allocator_neighbor_context=registry_allocator_neighbor_context(candidate, index),
        )
        recovery_identity_profile = registry_recovery_identity_profile(
            candidate,
            recovery_evidence,
            parent_path=parent_path,
            parent_confidence=parent_confidence,
            decoded_data_preview="" if secret_withheld else decoded_data,
        )
        recovery_profile = registry_recovery_validation_profile(
            candidate,
            recovery_evidence,
            "deleted-or-free-value-cell",
            validation_checks=validation_matrix,
            transaction_log_evidence=transaction_log_evidence,
            recovery_identity_profile=recovery_identity_profile,
        )
        report_citation_manifest = registry_report_citation_manifest(
            artifact_type="registry-value-recovery-candidate",
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            row_identity={
                "hive_name": path.name,
                "hive_hint": hive_hint_from_path(path),
                "name": candidate.get("name", ""),
                "value_type": candidate.get("value_type", ""),
                "value_data_size": candidate.get("value_data_size", 0),
                "value_data_offset": candidate.get("value_data_offset", 0),
                "value_data_inline": candidate.get("value_data_inline", False),
                "decoded_data_preview_sha256": "" if secret_withheld else sha256_text(decoded_data),
                "parent_key_path_candidate": parent_path,
                "parent_key_confidence": parent_confidence,
                "parent_key_cell_offset": parent.get("cell_offset", 0) if parent is not None else 0,
                "cell_offset": candidate.get("cell_offset", 0),
                "cell_relative_offset": candidate.get("cell_relative_offset", 0),
                "hbin_offset": candidate.get("hbin_offset", 0),
                "allocation_status": candidate.get("allocation_status", ""),
                "candidate_kind": "deleted-or-free-value-cell",
                "cell_signature": candidate.get("cell_signature", ""),
                "cell_size": candidate.get("cell_size", 0),
                "recovery_identity_hash": recovery_identity_profile["identity_hash"],
                "allocator_context_hash": recovery_identity_profile["allocator_context_hash"],
                "allocator_neighbor_context_hash": recovery_identity_profile["allocator_neighbor_context_hash"],
            },
            validation_matrix=validation_matrix,
            report_grade_assessment=report_grade_assessment,
            transaction_log_evidence=transaction_log_evidence,
            recovery_profile=recovery_profile,
            citation_scope="deleted-value-recovery",
        )
        core_accuracy_gates = registry_core_accuracy_gates(
            gap_ids=["#5"],
            validation_matrix=validation_matrix,
            details={
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "cell_offset": candidate.get("cell_offset", 0),
                "allocation_status": candidate.get("allocation_status", ""),
                "positive_size_free_cell": recovery_evidence.get("positive_size_free_cell", False),
                "parent_key_confidence": parent_confidence,
                "decoded_data_preview": decoded_data,
                "allocator_context": recovery_evidence.get("allocator_context", {}),
                "transaction_log_evidence": transaction_log_evidence,
                "recovery_evidence": recovery_evidence,
                "recovery_profile": recovery_profile,
                "recovery_identity_profile": recovery_identity_profile,
                "allocator_neighbor_context": recovery_evidence.get("allocator_neighbor_context", {}),
            },
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="registry-value-recovery-candidate",
            path=str(path.resolve()),
            supported=bool(metadata.get("regf_valid")),
            details={
                "parser": "windows-registry-hive-value-recovery",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-deleted-value-candidate",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "registry-hive",
                "source_hashes": dict(source_hashes),
                "source_viewer_locator": registry_record_source_viewer_locator(
                    source_path=str(path.resolve()),
                    source_hashes=source_hashes,
                    hive_name=path.name,
                    hive_hint=hive_hint_from_path(path),
                    key_path=parent_path,
                    value_name=str(candidate.get("name") or ""),
                    cell_offset=candidate.get("cell_offset", 0),
                    cell_relative_offset=candidate.get("cell_relative_offset", 0),
                    hbin_offset=candidate.get("hbin_offset", 0),
                    allocation_status=candidate.get("allocation_status", ""),
                    transaction_log_evidence=transaction_log_evidence,
                    deleted_or_recovered=True,
                ),
                "hive_name": path.name,
                "hive_hint": hive_hint_from_path(path),
                "parser_confidence": 0.54 if metadata.get("regf_valid") else 0.22,
                "evidence_strength": "registry-deleted-value-candidate",
                "registry_recovery_evidence": recovery_evidence,
                "registry_recovery_validation_profile": recovery_profile,
                "registry_recovery_identity_profile": recovery_identity_profile,
                "registry_recovery_reportability_decision": recovery_profile["reportability_decision"],
                "registry_transaction_log_evidence": dict(transaction_log_evidence),
                "registry_transaction_replay_profile": registry_transaction_replay_profile(
                    transaction_log_evidence,
                    dirty=bool(metadata.get("dirty")),
                ),
                "validation_required": True,
                "registry_validation_matrix": validation_matrix,
                "registry_report_grade_assessment": report_grade_assessment,
                "registry_report_citation_manifest": report_citation_manifest,
                "registry_report_citation_manifest_hash": report_citation_manifest["manifest_sha256"],
                "registry_native_depth_readiness_profile": registry_native_depth_readiness_profile(
                    family="deleted-cell",
                    artifact_scope="value-recovery-candidate",
                    details={
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "hive_name": path.name,
                        "hive_hint": hive_hint_from_path(path),
                        "cell_offset": candidate.get("cell_offset", 0),
                        "name": candidate.get("name", ""),
                        "allocation_status": candidate.get("allocation_status", ""),
                        "candidate_kind": "deleted-or-free-value-cell",
                        "parent_key_path_candidate": parent_path,
                        "decoded_data_preview": decoded_data,
                        "registry_recovery_evidence": recovery_evidence,
                        "registry_recovery_validation_profile": recovery_profile,
                        "registry_validation_matrix": validation_matrix,
                        "registry_report_grade_assessment": report_grade_assessment,
                        "registry_transaction_log_evidence": dict(transaction_log_evidence),
                    },
                ),
                "registry_analyst_review_profile": registry_analyst_review_profile(
                    artifact_type="registry-value-recovery-candidate",
                    category="deleted-cell",
                    source_format="registry-hive",
                    hive_name=path.name,
                    hive_hint=hive_hint_from_path(path),
                    key_path=parent_path,
                    name=str(candidate.get("name") or ""),
                    risk_flags=registry_cell_risk_flags(candidate),
                    validation_required=True,
                    transaction_log_evidence=transaction_log_evidence,
                    report_grade_assessment=report_grade_assessment,
                    recovery_profile=recovery_profile,
                    source_values={
                        "parent_key_path_candidate": parent_path,
                        "decoded_data_preview": decoded_data,
                        "cell_offset": candidate.get("cell_offset", 0),
                    },
                ),
                "core_accuracy_gates": core_accuracy_gates,
                "commercial_uplift_evidence": registry_commercial_uplift_evidence(
                    gap_ids=["#5"],
                    details={
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "cell_offset": candidate.get("cell_offset", 0),
                        "registry_validation_matrix": validation_matrix,
                        "registry_report_grade_assessment": report_grade_assessment,
                        "recovery_profile": recovery_profile,
                        "recovery_identity_profile": recovery_identity_profile,
                        "transaction_log_evidence": transaction_log_evidence,
                    },
                ),
                "registry_native_capabilities": REGISTRY_NATIVE_CAPABILITIES,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": report_grade_assessment["blockers"],
                "validation_guidance": "Recovered free vk cells may be stale, partially overwritten, or unrelated to the nearest key; validate with a second parser and surrounding hive context.",
                "candidate_kind": "deleted-or-free-value-cell",
                "name": candidate.get("name", ""),
                "value_type": candidate.get("value_type", ""),
                "value_data_size": candidate.get("value_data_size", 0),
                "value_data_offset": candidate.get("value_data_offset", 0),
                "value_data_inline": candidate.get("value_data_inline", False),
                "decoded_data_preview": decoded_data,
                "parent_key_path_candidate": parent_path,
                "parent_key_confidence": parent_confidence,
                "parent_key_cell_offset": parent.get("cell_offset", 0) if parent is not None else 0,
                "cell_offset": candidate.get("cell_offset", 0),
                "cell_relative_offset": candidate.get("cell_relative_offset", 0),
                "cell_scan_method": candidate.get("cell_scan_method", ""),
                "hbin_offset": candidate.get("hbin_offset", 0),
                "cell_size": candidate.get("cell_size", 0),
                "allocation_status": candidate.get("allocation_status", ""),
                "caution_labels": ["deleted-or-free-cell-candidate", "do-not-report-without-validation"],
                "risk_flags": registry_cell_risk_flags(candidate),
                "risk_score": min(100, 45 + len(registry_cell_risk_flags(candidate)) * 20),
                "raw_preview": f"deleted/free value {candidate.get('name', '')}".strip(),
            },
        )
