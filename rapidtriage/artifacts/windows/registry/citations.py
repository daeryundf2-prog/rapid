"""Source-viewer locators and report citation manifests of registry rows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..._shared import sha256_text
from .constants import PARSER_VERSION
from .report_grade import matrix_ids
from .transaction_logs import registry_transaction_replay_profile
from .values import mapping_or_empty, stable_registry_json_sha256


def registry_record_source_viewer_locator(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    hive_name: str,
    hive_hint: str,
    key_path: str,
    value_name: str = "",
    cell_offset: object = 0,
    cell_relative_offset: object = 0,
    hbin_offset: object = 0,
    allocation_status: object = "",
    transaction_log_evidence: Mapping[str, object] | None = None,
    deleted_or_recovered: bool = False,
) -> dict[str, object]:
    transaction_profile = registry_transaction_replay_profile(transaction_log_evidence or {})
    cell_offset_int = int(cell_offset or 0)
    validation_warnings = [
        "validate registry locator with RECmd/Registry Explorer diff before report use",
        "LOG1/LOG2 transaction replay status must be reviewed before final interpretation",
    ]
    if deleted_or_recovered or str(allocation_status) == "free-or-deleted-candidate":
        validation_warnings.append("deleted/free cell candidates require allocator and known-answer validation")
    return {
        "profile_version": "registry-record-source-viewer-locator-v1",
        "qc_prep_item": 8,
        "viewer": "registry-record",
        "source_path": source_path,
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "hive_name": hive_name,
        "hive_hint": hive_hint,
        "key_path": key_path,
        "value_name": value_name,
        "cell_offset": cell_offset_int,
        "cell_offset_hex": f"0x{cell_offset_int:x}" if cell_offset_int else "",
        "cell_relative_offset": int(cell_relative_offset or 0),
        "hbin_offset": int(hbin_offset or 0),
        "allocation_status": str(allocation_status or ""),
        "deleted_or_recovered_candidate": deleted_or_recovered or str(allocation_status) == "free-or-deleted-candidate",
        "source_hash_available": bool(source_hashes.get("sha256")),
        "transaction_replay_status": transaction_profile.get("transaction_log_status", "not-present"),
        "transaction_replay_applied": bool(transaction_profile.get("transaction_log_replay_applied")),
        "validation_warning": " | ".join(validation_warnings),
        "required_before_report": [
            "open registry source viewer",
            "confirm hive/key/value/cell offset",
            "verify hive source hash",
            "review transaction replay status",
            "attach trusted registry-parser diff for report-grade claims",
        ],
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "registry-key-tree-cross-tool-diff-required",
            "transaction-log-replay-or-second-parser-diff-required",
            "registry-deleted-cell-cross-tool-diff-required",
        ],
    }


def registry_report_citation_manifest(
    *,
    artifact_type: str,
    source_path: str,
    source_hashes: Mapping[str, str],
    row_identity: Mapping[str, object],
    validation_matrix: Sequence[Mapping[str, object]],
    report_grade_assessment: Mapping[str, object],
    transaction_log_evidence: Mapping[str, object],
    recovery_profile: Mapping[str, object] | None = None,
    citation_scope: str,
) -> dict[str, object]:
    citation_refs = _citation_refs(
        source_path=source_path,
        source_hashes=source_hashes,
        row_identity=row_identity,
        transaction_log_evidence=transaction_log_evidence,
        recovery_profile=recovery_profile,
    )
    manifest: dict[str, object] = {
        "manifest_version": "registry-report-citation-manifest-v1",
        "artifact_type": artifact_type,
        "parser": PARSER_VERSION,
        "citation_scope": citation_scope,
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "format": "registry-hive",
        },
        "row_identity": dict(row_identity),
        "row_identity_hash": stable_registry_json_sha256(dict(row_identity)),
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "validation_summary": {
            "passed_matrix_ids": matrix_ids(validation_matrix, passed=True),
            "failed_matrix_ids": matrix_ids(validation_matrix, passed=False),
            "report_grade_status": report_grade_assessment.get("status", ""),
            "transaction_log_status": transaction_log_evidence.get("status", "not-evaluated"),
            "transaction_log_replay_applied": bool(transaction_log_evidence.get("transaction_log_replay_applied")),
            "transaction_replay_validation_status": mapping_or_empty(
                transaction_log_evidence.get("replay_validation_profile")
            ).get("validation_status", ""),
            "transaction_replay_validation_hash": transaction_log_evidence.get(
                "replay_validation_profile_hash",
                "",
            ),
        },
        "reportability": {
            "allowed_use": "registry-native-triage-review-pivot",
            "ready_for_court_report": bool(report_grade_assessment.get("report_grade_ready")),
            "validation_required": not bool(report_grade_assessment.get("report_grade_ready")),
            "blockers": list(report_grade_assessment.get("blockers") or []),
        },
    }
    manifest["manifest_sha256"] = stable_registry_json_sha256(manifest)
    return manifest


def _citation_refs(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    row_identity: Mapping[str, object],
    transaction_log_evidence: Mapping[str, object],
    recovery_profile: Mapping[str, object] | None,
) -> list[dict[str, object]]:
    cell_offset = int(row_identity.get("cell_offset") or 0)
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "registry-hive-source",
            "ref_id": "registry-hive-source",
            "source_path": source_path,
            "source_sha256": source_hashes.get("sha256", ""),
            "source_viewer_locator": {
                "viewer": "registry-hive",
                "hive_name": row_identity.get("hive_name", ""),
                "hive_hint": row_identity.get("hive_hint", ""),
            },
        },
        {
            "kind": "registry-cell-offset",
            "ref_id": "registry-cell-offset",
            "cell_offset": cell_offset,
            "cell_relative_offset": row_identity.get("cell_relative_offset", 0),
            "hbin_offset": row_identity.get("hbin_offset", 0),
            "allocation_status": row_identity.get("allocation_status", ""),
            "source_viewer_locator": {
                "viewer": "registry-cell-offset",
                "cell_offset": cell_offset,
                "cell_relative_offset": row_identity.get("cell_relative_offset", 0),
            },
        },
    ]
    key_path = row_identity.get("key_path") or row_identity.get("key_path_candidate") or row_identity.get("parent_key_path_candidate")
    if key_path:
        citation_refs.append(
            {
                "kind": "registry-key-path",
                "ref_id": "registry-key-path",
                "key_path": key_path,
                "key_path_sha256": sha256_text(str(key_path)),
                "source_viewer_locator": {
                    "viewer": "registry-key-tree",
                    "key_path": key_path,
                    "cell_offset": cell_offset,
                },
            }
        )
    if row_identity.get("name") or row_identity.get("value_data_offset"):
        citation_refs.append(
            {
                "kind": "registry-value-or-name",
                "ref_id": "registry-value-or-name",
                "name": row_identity.get("name", ""),
                "name_sha256": sha256_text(str(row_identity.get("name") or "")),
                "value_type": row_identity.get("value_type", ""),
                "value_data_size": row_identity.get("value_data_size", 0),
                "value_data_offset": row_identity.get("value_data_offset", 0),
                "decoded_data_preview_sha256": row_identity.get("decoded_data_preview_sha256", ""),
                "source_viewer_locator": {
                    "viewer": "registry-value-cell",
                    "cell_offset": cell_offset,
                    "value_data_offset": row_identity.get("value_data_offset", 0),
                },
            }
        )
    if int(transaction_log_evidence.get("present_count") or 0):
        replay_validation_profile = mapping_or_empty(transaction_log_evidence.get("replay_validation_profile"))
        citation_refs.append(
            {
                "kind": "registry-transaction-log-context",
                "ref_id": "registry-transaction-log-context",
                "status": transaction_log_evidence.get("status", ""),
                "present_count": transaction_log_evidence.get("present_count", 0),
                "recognized_log_count": transaction_log_evidence.get("recognized_log_count", 0),
                "transaction_log_replay_applied": bool(transaction_log_evidence.get("transaction_log_replay_applied")),
                "replay_validation_status": replay_validation_profile.get("validation_status", ""),
                "replay_validation_profile_hash": transaction_log_evidence.get("replay_validation_profile_hash", ""),
                "complete_log_pair_present": bool(replay_validation_profile.get("complete_log_pair_present")),
                "sequence_relations": list(replay_validation_profile.get("sequence_relations") or []),
                "source_viewer_locator": {
                    "viewer": "registry-transaction-log-evidence",
                    "hive_path": source_path,
                },
            }
        )
    if recovery_profile:
        citation_refs.append(
            {
                "kind": "registry-recovery-validation",
                "ref_id": "registry-recovery-validation",
                "candidate_class": recovery_profile.get("candidate_class", ""),
                "confidence": recovery_profile.get("confidence", 0),
                "independent_validation_status": recovery_profile.get("independent_validation_status", ""),
                "recovery_identity_hash": recovery_profile.get("recovery_identity_hash", ""),
                "allocator_context_hash": recovery_profile.get("allocator_context_hash", ""),
                "allocator_neighbor_context_hash": recovery_profile.get("allocator_neighbor_context_hash", ""),
                "reportability_decision": recovery_profile.get("reportability_decision", {}),
                "source_viewer_locator": {
                    "viewer": "registry-recovery-context",
                    "cell_offset": cell_offset,
                },
            }
        )
    return citation_refs
