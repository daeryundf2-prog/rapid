"""Custody, acquisition hash, audit and reproducibility gates and trusted diffs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ...forensic_accuracy import build_accuracy_gate
from ..helpers import nested_mapping_str, optional_float, stable_payload_sha256


def build_forensic_integrity_matrix(
    *,
    custody_workflow: Mapping[str, object],
    acquisition_hash_workflow: Mapping[str, object],
    audit_integrity: Mapping[str, object],
    reproducibility: Mapping[str, object],
    items: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    provenance_rows = []
    for item in items:
        provenance = item.get("provenance") if isinstance(item.get("provenance"), Mapping) else {}
        manifest = provenance.get("provenance_manifest") if isinstance(provenance.get("provenance_manifest"), Mapping) else {}
        row = {
            "target_citation_id": str(provenance.get("target_citation_id") or ""),
            "review_citation_id": str(provenance.get("review_citation_id") or ""),
            "provenance_manifest_hash": str(provenance.get("provenance_manifest_hash") or ""),
            "source_provenance_report_grade_validation_plan_hash": str(
                provenance.get("source_provenance_report_grade_validation_plan_hash") or ""
            ),
            "field_presence_hash": str(manifest.get("field_presence_hash") or ""),
            "completeness_score": optional_float(manifest.get("completeness_score")) or 0.0,
            "missing_required_fields": list(manifest.get("missing_required_fields") or []),
            "report_grade_ready_slot_count": int(provenance.get("report_grade_ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(provenance.get("report_grade_blocking_slot_count") or 0),
        }
        provenance_rows.append({**row, "row_hash": stable_payload_sha256(row)})
    source_rows = [
        {
            "item_number": 86,
            "component": "chain-of-custody",
            "primary_hash": nested_mapping_str(custody_workflow, "custody_chain_manifest", "manifest_hash"),
            "secondary_hash": str(custody_workflow.get("custody_completeness_matrix_hash") or ""),
            "record_count": int((custody_workflow.get("summary") or {}).get("custody_event_count") or 0)
            if isinstance(custody_workflow.get("summary"), Mapping)
            else 0,
            "blockers": list(custody_workflow.get("blockers") or []),
        },
        {
            "item_number": 87,
            "component": "acquisition-hash-workflow",
            "primary_hash": nested_mapping_str(acquisition_hash_workflow, "acquisition_hash_manifest", "manifest_hash"),
            "secondary_hash": nested_mapping_str(acquisition_hash_workflow, "acquisition_hash_manifest", "hash_inventory_matrix_hash"),
            "record_count": int((acquisition_hash_workflow.get("summary") or {}).get("hash_count") or 0)
            if isinstance(acquisition_hash_workflow.get("summary"), Mapping)
            else 0,
            "blockers": list(acquisition_hash_workflow.get("blockers") or []),
        },
        {
            "item_number": 88,
            "component": "immutable-audit-log",
            "primary_hash": nested_mapping_str(audit_integrity, "audit_hash_chain_manifest", "manifest_hash"),
            "secondary_hash": nested_mapping_str(audit_integrity, "audit_replay_manifest", "replay_matrix_hash"),
            "record_count": int((audit_integrity.get("summary") or {}).get("event_count") or 0)
            if isinstance(audit_integrity.get("summary"), Mapping)
            else 0,
            "blockers": list(audit_integrity.get("blockers") or []),
        },
        {
            "item_number": 89,
            "component": "report-reproducibility",
            "primary_hash": nested_mapping_str(reproducibility, "report_replay_manifest", "manifest_hash"),
            "secondary_hash": nested_mapping_str(reproducibility, "report_replay_manifest", "row_hash_set_hash"),
            "record_count": int(reproducibility.get("stable_item_count") or 0),
            "blockers": list(reproducibility.get("blockers") or []),
        },
        {
            "item_number": 90,
            "component": "report-provenance",
            "primary_hash": stable_payload_sha256({"provenance_rows": provenance_rows}),
            "secondary_hash": stable_payload_sha256(
                {"field_presence_hashes": [row["field_presence_hash"] for row in provenance_rows]}
            ),
            "record_count": len(provenance_rows),
            "blockers": sorted(
                {
                    blocker
                    for item in items
                    for provenance in [item.get("provenance") if isinstance(item.get("provenance"), Mapping) else {}]
                    for blocker in provenance.get("blockers", [])
                }
            ),
        },
    ]
    rows = [{**row, "row_hash": stable_payload_sha256(row)} for row in source_rows]
    matrix_core = {
        "profile_version": "forensic-integrity-matrix-v1",
        "item_numbers": [86, 87, 88, 89, 90],
        "row_count": len(rows),
        "rows": rows,
        "provenance_rows": provenance_rows,
        "provenance_row_count": len(provenance_rows),
        "all_primary_hashes_present": all(bool(row["primary_hash"]) for row in rows),
        "commercial_claim_allowed": all(not row["blockers"] for row in rows),
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}


def custody_workflow_core_accuracy_gates(
    *,
    evidence_sources: Sequence[Mapping[str, object]],
    custody_events: Sequence[Mapping[str, object]],
    custody_event_manifest: Mapping[str, object] | None = None,
    custody_chain_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["acquisition metadata limitation warning"]
    if evidence_sources:
        satisfied.append("evidence source inventory")
    if custody_events:
        satisfied.append("custody event inventory")
    if any(item.get("citation_id") for item in [*evidence_sources, *custody_events]):
        satisfied.append("citation IDs preserved")
    if any(item.get("status") or item.get("sha256") for item in evidence_sources):
        satisfied.append("source status/hash fields preserved")
    if any(item.get("custody_row_hash") for item in [*evidence_sources, *custody_events]):
        satisfied.append("custody row hashes emitted")
    if custody_event_manifest and custody_event_manifest.get("manifest_hash"):
        satisfied.append("custody event manifest hash emitted")
    if custody_chain_manifest and custody_chain_manifest.get("manifest_hash"):
        satisfied.append("custody chain manifest hash emitted")
    if custody_chain_manifest and custody_chain_manifest.get("custody_completeness_matrix_hash"):
        satisfied.append("custody completeness matrix hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("custody report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("custody report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted custody event manifest diff pass")
    return [
        build_accuracy_gate(
            86,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"evidence_source_count:{len(evidence_sources)}",
                f"custody_event_count:{len(custody_events)}",
                f"custody_manifest_hash:{(custody_event_manifest or {}).get('manifest_hash', '')}",
                f"custody_chain_manifest_hash:{(custody_chain_manifest or {}).get('manifest_hash', '')}",
                f"custody_completeness_matrix_hash:{(custody_chain_manifest or {}).get('custody_completeness_matrix_hash', '')}",
                f"custody_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]


def acquisition_hash_core_accuracy_gates(
    *,
    hashes: Sequence[Mapping[str, object]],
    acquisition_hash_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["missing hash limitation warning"]
    if any(item.get("target_type") == "evidence_source" for item in hashes):
        satisfied.append("evidence-source hashes exported")
    if hashes:
        satisfied.append("hash records exported")
    if any(isinstance(item.get("hashes"), Mapping) and item.get("hashes") for item in hashes):
        satisfied.append("hash algorithms preserved")
    if any(item.get("calculated_at") for item in hashes):
        satisfied.append("calculation timestamps preserved")
    if any(item.get("acquisition_hash_row_hash") for item in hashes):
        satisfied.append("acquisition hash row hashes emitted")
    if acquisition_hash_manifest and acquisition_hash_manifest.get("manifest_hash"):
        satisfied.append("acquisition hash manifest hash emitted")
    if acquisition_hash_manifest and acquisition_hash_manifest.get("hash_inventory_matrix_hash"):
        satisfied.append("acquisition hash inventory matrix emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("acquisition hash report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("acquisition hash report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted acquisition hash manifest diff pass")
    return [
        build_accuracy_gate(
            87,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"hash_count:{len(hashes)}",
                f"acquisition_hash_manifest_hash:{(acquisition_hash_manifest or {}).get('manifest_hash', '')}",
                f"hash_inventory_matrix_hash:{(acquisition_hash_manifest or {}).get('hash_inventory_matrix_hash', '')}",
                f"acquisition_hash_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]


def immutable_audit_core_accuracy_gates(
    *,
    events: Sequence[Mapping[str, object]],
    head_hash: str,
    audit_hash_chain_manifest: Mapping[str, object] | None = None,
    audit_replay_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["external notarization limitation warning"]
    if events:
        satisfied.append("audit events exported")
    if all(item.get("event_hash") is not None and "previous_event_hash" in item for item in events):
        satisfied.append("previous/event hash chain generated")
    if all(item.get("actor") is not None and item.get("action") and item.get("target_type") is not None and item.get("timestamp") for item in events):
        satisfied.append("actor/action/target/time fields preserved")
    if head_hash:
        satisfied.append("head hash recorded")
    if audit_hash_chain_manifest and audit_hash_chain_manifest.get("manifest_hash"):
        satisfied.append("audit hash-chain manifest hash emitted")
    if audit_hash_chain_manifest and audit_hash_chain_manifest.get("actor_action_matrix_hash"):
        satisfied.append("audit actor/action matrix hash emitted")
    if audit_replay_manifest and audit_replay_manifest.get("manifest_hash"):
        satisfied.append("audit replay manifest hash emitted")
    if audit_replay_manifest and audit_replay_manifest.get("replay_matrix_hash"):
        satisfied.append("audit replay matrix hash emitted")
    if audit_replay_manifest and audit_replay_manifest.get("chain_valid"):
        satisfied.append("audit replay chain validation pass")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("immutable audit report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("immutable audit report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted audit hash-chain manifest diff pass")
    return [
        build_accuracy_gate(
            88,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"event_count:{len(events)}",
                f"head_hash:{head_hash}",
                f"audit_chain_manifest_hash:{(audit_hash_chain_manifest or {}).get('manifest_hash', '')}",
                f"audit_replay_manifest_hash:{(audit_replay_manifest or {}).get('manifest_hash', '')}",
                f"actor_action_matrix_hash:{(audit_hash_chain_manifest or {}).get('actor_action_matrix_hash', '')}",
                f"replay_matrix_hash:{(audit_replay_manifest or {}).get('replay_matrix_hash', '')}",
                f"immutable_audit_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]


def report_reproducibility_core_accuracy_gates(
    *,
    stable_hash: str,
    item_count: int,
    citation_count: int,
    report_replay_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "stable payload hash generated",
        "deterministic sorting documented",
        "item/citation counts recorded",
        "volatile fields disclosed",
        "cross-platform replay limitation warning",
    ]
    if report_replay_manifest and report_replay_manifest.get("manifest_hash"):
        satisfied.append("report replay manifest hash emitted")
    if report_replay_manifest and (
        report_replay_manifest.get("item_row_hashes") or report_replay_manifest.get("citation_row_hashes")
    ):
        satisfied.append("item/citation row hashes emitted")
    if report_replay_manifest and report_replay_manifest.get("row_hash_set_hash"):
        satisfied.append("row hash set hash emitted")
    if report_replay_manifest and report_replay_manifest.get("replay_contract_hash"):
        satisfied.append("replay contract hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("report reproducibility report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("report reproducibility report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted report replay manifest diff pass")
    return [
        build_accuracy_gate(
            89,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"stable_payload_sha256:{stable_hash}",
                f"stable_item_count:{item_count}",
                f"citation_count:{citation_count}",
                f"report_replay_manifest_hash:{(report_replay_manifest or {}).get('manifest_hash', '')}",
                f"row_hash_set_hash:{(report_replay_manifest or {}).get('row_hash_set_hash', '')}",
                f"report_reproducibility_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]


def acquisition_hash_manifest(workflow: Mapping[str, object]) -> dict[str, object]:
    manifest = workflow.get("acquisition_hash_manifest")
    manifest_hash = ""
    hash_inventory_matrix_hash = ""
    if isinstance(manifest, Mapping):
        manifest_hash = str(manifest.get("manifest_hash") or "")
        hash_inventory_matrix_hash = str(manifest.get("hash_inventory_matrix_hash") or "")
    return {
        "manifest_hash": manifest_hash,
        "hash_inventory_matrix_hash": hash_inventory_matrix_hash,
        "hashes": [
            {
                "citation_id": item.get("citation_id"),
                "target_type": item.get("target_type"),
                "target_id": item.get("target_id"),
                "hash_scope": item.get("hash_scope"),
                "hashes": item.get("hashes"),
                "hash_status": item.get("hash_status"),
                "missing_hash_warning": item.get("missing_hash_warning"),
                "calculated_at": item.get("calculated_at"),
                "acquisition_hash_row_hash": item.get("acquisition_hash_row_hash"),
            }
            for item in workflow.get("hashes", [])
            if isinstance(item, Mapping)
        ],
    }
