"""Custody, acquisition hash, audit and reproducibility gates and trusted diffs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ...forensic_accuracy import build_accuracy_gate
from ..constants import (
    ACQUISITION_HASH_GAP_ID,
    ACQUISITION_HASH_TRUSTED_DIFF_BLOCKER_87,
    CHAIN_OF_CUSTODY_GAP_ID,
    CUSTODY_TRUSTED_DIFF_BLOCKER_86,
    FORENSIC_INTEGRITY_TRUSTED_TOOLS,
    IMMUTABLE_AUDIT_GAP_ID,
    IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88,
    REPORT_REPRODUCIBILITY_GAP_ID,
    REPORT_REPRODUCIBILITY_TRUSTED_DIFF_BLOCKER_89,
)
from ..helpers import nested_mapping_str, optional_float, stable_payload_sha256
from .comparison import compare_integrity_manifests, integrity_trusted_diff_result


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


def build_custody_workflow_trusted_diff(
    rapid_workflow: Mapping[str, object],
    trusted_workflow: Mapping[str, object],
    *,
    trusted_tool: str = "custody-event-manifest",
) -> dict[str, object]:
    mismatches = compare_integrity_manifests(
        custody_manifest(rapid_workflow),
        custody_manifest(trusted_workflow),
        fields=("evidence_sources", "custody_events", "manifest_hash", "custody_completeness_matrix_hash"),
    )
    status = "pass" if not mismatches and trusted_tool in FORENSIC_INTEGRITY_TRUSTED_TOOLS else "fail"
    return integrity_trusted_diff_result(
        status=status,
        gap_id=CHAIN_OF_CUSTODY_GAP_ID,
        blocker=CUSTODY_TRUSTED_DIFF_BLOCKER_86,
        trusted_tool=trusted_tool,
        compared_fields=["evidence_sources", "custody_events", "manifest_hash", "custody_completeness_matrix_hash"],
        mismatches=mismatches,
    )


def build_acquisition_hash_trusted_diff(
    rapid_workflow: Mapping[str, object],
    trusted_workflow: Mapping[str, object],
    *,
    trusted_tool: str = "acquisition-hash-manifest",
) -> dict[str, object]:
    mismatches = compare_integrity_manifests(
        acquisition_hash_manifest(rapid_workflow),
        acquisition_hash_manifest(trusted_workflow),
        fields=("hashes", "manifest_hash", "hash_inventory_matrix_hash"),
    )
    status = "pass" if not mismatches and trusted_tool in FORENSIC_INTEGRITY_TRUSTED_TOOLS else "fail"
    return integrity_trusted_diff_result(
        status=status,
        gap_id=ACQUISITION_HASH_GAP_ID,
        blocker=ACQUISITION_HASH_TRUSTED_DIFF_BLOCKER_87,
        trusted_tool=trusted_tool,
        compared_fields=["hashes", "manifest_hash", "hash_inventory_matrix_hash"],
        mismatches=mismatches,
    )


def build_immutable_audit_trusted_diff(
    rapid_workflow: Mapping[str, object],
    trusted_workflow: Mapping[str, object],
    *,
    trusted_tool: str = "audit-hash-chain-manifest",
) -> dict[str, object]:
    mismatches = compare_integrity_manifests(
        audit_integrity_manifest(rapid_workflow),
        audit_integrity_manifest(trusted_workflow),
        fields=("head_hash", "events", "manifest_hash", "actor_action_matrix_hash", "audit_replay_manifest_hash", "replay_matrix_hash"),
    )
    status = "pass" if not mismatches and trusted_tool in FORENSIC_INTEGRITY_TRUSTED_TOOLS else "fail"
    return integrity_trusted_diff_result(
        status=status,
        gap_id=IMMUTABLE_AUDIT_GAP_ID,
        blocker=IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88,
        trusted_tool=trusted_tool,
        compared_fields=[
            "head_hash",
            "events",
            "manifest_hash",
            "actor_action_matrix_hash",
            "audit_replay_manifest_hash",
            "replay_matrix_hash",
        ],
        mismatches=mismatches,
    )


def build_report_reproducibility_trusted_diff(
    rapid_manifest: Mapping[str, object],
    trusted_manifest: Mapping[str, object],
    *,
    trusted_tool: str = "report-replay-manifest",
) -> dict[str, object]:
    mismatches = compare_integrity_manifests(
        reproducibility_manifest(rapid_manifest),
        reproducibility_manifest(trusted_manifest),
        fields=(
            "stable_payload_sha256",
            "stable_item_count",
            "citation_count",
            "manifest_hash",
            "item_row_hashes",
            "citation_row_hashes",
            "row_hash_set_hash",
            "replay_contract_hash",
        ),
    )
    status = "pass" if not mismatches and trusted_tool in FORENSIC_INTEGRITY_TRUSTED_TOOLS else "fail"
    return integrity_trusted_diff_result(
        status=status,
        gap_id=REPORT_REPRODUCIBILITY_GAP_ID,
        blocker=REPORT_REPRODUCIBILITY_TRUSTED_DIFF_BLOCKER_89,
        trusted_tool=trusted_tool,
        compared_fields=[
            "stable_payload_sha256",
            "stable_item_count",
            "citation_count",
            "manifest_hash",
            "item_row_hashes",
            "citation_row_hashes",
            "row_hash_set_hash",
            "replay_contract_hash",
        ],
        mismatches=mismatches,
    )


def custody_manifest(workflow: Mapping[str, object]) -> dict[str, object]:
    event_manifest = workflow.get("custody_event_manifest")
    event_manifest_mapping = event_manifest if isinstance(event_manifest, Mapping) else {}
    chain_manifest = workflow.get("custody_chain_manifest")
    chain_manifest_mapping = chain_manifest if isinstance(chain_manifest, Mapping) else {}
    return {
        "manifest_hash": str(workflow.get("custody_manifest_hash") or event_manifest_mapping.get("manifest_hash") or ""),
        "custody_completeness_matrix_hash": str(
            workflow.get("custody_completeness_matrix_hash")
            or chain_manifest_mapping.get("custody_completeness_matrix_hash")
            or ""
        ),
        "evidence_sources": [
            {
                "citation_id": item.get("citation_id"),
                "sha256": item.get("sha256"),
                "status": item.get("status"),
                "original_path": item.get("original_path"),
                "custody_row_hash": item.get("custody_row_hash"),
            }
            for item in workflow.get("evidence_sources", [])
            if isinstance(item, Mapping)
        ],
        "custody_events": [
            {
                "citation_id": item.get("citation_id"),
                "actor": item.get("actor"),
                "action": item.get("action"),
                "target_type": item.get("target_type"),
                "target_id": item.get("target_id"),
                "timestamp": item.get("timestamp"),
                "result": item.get("result"),
                "custody_row_hash": item.get("custody_row_hash"),
            }
            for item in workflow.get("custody_events", [])
            if isinstance(item, Mapping)
        ],
    }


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


def audit_integrity_manifest(workflow: Mapping[str, object]) -> dict[str, object]:
    summary = workflow.get("summary") if isinstance(workflow.get("summary"), Mapping) else {}
    manifest = workflow.get("audit_hash_chain_manifest")
    replay_manifest = workflow.get("audit_replay_manifest")
    manifest_hash = ""
    actor_action_matrix_hash = ""
    replay_manifest_hash = ""
    replay_matrix_hash = ""
    if isinstance(manifest, Mapping):
        manifest_hash = str(manifest.get("manifest_hash") or "")
        actor_action_matrix_hash = str(manifest.get("actor_action_matrix_hash") or "")
    if isinstance(replay_manifest, Mapping):
        replay_manifest_hash = str(replay_manifest.get("manifest_hash") or "")
        replay_matrix_hash = str(replay_manifest.get("replay_matrix_hash") or "")
    return {
        "head_hash": summary.get("head_hash"),
        "manifest_hash": manifest_hash,
        "actor_action_matrix_hash": actor_action_matrix_hash,
        "audit_replay_manifest_hash": replay_manifest_hash,
        "replay_matrix_hash": replay_matrix_hash,
        "events": [
            {
                "citation_id": item.get("citation_id"),
                "previous_event_hash": item.get("previous_event_hash"),
                "event_hash": item.get("event_hash"),
                "action": item.get("action"),
                "timestamp": item.get("timestamp"),
            }
            for item in workflow.get("events", [])
            if isinstance(item, Mapping)
        ],
    }


def reproducibility_manifest(manifest: Mapping[str, object]) -> dict[str, object]:
    replay_manifest = manifest.get("report_replay_manifest")
    manifest_hash = ""
    item_row_hashes: list[object] = []
    citation_row_hashes: list[object] = []
    row_hash_set_hash = ""
    replay_contract_hash = ""
    if isinstance(replay_manifest, Mapping):
        manifest_hash = str(replay_manifest.get("manifest_hash") or "")
        row_hash_set_hash = str(replay_manifest.get("row_hash_set_hash") or "")
        replay_contract_hash = str(replay_manifest.get("replay_contract_hash") or "")
        if isinstance(replay_manifest.get("item_row_hashes"), list):
            item_row_hashes = list(replay_manifest["item_row_hashes"])
        if isinstance(replay_manifest.get("citation_row_hashes"), list):
            citation_row_hashes = list(replay_manifest["citation_row_hashes"])
    return {
        "stable_payload_sha256": manifest.get("stable_payload_sha256"),
        "stable_item_count": manifest.get("stable_item_count"),
        "citation_count": manifest.get("citation_count"),
        "manifest_hash": manifest_hash,
        "item_row_hashes": item_row_hashes,
        "citation_row_hashes": citation_row_hashes,
        "row_hash_set_hash": row_hash_set_hash,
        "replay_contract_hash": replay_contract_hash,
    }
