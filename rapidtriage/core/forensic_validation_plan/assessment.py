"""Assessment of populated packs: evidence paths, hashes and row-level diffs."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ..artifact_store import sha256_file as file_sha256
from ..docs import write_result
from ..independent_reference import reference_gaps
from .constants import stable_plan_hash


def assess_forensic_validation_pack(pack_path: Path, *, output: Path | None = None) -> dict[str, object]:
    pack_path = pack_path.expanduser().resolve()
    pack = json.loads(pack_path.read_text(encoding="utf-8"))
    datasets = [item for item in pack.get("datasets", []) if isinstance(item, Mapping)]
    results = [assess_validation_dataset(item) for item in datasets]
    ready_for_validated_gate = bool(results) and all(bool(item.get("ready_for_validated_gate")) for item in results)
    ready_for_commercial_grade = bool(results) and all(bool(item.get("ready_for_commercial_grade")) for item in results)
    external_ready_count = sum(1 for item in results if item.get("ready_for_external_validated_gate"))
    assessment_core: dict[str, object] = {
        "command": "forensic-validation-pack-assess",
        "profile_version": "forensic-validation-pack-assessment-v1",
        "pack_path": str(pack_path),
        "pack_hash": file_sha256(pack_path),
        "source_pack_hash": str(pack.get("pack_hash") or ""),
        "item_numbers": [int(item.get("item_number") or 0) for item in datasets],
        "dataset_count": len(results),
        "ready_dataset_count": sum(1 for item in results if item.get("ready_for_validated_gate")),
        "external_ready_dataset_count": external_ready_count,
        "commercial_ready_dataset_count": sum(1 for item in results if item.get("ready_for_commercial_grade")),
        "ready_for_validated_gate": ready_for_validated_gate,
        "ready_for_external_validated_gate": bool(results) and external_ready_count == len(results),
        "ready_for_commercial_grade": ready_for_commercial_grade,
        "dataset_results": results,
        "remaining_blockers": sorted(
            {
                blocker
                for item in results
                for blocker in item.get("blockers", [])
                if str(blocker)
            }
        ),
        "commercial_claim_allowed": ready_for_commercial_grade,
    }
    assessment = {**assessment_core, "assessment_hash": stable_plan_hash(assessment_core)}
    if output is not None:
        write_result(assessment, output.expanduser().resolve())
    return assessment


def assess_forensic_validation_batches(root_dir: Path, *, output: Path | None = None) -> dict[str, object]:
    root_dir = root_dir.expanduser().resolve()
    pack_paths = sorted(root_dir.glob("batch-*/rapidtriage-forensic-validation-pack.json"))
    assessments = [
        assess_forensic_validation_pack(path, output=path.parent / "assessment.json")
        for path in pack_paths
    ]
    dataset_count = sum(int(item.get("dataset_count") or 0) for item in assessments)
    ready_dataset_count = sum(int(item.get("ready_dataset_count") or 0) for item in assessments)
    external_ready_dataset_count = sum(int(item.get("external_ready_dataset_count") or 0) for item in assessments)
    commercial_ready_dataset_count = sum(int(item.get("commercial_ready_dataset_count") or 0) for item in assessments)
    assessment_core: dict[str, object] = {
        "command": "forensic-validation-batches-assess",
        "profile_version": "forensic-validation-batches-assessment-v1",
        "root_dir": str(root_dir),
        "batch_count": len(assessments),
        "dataset_count": dataset_count,
        "ready_dataset_count": ready_dataset_count,
        "external_ready_dataset_count": external_ready_dataset_count,
        "commercial_ready_dataset_count": commercial_ready_dataset_count,
        "ready_for_validated_gate": bool(assessments) and ready_dataset_count == dataset_count,
        "ready_for_external_validated_gate": bool(assessments) and external_ready_dataset_count == dataset_count,
        "ready_for_commercial_grade": bool(assessments) and commercial_ready_dataset_count == dataset_count,
        "batch_assessments": [
            {
                "pack_path": item.get("pack_path"),
                "item_numbers": item.get("item_numbers", []),
                "dataset_count": item.get("dataset_count", 0),
                "ready_dataset_count": item.get("ready_dataset_count", 0),
                "external_ready_dataset_count": item.get("external_ready_dataset_count", 0),
                "commercial_ready_dataset_count": item.get("commercial_ready_dataset_count", 0),
                "remaining_blockers": item.get("remaining_blockers", []),
                "assessment_hash": item.get("assessment_hash", ""),
            }
            for item in assessments
        ],
        "remaining_blockers": sorted(
            {
                blocker
                for item in assessments
                for blocker in item.get("remaining_blockers", [])
                if str(blocker)
            }
        ),
        "commercial_claim_allowed": bool(assessments) and commercial_ready_dataset_count == dataset_count,
    }
    assessment = {**assessment_core, "assessment_hash": stable_plan_hash(assessment_core)}
    if output is not None:
        write_result(assessment, output.expanduser().resolve())
    return assessment


def assess_validation_dataset(dataset: Mapping[str, object]) -> dict[str, object]:
    evidence_paths = dataset.get("evidence_paths") if isinstance(dataset.get("evidence_paths"), Mapping) else {}
    hash_requirements = dataset.get("hash_requirements") if isinstance(dataset.get("hash_requirements"), Mapping) else {}
    evidence_results = {
        name: assess_evidence_path(str(path or ""), expected_hash_for_evidence(name, hash_requirements))
        for name, path in evidence_paths.items()
    }
    diff_result = assess_row_level_diff_output(str(evidence_paths.get("row_level_diff_output") or ""))
    required_names = ("source_evidence", "rapid_output", "trusted_reference_output", "row_level_diff_output", "reviewer_signoff")
    missing_required = [
        name
        for name in required_names
        if not evidence_results.get(name, {}).get("present")
    ]
    hash_mismatches = [
        name
        for name, result in evidence_results.items()
        if result.get("expected_sha256") and not result.get("sha256_matches")
    ]
    blockers = []
    if missing_required:
        blockers.append("required-evidence-path-missing")
    if hash_mismatches:
        blockers.append("evidence-hash-mismatch")
    if not diff_result.get("ready_for_validated_gate"):
        blockers.append("row-level-diff-not-ready")
    if not diff_result.get("ready_for_commercial_grade"):
        blockers.append("commercial-grade-diff-evidence-incomplete")
    internal_smoke_fixture = bool(is_internal_smoke_dataset(dataset) or diff_result.get("internal_smoke_fixture"))
    validated_missing = reference_gaps(
        {
            "tool": dataset.get("trusted_reference_tool"),
            "version": dataset.get("trusted_reference_tool_version"),
            "path": evidence_paths.get("trusted_reference_output"),
            "sha256": expected_hash_for_evidence("trusted_reference_output", hash_requirements),
        },
        rapid_sha256=str(evidence_results.get("rapid_output", {}).get("sha256") or ""),
    )
    if internal_smoke_fixture:
        validated_missing.insert(0, "Rapid가 만든 시험용 자료임")
    if validated_missing:
        blockers.append("independent-reference-required")
    ready_for_validated_gate = (
        not missing_required
        and not hash_mismatches
        and not validated_missing
        and bool(diff_result.get("ready_for_validated_gate"))
    )
    ready_for_external_validated_gate = ready_for_validated_gate
    ready_for_commercial_grade = ready_for_validated_gate and bool(diff_result.get("ready_for_commercial_grade"))
    result_core = {
        "dataset_id": str(dataset.get("dataset_id") or ""),
        "item_number": int(dataset.get("item_number") or 0),
        "title": str(dataset.get("title") or ""),
        "internal_smoke_fixture": internal_smoke_fixture,
        "evidence_results": evidence_results,
        "missing_required_evidence": missing_required,
        "hash_mismatches": hash_mismatches,
        "row_level_diff_assessment": diff_result,
        "ready_for_validated_gate": ready_for_validated_gate,
        "validated_missing": validated_missing,
        "ready_for_external_validated_gate": ready_for_external_validated_gate,
        "ready_for_commercial_grade": ready_for_commercial_grade,
        "blockers": blockers,
        "external_validation_blockers": ["internal-smoke-fixture-not-external-validation"] if internal_smoke_fixture else [],
    }
    return {**result_core, "dataset_assessment_hash": stable_plan_hash(result_core)}


def is_internal_smoke_dataset(dataset: Mapping[str, object]) -> bool:
    notice = dataset.get("smoke_fixture_notice")
    if isinstance(notice, Mapping) and str(notice.get("kind") or "") == "internal-smoke-fixture":
        return True
    if str(dataset.get("status") or "") == "internal-smoke-populated":
        return True
    return False


def expected_hash_for_evidence(name: str, hash_requirements: Mapping[str, object]) -> str:
    direct = str(hash_requirements.get(f"{name}_sha256") or "")
    if direct:
        return direct
    legacy_aliases = {
        "source_evidence": "source_sha256",
        "rapid_output": "rapid_output_sha256",
        "trusted_reference_output": "trusted_reference_sha256",
        "row_level_diff_output": "diff_output_sha256",
        "reviewer_signoff": "reviewer_signoff_sha256",
    }
    return str(hash_requirements.get(legacy_aliases.get(name, "")) or "")


def assess_evidence_path(path_text: str, expected_sha256: str = "") -> dict[str, object]:
    if not path_text.strip():
        return {"path": "", "present": False, "sha256": "", "expected_sha256": expected_sha256, "sha256_matches": False}
    path = Path(path_text).expanduser().resolve()
    present = path.is_file()
    actual = file_sha256(path) if present else ""
    return {
        "path": str(path),
        "present": present,
        "size_bytes": path.stat().st_size if present else 0,
        "sha256": actual,
        "expected_sha256": expected_sha256,
        "sha256_matches": bool(actual and expected_sha256 and actual.lower() == expected_sha256.lower())
        if expected_sha256
        else True,
    }


def assess_row_level_diff_output(path_text: str) -> dict[str, object]:
    if not path_text.strip():
        return {"path": "", "present": False, "status": "missing", "ready_for_validated_gate": False, "ready_for_commercial_grade": False}
    path = Path(path_text).expanduser().resolve()
    if not path.is_file():
        return {
            "path": str(path),
            "present": False,
            "status": "missing",
            "ready_for_validated_gate": False,
            "ready_for_commercial_grade": False,
        }
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {
            "path": str(path),
            "present": True,
            "status": "invalid-json",
            "error": str(exc),
            "ready_for_validated_gate": False,
            "ready_for_commercial_grade": False,
        }
    assessment = payload.get("cross_tool_validation_assessment") if isinstance(payload.get("cross_tool_validation_assessment"), Mapping) else {}
    comparison_health = summarize_diff_comparison_health(payload.get("comparisons", []))
    diff_status_passed = str(payload.get("status") or "") == "pass"
    diff_has_comparisons = int(comparison_health.get("comparison_count") or 0) > 0
    diff_health_clean = bool(comparison_health.get("clean")) and diff_has_comparisons
    validated_ready = bool(assessment.get("ready_for_validated_gate")) and diff_status_passed and diff_health_clean
    commercial_ready = bool(assessment.get("ready_for_commercial_grade")) and diff_status_passed and diff_health_clean
    return {
        "path": str(path),
        "present": True,
        "status": str(payload.get("status") or ""),
        "fixture_kind": str(payload.get("fixture_kind") or ""),
        "internal_smoke_fixture": str(payload.get("fixture_kind") or "") == "internal-smoke",
        "ready_for_validated_gate": validated_ready,
        "ready_for_commercial_grade": commercial_ready,
        "comparison_health": comparison_health,
    }


def summarize_diff_comparison_health(comparisons: object) -> dict[str, object]:
    comparison_rows = [item for item in comparisons if isinstance(item, Mapping)] if isinstance(comparisons, list) else []
    field_blocks = (
        "record_field_comparison",
        "registry_field_comparison",
        "mft_field_comparison",
        "usn_field_comparison",
        "usn_state_replay_field_comparison",
        "ese_field_comparison",
        "os_account_field_comparison",
        "execution_artifact_field_comparison",
        "user_activity_field_comparison",
        "system_artifact_field_comparison",
        "browser_storage_field_comparison",
        "browser_timeline_field_comparison",
    )
    mismatch_count = 0
    missing_common_field_count = 0
    truncated = False
    failed_references: list[str] = []
    for comparison in comparison_rows:
        if str(comparison.get("status") or "") != "pass":
            failed_references.append(str(comparison.get("reference_name") or "reference"))
        for block_name in field_blocks:
            block = comparison.get(block_name)
            if not isinstance(block, Mapping):
                continue
            mismatch_count += int(block.get("mismatch_count") or 0)
            missing_common_field_count += int(block.get("missing_common_field_count") or 0)
            truncated = truncated or bool(block.get("truncated"))
    return {
        "comparison_count": len(comparison_rows),
        "failed_references": failed_references,
        "mismatch_count": mismatch_count,
        "missing_common_field_count": missing_common_field_count,
        "truncated": truncated,
        "clean": not failed_references and mismatch_count == 0 and missing_common_field_count == 0,
    }
