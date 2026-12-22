"""Known-answer validation: corpora, pipeline manifest, report-grade plan and trusted diff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..audit import compute_sha256
from ..forensic_accuracy import build_accuracy_gate
from .constants import (
    FUNCTIONAL_VALIDATION_BATCH_ID,
    KNOWN_ANSWER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    KNOWN_ANSWER_TEST_GAP_ID,
    KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81,
    VALIDATION_TRUSTED_TOOLS,
    ValidationError,
    hashlib_json,
)
from .manifest_diff import (
    compare_indexed_manifests,
    missing_validation_trusted_diff,
    validation_trusted_diff_result,
)


def build_known_answer_validation(
    manifest_path: Path | None = None,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    datasets: list[dict[str, object]] = []
    manifest_status = "not-provided"
    manifest_error = ""
    if manifest_path is not None:
        resolved = manifest_path.expanduser().resolve()
        manifest_status = "loaded"
        try:
            raw = json.loads(resolved.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValidationError(f"failed to read known-answer manifest: {exc}") from exc
        raw_datasets = raw.get("datasets") if isinstance(raw, Mapping) else None
        if not isinstance(raw_datasets, list):
            manifest_error = "manifest must contain a datasets list"
            raw_datasets = []
        for index, item in enumerate(raw_datasets):
            if not isinstance(item, Mapping):
                continue
            expected = item.get("expected")
            if not isinstance(expected, Mapping):
                expected = {}
            expected_assertions = extract_expected_assertions(expected)
            raw_backlog_items = item.get("backlog_items") or item.get("commercial_items") or item.get("item_numbers")
            if isinstance(raw_backlog_items, (str, int)):
                raw_backlog_items = [raw_backlog_items]
            if not isinstance(raw_backlog_items, list):
                raw_backlog_items = []
            evidence_paths = item.get("evidence_paths")
            if not isinstance(evidence_paths, list):
                evidence_paths = []
            normalized_paths = [str(Path(str(path)).expanduser()) for path in evidence_paths if str(path).strip()]
            evidence_files = known_answer_evidence_files(normalized_paths)
            evidence_paths_present = all(bool(row.get("exists")) for row in evidence_files) if evidence_files else False
            evidence_hashes = [str(row.get("sha256") or "") for row in evidence_files if row.get("sha256")]
            dataset_core = {
                "id": str(item.get("id") or f"dataset-{index + 1}"),
                "status": str(item.get("status") or "not-run"),
                "backlog_items": [str(value).lstrip("#") for value in raw_backlog_items],
                "expected_assertions": expected_assertions,
                "evidence_hashes": evidence_hashes,
                "evidence_paths_present": evidence_paths_present,
            }
            dataset_hash = hashlib_json(dataset_core)
            evidence_matrix_row = {
                "dataset_id": dataset_core["id"],
                "status": dataset_core["status"],
                "backlog_items": dataset_core["backlog_items"],
                "expected_assertion_count": len(expected_assertions),
                "evidence_path_count": len(normalized_paths),
                "evidence_hash_count": len(evidence_hashes),
                "evidence_paths_present": evidence_paths_present,
                "dataset_hash": dataset_hash,
            }
            evidence_matrix_row_hash = hashlib_json(evidence_matrix_row)
            datasets.append(
                {
                    "id": dataset_core["id"],
                    "name": str(item.get("name") or item.get("id") or f"Dataset {index + 1}"),
                    "source": str(item.get("source") or ""),
                    "corpus_family": str(item.get("corpus_family") or item.get("family") or ""),
                    "status": dataset_core["status"],
                    "backlog_items": dataset_core["backlog_items"],
                    "expected": dict(expected),
                    "expected_assertions": expected_assertions,
                    "expected_assertion_count": len(expected_assertions),
                    "evidence_paths": normalized_paths,
                    "evidence_files": evidence_files,
                    "evidence_paths_present": evidence_paths_present,
                    "evidence_hashes": evidence_hashes,
                    "evidence_hash_count": len(evidence_hashes),
                    "dataset_hash": dataset_hash,
                    "evidence_matrix_row": evidence_matrix_row,
                    "evidence_matrix_row_hash": evidence_matrix_row_hash,
                    "notes": str(item.get("notes") or ""),
                }
            )
    status_counts: dict[str, int] = {}
    for item in datasets:
        status = str(item.get("status") or "not-run")
        status_counts[status] = status_counts.get(status, 0) + 1
    if manifest_error:
        manifest_status = "invalid"
    elif datasets and all(str(item.get("status")) == "pass" for item in datasets):
        manifest_status = "all-passed"
    elif datasets:
        manifest_status = "loaded-with-open-results"
    satisfied = ["public corpus guidance emitted", "report-grade release gate recorded"]
    if manifest_path is not None:
        satisfied.append("known-answer manifest ingested")
    if status_counts:
        satisfied.append("dataset status counts recorded")
    if datasets:
        satisfied.append("evidence path existence checked")
    if datasets and all(item.get("expected_assertion_count") for item in datasets):
        satisfied.append("expected assertions recorded")
    if datasets and all(item.get("evidence_hash_count") for item in datasets):
        satisfied.append("evidence file hashes recorded")
    manifest_digest = known_answer_manifest_digest(datasets)
    dataset_evidence_matrix = known_answer_dataset_evidence_matrix(datasets)
    if datasets:
        satisfied.append("known-answer manifest digest emitted")
        satisfied.append("dataset evidence matrix hash emitted")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted known-answer manifest diff pass")
    pipeline_manifest = build_known_answer_pipeline_manifest(
        manifest_path=manifest_path,
        datasets=datasets,
        status_counts=status_counts,
        manifest_status=manifest_status,
        manifest_digest=manifest_digest,
        dataset_evidence_matrix=dataset_evidence_matrix,
        trusted_diff=trusted_diff,
    )
    satisfied.append("known-answer pipeline manifest hash emitted")
    report_grade_validation_plan = build_known_answer_report_grade_validation_plan(
        manifest_path=manifest_path,
        datasets=datasets,
        status_counts=status_counts,
        manifest_status=manifest_status,
        manifest_digest=manifest_digest,
        dataset_evidence_matrix=dataset_evidence_matrix,
        pipeline_manifest=pipeline_manifest,
        trusted_diff=trusted_diff,
    )
    satisfied.append("known-answer report-grade validation plan emitted")
    satisfied.append("known-answer report-grade ready slots emitted")
    blockers = [
        "known-answer-manifest-not-attached" if manifest_path is None else "review-open-known-answer-results",
        "public-corpus-coverage-must-match-claimed-parser-scope",
    ]
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81)
    for blocker in report_grade_validation_plan["blockers"]:
        if blocker not in blockers:
            blockers.append(blocker)
    return {
        "status": manifest_status,
        "commercial_gap_ids": [KNOWN_ANSWER_TEST_GAP_ID],
        "functional_priority_profile": known_answer_manifest_functional_profile(
            manifest_path=manifest_path,
            datasets=datasets,
            status_counts=status_counts,
            manifest_status=manifest_status,
            pipeline_manifest=pipeline_manifest,
            report_grade_validation_plan=report_grade_validation_plan,
            trusted_diff=trusted_diff,
        ),
        "manifest_path": str(manifest_path.expanduser().resolve()) if manifest_path else "",
        "manifest_digest": manifest_digest,
        "known_answer_pipeline_manifest": pipeline_manifest,
        "known_answer_pipeline_manifest_hash": pipeline_manifest["manifest_hash"],
        "known_answer_report_grade_validation_plan": report_grade_validation_plan,
        "known_answer_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "dataset_evidence_matrix": dataset_evidence_matrix,
        "dataset_evidence_matrix_hash": dataset_evidence_matrix["matrix_hash"],
        "manifest_error": manifest_error,
        "dataset_count": len(datasets),
        "status_counts": status_counts,
        "datasets": datasets,
        "trusted_known_answer_diff": dict(trusted_diff) if trusted_diff else missing_validation_trusted_diff(
            KNOWN_ANSWER_TEST_GAP_ID,
            KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81,
            trusted_tool="known-answer-manifest",
        ),
        "recommended_public_corpora": known_answer_recommended_public_corpora(),
        "release_gate": "known-answer manifest should be attached for any parser claimed report-grade",
        "ready_for_court_report": (
            manifest_status == "all-passed"
            and bool(datasets)
            and all(item["evidence_paths_present"] for item in datasets)
            and not blockers
        ),
        "core_accuracy_gates": [
            build_accuracy_gate(
                81,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"manifest_attached:{manifest_path is not None}",
                    f"dataset_count:{len(datasets)}",
                    f"status:{manifest_status}",
                    f"manifest_digest:{manifest_digest}",
                    f"dataset_evidence_matrix_hash:{dataset_evidence_matrix['matrix_hash']}",
                    f"pipeline_manifest_hash:{pipeline_manifest['manifest_hash']}",
                    f"known_answer_report_grade_validation_plan_hash:{report_grade_validation_plan['validation_plan_hash']}",
                    f"report_grade_ready_slot_count:{report_grade_validation_plan['ready_slot_count']}",
                    f"report_grade_blocking_slot_count:{report_grade_validation_plan['blocking_slot_count']}",
                ],
            )
        ],
        "blockers": blockers,
    }


def known_answer_recommended_public_corpora() -> list[dict[str, str]]:
    return [
        {
            "name": "NIST CFReDS",
            "purpose": "public digital forensic reference datasets for known-answer validation",
            "required_evidence": "dataset ID, source hash, expected-answer document, RapidTriage output, diff, reviewer sign-off",
        },
        {
            "name": "NIST CFTT",
            "purpose": "tool-testing methodology and test assertions for forensic functions",
            "required_evidence": "test assertion, expected result, observed result, pass/fail, limitation note",
        },
    ]


def build_known_answer_pipeline_manifest(
    *,
    manifest_path: Path | None,
    datasets: Sequence[Mapping[str, object]],
    status_counts: Mapping[str, int],
    manifest_status: str,
    manifest_digest: str,
    dataset_evidence_matrix: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    expected_assertion_count = sum(int(item.get("expected_assertion_count") or 0) for item in datasets)
    evidence_path_count = sum(len(item.get("evidence_paths") or []) for item in datasets)
    evidence_hash_count = sum(int(item.get("evidence_hash_count") or 0) for item in datasets)
    missing_evidence_dataset_ids = [
        str(item.get("id") or "")
        for item in datasets
        if not bool(item.get("evidence_paths_present"))
    ]
    coverage_by_item: dict[str, dict[str, object]] = {}
    for item in datasets:
        for number in item.get("backlog_items") or []:
            key = str(number).lstrip("#")
            row = coverage_by_item.setdefault(
                key,
                {
                    "item_number": int(key) if key.isdigit() else key,
                    "dataset_count": 0,
                    "pass_count": 0,
                    "evidence_hash_count": 0,
                    "expected_assertion_count": 0,
                },
            )
            row["dataset_count"] = int(row["dataset_count"]) + 1
            row["pass_count"] = int(row["pass_count"]) + (1 if str(item.get("status") or "") == "pass" else 0)
            row["evidence_hash_count"] = int(row["evidence_hash_count"]) + int(item.get("evidence_hash_count") or 0)
            row["expected_assertion_count"] = int(row["expected_assertion_count"]) + int(
                item.get("expected_assertion_count") or 0
            )
    manifest_core = {
        "profile_version": "known-answer-pipeline-manifest-v1",
        "item_number": 36,
        "gap_id": "#36",
        "commercial_gap_ids": [KNOWN_ANSWER_TEST_GAP_ID],
        "manifest_attached": manifest_path is not None,
        "manifest_path_hash": hashlib.sha256(
            str(manifest_path.expanduser().resolve() if manifest_path else "").encode("utf-8", errors="replace")
        ).hexdigest(),
        "manifest_status": manifest_status,
        "manifest_digest": manifest_digest,
        "dataset_evidence_matrix_hash": str(dataset_evidence_matrix.get("matrix_hash") or ""),
        "dataset_count": len(datasets),
        "status_counts": dict(status_counts),
        "coverage_by_item": [coverage_by_item[key] for key in sorted(coverage_by_item, key=lambda value: int(value) if value.isdigit() else value)],
        "expected_assertion_count": expected_assertion_count,
        "evidence_path_count": evidence_path_count,
        "evidence_hash_count": evidence_hash_count,
        "missing_evidence_dataset_ids": missing_evidence_dataset_ids,
        "trusted_diff_status": str((trusted_diff or {}).get("status") or "missing"),
        "trusted_diff_blocker": "" if trusted_diff and trusted_diff.get("status") == "pass" else KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81,
        "public_corpus_scope_complete": False,
        "independent_expected_answer_review_attached": False,
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": hashlib_json(manifest_core)}


def build_known_answer_report_grade_validation_plan(
    *,
    manifest_path: Path | None,
    datasets: Sequence[Mapping[str, object]],
    status_counts: Mapping[str, int],
    manifest_status: str,
    manifest_digest: str,
    dataset_evidence_matrix: Mapping[str, object],
    pipeline_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    expected_assertion_count = sum(int(item.get("expected_assertion_count") or 0) for item in datasets)
    evidence_path_count = sum(len(item.get("evidence_paths") or []) for item in datasets)
    evidence_hash_count = sum(int(item.get("evidence_hash_count") or 0) for item in datasets)
    evidence_hash_rows = []
    for item in datasets:
        for evidence_file in item.get("evidence_files") or []:
            if not isinstance(evidence_file, Mapping):
                continue
            evidence_hash_rows.append(
                {
                    "dataset_id": str(item.get("id") or ""),
                    "path": str(evidence_file.get("path") or ""),
                    "exists": bool(evidence_file.get("exists")),
                    "sha256": str(evidence_file.get("sha256") or ""),
                    "size": int(evidence_file.get("size") or 0),
                }
            )
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "known-answer-manifest-digest",
            "status": "ready",
            "evidence_ref": "known_answer_validation.manifest_digest",
            "evidence_hash": manifest_digest,
            "description": "Manifest digest binds dataset IDs, statuses, expected assertions, and evidence hashes.",
        },
        {
            "slot_id": "dataset-evidence-matrix",
            "status": "ready",
            "evidence_ref": "known_answer_validation.dataset_evidence_matrix_hash",
            "evidence_hash": str(dataset_evidence_matrix.get("matrix_hash") or ""),
            "description": "Dataset evidence matrix records per-dataset status, assertions, evidence presence, and row hashes.",
        },
        {
            "slot_id": "known-answer-pipeline-manifest",
            "status": "ready",
            "evidence_ref": "known_answer_validation.known_answer_pipeline_manifest_hash",
            "evidence_hash": str(pipeline_manifest.get("manifest_hash") or ""),
            "description": "Pipeline manifest maps #81 validation data into release-gate and parser-coverage evidence.",
        },
        {
            "slot_id": "dataset-status-counts",
            "status": "ready",
            "evidence_ref": "known_answer_validation.status_counts",
            "evidence_hash": hashlib_json({"manifest_status": manifest_status, "status_counts": dict(status_counts)}),
            "description": "Status counts make pass/open/fail datasets reportable without recomputing the manifest.",
        },
        {
            "slot_id": "evidence-file-hash-rows",
            "status": "ready",
            "evidence_ref": "known_answer_validation.datasets[].evidence_files[].sha256",
            "evidence_hash": hashlib_json({"evidence_hash_rows": evidence_hash_rows}),
            "description": "Evidence files are represented by path, existence, size, and SHA256 rows.",
        },
        {
            "slot_id": "public-corpus-guidance",
            "status": "ready",
            "evidence_ref": "known_answer_validation.recommended_public_corpora",
            "evidence_hash": hashlib_json({"corpora": known_answer_recommended_public_corpora()}),
            "description": "CFReDS/CFTT guidance is emitted so operators know what external evidence remains required.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "trusted-known-answer-manifest-diff",
            "status": "blocked",
            "blocker": KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81
            if not trusted_diff or trusted_diff.get("status") != "pass"
            else "trusted-diff-present-but-commercial-retest-required",
            "required_evidence": "trusted known-answer manifest diff covering dataset status, assertions, evidence hashes, and dataset hashes",
        },
        {
            "slot_id": "public-cfreds-cftt-corpus-run",
            "status": "blocked",
            "blocker": "public-cfreds-cftt-corpus-run-required",
            "required_evidence": "real CFReDS/CFTT run outputs for each parser claimed report-grade",
        },
        {
            "slot_id": "parser-scope-coverage-map",
            "status": "blocked",
            "blocker": "parser-scope-coverage-map-required",
            "required_evidence": "claim-by-claim map from parser features to known-answer datasets and unsupported limitations",
        },
        {
            "slot_id": "independent-expected-answer-review",
            "status": "blocked",
            "blocker": "independent-expected-answer-review-required",
            "required_evidence": "reviewer signoff that expected answers are independent of RapidTriage output",
        },
        {
            "slot_id": "dataset-chain-of-custody",
            "status": "blocked",
            "blocker": "dataset-chain-of-custody-required",
            "required_evidence": "dataset source, acquisition hash, transfer, and storage history for each validation corpus",
        },
        {
            "slot_id": "release-signoff",
            "status": "blocked",
            "blocker": "release-signoff-required",
            "required_evidence": "release-owner signoff tying known-answer results to the shipped build/version",
        },
    ]
    plan_core = {
        "profile_version": KNOWN_ANSWER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 81,
        "gap_id": KNOWN_ANSWER_TEST_GAP_ID,
        "commercial_gap_ids": [KNOWN_ANSWER_TEST_GAP_ID],
        "manifest_attached": manifest_path is not None,
        "manifest_path_hash": hashlib.sha256(
            str(manifest_path.expanduser().resolve() if manifest_path else "").encode("utf-8", errors="replace")
        ).hexdigest(),
        "manifest_status": manifest_status,
        "manifest_digest": manifest_digest,
        "dataset_count": len(datasets),
        "status_counts": dict(status_counts),
        "expected_assertion_count": expected_assertion_count,
        "evidence_path_count": evidence_path_count,
        "evidence_hash_count": evidence_hash_count,
        "dataset_evidence_matrix_hash": str(dataset_evidence_matrix.get("matrix_hash") or ""),
        "pipeline_manifest_hash": str(pipeline_manifest.get("manifest_hash") or ""),
        "coverage_item_count": len(pipeline_manifest.get("coverage_by_item") or []),
        "trusted_diff_status": str((trusted_diff or {}).get("status") or "missing"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": [str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")],
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as internal #81 known-answer control evidence only; do not claim report-grade accuracy until blocking slots are satisfied.",
    }
    return {**plan_core, "validation_plan_hash": hashlib_json(plan_core)}


def known_answer_dataset_evidence_matrix(datasets: Sequence[Mapping[str, object]]) -> dict[str, object]:
    rows = []
    for item in datasets:
        row = dict(item.get("evidence_matrix_row") or {})
        if not row:
            row = {
                "dataset_id": str(item.get("id") or ""),
                "status": str(item.get("status") or ""),
                "backlog_items": [str(value).lstrip("#") for value in item.get("backlog_items") or []],
                "expected_assertion_count": int(item.get("expected_assertion_count") or 0),
                "evidence_path_count": len(item.get("evidence_paths") or []),
                "evidence_hash_count": int(item.get("evidence_hash_count") or 0),
                "evidence_paths_present": bool(item.get("evidence_paths_present")),
                "dataset_hash": str(item.get("dataset_hash") or ""),
            }
        rows.append({**row, "row_hash": hashlib_json(row)})
    matrix_core = {
        "profile_version": "known-answer-dataset-evidence-matrix-v1",
        "item_number": 81,
        "dataset_count": len(rows),
        "rows": rows,
        "all_evidence_present": bool(rows) and all(bool(row.get("evidence_paths_present")) for row in rows),
        "all_status_pass": bool(rows) and all(str(row.get("status") or "") == "pass" for row in rows),
    }
    return {**matrix_core, "matrix_hash": hashlib_json(matrix_core)}


def extract_expected_assertions(expected: Mapping[str, object]) -> list[str]:
    raw_assertions = expected.get("required_assertions") or expected.get("assertions") or expected.get("checks")
    if isinstance(raw_assertions, str):
        raw_assertions = [raw_assertions]
    if not isinstance(raw_assertions, list):
        raw_assertions = []
    return [str(value).strip() for value in raw_assertions if str(value).strip()]


def known_answer_evidence_files(paths: Sequence[str]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        exists = path.exists()
        row: dict[str, object] = {
            "path": str(path),
            "exists": exists,
            "size_bytes": path.stat().st_size if exists and path.is_file() else None,
            "sha256": compute_sha256(path) if exists and path.is_file() else "",
        }
        rows.append(row)
    return rows


def known_answer_manifest_digest(datasets: Sequence[Mapping[str, object]]) -> str:
    digest_rows = [
        {
            "id": str(item.get("id") or ""),
            "status": str(item.get("status") or ""),
            "backlog_items": [str(value).lstrip("#") for value in item.get("backlog_items") or []],
            "expected_assertions": [str(value) for value in item.get("expected_assertions") or []],
            "evidence_hashes": [str(value) for value in item.get("evidence_hashes") or []],
            "dataset_hash": str(item.get("dataset_hash") or ""),
        }
        for item in datasets
    ]
    return hashlib_json({"profile": "known-answer-manifest-digest-v1", "datasets": digest_rows})


def known_answer_manifest_functional_profile(
    *,
    manifest_path: Path | None,
    datasets: Sequence[Mapping[str, object]],
    status_counts: Mapping[str, int],
    manifest_status: str,
    pipeline_manifest: Mapping[str, object],
    report_grade_validation_plan: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    evidence_path_count = sum(len(item.get("evidence_paths") or []) for item in datasets)
    expected_assertion_count = sum(
        int(item.get("expected_assertion_count") or 0)
        for item in datasets
    )
    evidence_hash_count = sum(int(item.get("evidence_hash_count") or 0) for item in datasets)
    manifest_digest = known_answer_manifest_digest(datasets)
    failed_checks = []
    if manifest_path is None:
        failed_checks.append("known-answer-manifest-not-attached")
    if not datasets:
        failed_checks.append("no-known-answer-datasets")
    if any(str(item.get("status") or "") != "pass" for item in datasets):
        failed_checks.append("known-answer-datasets-not-all-pass")
    if any(not bool(item.get("evidence_paths_present")) for item in datasets):
        failed_checks.append("known-answer-evidence-path-missing")
    if datasets and any(int(item.get("expected_assertion_count") or 0) == 0 for item in datasets):
        failed_checks.append("known-answer-expected-assertions-missing")
    if datasets and any(int(item.get("evidence_hash_count") or 0) == 0 for item in datasets):
        failed_checks.append("known-answer-evidence-hashes-missing")
    if not trusted_diff or trusted_diff.get("status") != "pass":
        failed_checks.append(KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81)
    return {
        "item_number": 36,
        "batch_id": FUNCTIONAL_VALIDATION_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "manifest_attached": manifest_path is not None,
            "dataset_count": len(datasets),
            "status_counts": dict(status_counts),
            "evidence_path_count": evidence_path_count,
            "evidence_hash_count": evidence_hash_count,
            "expected_assertion_count": expected_assertion_count,
            "manifest_status": manifest_status,
            "manifest_digest": manifest_digest,
            "dataset_evidence_matrix_hash": str(pipeline_manifest.get("dataset_evidence_matrix_hash") or ""),
            "pipeline_manifest_hash": str(pipeline_manifest.get("manifest_hash") or ""),
            "pipeline_manifest_profile": str(pipeline_manifest.get("profile_version") or ""),
            "report_grade_validation_plan_hash": str(report_grade_validation_plan.get("validation_plan_hash") or ""),
            "report_grade_ready_slot_count": int(report_grade_validation_plan.get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(report_grade_validation_plan.get("blocking_slot_count") or 0),
            "trusted_diff_status": str(pipeline_manifest.get("trusted_diff_status") or ""),
        },
        "passed_validation_check_ids": [
            "known-answer-status-counts-recorded",
            "known-answer-evidence-path-presence-checked",
            "known-answer-evidence-hashes-recorded",
            "known-answer-expected-assertions-preserved",
            "known-answer-manifest-digest-emitted",
            "known-answer-dataset-evidence-matrix-emitted",
            "known-answer-report-grade-validation-plan-emitted",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "parser-known-answer-validation-evidence",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Attach public-corpus expected answers plus trusted diff before claiming report-grade parser accuracy.",
        },
    }


def build_known_answer_trusted_diff(
    rapid_validation: Mapping[str, object],
    trusted_validation: Mapping[str, object],
    *,
    trusted_tool: str = "known-answer-manifest",
) -> dict[str, object]:
    rapid_index = index_known_answer_datasets(rapid_validation.get("datasets"))
    trusted_index = index_known_answer_datasets(trusted_validation.get("datasets"))
    mismatches = compare_indexed_manifests(
        rapid_index,
        trusted_index,
        fields=(
            "status",
            "backlog_items",
            "evidence_paths_present",
            "expected_assertion_count",
            "evidence_hashes",
            "evidence_matrix_row_hash",
            "dataset_hash",
        ),
    )
    status = "pass" if not mismatches and trusted_tool in VALIDATION_TRUSTED_TOOLS else "fail"
    return validation_trusted_diff_result(
        status=status,
        gap_id=KNOWN_ANSWER_TEST_GAP_ID,
        blocker=KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81,
        trusted_tool=trusted_tool,
        compared_fields=[
            "dataset_id",
            "status",
            "backlog_items",
            "evidence_paths_present",
            "expected_assertion_count",
            "evidence_hashes",
            "evidence_matrix_row_hash",
            "dataset_hash",
        ],
        mismatches=mismatches,
    )


def index_known_answer_datasets(rows: object) -> dict[str, Mapping[str, object]]:
    indexed: dict[str, Mapping[str, object]] = {}
    if not isinstance(rows, list):
        return indexed
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        dataset_id = str(row.get("id") or "")
        if not dataset_id:
            continue
        indexed[dataset_id] = {
            "status": row.get("status"),
            "backlog_items": [str(value).lstrip("#") for value in row.get("backlog_items") or []],
            "evidence_paths_present": bool(row.get("evidence_paths_present")),
            "expected_assertion_count": int(row.get("expected_assertion_count") or 0),
            "evidence_hashes": [str(value) for value in row.get("evidence_hashes") or []],
            "evidence_matrix_row_hash": str(row.get("evidence_matrix_row_hash") or ""),
            "dataset_hash": str(row.get("dataset_hash") or ""),
        }
    return indexed
