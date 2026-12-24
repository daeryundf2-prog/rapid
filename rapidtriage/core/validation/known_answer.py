"""Known-answer datasets: evidence hashes, declared results and the diff against a reference manifest."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..audit import compute_sha256
from ..independent_reference import references_gaps
from .constants import ValidationError, hashlib_json

REFERENCE_DIFF_MISSING = "reference-manifest-diff-missing"
REVIEW_BLOCKERS = (
    "public-corpus-coverage-must-match-claimed-parser-scope",
    "independent-expected-answer-review-required",
    "dataset-chain-of-custody-required",
    "release-signoff-required",
)
COMPARED_FIELDS = (
    "status",
    "backlog_items",
    "evidence_paths_present",
    "expected_assertion_count",
    "evidence_hashes",
    "dataset_hash",
)


def build_known_answer_validation(
    manifest_path: Path | None = None,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Hash the evidence of every dataset in the manifest and state what still blocks a claim.

    Dataset ``status`` is what the manifest declares. ``ready_for_court_report`` stays false: the
    review blockers need a person, and an existing evidence file proves nothing about its content.
    """
    resolved = manifest_path.expanduser().resolve() if manifest_path else None
    raw_datasets: list[object] = []
    manifest_error = ""
    if resolved is not None:
        try:
            raw = json.loads(resolved.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise ValidationError(f"failed to read known-answer manifest: {exc}") from exc
        loaded = raw.get("datasets") if isinstance(raw, Mapping) else None
        if isinstance(loaded, list):
            raw_datasets = loaded
            unusable = [f"datasets[{index}]" for index, item in enumerate(loaded) if not isinstance(item, Mapping)]
            if unusable:
                # WHY: a dropped row can be the one evidence set that failed; the rest must not read as "all-passed".
                manifest_error = f"manifest rows are not objects: {', '.join(unusable[:20])}"
        else:
            manifest_error = "manifest must contain a datasets list"
    datasets = [
        known_answer_dataset_row(item, index, base_dir=resolved.parent)
        for index, item in enumerate(raw_datasets)
        if isinstance(item, Mapping)
    ]
    status_counts: dict[str, int] = {}
    for item in datasets:
        status_counts[str(item["status"])] = status_counts.get(str(item["status"]), 0) + 1
    if resolved is None:
        status = "not-provided"
    elif manifest_error:
        status = "invalid"
    elif not datasets:
        status = "loaded"
    else:
        status = "all-passed" if set(status_counts) == {"pass"} else "loaded-with-open-results"
    blockers = ["known-answer-manifest-not-attached" if resolved is None else "review-open-known-answer-results"]
    if (trusted_diff or {}).get("status") != "pass":
        blockers.append(REFERENCE_DIFF_MISSING)
    blockers.extend(REVIEW_BLOCKERS)
    return {
        "status": status,
        "manifest_path": str(resolved or ""),
        "manifest_error": manifest_error,
        "manifest_digest": hashlib_json({"dataset_hashes": [item["dataset_hash"] for item in datasets]}),
        "dataset_count": len(datasets),
        "status_counts": status_counts,
        "datasets": datasets,
        "trusted_known_answer_diff": dict(trusted_diff) if trusted_diff else {"status": "missing"},
        "blockers": blockers,
        "ready_for_court_report": False,
    }


def known_answer_dataset_row(item: Mapping[str, object], index: int, *, base_dir: Path) -> dict[str, object]:
    expected = item.get("expected") if isinstance(item.get("expected"), Mapping) else {}
    expected_assertions = extract_expected_assertions(expected)
    backlog_items = item.get("backlog_items") or item.get("commercial_items") or item.get("item_numbers")
    if isinstance(backlog_items, (str, int)):
        backlog_items = [backlog_items]
    if not isinstance(backlog_items, list):
        backlog_items = []
    evidence_paths = item.get("evidence_paths") if isinstance(item.get("evidence_paths"), list) else []
    evidence_files = known_answer_evidence_files([str(path) for path in evidence_paths if str(path).strip()])
    evidence_hashes = [str(row["sha256"]) for row in evidence_files if row["sha256"]]
    core = {
        "id": str(item.get("id") or f"dataset-{index + 1}"),
        "status": str(item.get("status") or "not-run"),
        "backlog_items": [str(value).lstrip("#") for value in backlog_items],
        "expected_assertions": expected_assertions,
        "evidence_hashes": evidence_hashes,
        "evidence_paths_present": bool(evidence_files) and all(row["exists"] for row in evidence_files),
    }
    return {
        **core,
        "name": str(item.get("name") or item.get("id") or f"Dataset {index + 1}"),
        "source": str(item.get("source") or ""),
        "corpus_family": str(item.get("corpus_family") or item.get("family") or ""),
        "expected": dict(expected),
        "expected_assertion_count": len(expected_assertions),
        "evidence_files": evidence_files,
        "evidence_hash_count": len(evidence_hashes),
        "dataset_hash": hashlib_json(core),
        "validated_missing": references_gaps(
            item.get("independent_references"),
            rapid_sha256=str(item.get("rapid_output_sha256") or ""),
            base_dir=base_dir,
        ),
        "notes": str(item.get("notes") or ""),
    }


def extract_expected_assertions(expected: Mapping[str, object]) -> list[str]:
    raw = expected.get("required_assertions") or expected.get("assertions") or expected.get("checks")
    if isinstance(raw, str):
        raw = [raw]
    return [str(value).strip() for value in raw if str(value).strip()] if isinstance(raw, list) else []


def known_answer_evidence_files(paths: Sequence[str]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        is_file = path.is_file()
        rows.append(
            {
                "path": str(path),
                "exists": path.exists(),
                "size_bytes": path.stat().st_size if is_file else None,
                "sha256": compute_sha256(path) if is_file else "",
            }
        )
    return rows


def build_known_answer_trusted_diff(
    rapid_validation: Mapping[str, object],
    trusted_validation: Mapping[str, object],
) -> dict[str, object]:
    """Compare the datasets of two validations by id, both ways."""
    rapid_index = _index_datasets(rapid_validation["datasets"])
    trusted_index = _index_datasets(trusted_validation["datasets"])
    mismatches: list[dict[str, object]] = []
    if not trusted_index:
        mismatches.append({"id": "trusted-manifest", "field": "row", "rapid": len(rapid_index), "trusted": None})
    for key, trusted_row in sorted(trusted_index.items()):
        rapid_row = rapid_index.get(key)
        if rapid_row is None:
            mismatches.append({"id": key, "field": "row", "rapid": None, "trusted": "present"})
            continue
        mismatches.extend(
            {"id": key, "field": field, "rapid": rapid_row[field], "trusted": trusted_row[field]}
            for field in COMPARED_FIELDS
            if _comparable(rapid_row[field]) != _comparable(trusted_row[field])
        )
    mismatches.extend(
        {"id": key, "field": "row", "rapid": "present", "trusted": None}
        for key in sorted(set(rapid_index) - set(trusted_index))
    )
    return {
        "status": "fail" if mismatches else "pass",
        "compared_fields": ["id", *COMPARED_FIELDS],
        "compared_dataset_count": len(trusted_index),
        "mismatches": mismatches,
    }


def _index_datasets(rows: Sequence[Mapping[str, object]]) -> dict[str, Mapping[str, object]]:
    # WHY: a repeated dataset id is a second result; the later row must not hide the earlier receipt's outcome.
    indexed: dict[str, Mapping[str, object]] = {}
    seen: Counter[str] = Counter()
    for row in rows:
        dataset_id = str(row["id"])
        seen[dataset_id] += 1
        indexed[dataset_id if seen[dataset_id] == 1 else f"{dataset_id}#{seen[dataset_id]}"] = row
    return indexed


def _comparable(value: object) -> object:
    return sorted(map(str, value)) if isinstance(value, list) else value
