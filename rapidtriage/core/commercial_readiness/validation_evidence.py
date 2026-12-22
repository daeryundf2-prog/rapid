"""Validation packages attached to backlog items."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..independent_reference import references_gaps
from .constants import REPO_ROOT, CommercialReadinessError
from .maturity import highest_maturity_stage, maturity_gate, next_required_gate


def load_validation_evidence(validation_package_path: Path | None = None) -> dict[int, list[dict[str, object]]]:
    if validation_package_path is None:
        return {}
    resolved = validation_package_path.expanduser().resolve()
    try:
        raw = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CommercialReadinessError(f"failed to read validation evidence: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise CommercialReadinessError("validation evidence must be a JSON object")

    datasets = validation_datasets_from_payload(raw)
    evidence_by_item: dict[int, list[dict[str, object]]] = {}
    for dataset in datasets:
        if not isinstance(dataset, Mapping):
            continue
        status = str(dataset.get("status") or "").lower()
        evidence_paths_present = validation_evidence_paths_present(dataset, manifest_path=resolved)
        if status != "pass" or not evidence_paths_present:
            continue
        for number in validation_target_numbers(dataset):
            evidence_by_item.setdefault(number, []).append(
                {
                    "id": str(dataset.get("id") or ""),
                    "name": str(dataset.get("name") or dataset.get("id") or ""),
                    "source": str(dataset.get("source") or ""),
                    "status": status,
                    "manifest_path": str(resolved),
                    "evidence_paths": list(dataset.get("evidence_paths") or []),
                    "evidence_paths_present": True,
                    "notes": str(dataset.get("notes") or ""),
                    "validated_missing": references_gaps(
                        dataset.get("independent_references"),
                        rapid_sha256=str(dataset.get("rapid_output_sha256") or ""),
                        base_dir=resolved.parent,
                    ),
                }
            )
    return evidence_by_item


def resolve_validation_package_paths(
    *,
    validation_package_path: Path | None = None,
    validation_package_paths: Iterable[Path] | None = None,
) -> list[Path]:
    paths: list[Path] = []
    if validation_package_path is not None:
        paths.append(validation_package_path)
    paths.extend(path for path in (validation_package_paths or []) if path is not None)

    resolved_paths: list[Path] = []
    seen: set[str] = set()
    for path in paths:
        resolved = path.expanduser().resolve()
        key = str(resolved)
        if key in seen:
            continue
        seen.add(key)
        resolved_paths.append(resolved)
    return resolved_paths


def load_validation_evidence_packages(
    validation_package_paths: Iterable[Path] | None = None,
) -> dict[int, list[dict[str, object]]]:
    evidence_by_item: dict[int, list[dict[str, object]]] = {}
    for validation_package_path in validation_package_paths or []:
        for item_number, evidence_rows in load_validation_evidence(validation_package_path).items():
            evidence_by_item.setdefault(item_number, []).extend(evidence_rows)
    return evidence_by_item


def validation_evidence_paths_present(dataset: Mapping[str, object], *, manifest_path: Path) -> bool:
    explicit = dataset.get("evidence_paths_present")
    if explicit is False:
        return False
    raw_paths = dataset.get("evidence_paths")
    if not isinstance(raw_paths, list) or not raw_paths:
        return bool(explicit is True)
    for raw_path in raw_paths:
        text = str(raw_path).strip()
        if not text:
            return False
        candidate = Path(text).expanduser()
        candidates = [candidate] if candidate.is_absolute() else [
            Path.cwd() / candidate,
            manifest_path.parent / candidate,
            REPO_ROOT / candidate,
        ]
        if not any(path.exists() for path in candidates):
            return False
    return True


def validation_datasets_from_payload(payload: Mapping[str, object]) -> list[object]:
    known_answer = payload.get("known_answer_validation")
    if isinstance(known_answer, Mapping) and isinstance(known_answer.get("datasets"), list):
        return list(known_answer["datasets"])
    datasets = payload.get("datasets")
    if isinstance(datasets, list):
        return list(datasets)
    return []


def validation_target_numbers(dataset: Mapping[str, object]) -> list[int]:
    raw_values = (
        dataset.get("backlog_items")
        or dataset.get("commercial_items")
        or dataset.get("item_numbers")
        or []
    )
    if not raw_values and isinstance(dataset.get("expected"), Mapping):
        expected = dataset["expected"]
        raw_values = (
            expected.get("backlog_items")
            or expected.get("commercial_items")
            or expected.get("item_numbers")
            or []
        )
    if isinstance(raw_values, (str, int)):
        raw_values = [raw_values]
    numbers: list[int] = []
    if isinstance(raw_values, list):
        for value in raw_values:
            try:
                number = int(str(value).lstrip("#"))
            except ValueError:
                continue
            if 1 <= number <= 120 and number not in numbers:
                numbers.append(number)
    return numbers


def attach_validation_evidence(
    items: list[dict[str, object]],
    evidence_by_item: dict[int, list[dict[str, object]]],
) -> dict[str, object]:
    attached_count = 0
    independent_items: list[int] = []
    for item in items:
        number = int(item.get("number") or 0)
        evidence_rows = evidence_by_item.get(number, [])
        if not evidence_rows:
            item["validation_evidence"] = []
            continue
        attached_count += 1
        item["validation_evidence"] = evidence_rows
        gates = item.get("maturity_gates")
        if isinstance(gates, dict) and isinstance(gates.get("validated"), dict):
            independent = any(not row["validated_missing"] for row in evidence_rows)
            if independent:
                independent_items.append(number)
            missing = list(dict.fromkeys(gap for row in evidence_rows for gap in row["validated_missing"]))
            gates["validated"] = maturity_gate(
                independent,
                "attached comparison with an independent reference passed for this backlog item"
                if independent
                else "attached validation evidence has no independent reference",
                "" if independent else "검증됨으로 표시할 수 없음: " + ", ".join(missing),
            )
            item["highest_maturity_stage"] = highest_maturity_stage(gates)
            item["next_required_gate"] = next_required_gate(gates)
    return {
        "validation_package_attached": bool(evidence_by_item),
        "items_with_passed_validation_evidence": attached_count,
        "mapped_item_numbers": sorted(evidence_by_item),
        "independently_validated_item_numbers": sorted(independent_items),
        "rule": "Only datasets with status=pass, present evidence paths and an independent reference (another tool's name, version and reference file SHA-256) can satisfy an item's validated gate; commercial_grade still requires blocker removal.",
    }
