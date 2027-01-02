"""Builds the cross-tool validation report."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..docs import write_result
from ..local_paths import path_within
from ..validation_qc_controls import build_validation_qc_contract
from .comparison import compare_datasets
from .datasets import load_tool_dataset
from .limits import CrossToolValidationError
from .trusted_manifest import (
    build_operator_guidance,
    build_tool_metadata,
    build_validation_datasets,
    cross_tool_validation_assessment,
    file_integrity,
)


def build_cross_tool_validation_report(
    *,
    rapid_output: Path,
    reference_outputs: Mapping[str, Path],
    output: Path | None = None,
    min_overlap: float = 0.8,
    backlog_items: Iterable[int] | None = None,
    tool_versions: Mapping[str, str] | None = None,
    tool_commands: Mapping[str, str] | None = None,
    source_evidence: Iterable[Path] | None = None,
    independent_reports: Iterable[Path] | None = None,
    corpus_scope: str = "",
) -> dict[str, object]:
    if not reference_outputs:
        raise CrossToolValidationError("at least one --reference-output NAME=PATH is required")
    if not 0 <= min_overlap <= 1:
        raise CrossToolValidationError("--min-overlap must be between 0 and 1")

    source_evidence = tuple(source_evidence or ())
    independent_reports = tuple(independent_reports or ())
    if output is not None:
        output = output.expanduser().resolve()
        inputs = (rapid_output, *reference_outputs.values(), *source_evidence, *independent_reports)
        if any(path_within(str(output), str(path.expanduser())) for path in inputs):
            raise CrossToolValidationError(f"report output overlaps a comparison input: {output}")
        if output.exists() and output.stat().st_nlink > 1:
            raise CrossToolValidationError(f"report output has other hard links: {output}")

    rapid_dataset = load_tool_dataset("rapidtriage", rapid_output)
    reference_datasets = {
        name: load_tool_dataset(name, path)
        for name, path in sorted(reference_outputs.items())
    }
    comparisons = [
        compare_datasets(rapid_dataset, dataset, min_overlap=min_overlap)
        for dataset in reference_datasets.values()
    ]
    mapped_items = list(dict.fromkeys(int(item) for item in (backlog_items or [])))
    source_evidence_integrity = [file_integrity(path) for path in source_evidence]
    independent_review_integrity = [file_integrity(path) for path in independent_reports]
    tool_metadata = build_tool_metadata(
        rapid_dataset=rapid_dataset,
        reference_datasets=list(reference_datasets.values()),
        tool_versions=tool_versions or {},
        tool_commands=tool_commands or {},
    )
    status = "pass"
    if any(item["status"] == "failed" for item in comparisons):
        status = "failed"
    elif any(item["status"] == "warning" for item in comparisons):
        status = "warning"
    assessment = cross_tool_validation_assessment(
        status=status,
        comparisons=comparisons,
        backlog_items=mapped_items,
        output=output,
        min_overlap=min_overlap,
        source_evidence_integrity=source_evidence_integrity,
        independent_review_integrity=independent_review_integrity,
        corpus_scope=corpus_scope,
        tool_metadata=tool_metadata,
    )
    readiness_checks = assessment.get("commercial_grade_readiness_checks", {})
    validation_qc_contract = build_validation_qc_contract(
        comparisons=comparisons,
        status=status,
        backlog_items=mapped_items,
        output_written=output is not None,
        source_evidence_count=len(source_evidence_integrity),
        independent_review_count=len(independent_review_integrity),
        commercial_grade_blockers=assessment.get("commercial_grade_blockers", []),
        tool_versions_attached=bool(
            readiness_checks.get("external_tool_versions_attached")
            if isinstance(readiness_checks, Mapping)
            else False
        ),
        tool_commands_attached=bool(
            readiness_checks.get("external_tool_commands_attached")
            if isinstance(readiness_checks, Mapping)
            else False
        ),
        corpus_scope_attached=bool(
            readiness_checks.get("corpus_scope_attached")
            if isinstance(readiness_checks, Mapping)
            else False
        ),
    )
    payload = {
        "command": "cross-tool-validate",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": status,
        "min_overlap": min_overlap,
        "rapid_output": rapid_dataset,
        "reference_outputs": list(reference_datasets.values()),
        "backlog_items": mapped_items,
        "source_evidence_integrity": source_evidence_integrity,
        "independent_review_integrity": independent_review_integrity,
        "corpus_scope": corpus_scope.strip(),
        "tool_metadata": tool_metadata,
        "comparisons": comparisons,
        "cross_tool_validation_assessment": assessment,
        "validation_qc_contract": validation_qc_contract,
        "validation_qc_contract_hash": validation_qc_contract["contract_hash"],
        "operator_guidance": build_operator_guidance(comparisons),
    }
    if mapped_items:
        payload["datasets"] = build_validation_datasets(
            status=status,
            backlog_items=mapped_items,
            comparisons=comparisons,
            output=output,
            rapid_output=rapid_output,
            reference_outputs=reference_outputs,
            source_evidence=source_evidence,
            independent_reports=independent_reports,
            corpus_scope=corpus_scope,
            tool_metadata=tool_metadata,
        )
    if output is not None:
        write_result(payload, output)
        payload["output"] = str(output)
    return payload
