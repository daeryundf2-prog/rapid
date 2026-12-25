"""Trusted tool diff manifest, tool metadata and file integrity rows."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..independent_reference import references_gaps
from .comparison import FIELD_COMPARISONS, comparison_has_input_quality_blockers
from .limits import FUNCTIONAL_VALIDATION_BATCH_ID


def build_operator_guidance(comparisons: list[Mapping[str, object]]) -> list[str]:
    if any(comparison_has_input_quality_blockers(item) for item in comparisons):
        return [
            "Fix cross-tool input quality before trusting this validation: duplicate keys or row-cap truncation can hide parser loss.",
            "Re-export the affected RapidTriage/reference rows with stable unique identifiers and split files or raise the validation cap for large corpora.",
            "Do not use a comparison with input-quality blockers for report-grade or commercial-grade claims.",
        ]
    if all(item.get("status") == "pass" for item in comparisons):
        return ["Cross-tool row/key overlap met the configured threshold."]
    return [
        "Review missing_in_rapid samples before treating parser output as report-grade.",
        "Low overlap can indicate parser loss, schema mismatch, wrong evidence root, or incompatible external-tool export settings.",
        "Attach this report with parser version, external tool version, and source evidence hash when validating high-value artifacts.",
    ]


def build_validation_datasets(
    *,
    status: str,
    backlog_items: list[int],
    comparisons: list[Mapping[str, object]],
    output: Path | None,
    rapid_output: Path,
    reference_outputs: Mapping[str, Path],
    source_evidence: Iterable[Path],
    independent_reports: Iterable[Path],
    corpus_scope: str,
    tool_metadata: Mapping[str, object],
) -> list[dict[str, object]]:
    evidence_paths = [str(output.expanduser().resolve())] if output is not None else [
        str(rapid_output.expanduser().resolve()),
        *[str(path.expanduser().resolve()) for path in reference_outputs.values()],
        *[str(path.expanduser().resolve()) for path in source_evidence],
        *[str(path.expanduser().resolve()) for path in independent_reports],
    ]
    reference_names = [str(item.get("reference_name") or "") for item in comparisons]
    rapid_sha256, references = independent_reference_records(tool_metadata)
    return [
        {
            "id": f"cross-tool-items-{'-'.join(str(item) for item in backlog_items)}",
            "name": "Cross-tool validation for RapidTriage core forensic parser claims",
            "source": ", ".join(name for name in reference_names if name),
            "corpus_family": "core-forensics-cross-tool",
            "status": "pass" if status == "pass" else "fail",
            "backlog_items": backlog_items,
            "evidence_paths": evidence_paths,
            "evidence_paths_present": True,
            "rapid_output_sha256": rapid_sha256,
            "independent_references": references,
            "expected": {
                "backlog_items": backlog_items,
                "required_assertions": [
                    "RapidTriage output and trusted reference output share record/cell keys above the configured overlap threshold.",
                    "Missing reference keys are bounded in missing_in_rapid_sample for reviewer triage.",
                    "Reference tool names, row counts, key counts, and overlap ratio are preserved.",
                    "Cross-tool report preserves source/reference output hashes plus operator-provided tool version/command metadata when supplied.",
                    "Independent review report hash and corpus scope are preserved when supplied.",
                ],
                "reference_tools": reference_names,
                "corpus_scope": corpus_scope.strip(),
                "minimum_overlap": min(
                    [float(item.get("overlap_ratio") or 0.0) for item in comparisons] or [0.0]
                ),
            },
            "notes": "Cross-tool validation evidence. Passing overlap satisfies the validated gate only with a named independent tool, its version and the reference file SHA-256; commercial-grade still requires corpus scope review and independent sign-off.",
        }
    ]


def independent_reference_records(tool_metadata: Mapping[str, object]) -> tuple[str, list[dict[str, object]]]:
    """SHA-256 of the Rapid output and the tool, version, path and SHA-256 of every reference output."""
    rows = [item for item in tool_metadata.get("tools") or [] if isinstance(item, Mapping)]
    rapid, *references = rows or [{}]
    return str(rapid.get("output_sha256") or ""), [
        {
            "tool": str(item.get("name") or ""),
            "version": str(item.get("version") or ""),
            "path": str(item.get("output_path") or ""),
            "sha256": str(item.get("output_sha256") or ""),
        }
        for item in references
    ]


def cross_tool_validation_assessment(
    *,
    status: str,
    comparisons: list[Mapping[str, object]],
    backlog_items: list[int],
    output: Path | None,
    min_overlap: float,
    source_evidence_integrity: list[dict[str, object]],
    independent_review_integrity: list[dict[str, object]],
    corpus_scope: str,
    tool_metadata: Mapping[str, object],
) -> dict[str, object]:
    tool_rows = tool_metadata.get("tools") if isinstance(tool_metadata.get("tools"), list) else []
    external_tool_rows = [
        item for item in tool_rows
        if isinstance(item, Mapping) and item.get("name") and item.get("name") != "rapidtriage"
    ]
    tools_with_version = sum(1 for item in external_tool_rows if item.get("version"))
    tools_with_command = sum(1 for item in external_tool_rows if item.get("command"))
    source_hashes_attached = bool(source_evidence_integrity)
    independent_review_attached = bool(independent_review_integrity)
    corpus_scope_attached = bool(corpus_scope.strip())
    versions_attached = bool(external_tool_rows) and tools_with_version == len(external_tool_rows)
    commands_attached = bool(external_tool_rows) and tools_with_command == len(external_tool_rows)
    blockers: list[str] = []
    rapid_sha256, references = independent_reference_records(tool_metadata)
    reference_gaps = references_gaps(references, rapid_sha256=rapid_sha256)
    if reference_gaps:
        blockers.append("independent-reference-required")
    if not source_hashes_attached or not corpus_scope_attached:
        blockers.append("corpus-scope-and-source-hash-review-required")
    if not versions_attached or not commands_attached:
        blockers.append("external-tool-version-and-command-capture-required")
    if not independent_review_attached:
        blockers.append("independent-reviewer-signoff-required")
    if status != "pass":
        blockers.append("trusted-tool-diff-pass-required")
    if any(comparison_has_input_quality_blockers(item) for item in comparisons):
        blockers.append("trusted-tool-input-quality-clean-required")
    ready_for_commercial_grade = (
        bool(backlog_items)
        and status == "pass"
        and output is not None
        and source_hashes_attached
        and corpus_scope_attached
        and versions_attached
        and commands_attached
        and independent_review_attached
        and not reference_gaps
    )
    manifest = build_trusted_tool_diff_manifest(
        status=status,
        comparisons=comparisons,
        backlog_items=backlog_items,
        output=output,
        min_overlap=min_overlap,
        source_evidence_integrity=source_evidence_integrity,
        independent_review_integrity=independent_review_integrity,
        corpus_scope=corpus_scope,
        tool_metadata=tool_metadata,
        ready_for_commercial_grade=ready_for_commercial_grade,
        blockers=blockers,
    )
    return {
        "status": status,
        "backlog_items": backlog_items,
        "comparison_count": len(comparisons),
        "output": str(output.expanduser().resolve()) if output is not None else "",
        "ready_for_validated_gate": bool(backlog_items) and status == "pass" and output is not None and not reference_gaps,
        "validated_missing": reference_gaps,
        "ready_for_commercial_grade": ready_for_commercial_grade,
        "source_evidence_count": len(source_evidence_integrity),
        "independent_review_count": len(independent_review_integrity),
        "tools_with_version_count": tools_with_version,
        "tools_with_command_count": tools_with_command,
        "commercial_grade_readiness_checks": {
            "source_evidence_hashes_attached": source_hashes_attached,
            "corpus_scope_attached": corpus_scope_attached,
            "external_tool_versions_attached": versions_attached,
            "external_tool_commands_attached": commands_attached,
            "independent_reviewer_signoff_attached": independent_review_attached,
        },
        "functional_priority_profile": trusted_tool_diff_functional_profile(
            status=status,
            comparisons=comparisons,
            backlog_items=backlog_items,
            manifest=manifest,
            source_evidence_count=len(source_evidence_integrity),
            independent_review_count=len(independent_review_integrity),
            versions_attached=versions_attached,
            commands_attached=commands_attached,
            corpus_scope_attached=corpus_scope_attached,
            output_attached=output is not None,
        ),
        "trusted_tool_diff_manifest": manifest,
        "trusted_tool_diff_manifest_hash": manifest["manifest_hash"],
        "commercial_grade_blockers": blockers,
    }


def build_trusted_tool_diff_manifest(
    *,
    status: str,
    comparisons: list[Mapping[str, object]],
    backlog_items: list[int],
    output: Path | None,
    min_overlap: float,
    source_evidence_integrity: list[dict[str, object]],
    independent_review_integrity: list[dict[str, object]],
    corpus_scope: str,
    tool_metadata: Mapping[str, object],
    ready_for_commercial_grade: bool,
    blockers: list[str],
) -> dict[str, object]:
    tool_rows = tool_metadata.get("tools") if isinstance(tool_metadata.get("tools"), list) else []
    external_tool_rows = [
        item for item in tool_rows
        if isinstance(item, Mapping) and item.get("name") and item.get("name") != "rapidtriage"
    ]
    comparison_summaries: list[dict[str, object]] = []
    for comparison in comparisons:
        field_blocks = {}
        for field_name, _, _ in FIELD_COMPARISONS:
            field_comparison = comparison.get(field_name)
            if not isinstance(field_comparison, Mapping):
                continue
            field_blocks[field_name] = {
                "mode": str(field_comparison.get("mode") or ""),
                "mismatch_count": int(field_comparison.get("mismatch_count") or 0),
                "missing_common_field_count": int(field_comparison.get("missing_common_field_count") or 0),
                "field_match_ratio": float(field_comparison.get("field_match_ratio") or 0.0),
                "truncated": bool(field_comparison.get("truncated")),
            }
        comparison_summaries.append(
            {
                "reference_name": str(comparison.get("reference_name") or ""),
                "status": str(comparison.get("status") or ""),
                "rapid_row_count": int(comparison.get("rapid_row_count") or 0),
                "reference_row_count": int(comparison.get("reference_row_count") or 0),
                "overlap_ratio": float(comparison.get("overlap_ratio") or 0.0),
                "overlap_count": int(comparison.get("overlap_count") or 0),
                "input_quality": comparison.get("input_quality") if isinstance(comparison.get("input_quality"), Mapping) else {},
                "field_diffs": field_blocks,
            }
        )
    manifest_core: dict[str, object] = {
        "profile_version": "trusted-tool-diff-manifest-v1",
        "item_number": 37,
        "batch_id": FUNCTIONAL_VALIDATION_BATCH_ID,
        "gap_id": "#37",
        "commercial_gap_ids": ["#81", "#84", "#85", "#95"],
        "status": status,
        "mapped_backlog_items": backlog_items,
        "comparison_count": len(comparisons),
        "configured_min_overlap": float(min_overlap),
        "minimum_observed_overlap": min(
            [float(item.get("overlap_ratio") or 0.0) for item in comparisons] or [0.0]
        ),
        "comparison_summaries": comparison_summaries,
        "output_written": output is not None,
        "output_path": str(output.expanduser().resolve()) if output is not None else "",
        "tool_output_hash_count": sum(
            1 for item in tool_rows
            if isinstance(item, Mapping) and str(item.get("output_sha256") or "")
        ),
        "external_reference_count": len(external_tool_rows),
        "external_reference_hash_count": sum(
            1 for item in external_tool_rows
            if isinstance(item, Mapping) and str(item.get("output_sha256") or "")
        ),
        "source_evidence_hash_count": len(source_evidence_integrity),
        "independent_review_hash_count": len(independent_review_integrity),
        "external_tool_versions_attached": bool(external_tool_rows)
        and all(bool(item.get("version")) for item in external_tool_rows if isinstance(item, Mapping)),
        "external_tool_commands_attached": bool(external_tool_rows)
        and all(bool(item.get("command")) for item in external_tool_rows if isinstance(item, Mapping)),
        "corpus_scope_attached": bool(corpus_scope.strip()),
        "corpus_scope_hash": hashlib.sha256(corpus_scope.strip().encode("utf-8", errors="replace")).hexdigest()
        if corpus_scope.strip()
        else "",
        "ready_for_commercial_grade": ready_for_commercial_grade,
        "commercial_grade_blockers": list(blockers),
        "required_external_evidence": [
            "trusted parser/export output for every parser family claimed report-grade",
            "source evidence hashes for each compared artifact family",
            "external tool version and command transcript",
            "independent reviewer signoff hash",
        ],
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest(),
    }


def trusted_tool_diff_functional_profile(
    *,
    status: str,
    comparisons: list[Mapping[str, object]],
    backlog_items: list[int],
    manifest: Mapping[str, object],
    source_evidence_count: int,
    independent_review_count: int,
    versions_attached: bool,
    commands_attached: bool,
    corpus_scope_attached: bool,
    output_attached: bool,
) -> dict[str, object]:
    failed_checks: list[str] = []
    if not backlog_items:
        failed_checks.append("no-backlog-items-mapped")
    if status != "pass":
        failed_checks.append("trusted-tool-diff-not-passing")
    if not output_attached:
        failed_checks.append("trusted-tool-diff-output-not-written")
    if source_evidence_count == 0:
        failed_checks.append("source-evidence-hash-not-attached")
    if not corpus_scope_attached:
        failed_checks.append("corpus-scope-not-attached")
    if not versions_attached:
        failed_checks.append("external-tool-version-not-attached")
    if not commands_attached:
        failed_checks.append("external-tool-command-not-attached")
    if independent_review_count == 0:
        failed_checks.append("independent-review-not-attached")
    if any(comparison_has_input_quality_blockers(item) for item in comparisons):
        failed_checks.append("trusted-tool-input-quality-clean-required")
    overlap_ratios = [float(item.get("overlap_ratio") or 0.0) for item in comparisons]
    return {
        "item_number": 37,
        "batch_id": FUNCTIONAL_VALIDATION_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "comparison_count": len(comparisons),
            "mapped_backlog_items": backlog_items,
            "minimum_overlap_ratio": min(overlap_ratios) if overlap_ratios else 0.0,
            "trusted_tool_diff_manifest_hash": str(manifest.get("manifest_hash") or ""),
            "trusted_tool_diff_manifest_profile": str(manifest.get("profile_version") or ""),
            "source_evidence_count": source_evidence_count,
            "independent_review_count": independent_review_count,
            "external_tool_versions_attached": versions_attached,
            "external_tool_commands_attached": commands_attached,
            "corpus_scope_attached": corpus_scope_attached,
            "output_written": output_attached,
        },
        "passed_validation_check_ids": [
            "rapid-output-hash-captured",
            "reference-output-hash-captured",
            "record-key-overlap-computed",
            "record-field-diff-computed-when-schema-supported",
            "evtx-record-id-and-channel-key-variants-supported",
            "evtx-rendered-message-field-diff-supported",
            "evtx-event-data-field-diff-supported",
            "registry-key-value-field-diff-supported",
            "registry-deleted-cell-offset-field-diff-supported",
            "registry-transaction-replay-status-diff-supported",
            "os-account-sam-security-system-field-diff-supported",
            "execution-artifact-amcache-shimcache-bam-dam-field-diff-supported",
            "user-activity-jumplist-shellbags-prefetch-lnk-field-diff-supported",
            "mft-record-field-diff-supported",
            "mft-parent-path-attribute-diff-supported",
            "usn-frn-reason-timestamp-field-diff-supported",
            "usn-state-replay-transition-field-diff-supported",
            "ese-srum-row-field-diff-supported",
            "ese-windows-edb-row-field-diff-supported",
            "ese-page-offset-deleted-state-diff-supported",
            "trusted-tool-input-quality-gate-supported",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "trusted-tool-parser-diff-evidence",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Cross-tool agreement is validation evidence, not proof of exhaustive parser correctness.",
        },
    }


def build_tool_metadata(
    *,
    rapid_dataset: Mapping[str, object],
    reference_datasets: list[Mapping[str, object]],
    tool_versions: Mapping[str, str],
    tool_commands: Mapping[str, str],
) -> dict[str, object]:
    rows: list[dict[str, object]] = []
    for dataset in [rapid_dataset, *reference_datasets]:
        name = str(dataset.get("name") or "")
        rows.append(
            {
                "name": name,
                "output_path": str(dataset.get("path") or ""),
                "output_sha256": (
                    dataset.get("file_integrity", {}).get("sha256")
                    if isinstance(dataset.get("file_integrity"), Mapping)
                    else ""
                ),
                "version": str(tool_versions.get(name) or ""),
                "command": str(tool_commands.get(name) or ""),
                "version_required_for_commercial_grade": name != "rapidtriage" and not tool_versions.get(name),
                "command_required_for_commercial_grade": name != "rapidtriage" and not tool_commands.get(name),
            }
        )
    return {
        "tools": rows,
        "version_count": sum(1 for item in rows if item.get("version")),
        "command_count": sum(1 for item in rows if item.get("command")),
        "commercial_grade_note": "Capture external tool version and command lines before relying on cross-tool output as commercial-grade evidence.",
    }


def file_integrity(path: Path) -> dict[str, object]:
    resolved = path.expanduser().resolve()
    if resolved.is_dir():
        # Directory sources (e.g. staged evidence trees) get a deterministic
        # digest over their sorted file entries instead of failing to open.
        hasher = hashlib.sha256()
        size = 0
        for entry in sorted(resolved.rglob("*")):
            if not entry.is_file():
                continue
            # WHY: Resource limit: staged evidence trees hold multi-GB files (pagefile.sys, E01); hash them in chunks.
            entry_hash = streamed_sha256(entry)
            hasher.update(f"{entry.relative_to(resolved).as_posix()}|{entry.stat().st_size}|{entry_hash}\n".encode("utf-8", "surrogatepass"))
            size += entry.stat().st_size
        return {
            "path": str(resolved),
            "type": "directory",
            "size_bytes": size,
            "sha256": hasher.hexdigest(),
            "mtime_epoch": resolved.stat().st_mtime,
        }
    stat = resolved.stat()
    return {
        "path": str(resolved),
        "size_bytes": stat.st_size,
        "sha256": streamed_sha256(resolved),
        "mtime_epoch": stat.st_mtime,
    }


def streamed_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def file_sha256(path: Path) -> str:
    return str(file_integrity(path)["sha256"])


def infer_format(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    if suffix == ".csv":
        return "csv"
    return ""
