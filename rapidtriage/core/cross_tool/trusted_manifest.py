"""Trusted tool diff manifest, tool metadata and file integrity rows."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from pathlib import Path

from .comparison import comparison_has_input_quality_blockers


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
            }
        )
    return {
        "tools": rows,
        "version_count": sum(1 for item in rows if item.get("version")),
        "command_count": sum(1 for item in rows if item.get("command")),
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
            entry_hash = hashlib.sha256(entry.read_bytes()).hexdigest()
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
    hasher = hashlib.sha256()
    with resolved.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return {
        "path": str(resolved),
        "size_bytes": stat.st_size,
        "sha256": hasher.hexdigest(),
        "mtime_epoch": stat.st_mtime,
    }


def infer_format(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    if suffix == ".csv":
        return "csv"
    return ""
