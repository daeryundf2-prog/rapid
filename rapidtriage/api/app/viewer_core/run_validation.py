"""Sections of the run validation package: source, outputs, review, warnings, diffs, limitations."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ....core.case import build_case_summary
from ....core.hash_cache import compute_hashes_fresh
from ....core.jobs import is_relative_to
from ..helpers import (
    dt_from_epoch,
    extract_external_command_history,
    extract_tool_preflight,
)


def build_run_validation_source_integrity(summary: Mapping[str, object]) -> dict[str, object]:
    raw_root = summary.get("root") or summary.get("scan_scope_root")
    root = Path(str(raw_root)).expanduser().resolve() if raw_root else None
    result: dict[str, object] = {
        "path": str(root) if root else "",
        "exists": bool(root and root.exists()),
        "kind": "unknown",
        "hash_status": "not-computed",
        "hashes": {},
        "limitations": [],
    }
    if root is None:
        result["limitations"] = ["run summary does not include a source root"]
        return result
    if root.is_file():
        result["kind"] = "file"
        result["size"] = root.stat().st_size
        # WHY: the validation package cites this source hash as evidence; read the bytes now instead of
        # the metadata-keyed cache, which misses a same-size rewrite with a restored mtime timestamp.
        result["hashes"] = compute_hashes_fresh(root)
        result["hash_source"] = "fresh-file-read"
        result["hash_status"] = "computed"
    elif root.is_dir():
        result["kind"] = "directory"
        result["hash_status"] = "directory-hash-not-computed"
        result["limitations"] = [
            "source is a directory; whole-source hash requires acquisition manifest or file-level hash manifest"
        ]
    else:
        result["limitations"] = ["source path no longer exists at validation-package generation time"]
    source = summary.get("source")
    if isinstance(source, Mapping):
        result["source_metadata"] = {
            key: value
            for key, value in source.items()
            if key in {"input_kind", "analysis_root", "stage_dir", "workflow_status", "e01_metadata"}
        }
    return result


def build_run_validation_output_hashes(summary: Mapping[str, object], *, output_dir: Path) -> dict[str, object]:
    outputs = summary.get("outputs")
    rows: list[dict[str, object]] = []
    missing: list[dict[str, object]] = []
    if isinstance(outputs, Mapping):
        for name, raw_path in sorted(outputs.items()):
            path = Path(str(raw_path)).expanduser().resolve()
            row: dict[str, object] = {
                "name": str(name),
                "path": str(path),
                "inside_output_dir": is_relative_to(path, output_dir),
                "exists": path.is_file(),
            }
            if path.is_file():
                stat = path.stat()
                row["size"] = stat.st_size
                row["modified_at"] = dt_from_epoch(stat.st_mtime)
                row["hashes"] = compute_hashes_fresh(path)
                rows.append(row)
            else:
                row["hash_status"] = "missing"
                missing.append(row)
    return {
        "algorithm": ["md5", "sha1", "sha256"],
        "item_count": len(rows),
        "missing_count": len(missing),
        "items": rows,
        "missing": missing,
    }


def build_run_validation_review_status(
    case_path: Path, review_payload: Mapping[str, object] | None, *, error: str = ""
) -> dict[str, object]:
    """The run's review inventory from ``review_payload`` (case-JSON bookmarks plus case-DB marks);
    ``None`` with ``error`` when the review could not be loaded."""
    if review_payload is None:
        return {
            "exists": False,
            "case_path": str(case_path),
            "error": error,
            "limitations": ["case review could not be loaded"],
        }
    raw = review_payload.get("bookmarks")
    bookmarks = [item for item in raw if isinstance(item, Mapping)] if isinstance(raw, list) else []
    if not bookmarks and not case_path.is_file():
        return {
            "exists": False,
            "case_path": str(case_path),
            "bookmark_count": 0,
            "report_item_count": 0,
            "review_status_counts": {},
            "limitations": ["no case review bookmark or review mark has been recorded for this run"],
        }
    # WHY: the package counts the same review evidence as the report and the submission manifest; the
    # stored case-JSON summary omits the case-DB marks of the V2 board, so it is recounted here.
    summary = build_case_summary(bookmarks)
    return {
        "exists": True,
        "case_path": str(case_path),
        "case_id": review_payload.get("case_id"),
        "title": review_payload.get("title"),
        "bookmark_count": int(summary["bookmark_count"]),
        "report_item_count": int(summary["report_item_count"]),
        "review_revision_count": int(summary["review_revision_count"]),
        "review_status_counts": summary["review_status_counts"],
        "source_command_counts": summary["source_command_counts"],
        "bookmark_ids": [str(item.get("bookmark_id") or "") for item in bookmarks][:100],
    }


def build_run_validation_warning_inventory(summary: Mapping[str, object]) -> dict[str, object]:
    processing = summary.get("processing") if isinstance(summary.get("processing"), Mapping) else {}
    warnings = processing.get("warnings") if isinstance(processing.get("warnings"), list) else []
    steps = summary.get("steps") if isinstance(summary.get("steps"), list) else []
    parser_error_count = int(processing.get("parser_error_count") or 0)
    step_rows = []
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        step_rows.append(
            {
                "name": step.get("name"),
                "status": step.get("status"),
                "warning_level": step.get("warning_level"),
                "parser_error_count": int(step.get("parser_error_count") or 0),
                "output": step.get("output"),
            }
        )
    return {
        "warning_count": int(processing.get("warning_count") or len(warnings)),
        "highest_warning_level": processing.get("highest_warning_level"),
        "parser_error_count": parser_error_count,
        "warnings": warnings,
        "steps": step_rows,
    }


def build_run_validation_diff_inventory(summary: Mapping[str, object]) -> dict[str, object]:
    outputs = summary.get("outputs") if isinstance(summary.get("outputs"), Mapping) else {}
    diff_outputs = []
    for name, path in sorted(outputs.items()):
        if not any(token in str(name).lower() or token in str(path).lower() for token in ("diff", "trusted", "validation", "cross-tool")):
            continue
        resolved = Path(str(path)).expanduser().resolve()
        row: dict[str, object] = {
            "name": str(name),
            "path": str(path),
            "exists": resolved.is_file(),
        }
        if resolved.is_file():
            row["diff_summary"] = summarize_run_validation_diff_output(resolved)
        diff_outputs.append(row)
    state_replay_summaries = [
        summary
        for row in diff_outputs
        for summary in [row.get("diff_summary")]
        if isinstance(summary, Mapping) and summary.get("usn_state_replay_diff_present")
    ]
    return {
        "attached": bool(diff_outputs),
        "outputs": diff_outputs,
        "cross_tool_output_count": sum(
            1
            for row in diff_outputs
            if isinstance(row.get("diff_summary"), Mapping)
            and row["diff_summary"].get("command") == "cross-tool-validate"
        ),
        "usn_state_replay_diff_attached": bool(state_replay_summaries),
        "usn_state_replay_diff_pass_count": sum(
            1
            for summary in state_replay_summaries
            if summary.get("usn_state_replay_status") == "pass"
        ),
        "limitations": []
        if diff_outputs
        else ["no trusted-tool, cross-tool, or known-answer diff output is attached to this run"],
    }


def summarize_run_validation_diff_output(path: Path) -> dict[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return {
            "read_status": "failed",
            "error": str(exc),
        }
    if not isinstance(payload, Mapping):
        return {
            "read_status": "unsupported-json-root",
        }
    comparisons = payload.get("comparisons") if isinstance(payload.get("comparisons"), list) else []
    field_diff_modes: list[str] = []
    usn_state_replay_present = False
    usn_state_replay_status = "not-attached"
    usn_state_replay_mismatch_count = 0
    usn_state_replay_common_record_count = 0
    for comparison in comparisons:
        if not isinstance(comparison, Mapping):
            continue
        for key, value in comparison.items():
            if not key.endswith("_field_comparison") or not isinstance(value, Mapping):
                continue
            mode = str(value.get("mode") or "")
            if mode:
                field_diff_modes.append(mode)
            if key == "usn_state_replay_field_comparison":
                usn_state_replay_present = True
                mismatch_count = int(value.get("mismatch_count") or 0)
                missing_count = int(value.get("missing_common_field_count") or 0)
                common_count = int(value.get("common_record_count") or 0)
                usn_state_replay_mismatch_count += mismatch_count
                usn_state_replay_common_record_count += common_count
                usn_state_replay_status = "pass" if common_count > 0 and mismatch_count == 0 and missing_count == 0 else "review-required"
    return {
        "read_status": "ok",
        "command": str(payload.get("command") or ""),
        "status": str(payload.get("status") or ""),
        "comparison_count": len(comparisons),
        "field_diff_modes": sorted(set(field_diff_modes)),
        "usn_state_replay_diff_present": usn_state_replay_present,
        "usn_state_replay_status": usn_state_replay_status,
        "usn_state_replay_common_record_count": usn_state_replay_common_record_count,
        "usn_state_replay_mismatch_count": usn_state_replay_mismatch_count,
    }


def build_run_validation_parser_execution(
    job_payload: Mapping[str, object],
    summary: Mapping[str, object],
) -> dict[str, object]:
    return {
        "job_steps": job_payload.get("steps") if isinstance(job_payload.get("steps"), list) else [],
        "run_steps": summary.get("steps") if isinstance(summary.get("steps"), list) else [],
        "tool_preflight": extract_tool_preflight(summary),
        "external_command_history": extract_external_command_history(summary),
        "parser_version_policy": {
            "rapidforensic_profile": "run-summary-stage-contract",
            "per-parser_version_capture": "partial",
            "limitation": "external parser binaries and native parser git revisions must be attached for report-defensible claims",
        },
    }


def build_run_validation_limitations(
    *,
    source_integrity: Mapping[str, object],
    output_hashes: Mapping[str, object],
    warning_inventory: Mapping[str, object],
    diff_inventory: Mapping[str, object],
    review_status: Mapping[str, object],
) -> list[dict[str, object]]:
    limitations: list[dict[str, object]] = []
    for message in source_integrity.get("limitations", []) if isinstance(source_integrity.get("limitations"), list) else []:
        limitations.append({"area": "source-integrity", "message": str(message)})
    if int(output_hashes.get("missing_count") or 0):
        limitations.append({"area": "output-hashes", "message": "one or more declared run outputs are missing"})
    if int(warning_inventory.get("parser_error_count") or 0):
        limitations.append({"area": "parser-execution", "message": "one or more parser stages reported isolated errors"})
    for message in diff_inventory.get("limitations", []) if isinstance(diff_inventory.get("limitations"), list) else []:
        limitations.append({"area": "trusted-diff", "message": str(message)})
    for message in review_status.get("limitations", []) if isinstance(review_status.get("limitations"), list) else []:
        limitations.append({"area": "review", "message": str(message)})
    limitations.append(
        {
            "area": "commercial-grade",
            "message": "this package is internally usable but still requires trusted-tool diffs, independent review, and operator-signed validation transcripts",
        }
    )
    return limitations
