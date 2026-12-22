"""External tool version capture, report-grade plan and trusted diff."""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
from .constants import (
    EXTERNAL_TOOL_VERSION_GAP_ID,
    EXTERNAL_TOOL_VERSION_REPORT_GRADE_BLOCKERS,
    EXTERNAL_TOOL_VERSION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    EXTERNAL_TOOL_VERSION_TRUSTED_DIFF_BLOCKER_95,
    EXTERNAL_TOOL_VERSION_TRUSTED_TOOLS,
    hashlib_json,
)
from .manifest_diff import compare_indexed_manifests, validation_trusted_diff_result


def build_external_tool_versions() -> list[dict[str, object]]:
    tools = [
        ("python", [sys.executable, "--version"]),
        ("ewfmount", ["ewfmount", "-V"]),
        ("mmls", ["mmls", "-V"]),
        ("tsk_recover", ["tsk_recover", "-V"]),
        ("qemu-img", ["qemu-img", "--version"]),
        ("tesseract", ["tesseract", "--version"]),
        ("node", ["node", "--version"]),
    ]
    rows = []
    for name, command in tools:
        executable = command[0] if command and command[0] else name
        path = shutil.which(executable)
        if path is None:
            row = attach_external_tool_version_row_manifest(
                {
                    "name": name,
                    "commercial_gap_ids": [EXTERNAL_TOOL_VERSION_GAP_ID],
                    "available": False,
                    "path": "",
                    "command": " ".join(command),
                    "command_argv": list(command),
                    "return_code": None,
                    "version_output": "",
                    "version_output_sha256": "",
                    "capture_error": "not-found",
                }
            )
            row["core_accuracy_gates"] = external_tool_version_core_accuracy_gates(
                available=False,
                path="",
                command=str(row.get("command") or ""),
                version_output="",
                capture_error="not-found",
                row_manifest=row.get("tool_version_row_manifest") if isinstance(row.get("tool_version_row_manifest"), Mapping) else None,
            )
            rows.append(row)
            continue
        actual_command = [path, *command[1:]]
        try:
            completed = subprocess.run(
                actual_command,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=5,
            )
            version_output = (completed.stdout or "").strip().splitlines()[:3]
            output_text = "\n".join(version_output)
            row = attach_external_tool_version_row_manifest(
                {
                    "name": name,
                    "commercial_gap_ids": [EXTERNAL_TOOL_VERSION_GAP_ID],
                    "available": True,
                    "path": path,
                    "command": " ".join(actual_command),
                    "command_argv": list(actual_command),
                    "return_code": completed.returncode,
                    "version_output": output_text,
                    "version_output_sha256": hashlib.sha256(output_text.encode("utf-8")).hexdigest() if output_text else "",
                    "capture_error": "",
                }
            )
            row["core_accuracy_gates"] = external_tool_version_core_accuracy_gates(
                available=True,
                path=path,
                command=str(row.get("command") or ""),
                version_output=output_text,
                capture_error="",
                row_manifest=row.get("tool_version_row_manifest") if isinstance(row.get("tool_version_row_manifest"), Mapping) else None,
            )
            rows.append(row)
        except (OSError, subprocess.SubprocessError) as exc:
            row = attach_external_tool_version_row_manifest(
                {
                    "name": name,
                    "commercial_gap_ids": [EXTERNAL_TOOL_VERSION_GAP_ID],
                    "available": True,
                    "path": path,
                    "command": " ".join(actual_command),
                    "command_argv": list(actual_command),
                    "return_code": None,
                    "version_output": "",
                    "version_output_sha256": "",
                    "capture_error": str(exc),
                }
            )
            row["core_accuracy_gates"] = external_tool_version_core_accuracy_gates(
                available=True,
                path=path,
                command=str(row.get("command") or ""),
                version_output="",
                capture_error=str(exc),
                row_manifest=row.get("tool_version_row_manifest") if isinstance(row.get("tool_version_row_manifest"), Mapping) else None,
            )
            rows.append(row)
    return rows


def attach_external_tool_version_row_manifest(row: Mapping[str, object]) -> dict[str, object]:
    row_payload = dict(row)
    command_argv_hash = hashlib.sha256(
        json.dumps(list(row_payload.get("command_argv") or []), ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    capture_state = {
        "available": bool(row_payload.get("available")),
        "return_code": row_payload.get("return_code"),
        "version_output_sha256": str(row_payload.get("version_output_sha256") or ""),
        "capture_error": str(row_payload.get("capture_error") or ""),
    }
    manifest_core = {
        "profile_version": "external-tool-version-row-v1",
        "item_number": 95,
        "name": str(row_payload.get("name") or ""),
        "available": bool(row_payload.get("available")),
        "path": str(row_payload.get("path") or ""),
        "command": str(row_payload.get("command") or ""),
        "command_argv": list(row_payload.get("command_argv") or []),
        "command_argv_hash": command_argv_hash,
        "return_code": row_payload.get("return_code"),
        "version_output_sha256": str(row_payload.get("version_output_sha256") or ""),
        "capture_error": str(row_payload.get("capture_error") or ""),
        "capture_state_hash": hashlib.sha256(
            json.dumps(capture_state, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
    }
    row_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    manifest = {**manifest_core, "row_hash": row_hash}
    return {
        **row_payload,
        "command_argv_hash": command_argv_hash,
        "capture_state_hash": manifest_core["capture_state_hash"],
        "tool_version_row_manifest": manifest,
        "tool_version_row_hash": row_hash,
    }


def build_external_tool_capture_matrix(tools: Sequence[Mapping[str, object]]) -> dict[str, object]:
    rows = []
    for item in tools:
        row_core = {
            "name": str(item.get("name") or ""),
            "available": bool(item.get("available")),
            "path_present": bool(item.get("path")),
            "command_present": bool(item.get("command")),
            "command_argv_hash": str(item.get("command_argv_hash") or ""),
            "version_output_sha256": str(item.get("version_output_sha256") or ""),
            "capture_error": str(item.get("capture_error") or ""),
            "capture_state_hash": str(item.get("capture_state_hash") or ""),
            "tool_version_row_hash": str(item.get("tool_version_row_hash") or ""),
        }
        rows.append({**row_core, "row_hash": hashlib.sha256(
            json.dumps(row_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()})
    matrix_core = {
        "profile_version": "external-tool-capture-matrix-v1",
        "item_number": 95,
        "tool_count": len(rows),
        "rows": rows,
        "all_rows_hashed": all(row.get("row_hash") for row in rows) if rows else True,
        "all_commands_recorded_or_missing": all(row.get("command_present") or not row.get("available") for row in rows) if rows else True,
        "commercial_claim_allowed": False,
    }
    return {**matrix_core, "matrix_hash": hashlib.sha256(
        json.dumps(matrix_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()}


def build_external_tool_version_manifest(tools: Sequence[Mapping[str, object]]) -> dict[str, object]:
    row_hashes = [str(item.get("tool_version_row_hash") or "") for item in tools]
    capture_matrix = build_external_tool_capture_matrix(tools)
    manifest_core = {
        "profile_version": "external-tool-version-manifest-v1",
        "item_number": 95,
        "tool_count": len(tools),
        "available_count": sum(1 for item in tools if item.get("available")),
        "missing_count": sum(1 for item in tools if not item.get("available")),
        "capture_error_count": sum(1 for item in tools if item.get("capture_error")),
        "tool_names": [str(item.get("name") or "") for item in tools],
        "row_hashes": row_hashes,
        "capture_matrix_hash": capture_matrix["matrix_hash"],
        "capture_environment": {
            "platform": platform.platform(),
            "python_executable_hash": hashlib.sha256(sys.executable.encode("utf-8")).hexdigest(),
        },
        "commercial_gap_ids": [EXTERNAL_TOOL_VERSION_GAP_ID],
        "commercial_claim_allowed": False,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {**manifest_core, "capture_matrix": capture_matrix, "manifest_hash": manifest_hash}


def build_external_tool_version_report_grade_validation_plan(
    *,
    tools: Sequence[Mapping[str, object]],
    tool_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    row_hashes = [str(item.get("tool_version_row_hash") or "") for item in tools]
    command_hashes = [str(item.get("command_argv_hash") or "") for item in tools]
    capture_state_hashes = [str(item.get("capture_state_hash") or "") for item in tools]
    capture_matrix = (
        tool_manifest.get("capture_matrix")
        if isinstance(tool_manifest.get("capture_matrix"), Mapping)
        else {}
    )
    ready_slots = [
        {
            "slot_id": "tool-inventory-and-row-hashes",
            "status": "complete",
            "evidence": {
                "tool_count": len(tools),
                "row_hash_count": sum(1 for value in row_hashes if value),
            },
        },
        {
            "slot_id": "command-argv-hashes",
            "status": "complete",
            "evidence": {"command_argv_hash_count": sum(1 for value in command_hashes if value)},
        },
        {
            "slot_id": "capture-state-and-version-output",
            "status": "complete",
            "evidence": {
                "capture_state_hash_count": sum(1 for value in capture_state_hashes if value),
                "version_output_hash_count": sum(1 for item in tools if item.get("version_output_sha256")),
                "capture_error_count": int(tool_manifest.get("capture_error_count") or 0),
            },
        },
        {
            "slot_id": "external-tool-capture-matrix",
            "status": "complete",
            "evidence": {
                "capture_matrix_hash": str(tool_manifest.get("capture_matrix_hash") or ""),
                "matrix_row_count": int(capture_matrix.get("tool_count") or 0),
            },
        },
        {
            "slot_id": "external-tool-version-manifest",
            "status": "complete",
            "evidence": {
                "manifest_hash": str(tool_manifest.get("manifest_hash") or ""),
                "available_count": int(tool_manifest.get("available_count") or 0),
                "missing_count": int(tool_manifest.get("missing_count") or 0),
            },
        },
        {
            "slot_id": "capture-environment",
            "status": "complete",
            "evidence": dict(tool_manifest.get("capture_environment") or {}),
        },
        {
            "slot_id": "trusted-external-tool-transcript-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        },
    ]
    blocking_slots: list[dict[str, object]] = []
    if not tools:
        blocking_slots.append(
            {
                "slot_id": "external-tool-inventory-present",
                "status": "blocked",
                "blocker": "external-tool-inventory-required",
                "required_evidence": "tool version inventory rows for release validation",
            }
        )
    if len([value for value in row_hashes if value]) != len(tools):
        blocking_slots.append(
            {
                "slot_id": "tool-version-row-hash-completeness",
                "status": "blocked",
                "blocker": "tool-version-row-hash-completeness-required",
                "required_evidence": "row hash for every external tool version record",
            }
        )
    if len([value for value in command_hashes if value]) != len(tools):
        blocking_slots.append(
            {
                "slot_id": "tool-command-argv-hash-completeness",
                "status": "blocked",
                "blocker": "tool-command-argv-hash-completeness-required",
                "required_evidence": "command argv hash for every external tool version record",
            }
        )
    if not tool_manifest.get("manifest_hash") or not tool_manifest.get("capture_matrix_hash"):
        blocking_slots.append(
            {
                "slot_id": "external-tool-version-manifest-complete",
                "status": "blocked",
                "blocker": "external-tool-version-manifest-required",
                "required_evidence": "external tool version manifest hash and capture matrix hash",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-external-tool-version-transcript-diff",
                "status": "external-required",
                "blocker": EXTERNAL_TOOL_VERSION_TRUSTED_DIFF_BLOCKER_95,
                "required_evidence": "trusted transcript diff over tool availability, paths, commands, version output, errors, and row hashes",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "per-run-external-parser-version-capture",
                "status": "external-required",
                "blocker": "per-run-external-parser-version-capture-required",
                "required_evidence": "version and command capture for every external parser/import executed during the case run",
            },
            {
                "slot_id": "original-tool-logs",
                "status": "external-required",
                "blocker": "original-tool-logs-required",
                "required_evidence": "operator-preserved original stdout/stderr/log files for external acquisition and parser tools",
            },
            {
                "slot_id": "parser-import-command-transcript-corpus",
                "status": "external-required",
                "blocker": "parser-import-command-transcript-corpus-required",
                "required_evidence": "fixture corpus of parser/import command transcripts across supported external tools",
            },
            {
                "slot_id": "acquisition-tool-version-linkage",
                "status": "external-required",
                "blocker": "acquisition-tool-version-linkage-required",
                "required_evidence": "linkage between acquisition metadata, source hashes, and external tool version rows",
            },
            {
                "slot_id": "release-environment-inventory-signoff",
                "status": "external-required",
                "blocker": "release-environment-inventory-signoff-required",
                "required_evidence": "release environment inventory reviewed and signed off for supported OS/tool combinations",
            },
        ]
    )
    plan_core: dict[str, object] = {
        "profile_version": EXTERNAL_TOOL_VERSION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 95,
        "commercial_gap_ids": [EXTERNAL_TOOL_VERSION_GAP_ID],
        "plan_context": "validation-package-external-tool-version-capture",
        "tool_count": len(tools),
        "available_count": int(tool_manifest.get("available_count") or 0),
        "missing_count": int(tool_manifest.get("missing_count") or 0),
        "capture_error_count": int(tool_manifest.get("capture_error_count") or 0),
        "external_tool_version_manifest_hash": str(tool_manifest.get("manifest_hash") or ""),
        "external_tool_capture_matrix_hash": str(tool_manifest.get("capture_matrix_hash") or ""),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(EXTERNAL_TOOL_VERSION_REPORT_GRADE_BLOCKERS),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes release validation tool versions auditable, but commercial claims require per-run capture for every external parser/import, original tool logs, parser transcript corpus, acquisition-tool linkage, release environment signoff, and trusted transcripts.",
    }
    return {**plan_core, "validation_plan_hash": hashlib_json(plan_core)}


def build_external_tool_version_assessment(*, trusted_diff: Mapping[str, object] | None = None) -> dict[str, object]:
    tools = build_external_tool_versions()
    tool_manifest = build_external_tool_version_manifest(tools)
    report_grade_validation_plan = build_external_tool_version_report_grade_validation_plan(
        tools=tools,
        tool_manifest=tool_manifest,
        trusted_diff=trusted_diff,
    )
    satisfied = [
        "tool inventory emitted",
        "tool path captured when available",
        "version command captured",
        "capture error recorded",
        "per-run limitation warning",
        "tool row hashes emitted",
        "external tool version manifest hash emitted",
        "external tool capture matrix hash emitted",
        "external tool version report-grade validation plan",
        "external tool version report-grade ready slots",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted external tool transcript diff pass")
    blockers = [
        "per-run-external-parser-version-capture-is-not-complete-for-every-import",
        "operator-must-preserve-original-tool-logs-for-acquisition-and-parser-validation",
    ]
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(EXTERNAL_TOOL_VERSION_TRUSTED_DIFF_BLOCKER_95)
    blockers = sorted({*blockers, *report_grade_validation_plan["blockers"]})
    return {
        "component": "external-tool-version-capture",
        "status": "release-validation-tool-preflight",
        "commercial_gap_ids": [EXTERNAL_TOOL_VERSION_GAP_ID],
        "summary": {
            "tool_count": tool_manifest["tool_count"],
            "available_count": tool_manifest["available_count"],
            "missing_count": tool_manifest["missing_count"],
            "capture_error_count": tool_manifest["capture_error_count"],
            "manifest_hash": tool_manifest["manifest_hash"],
        },
        "external_tool_version_manifest": tool_manifest,
        "external_tool_version_manifest_hash": tool_manifest["manifest_hash"],
        "external_tool_capture_matrix": tool_manifest["capture_matrix"],
        "external_tool_capture_matrix_hash": tool_manifest["capture_matrix_hash"],
        "external_tool_version_report_grade_validation_plan": report_grade_validation_plan,
        "external_tool_version_report_grade_validation_plan_hash": report_grade_validation_plan[
            "validation_plan_hash"
        ],
        "external_tool_version_report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "external_tool_version_report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "trusted_external_tool_version_diff": dict(trusted_diff) if trusted_diff else missing_external_tool_version_trusted_diff(),
        "core_accuracy_gates": [
            build_accuracy_gate(
                95,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"tool_count:{len(tools)}",
                    f"external_tool_version_manifest_hash:{tool_manifest['manifest_hash']}",
                    f"external_tool_capture_matrix_hash:{tool_manifest['capture_matrix_hash']}",
                    f"external_tool_version_report_grade_validation_plan_hash:{report_grade_validation_plan['validation_plan_hash']}",
                ],
            )
        ],
        "ready_for_court_report": False,
        "blockers": blockers,
    }


def external_tool_version_core_accuracy_gates(
    *,
    available: bool,
    path: str,
    command: str,
    version_output: str,
    capture_error: str,
    row_manifest: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["tool inventory emitted", "per-run limitation warning"]
    if available and path:
        satisfied.append("tool path captured when available")
    if command:
        satisfied.append("version command captured")
    if version_output:
        satisfied.append("version output hash emitted")
    if version_output or capture_error:
        satisfied.append("capture error recorded")
    if row_manifest and row_manifest.get("row_hash"):
        satisfied.append("tool row hash emitted")
    if row_manifest and row_manifest.get("command_argv_hash"):
        satisfied.append("tool command argv hash emitted")
    if row_manifest and row_manifest.get("capture_state_hash"):
        satisfied.append("tool capture state hash emitted")
    return [
        build_accuracy_gate(
            95,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"available:{available}",
                f"path:{path}",
                f"command:{command}",
                f"capture_error:{capture_error}",
                f"tool_version_row_hash:{(row_manifest or {}).get('row_hash', '')}",
                f"command_argv_hash:{(row_manifest or {}).get('command_argv_hash', '')}",
                f"capture_state_hash:{(row_manifest or {}).get('capture_state_hash', '')}",
            ],
        )
    ]


def missing_external_tool_version_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [EXTERNAL_TOOL_VERSION_GAP_ID],
        "blocker": EXTERNAL_TOOL_VERSION_TRUSTED_DIFF_BLOCKER_95,
        "required_trusted_tools": sorted(EXTERNAL_TOOL_VERSION_TRUSTED_TOOLS),
    }


def build_external_tool_version_trusted_diff(
    rapid_tools: Sequence[Mapping[str, object]],
    trusted_tools: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "external-tool-transcript",
) -> dict[str, object]:
    rapid_index = index_external_tool_rows(rapid_tools)
    trusted_index = index_external_tool_rows(trusted_tools)
    mismatches = compare_indexed_manifests(
        rapid_index,
        trusted_index,
        fields=(
            "available",
            "path",
            "command",
            "version_output",
            "capture_error",
            "command_argv_hash",
            "capture_state_hash",
            "tool_version_row_hash",
        ),
    )
    status = "pass" if not mismatches and trusted_tool in EXTERNAL_TOOL_VERSION_TRUSTED_TOOLS else "fail"
    return validation_trusted_diff_result(
        status=status,
        gap_id=EXTERNAL_TOOL_VERSION_GAP_ID,
        blocker=EXTERNAL_TOOL_VERSION_TRUSTED_DIFF_BLOCKER_95,
        trusted_tool=trusted_tool,
        compared_fields=[
            "name",
            "available",
            "path",
            "command",
            "version_output",
            "capture_error",
            "command_argv_hash",
            "capture_state_hash",
            "tool_version_row_hash",
        ],
        mismatches=mismatches,
    )


def index_external_tool_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, Mapping[str, object]]:
    indexed: dict[str, Mapping[str, object]] = {}
    for row in rows:
        name = str(row.get("name") or "")
        if not name:
            continue
        indexed[name] = {
            "available": bool(row.get("available")),
            "path": str(row.get("path") or ""),
            "command": str(row.get("command") or ""),
            "version_output": str(row.get("version_output") or ""),
            "capture_error": str(row.get("capture_error") or ""),
            "command_argv_hash": str(row.get("command_argv_hash") or ""),
            "capture_state_hash": str(row.get("capture_state_hash") or ""),
            "tool_version_row_hash": str(row.get("tool_version_row_hash") or ""),
        }
    return indexed
