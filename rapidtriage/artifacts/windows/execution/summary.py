"""Per-program summary of the collected execution signals."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from .constants import (
    EXECUTION_NATIVE_CAPABILITIES,
    EXECUTION_REPORT_GRADE_BLOCKERS,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .values import (
    counter_items_from_mapping,
    counter_items_from_sequence,
    display_name_for_execution_key,
    normalize_execution_path,
)


def build_execution_summary(root: Path, records: Iterable[ArtifactRecord]) -> ArtifactRecord | None:
    groups: dict[str, dict[str, object]] = {}
    report_grade_status_counts: dict[str, int] = {}
    for record in records:
        details = record.details
        assessment = (
            details.get("execution_report_grade_assessment")
            if isinstance(details.get("execution_report_grade_assessment"), Mapping)
            else {}
        )
        if assessment:
            status = str(assessment.get("status") or "unknown")
            report_grade_status_counts[status] = report_grade_status_counts.get(status, 0) + 1
        key = execution_group_key(record.artifact_type, details)
        if not key:
            continue
        group = groups.setdefault(
            key,
            {
                "executable_key": key,
                "display_name": display_name_for_execution_key(key),
                "signal_count": 0,
                "signal_types": set(),
                "evidence_strengths": set(),
                "users": set(),
                "timestamps": set(),
                "risk_flags": set(),
                "source_paths": set(),
                "command_line_samples": [],
                "validation_required_count": 0,
                "correlation_targets": set(),
                "source_formats": set(),
                "source_artifact_refs": [],
            },
        )
        group["signal_count"] = int(group["signal_count"]) + 1
        cast_set(group["signal_types"]).add(record.artifact_type)
        if details.get("evidence_strength"):
            cast_set(group["evidence_strengths"]).add(str(details["evidence_strength"]))
        if details.get("user"):
            cast_set(group["users"]).add(str(details["user"]))
        if details.get("timestamp"):
            cast_set(group["timestamps"]).add(str(details["timestamp"]))
        if details.get("source_path"):
            cast_set(group["source_paths"]).add(str(details["source_path"]))
        if details.get("source_format"):
            cast_set(group["source_formats"]).add(str(details["source_format"]))
        refs = group.get("source_artifact_refs")
        if isinstance(refs, list) and len(refs) < 25:
            refs.append(
                {
                    "artifact_type": record.artifact_type,
                    "source_path": str(details.get("source_path") or ""),
                    "source_format": str(details.get("source_format") or ""),
                    "timestamp": str(details.get("timestamp") or ""),
                    "evidence_strength": str(details.get("evidence_strength") or ""),
                    "validation_required": bool(details.get("validation_required")),
                }
            )
        for flag in details.get("risk_flags", []):
            cast_set(group["risk_flags"]).add(str(flag))
        if details.get("validation_required"):
            group["validation_required_count"] = int(group["validation_required_count"]) + 1
        checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
        for target in checks.get("correlation_targets", []) if isinstance(checks.get("correlation_targets"), list) else []:
            cast_set(group["correlation_targets"]).add(str(target))
        command_line = str(details.get("command_line") or "")
        samples = group["command_line_samples"]
        if command_line and isinstance(samples, list) and command_line not in samples and len(samples) < 3:
            samples.append(command_line)
    if not groups:
        return None

    normalized_groups = [normalize_execution_group(group) for group in groups.values()]
    normalized_groups.sort(key=lambda item: (-int(item["signal_count"]), str(item["display_name"]).lower()))
    correlation_profile = execution_summary_correlation_profile(normalized_groups)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-execution-summary",
        path=str(root.resolve()),
        supported=True,
        details={
            "parser": "windows-execution-summary",
            "parser_version": PARSER_VERSION,
            "coverage_status": "mapped",
            "reportability": "triage",
            "source_path": str(root.resolve()),
            "group_count": len(normalized_groups),
            "groups": normalized_groups,
            "execution_correlation_profile": correlation_profile,
            "native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
            "report_grade_status_counts": counter_items_from_mapping(report_grade_status_counts),
            "report_grade_blockers": EXECUTION_REPORT_GRADE_BLOCKERS,
            "reporting_note": "Summary groups execution-related signals; review each source artifact before concluding proof of execution.",
        },
    )


def execution_group_key(artifact_type: str, details: Mapping[str, object]) -> str:
    executable_path = str(details.get("executable_path") or "").strip()
    if executable_path:
        return normalize_execution_path(executable_path)
    command_line = str(details.get("command_line") or "").strip()
    if command_line:
        return normalize_command_execution_key(command_line)
    key = str(details.get("key") or "").strip()
    if key:
        return normalize_execution_path(key.rsplit("\\", 1)[-1])
    return artifact_type


def normalize_command_execution_key(command_line: str) -> str:
    lowered = command_line.lower()
    if "powershell" in lowered:
        return "powershell.exe"
    match = re.search(r"([a-z0-9_ .:\\/-]+\.(?:exe|dll|ps1|bat|cmd|scr))", command_line, flags=re.IGNORECASE)
    if match:
        return normalize_execution_path(match.group(1).strip())
    return command_line.split(maxsplit=1)[0].lower()


def cast_set(value: object) -> set[str]:
    if isinstance(value, set):
        return value
    return set()


def normalize_execution_group(group: Mapping[str, object]) -> dict[str, object]:
    signal_types = sorted(cast_set(group["signal_types"]))
    source_formats = sorted(cast_set(group.get("source_formats")))
    correlation_status = execution_group_correlation_status(signal_types)
    validation_required_count = int(group.get("validation_required_count", 0) or 0)
    return {
        "executable_key": group["executable_key"],
        "display_name": group["display_name"],
        "signal_count": group["signal_count"],
        "signal_types": signal_types,
        "evidence_strengths": sorted(cast_set(group["evidence_strengths"])),
        "users": sorted(cast_set(group["users"])),
        "timestamps": sorted(cast_set(group["timestamps"])),
        "risk_flags": sorted(cast_set(group["risk_flags"])),
        "source_paths": sorted(cast_set(group["source_paths"])),
        "source_formats": source_formats,
        "source_artifact_refs": list(group.get("source_artifact_refs") or [])[:25],
        "command_line_samples": list(group.get("command_line_samples", [])),
        "validation_required_count": validation_required_count,
        "correlation_targets": sorted(cast_set(group.get("correlation_targets"))),
        "correlation_profile": {
            "profile_version": "execution-group-correlation-v1",
            "status": correlation_status,
            "independent_signal_type_count": len(signal_types),
            "source_format_count": len(source_formats),
            "standalone_execution_claim_allowed": correlation_status == "multi-signal-corroborated"
            and validation_required_count == 0,
            "needs_review": validation_required_count > 0 or correlation_status != "multi-signal-corroborated",
            "blockers": execution_group_correlation_blockers(signal_types, validation_required_count),
        },
    }


def execution_group_correlation_status(signal_types: Sequence[str]) -> str:
    signals = set(signal_types)
    if len(signals) >= 2 and signals & {"bam-entry", "prefetch-file", "powershell-history-command", "srum-network-usage"}:
        return "multi-signal-corroborated"
    if len(signals) >= 2:
        return "multi-signal-review-required"
    return "single-signal-correlation-required"


def execution_group_correlation_blockers(signal_types: Sequence[str], validation_required_count: int) -> list[str]:
    blockers: set[str] = set()
    signals = set(signal_types)
    if len(signals) < 2:
        blockers.add("execution-cross-artifact-correlation-required")
    if "shimcache-entry" in signals:
        blockers.add("shimcache-is-not-standalone-execution-proof")
    if validation_required_count:
        blockers.add("source-artifact-validation-required")
    return sorted(blockers)


def execution_summary_correlation_profile(groups: Sequence[Mapping[str, object]]) -> dict[str, object]:
    statuses = [str((group.get("correlation_profile") or {}).get("status") or "") for group in groups]
    reportable_candidates = [
        str(group.get("display_name") or "")
        for group in groups
        if (group.get("correlation_profile") or {}).get("standalone_execution_claim_allowed")
    ]
    review_required = [
        str(group.get("display_name") or "")
        for group in groups
        if (group.get("correlation_profile") or {}).get("needs_review")
    ]
    return {
        "profile_version": "execution-summary-correlation-v1",
        "group_count": len(groups),
        "status_counts": counter_items_from_sequence(statuses),
        "reportable_candidate_count": len(reportable_candidates),
        "review_required_count": len(review_required),
        "reportable_candidates": reportable_candidates[:25],
        "review_required": review_required[:25],
        "commercial_grade_ready": False,
        "blockers": [
            "execution-known-answer-correlation-corpus-required",
            "execution-artifact-trusted-diff-required",
            "eventlog-prefetch-mft-correlation-required",
        ],
        "analyst_warning": "Treat summary correlation as a review aid; final execution conclusions require source artifact validation and trusted-tool/known-answer correlation.",
    }
