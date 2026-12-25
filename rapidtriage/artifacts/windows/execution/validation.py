"""Validation checks, correlation targets and risk flags of execution rows."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import (
    SUSPICIOUS_COMMAND_TERMS,
)
from .values import first_hash_value


def execution_validation_checks(
    artifact_type: str,
    executable_path: str,
    timestamp: str,
    values: Mapping[str, str],
) -> dict[str, object]:
    return {
        "artifact_type": artifact_type,
        "has_executable_path": bool(executable_path),
        "has_timestamp": bool(timestamp),
        "has_hash": bool(first_hash_value(values, 40)),
        "source_value_count": len(values),
        "requires_correlation": artifact_type in {"amcache-entry", "shimcache-entry"},
        "correlation_targets": execution_correlation_targets(artifact_type),
    }


def execution_correlation_targets(artifact_type: str) -> list[str]:
    if artifact_type == "bam-entry":
        return ["Prefetch", "SRUM", "UserAssist", "EventLog 4688/Sysmon 1"]
    if artifact_type == "shimcache-entry":
        return ["Amcache", "Prefetch", "BAM/DAM", "MFT"]
    if artifact_type == "amcache-entry":
        return ["ShimCache", "Prefetch", "BAM/DAM", "SRUM"]
    if artifact_type == "userassist-entry":
        return ["Prefetch", "BAM/DAM", "ShellBags", "Recent Files"]
    return []


def execution_risk_flags(artifact_type: str, executable_path: str, values: Mapping[str, str]) -> list[str]:
    haystack = " ".join([executable_path, *values.keys(), *values.values()]).lower()
    flags = [f"suspicious-command:{term}" for term in SUSPICIOUS_COMMAND_TERMS if term in haystack]
    flags.extend(execution_path_risk_flags(executable_path))
    if artifact_type == "shimcache-entry":
        flags.append("shimcache-not-proof-of-execution")
    if artifact_type == "bam-entry":
        flags.append("bam-execution-indicator")
    return sorted(set(flags))


def execution_path_risk_flags(path: str) -> list[str]:
    lowered = path.lower()
    flags: list[str] = []
    if "\\appdata\\" in lowered or "\\temp\\" in lowered:
        flags.append("user-writable-execution-path")
    if any(term.split()[0] in lowered for term in SUSPICIOUS_COMMAND_TERMS):
        flags.append("suspicious-executable-name")
    return flags
