"""Row diff of execution artifacts against trusted parser output."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence

from .constants import EXECUTION_DIFF_COMPARE_FIELDS, EXECUTION_TRUSTED_TOOL_HINTS
from .srum_evidence import srum_execution_caveat
from .validation import execution_diff_required_fields
from .values import execution_first_value, normalize_int_text, normalize_number_text


def build_execution_artifact_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
    artifact_family: str,
) -> dict[str, object]:
    """Compare execution artifact rows with trusted parser exports at row granularity."""

    tool_name = str(trusted_tool or "").strip()
    rapid_by_key = {
        key: normalized
        for row in rapid_rows
        for key, normalized in [_normalize_execution_diff_row(row, artifact_family)]
        if key
    }
    trusted_by_key = {
        key: normalized
        for row in trusted_rows
        for key, normalized in [_normalize_execution_diff_row(row, artifact_family)]
        if key
    }
    missing = sorted(key for key in rapid_by_key if key not in trusted_by_key)
    extra = sorted(key for key in trusted_by_key if key not in rapid_by_key)
    mismatches: list[dict[str, object]] = []
    field_coverage: dict[str, object] = {}
    matched = 0
    required_fields = execution_diff_required_fields(artifact_family)
    for key in sorted(set(rapid_by_key) & set(trusted_by_key)):
        rapid = rapid_by_key[key]
        trusted = trusted_by_key[key]
        field_diffs = []
        missing_rapid = _missing_required_execution_fields(rapid, required_fields)
        missing_trusted = _missing_required_execution_fields(trusted, required_fields)
        field_coverage[key] = {
            "required_fields": required_fields,
            "rapid_present_fields": sorted(field for field in required_fields if field not in missing_rapid),
            "trusted_present_fields": sorted(field for field in required_fields if field not in missing_trusted),
            "rapid_missing_required_fields": missing_rapid,
            "trusted_missing_required_fields": missing_trusted,
        }
        for field in EXECUTION_DIFF_COMPARE_FIELDS:
            left = rapid.get(field, "")
            right = trusted.get(field, "")
            if left or right:
                if left != right:
                    field_diffs.append({"field": field, "rapid": left, "trusted": right})
        if field_diffs:
            mismatches.append({"row_key": key, "field_diffs": field_diffs})
        else:
            matched += 1
    status = "pass"
    if not tool_name or not rapid_by_key or not trusted_by_key:
        status = "not-enough-evidence"
    elif missing or extra or mismatches:
        status = "diffs-present"
    normalized_tool = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    trusted_tool_recognized = any(hint in normalized_tool for hint in EXECUTION_TRUSTED_TOOL_HINTS)
    coverage_pass = not any(
        item.get("rapid_missing_required_fields") or item.get("trusted_missing_required_fields")
        for item in field_coverage.values()
        if isinstance(item, Mapping)
    )
    commercial_grade_evidence = status == "pass" and trusted_tool_recognized and coverage_pass
    reportability_blockers = []
    if not commercial_grade_evidence:
        reportability_blockers.append("execution-artifact-trusted-diff-required")
    if not coverage_pass:
        reportability_blockers.append("execution-artifact-trusted-field-coverage-required")
    return {
        "profile_version": "execution-artifact-trusted-diff-v1",
        "artifact_family": str(artifact_family),
        "trusted_tool": tool_name,
        "trusted_tool_recognized": trusted_tool_recognized,
        "compare_fields": list(EXECUTION_DIFF_COMPARE_FIELDS),
        "required_fields": required_fields,
        "field_coverage": field_coverage,
        "rapid_row_count": len(rapid_by_key),
        "trusted_row_count": len(trusted_by_key),
        "matched_count": matched,
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "status": status,
        "commercial_grade_evidence": commercial_grade_evidence,
        "missing_in_trusted": missing[:100],
        "extra_in_trusted": extra[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "execution-artifact-diff-passed" if commercial_grade_evidence else "do-not-report-execution-artifact-as-final",
            "allowed_use": (
                "support report-grade execution artifact assertions with attached parser corpus/signoff"
                if commercial_grade_evidence
                else "triage-only execution pivot until trusted parser diff is clean"
            ),
            "blockers": reportability_blockers,
        },
    }


def _missing_required_execution_fields(row: Mapping[str, str], required_fields: Sequence[str]) -> list[str]:
    return [field for field in required_fields if not str(row.get(field, "")).strip()]


def _normalize_execution_diff_row(row: Mapping[str, object], artifact_family: str) -> tuple[str, dict[str, str]]:
    payload = execution_diff_row_payload(row)

    def text(*keys: str) -> str:
        return str(execution_first_value(payload, *keys) or "").strip()

    def number(*keys: str) -> str:
        return normalize_number_text(execution_first_value(payload, *keys))

    executable_path = text(
        "executable_path",
        "path",
        "file_path",
        "FilePath",
        "Path",
        "app_id",
        "AppId",
        "device_path",
        "DevicePath",
    ).lower()
    timestamp = text(
        "timestamp", "last_run", "LastRun", "last_execution", "LastExecution", "LastModified"
    ).replace("Z", "+00:00")
    sha1 = text("sha1", "SHA1", "hash", "Hash").lower()
    user_sid = text("user_sid", "UserSid", "sid", "SID")
    counters = {
        "bytes_sent": number("bytes_sent", "BytesSent"),
        "bytes_received": number("bytes_received", "BytesReceived"),
        "energy_usage": number("energy_usage", "EnergyUsage"),
        "cpu_time": number("cpu_time", "CpuTime"),
    }
    key_parts: tuple[object, ...] = (artifact_family, executable_path, timestamp, sha1)
    if str(artifact_family).lower() != "bam-dam":
        key_parts = (*key_parts, user_sid)
    key_basis = "|".join(str(item) for item in key_parts if item)
    if not key_basis:
        return "", {}
    counter_text = json.dumps(counters, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(key_basis.encode("utf-8", errors="replace")).hexdigest(), {
        "executable_path": executable_path,
        "device_path": text("device_path", "DevicePath").lower(),
        "timestamp": timestamp,
        "timestamp_source": text("timestamp_source", "TimestampSource").lower(),
        "sha1": sha1,
        "user_sid": user_sid,
        "user": text("user", "User", "username", "UserName").lower(),
        "table_family": text("table_family", "TableFamily", "srum_table_family", "SrumTableFamily").lower(),
        "url": text("url", "URL", "Uri", "uri").lower(),
        "network_profile": text("network_profile", "NetworkProfile", "profile", "Profile").lower(),
        "interface_luid": text("interface_luid", "InterfaceLuid", "interface", "Interface").lower(),
        **counters,
        "program_name": text("program_name", "ProgramName", "name", "Name").lower(),
        "publisher": text("publisher", "Publisher", "company", "CompanyName").lower(),
        "file_description": text("file_description", "FileDescription", "description", "Description").lower(),
        "product_name": text("product_name", "ProductName", "product", "Product").lower(),
        "source_format": text("source_format", "SourceFormat").lower(),
        "source_key": text("source_key", "SourceKey", "key", "Key").lower(),
        "source_offset": normalize_int_text(
            execution_first_value(payload, "source_offset", "SourceOffset", "offset", "Offset")
        ),
        "cache_order": normalize_int_text(execution_first_value(payload, "cache_order", "CacheOrder", "order", "Order")),
        "os_build": text("os_build", "OSBuild", "windows_build", "WindowsBuild").lower(),
        "counter_sha256": hashlib.sha256(counter_text.encode("utf-8")).hexdigest() if any(counters.values()) else "",
        "semantics_warning": re.sub(
            r"\s+", " ", text("execution_caveat", "semantics_warning", "warning", "Warning")
        ).lower(),
    }


COUNTER_FIELDS = ("bytes_sent", "bytes_received", "energy_usage", "cpu_time")
HIVE_EVIDENCE_FIELDS = {
    "amcache": (
        "file_description",
        "program_name",
        "publisher",
        "source_key",
        "source_format",
        "source_offset",
        "cache_order",
    ),
    "shimcache": (
        "source_key",
        "source_format",
        "source_offset",
        "cache_order",
        "execution_caveat",
        "timestamp_source",
    ),
    "bam_dam": (
        "source_key",
        "source_format",
        "source_offset",
        "device_path",
        "user_sid",
        "execution_caveat",
        "timestamp_source",
    ),
}
HIVE_IDENTITY_FIELDS = {
    "amcache": ("source_format", "source_key", "source_offset", "executable_path", "timestamp", "timestamp_source"),
    "shimcache": (
        "source_format",
        "source_key",
        "source_offset",
        "cache_order",
        "executable_path",
        "timestamp",
        "timestamp_source",
        "os_build",
    ),
    "bam_dam": (
        "source_format",
        "source_key",
        "source_offset",
        "executable_path",
        "device_path",
        "user_sid",
        "timestamp",
        "timestamp_source",
    ),
}
HIVE_MANIFEST_CAVEATS = {
    "shimcache": "ShimCache/AppCompatCache can show program presence/order, but it is not standalone proof of execution.",
    "bam_dam": "BAM/DAM is a strong recent-execution pivot but should be correlated with Prefetch, SRUM, UserAssist, and event logs.",
}
SRUM_IDENTITY_FIELDS = (
    "source_format",
    "source_key",
    "source_offset",
    "table_family",
    "app_id",
    "user",
    "timestamp",
    "url",
    "network_profile",
    "interface_luid",
)


def execution_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    """Row details completed from their nested evidence and manifests; a field the row states itself wins."""
    details = _mapping(row.get("details"))
    if not details:
        return row
    payload = dict(details)
    for key, value in row.items():
        if key != "details":
            payload.setdefault(key, value)
    for family in ("amcache", "shimcache", "bam_dam"):
        _fill_from_hive_family(payload, family)
    _fill_from_srum(payload)
    return payload


def _fill_from_hive_family(payload: dict[str, object], family: str) -> None:
    evidence = payload.get(f"{family}_evidence")
    if isinstance(evidence, Mapping):
        _fill_missing(payload, evidence, HIVE_EVIDENCE_FIELDS[family])
        if family == "amcache":
            _fill_missing_sha1(payload, evidence)
    manifest = payload.get(f"{family}_row_manifest")
    if isinstance(manifest, Mapping):
        identity = _mapping(manifest.get("row_identity"))
        _fill_missing(payload, identity, HIVE_IDENTITY_FIELDS[family])
        if family == "amcache":
            _fill_missing_sha1(payload, identity)
        elif _mapping(manifest.get("reportability")):
            payload.setdefault("execution_caveat", HIVE_MANIFEST_CAVEATS[family])


def _fill_from_srum(payload: dict[str, object]) -> None:
    evidence = payload.get("srum_usage_evidence")
    if isinstance(evidence, Mapping):
        _fill_missing(payload, evidence, ("table_family", "app_id", "user", "timestamp", "timestamp_source"))
        counters = evidence.get("counter_values")
        if isinstance(counters, Mapping):
            _fill_missing(payload, counters, (*COUNTER_FIELDS, "interface_luid", "network_profile"))
    evidence = payload.get("srum_row_evidence")
    if isinstance(evidence, Mapping):
        _fill_missing(payload, evidence, ("table_family",))
        counters = payload.get("counter_candidates")
        if isinstance(counters, Mapping):
            _fill_missing(payload, counters, COUNTER_FIELDS)
    manifest = payload.get("srum_report_citation_manifest")
    if isinstance(manifest, Mapping):
        identity = _mapping(manifest.get("row_identity"))
        _fill_missing(payload, identity, SRUM_IDENTITY_FIELDS)
        _fill_missing(payload, _mapping(identity.get("counter_values")), COUNTER_FIELDS)
        reportability = _mapping(manifest.get("reportability"))
        if reportability:
            payload.setdefault("execution_caveat", reportability.get("semantics_warning", srum_execution_caveat("")))


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _fill_missing(payload: dict[str, object], source: Mapping[str, object], fields: Sequence[str]) -> None:
    for field in fields:
        payload.setdefault(field, source.get(field, ""))


def _fill_missing_sha1(payload: dict[str, object], source: Mapping[str, object]) -> None:
    candidates = source.get("sha1_candidates")
    if isinstance(candidates, Sequence) and not isinstance(candidates, (str, bytes)):
        payload.setdefault("sha1", next((str(item) for item in candidates if str(item).strip()), ""))
