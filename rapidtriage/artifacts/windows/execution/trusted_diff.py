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
    executable_path = str(
        execution_first_value(
            payload,
            "executable_path",
            "path",
            "file_path",
            "FilePath",
            "Path",
            "app_id",
            "AppId",
            "device_path",
            "DevicePath",
        )
        or ""
    ).strip()
    device_path = str(execution_first_value(payload, "device_path", "DevicePath") or "").strip().lower()
    timestamp = str(
        execution_first_value(payload, "timestamp", "last_run", "LastRun", "last_execution", "LastExecution", "LastModified")
        or ""
    ).strip().replace("Z", "+00:00")
    timestamp_source = str(execution_first_value(payload, "timestamp_source", "TimestampSource") or "").strip().lower()
    sha1 = str(execution_first_value(payload, "sha1", "SHA1", "hash", "Hash") or "").strip().lower()
    user_sid = str(execution_first_value(payload, "user_sid", "UserSid", "sid", "SID") or "").strip()
    user = str(execution_first_value(payload, "user", "User", "username", "UserName") or "").strip().lower()
    table_family = str(
        execution_first_value(payload, "table_family", "TableFamily", "srum_table_family", "SrumTableFamily") or ""
    ).strip().lower()
    url = str(execution_first_value(payload, "url", "URL", "Uri", "uri") or "").strip().lower()
    network_profile = str(execution_first_value(payload, "network_profile", "NetworkProfile", "profile", "Profile") or "").strip().lower()
    interface_luid = str(execution_first_value(payload, "interface_luid", "InterfaceLuid", "interface", "Interface") or "").strip().lower()
    bytes_sent = normalize_number_text(execution_first_value(payload, "bytes_sent", "BytesSent"))
    bytes_received = normalize_number_text(execution_first_value(payload, "bytes_received", "BytesReceived"))
    energy_usage = normalize_number_text(execution_first_value(payload, "energy_usage", "EnergyUsage"))
    cpu_time = normalize_number_text(execution_first_value(payload, "cpu_time", "CpuTime"))
    program_name = str(execution_first_value(payload, "program_name", "ProgramName", "name", "Name") or "").strip().lower()
    publisher = str(execution_first_value(payload, "publisher", "Publisher", "company", "CompanyName") or "").strip().lower()
    file_description = str(
        execution_first_value(payload, "file_description", "FileDescription", "description", "Description") or ""
    ).strip().lower()
    product_name = str(execution_first_value(payload, "product_name", "ProductName", "product", "Product") or "").strip().lower()
    source_format = str(execution_first_value(payload, "source_format", "SourceFormat") or "").strip().lower()
    source_key = str(execution_first_value(payload, "source_key", "SourceKey", "key", "Key") or "").strip().lower()
    source_offset = normalize_int_text(execution_first_value(payload, "source_offset", "SourceOffset", "offset", "Offset"))
    cache_order = normalize_int_text(execution_first_value(payload, "cache_order", "CacheOrder", "order", "Order"))
    os_build = str(execution_first_value(payload, "os_build", "OSBuild", "windows_build", "WindowsBuild") or "").strip().lower()
    counters = {
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "energy_usage": energy_usage,
        "cpu_time": cpu_time,
    }
    key_parts: tuple[object, ...] = (artifact_family, executable_path.lower(), timestamp, sha1)
    if str(artifact_family).lower() != "bam-dam":
        key_parts = (*key_parts, user_sid)
    key_basis = "|".join(str(item) for item in key_parts if item)
    if not key_basis:
        return "", {}
    counter_text = json.dumps(counters, sort_keys=True, ensure_ascii=True)
    semantics_warning = str(
        execution_first_value(payload, "execution_caveat", "semantics_warning", "warning", "Warning") or ""
    )
    return hashlib.sha256(key_basis.encode("utf-8", errors="replace")).hexdigest(), {
        "executable_path": executable_path.lower(),
        "device_path": device_path,
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "sha1": sha1,
        "user_sid": user_sid,
        "user": user,
        "table_family": table_family,
        "url": url,
        "network_profile": network_profile,
        "interface_luid": interface_luid,
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "energy_usage": energy_usage,
        "cpu_time": cpu_time,
        "program_name": program_name,
        "publisher": publisher,
        "file_description": file_description,
        "product_name": product_name,
        "source_format": source_format,
        "source_key": source_key,
        "source_offset": source_offset,
        "cache_order": cache_order,
        "os_build": os_build,
        "counter_sha256": hashlib.sha256(counter_text.encode("utf-8")).hexdigest()
        if any(str(value) for value in counters.values())
        else "",
        "semantics_warning": re.sub(r"\s+", " ", semantics_warning).strip().lower(),
    }


def execution_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    if not details:
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    evidence = payload.get("amcache_evidence")
    if isinstance(evidence, Mapping):
        payload.setdefault("file_description", evidence.get("file_description", ""))
        payload.setdefault("program_name", evidence.get("program_name", ""))
        payload.setdefault("publisher", evidence.get("publisher", ""))
        payload.setdefault("source_key", evidence.get("source_key", ""))
        payload.setdefault("source_format", evidence.get("source_format", ""))
        payload.setdefault("source_offset", evidence.get("source_offset", ""))
        payload.setdefault("cache_order", evidence.get("cache_order", ""))
        sha1_candidates = evidence.get("sha1_candidates")
        if isinstance(sha1_candidates, Sequence) and not isinstance(sha1_candidates, (str, bytes)):
            payload.setdefault("sha1", next((str(item) for item in sha1_candidates if str(item).strip()), ""))
    manifest = payload.get("amcache_row_manifest")
    if isinstance(manifest, Mapping):
        identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
        payload.setdefault("source_format", identity.get("source_format", ""))
        payload.setdefault("source_key", identity.get("source_key", ""))
        payload.setdefault("source_offset", identity.get("source_offset", ""))
        payload.setdefault("executable_path", identity.get("executable_path", ""))
        payload.setdefault("timestamp", identity.get("timestamp", ""))
        payload.setdefault("timestamp_source", identity.get("timestamp_source", ""))
        sha1_candidates = identity.get("sha1_candidates")
        if isinstance(sha1_candidates, Sequence) and not isinstance(sha1_candidates, (str, bytes)):
            payload.setdefault("sha1", next((str(item) for item in sha1_candidates if str(item).strip()), ""))
    evidence = payload.get("shimcache_evidence")
    if isinstance(evidence, Mapping):
        payload.setdefault("source_key", evidence.get("source_key", ""))
        payload.setdefault("source_format", evidence.get("source_format", ""))
        payload.setdefault("source_offset", evidence.get("source_offset", ""))
        payload.setdefault("cache_order", evidence.get("cache_order", ""))
        payload.setdefault("execution_caveat", evidence.get("execution_caveat", ""))
        payload.setdefault("timestamp_source", evidence.get("timestamp_source", ""))
    manifest = payload.get("shimcache_row_manifest")
    if isinstance(manifest, Mapping):
        identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
        reportability = manifest.get("reportability") if isinstance(manifest.get("reportability"), Mapping) else {}
        payload.setdefault("source_format", identity.get("source_format", ""))
        payload.setdefault("source_key", identity.get("source_key", ""))
        payload.setdefault("source_offset", identity.get("source_offset", ""))
        payload.setdefault("cache_order", identity.get("cache_order", ""))
        payload.setdefault("executable_path", identity.get("executable_path", ""))
        payload.setdefault("timestamp", identity.get("timestamp", ""))
        payload.setdefault("timestamp_source", identity.get("timestamp_source", ""))
        payload.setdefault("os_build", identity.get("os_build", ""))
        if reportability:
            payload.setdefault(
                "execution_caveat",
                "ShimCache/AppCompatCache can show program presence/order, but it is not standalone proof of execution.",
            )
    evidence = payload.get("bam_dam_evidence")
    if isinstance(evidence, Mapping):
        payload.setdefault("source_key", evidence.get("source_key", ""))
        payload.setdefault("source_format", evidence.get("source_format", ""))
        payload.setdefault("source_offset", evidence.get("source_offset", ""))
        payload.setdefault("device_path", evidence.get("device_path", ""))
        payload.setdefault("user_sid", evidence.get("user_sid", ""))
        payload.setdefault("execution_caveat", evidence.get("execution_caveat", ""))
        payload.setdefault("timestamp_source", evidence.get("timestamp_source", ""))
    manifest = payload.get("bam_dam_row_manifest")
    if isinstance(manifest, Mapping):
        identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
        reportability = manifest.get("reportability") if isinstance(manifest.get("reportability"), Mapping) else {}
        payload.setdefault("source_format", identity.get("source_format", ""))
        payload.setdefault("source_key", identity.get("source_key", ""))
        payload.setdefault("source_offset", identity.get("source_offset", ""))
        payload.setdefault("executable_path", identity.get("executable_path", ""))
        payload.setdefault("device_path", identity.get("device_path", ""))
        payload.setdefault("user_sid", identity.get("user_sid", ""))
        payload.setdefault("timestamp", identity.get("timestamp", ""))
        payload.setdefault("timestamp_source", identity.get("timestamp_source", ""))
        if reportability:
            payload.setdefault(
                "execution_caveat",
                "BAM/DAM is a strong recent-execution pivot but should be correlated with Prefetch, SRUM, UserAssist, and event logs.",
            )
    evidence = payload.get("srum_usage_evidence")
    if isinstance(evidence, Mapping):
        payload.setdefault("table_family", evidence.get("table_family", ""))
        payload.setdefault("app_id", evidence.get("app_id", ""))
        payload.setdefault("user", evidence.get("user", ""))
        payload.setdefault("timestamp", evidence.get("timestamp", ""))
        payload.setdefault("timestamp_source", evidence.get("timestamp_source", ""))
        counters = evidence.get("counter_values")
        if isinstance(counters, Mapping):
            payload.setdefault("bytes_sent", counters.get("bytes_sent", ""))
            payload.setdefault("bytes_received", counters.get("bytes_received", ""))
            payload.setdefault("energy_usage", counters.get("energy_usage", ""))
            payload.setdefault("cpu_time", counters.get("cpu_time", ""))
            payload.setdefault("interface_luid", counters.get("interface_luid", ""))
            payload.setdefault("network_profile", counters.get("network_profile", ""))
    evidence = payload.get("srum_row_evidence")
    if isinstance(evidence, Mapping):
        payload.setdefault("table_family", evidence.get("table_family", ""))
        counters = payload.get("counter_candidates")
        if isinstance(counters, Mapping):
            payload.setdefault("bytes_sent", counters.get("bytes_sent", ""))
            payload.setdefault("bytes_received", counters.get("bytes_received", ""))
            payload.setdefault("energy_usage", counters.get("energy_usage", ""))
            payload.setdefault("cpu_time", counters.get("cpu_time", ""))
    manifest = payload.get("srum_report_citation_manifest")
    if isinstance(manifest, Mapping):
        identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
        reportability = manifest.get("reportability") if isinstance(manifest.get("reportability"), Mapping) else {}
        payload.setdefault("source_format", identity.get("source_format", ""))
        payload.setdefault("source_key", identity.get("source_key", ""))
        payload.setdefault("source_offset", identity.get("source_offset", ""))
        payload.setdefault("table_family", identity.get("table_family", ""))
        payload.setdefault("app_id", identity.get("app_id", ""))
        payload.setdefault("user", identity.get("user", ""))
        payload.setdefault("timestamp", identity.get("timestamp", ""))
        payload.setdefault("url", identity.get("url", ""))
        payload.setdefault("network_profile", identity.get("network_profile", ""))
        payload.setdefault("interface_luid", identity.get("interface_luid", ""))
        counter_values = identity.get("counter_values") if isinstance(identity.get("counter_values"), Mapping) else {}
        payload.setdefault("bytes_sent", counter_values.get("bytes_sent", ""))
        payload.setdefault("bytes_received", counter_values.get("bytes_received", ""))
        payload.setdefault("energy_usage", counter_values.get("energy_usage", ""))
        payload.setdefault("cpu_time", counter_values.get("cpu_time", ""))
        if reportability:
            payload.setdefault("execution_caveat", reportability.get("semantics_warning", srum_execution_caveat("")))
    return payload
