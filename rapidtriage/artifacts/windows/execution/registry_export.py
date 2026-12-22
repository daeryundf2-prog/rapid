"""Execution records from .reg exports."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes, parse_hex_bytes
from ..._walk import iter_evidence_paths
from ..common import build_forensic_review
from ..os_account import decode_reg_export
from .amcache_evidence import (
    amcache_entry_evidence,
    amcache_report_citation_manifest,
    amcache_row_manifest,
    amcache_schema_profile,
    amcache_schema_version_profile,
)
from .bam_dam_evidence import (
    bam_dam_decode_profile,
    bam_dam_entry_evidence,
    bam_dam_report_citation_manifest,
    bam_dam_row_manifest,
)
from .constants import (
    EXECUTION_KEYWORDS,
    EXECUTION_NATIVE_CAPABILITIES,
    PARSER_VERSION,
    PROVIDER_NAME,
    REGISTRY_EXPORT_EXT,
)
from .review import (
    execution_analyst_review_profile,
    execution_commercial_uplift_evidence,
    execution_core_accuracy_gates,
)
from .shimcache_evidence import (
    shimcache_entry_evidence,
    shimcache_execution_caveat_profile,
    shimcache_layout_profile,
    shimcache_report_citation_manifest,
    shimcache_row_manifest,
)
from .userassist import (
    build_userassist_schema_entry_record,
    decode_userassist_name,
    userassist_reg_export_rows,
)
from .validation import (
    execution_gap_ids,
    execution_report_grade_assessment,
    execution_review_goal,
    execution_risk_flags,
    execution_validation_checks,
    execution_validation_matrix,
)
from .values import (
    display_name_for_execution_key,
    first_hash_value,
    first_value,
    looks_like_executable_path,
    normalize_key,
    parse_timestamp_value,
)


def collect_execution_reg_exports(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted(iter_evidence_paths(root, f"*{REGISTRY_EXPORT_EXT}"), key=lambda item: str(item).lower()):
        try:
            text = decode_reg_export(path.read_bytes())
        except OSError:
            continue
        if not any(token.lower() in text.lower() for tokens in EXECUTION_KEYWORDS.values() for token in tokens):
            continue
        yield from parse_execution_reg_export(path, text)


def parse_execution_reg_export(path: Path, text: str) -> Iterable[ArtifactRecord]:
    current_key = ""
    values: dict[str, str] = {}
    pending = ""
    for line in [*text.splitlines(), ""]:
        stripped = line.strip()
        # regedit wraps long hex values over "\"-terminated continuation lines; join them so
        # multi-line binary values (UserAssist 72-byte records, BAM FILETIMEs) are not truncated.
        if pending:
            if stripped and not stripped.startswith("["):
                stripped = pending + stripped
                pending = ""
            else:
                # A cut-off export: keep the octets read so far and handle this line normally.
                name, value = parse_reg_value(pending)
                pending = ""
                if current_key and name:
                    values[name] = value
        if stripped.endswith("\\") and "=" in stripped and not stripped.startswith("["):
            pending = stripped[:-1]
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            if current_key:
                yield from build_execution_registry_key_records(path, current_key, values)
            current_key = stripped.strip("[]")
            values = {}
            continue
        name, value = parse_reg_value(stripped)
        if current_key and name:
            values[name] = value
    if current_key:
        yield from build_execution_registry_key_records(path, current_key, values)


def build_execution_registry_key_records(path: Path, key: str, values: Mapping[str, str]) -> Iterable[ArtifactRecord]:
    record = build_execution_registry_record(path, key, values)
    if record is not None:
        yield record
    parts = key.split("\\")
    if len(parts) < 3 or parts[-1].casefold() != "count" or parts[-3].casefold() != "userassist":
        return
    source_hashes = file_hashes(path)
    for index, row in enumerate(userassist_reg_export_rows(parts[-2], values)):
        yield build_userassist_schema_entry_record(
            path,
            source_hashes,
            row,
            index,
            source_format="reg-export-userassist-decode",
            source_key=key,
        )


def build_execution_registry_record(path: Path, key: str, values: Mapping[str, str]) -> ArtifactRecord | None:
    lowered_key = key.lower()
    artifact_type = ""
    parser = "windows-execution-reg-export"
    evidence_strength = "execution-indicator"
    decoded_values = {decode_userassist_name(name) if "userassist" in lowered_key else name: value for name, value in values.items()}

    if any(token.lower() in lowered_key for token in EXECUTION_KEYWORDS["amcache"]):
        artifact_type = "amcache-entry"
        evidence_strength = "program-presence-or-execution"
    elif any(token.lower() in lowered_key for token in EXECUTION_KEYWORDS["shimcache"]):
        artifact_type = "shimcache-entry"
        evidence_strength = "program-presence-not-proof-of-execution"
    elif "userassist" in lowered_key:
        artifact_type = "userassist-entry"
        evidence_strength = "user-execution-indicator"
    elif any(token.lower() in lowered_key for token in EXECUTION_KEYWORDS["bam"]):
        artifact_type = "bam-entry"
        evidence_strength = "execution-indicator"
    else:
        return None

    executable_path = extract_executable_path(key, decoded_values)
    timestamp, timestamp_source = extract_execution_timestamp(artifact_type, decoded_values)
    user_sid = user_sid_from_key(key)
    execution_metadata = execution_artifact_metadata(artifact_type, key, decoded_values)
    execution_fields = extract_execution_fields(artifact_type, key, decoded_values)
    if not executable_path and execution_fields.get("executable_path"):
        executable_path = str(execution_fields.get("executable_path") or "")
    risk_flags = execution_risk_flags(artifact_type, executable_path, decoded_values)
    validation_checks = execution_validation_checks(artifact_type, executable_path, timestamp, decoded_values)
    report_grade = execution_report_grade_assessment(
        execution_validation_matrix(validation_checks),
        validation_required=bool(execution_metadata.get("validation_required", artifact_type == "shimcache-entry")),
        gap_ids=execution_gap_ids(artifact_type),
        extra_blockers=[str(item) for item in execution_metadata.get("commercial_grade_blockers", [])],
    )
    source_hashes = file_hashes(path)
    amcache_schema_version = {}
    amcache_manifest = {}
    shimcache_layout = {}
    shimcache_manifest = {}
    bam_dam_manifest = {}
    if artifact_type == "amcache-entry":
        amcache_schema_version = amcache_schema_version_profile(
            source_format="reg",
            source_key=key,
            executable_path=executable_path,
            execution_fields=execution_fields,
            timestamp_source=timestamp_source,
            decoded_values=decoded_values,
            row_cluster_evidence={},
        )
        amcache_manifest = amcache_row_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="reg",
            source_key=key,
            source_index=0,
            executable_path=executable_path,
            sha1_candidates=[str(execution_fields.get("sha1") or "")],
            timestamp=timestamp,
            timestamp_source=timestamp_source,
            source_offset=0,
            row_cluster_evidence={},
            schema_version_profile=amcache_schema_version,
            report_grade=report_grade,
        )
    if artifact_type == "shimcache-entry":
        shimcache_layout = shimcache_layout_profile(
            source_format="reg",
            source_key=key,
            executable_path=executable_path,
            timestamp=timestamp,
            timestamp_source=timestamp_source,
            source_offset=0,
            cache_order=None,
            nearby_metadata_candidates=[],
            decoded_values=decoded_values,
        )
        shimcache_manifest = shimcache_row_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="reg",
            source_key=key,
            source_index=0,
            executable_path=executable_path,
            timestamp=timestamp,
            timestamp_source=timestamp_source,
            source_offset=0,
            cache_order=None,
            row_cluster_evidence={},
            layout_profile=shimcache_layout,
            report_grade=report_grade,
        )
    if artifact_type == "bam-entry":
        bam_dam_manifest = bam_dam_row_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="reg",
            source_key=key,
            source_index=0,
            executable_path=executable_path,
            user_sid=user_sid,
            timestamp=timestamp,
            timestamp_source=timestamp_source,
            source_offset=0,
            row_cluster_evidence={},
            decode_profile=bam_dam_decode_profile(
                validation_checks=validation_checks,
                report_grade=report_grade,
                executable_path=executable_path,
                user_sid=user_sid,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
            ),
            report_grade=report_grade,
        )
    core_accuracy_gates = execution_core_accuracy_gates(
        artifact_type,
        {
            "source_path": str(path.resolve()),
            "source_hashes": source_hashes,
            "source_key": key,
            "source_index": 0,
            "source_format": "reg",
            "executable_path": executable_path,
            "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
            "user_sid": user_sid,
            "timestamp": timestamp,
            "timestamp_source": timestamp_source,
            "program_name": execution_fields.get("program_name", ""),
            "publisher": execution_fields.get("publisher", ""),
            "sha1": execution_fields.get("sha1", ""),
            "amcache_row_manifest_hash": amcache_manifest.get("manifest_sha256", ""),
            "shimcache_row_manifest_hash": shimcache_manifest.get("manifest_sha256", ""),
            "bam_dam_row_manifest_hash": bam_dam_manifest.get("manifest_sha256", ""),
            "validation_checks": validation_checks,
            "decoded_values": decoded_values,
        },
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": parser,
            "parser_version": PARSER_VERSION,
            "coverage_status": "mapped",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "reg",
            "source_hashes": source_hashes,
            "key": key,
            "hive_hint": key.split("\\", 1)[0],
            "executable_path": executable_path,
            "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
            "user_sid": user_sid,
            "timestamp": timestamp,
            "timestamp_source": timestamp_source or (execution_metadata.get("timestamp_source", "registry_value") if timestamp else ""),
            "program_name": execution_fields.get("program_name", ""),
            "publisher": execution_fields.get("publisher", ""),
            "sha1": execution_fields.get("sha1", ""),
            "file_description": execution_fields.get("file_description", ""),
            "product_name": execution_fields.get("product_name", ""),
            "amcache_evidence": amcache_entry_evidence(
                source_format="reg",
                source_key=key,
                executable_path=executable_path,
                execution_fields=execution_fields,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                decoded_values=decoded_values,
            ) if artifact_type == "amcache-entry" else {},
            "amcache_schema_profile": amcache_schema_profile(
                source_format="reg",
                timestamp_source=timestamp_source,
                validation_checks=validation_checks,
                report_grade=report_grade,
                executable_path=executable_path,
                sha1=str(execution_fields.get("sha1") or ""),
            ) if artifact_type == "amcache-entry" else {},
            "amcache_schema_version_profile": amcache_schema_version,
            "amcache_row_manifest": amcache_manifest,
            "amcache_row_manifest_hash": amcache_manifest.get("manifest_sha256", ""),
            "amcache_report_citation_manifest": amcache_report_citation_manifest(
                source_path=str(path.resolve()),
                source_hashes=source_hashes,
                source_format="reg",
                source_key=key,
                source_index=0,
                executable_path=executable_path,
                sha1_candidates=[str(execution_fields.get("sha1") or "")],
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                source_offset=0,
                row_cluster_evidence={},
                report_grade=report_grade,
            ) if artifact_type == "amcache-entry" else {},
            "shimcache_evidence": shimcache_entry_evidence(
                key=key,
                executable_path=executable_path,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                decoded_values=decoded_values,
            ) if artifact_type == "shimcache-entry" else {},
            "shimcache_layout_profile": shimcache_layout,
            "shimcache_row_manifest": shimcache_manifest,
            "shimcache_row_manifest_hash": shimcache_manifest.get("manifest_sha256", ""),
            "shimcache_execution_caveat_profile": shimcache_execution_caveat_profile(
                validation_checks=validation_checks,
                report_grade=report_grade,
                executable_path=executable_path,
                timestamp=timestamp,
            ) if artifact_type == "shimcache-entry" else {},
            "shimcache_report_citation_manifest": shimcache_report_citation_manifest(
                source_path=str(path.resolve()),
                source_hashes=file_hashes(path),
                source_format="reg",
                source_key=key,
                source_index=0,
                executable_path=executable_path,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                source_offset=0,
                cache_order=None,
                row_cluster_evidence={},
                report_grade=report_grade,
            ) if artifact_type == "shimcache-entry" else {},
            "bam_dam_evidence": bam_dam_entry_evidence(
                key=key,
                executable_path=executable_path,
                user_sid=user_sid,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                decoded_values=decoded_values,
            ) if artifact_type == "bam-entry" else {},
            "bam_dam_decode_profile": bam_dam_decode_profile(
                validation_checks=validation_checks,
                report_grade=report_grade,
                executable_path=executable_path,
                user_sid=user_sid,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
            ) if artifact_type == "bam-entry" else {},
            "bam_dam_row_manifest": bam_dam_manifest,
            "bam_dam_row_manifest_hash": bam_dam_manifest.get("manifest_sha256", ""),
            "bam_dam_report_citation_manifest": bam_dam_report_citation_manifest(
                source_path=str(path.resolve()),
                source_hashes=file_hashes(path),
                source_format="reg",
                source_key=key,
                source_index=0,
                executable_path=executable_path,
                user_sid=user_sid,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                source_offset=0,
                row_cluster_evidence={},
                report_grade=report_grade,
            ) if artifact_type == "bam-entry" else {},
            "evidence_strength": evidence_strength,
            "parser_confidence": execution_metadata.get("parser_confidence", 0.76),
            "validation_required": execution_metadata.get("validation_required", artifact_type == "shimcache-entry"),
            "validation_guidance": execution_metadata.get("validation_guidance", ""),
            "validation_checks": validation_checks,
            "execution_validation_matrix": execution_validation_matrix(validation_checks),
            "execution_report_grade_assessment": report_grade,
            "core_accuracy_gates": core_accuracy_gates,
            "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                artifact_type,
                {
                    "source_path": str(path.resolve()),
                    "source_hashes": source_hashes,
                    "source_key": key,
                    "source_index": 0,
                    "source_format": "reg",
                    "amcache_row_manifest_hash": amcache_manifest.get("manifest_sha256", ""),
                    "shimcache_row_manifest_hash": shimcache_manifest.get("manifest_sha256", ""),
                    "bam_dam_row_manifest_hash": bam_dam_manifest.get("manifest_sha256", ""),
                    "execution_validation_matrix": execution_validation_matrix(validation_checks),
                    "execution_report_grade_assessment": report_grade,
                },
            ),
            "execution_analyst_review_profile": execution_analyst_review_profile(
                artifact_type=artifact_type,
                source_format="reg",
                validation_checks=validation_checks,
                report_grade=report_grade,
                risk_flags=risk_flags,
                evidence_fields={
                    "executable_path": executable_path,
                    "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
                    "user_sid": user_sid,
                    "timestamp": timestamp,
                    "program_name": execution_fields.get("program_name", ""),
                    "publisher": execution_fields.get("publisher", ""),
                    "sha1": execution_fields.get("sha1", ""),
                    "source_key": key,
                    "decoded_values": decoded_values,
                },
            ),
            "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
            "forensic_review": build_forensic_review(
                gap_id=execution_gap_ids(artifact_type)[0] if execution_gap_ids(artifact_type) else "#7",
                artifact_goal=execution_review_goal(artifact_type),
                primary_evidence=[
                    f"path={executable_path}" if executable_path else "",
                    f"timestamp={timestamp}" if timestamp else "",
                    f"user_sid={user_sid}" if user_sid else "",
                    f"hash={execution_fields.get('sha1', '')}" if execution_fields.get("sha1") else "",
                ],
                validation_required=bool(execution_metadata.get("validation_required", artifact_type == "shimcache-entry")),
                report_grade_assessment=report_grade,
                commercial_grade_ready=bool(execution_metadata.get("commercial_grade_ready", False)),
                caveats=[str(execution_metadata.get("execution_caveat") or "")],
            ),
            "commercial_grade_ready": execution_metadata.get("commercial_grade_ready", False),
            "commercial_grade_blockers": report_grade["blockers"],
            "artifact_family": execution_metadata.get("artifact_family", ""),
            "execution_caveat": execution_metadata.get("execution_caveat", ""),
            "values": dict(sorted(decoded_values.items())),
            "risk_flags": risk_flags,
            "risk_score": min(100, len(risk_flags) * 25),
            "raw_preview": f"[{key}]",
        },
    )


def execution_artifact_metadata(artifact_type: str, key: str, values: Mapping[str, str]) -> dict[str, object]:
    if artifact_type == "amcache-entry":
        return {
            "artifact_family": "amcache",
            "parser_confidence": 0.82,
            "validation_required": True,
            "validation_guidance": "Amcache indicates program presence/install/execution-related metadata depending on source fields; validate timestamps and hashes with a dedicated parser.",
            "execution_caveat": "Amcache is not always direct proof of execution.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": ["native-amcache-schema-decoding-required", "timestamp-semantic-validation-required"],
        }
    if artifact_type == "shimcache-entry":
        return {
            "artifact_family": "shimcache",
            "parser_confidence": 0.78,
            "validation_required": True,
            "validation_guidance": "ShimCache/AppCompatCache is useful for program presence/order and sometimes timestamps, but it is not direct proof of execution.",
            "execution_caveat": "Presence in ShimCache is not proof the executable ran.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": ["native-appcompatcache-layout-decoding-required", "os-version-specific-validation-required"],
        }
    if artifact_type == "bam-entry":
        return {
            "artifact_family": "bam-dam",
            "parser_confidence": 0.86,
            "validation_required": False,
            "validation_guidance": "BAM/DAM values commonly indicate recent execution by user SID; correlate with Prefetch, SRUM, UserAssist, and event logs.",
            "execution_caveat": "BAM/DAM should be correlated with other execution artifacts for final conclusions.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": ["native-system-hive-bam-decoding-required", "broad-windows-version-validation-required"],
        }
    return {"artifact_family": artifact_type, "parser_confidence": 0.74, "validation_required": False}


def extract_execution_fields(artifact_type: str, key: str, values: Mapping[str, str]) -> dict[str, object]:
    lowered = {normalize_key(name): value for name, value in values.items()}
    if artifact_type == "amcache-entry":
        return {
            "executable_path": str(first_value(lowered, "path", "fullpath", "filepath", "filename") or ""),
            "program_name": str(first_value(lowered, "name", "programname", "filename") or display_name_for_execution_key(key)),
            "publisher": str(first_value(lowered, "publisher", "companyname", "company") or ""),
            "sha1": first_hash_value(values, 40),
            "file_description": str(first_value(lowered, "filedescription", "description") or ""),
            "product_name": str(first_value(lowered, "productname", "product") or ""),
        }
    if artifact_type == "shimcache-entry":
        return {
            "executable_path": extract_executable_path(key, values),
            "program_name": display_name_for_execution_key(extract_executable_path(key, values) or key),
            "publisher": "",
            "sha1": "",
            "file_description": "",
            "product_name": "",
        }
    return {"executable_path": extract_executable_path(key, values)}


def user_sid_from_key(key: str) -> str:
    match = re.search(r"S-\d(?:-\d+)+", key)
    return match.group(0) if match else ""


def parse_reg_value(line: str) -> tuple[str, str]:
    if line.startswith('"'):
        # Quoted value name: regedit escapes \ and " ("C:\\Users\\...", "say \"hi\""), and the
        # name itself may contain "=". Other backslashes stay literal (hand-written exports).
        chars: list[str] = []
        index = 1
        while index < len(line) and line[index] != '"':
            if line[index] == "\\" and line[index + 1 : index + 2] in ("\\", '"'):
                index += 1
            chars.append(line[index])
            index += 1
        rest = line[index + 1 :].lstrip()
        if index >= len(line) or not rest.startswith("="):
            return "", ""
        name, raw_value = "".join(chars), rest[1:]
    else:
        if "=" not in line:
            return "", ""
        raw_name, raw_value = line.split("=", 1)
        name = raw_name.strip()
    value = raw_value.strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    elif value.lower().startswith("hex(b):"):
        parsed_time = parse_timestamp_value(value)
        value = parsed_time or value
    elif value.lower().startswith("hex:"):
        value = parse_hex_bytes(value.split(":", 1)[1]).hex()
    elif value.lower().startswith("dword:"):
        try:
            value = str(int(value.split(":", 1)[1], 16))
        except ValueError:
            pass
    return name, value


def extract_executable_path(key: str, values: Mapping[str, str]) -> str:
    for name, value in values.items():
        lowered = name.lower()
        if lowered in {"path", "fullpath", "filename", "programid", "name"} and value:
            return value
        if looks_like_executable_path(name):
            return name
        if looks_like_executable_path(value):
            return value
    tail = key.rsplit("\\", 1)[-1]
    return tail if looks_like_executable_path(tail) else ""


def extract_execution_timestamp(artifact_type: str, values: Mapping[str, str]) -> tuple[str, str]:
    for name, value in values.items():
        lowered_name = name.lower()
        if artifact_type == "bam-entry" and looks_like_executable_path(name):
            parsed = parse_timestamp_value(value)
            if parsed:
                return parsed, "bam_value_filetime"
        if "time" not in lowered_name and "last" not in lowered_name and "date" not in lowered_name:
            continue
        parsed = parse_timestamp_value(value)
        if parsed:
            return parsed, lowered_name
    return "", ""
