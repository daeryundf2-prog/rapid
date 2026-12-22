"""SRUM usage rows from source-tool CSV/JSON exports."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..._walk import sorted_evidence_files
from ..common import build_forensic_review
from .constants import (
    EXECUTION_NATIVE_CAPABILITIES,
    PARSER_VERSION,
    PROVIDER_NAME,
    SRUM_IMPORT_SUFFIXES,
    SUSPICIOUS_COMMAND_TERMS,
)
from .review import execution_analyst_review_profile, execution_core_accuracy_gates
from .srum_evidence import (
    srum_execution_caveat,
    srum_report_citation_manifest,
    srum_usage_evidence,
)
from .validation import execution_report_grade_assessment, execution_validation_matrix
from .values import (
    first_value,
    looks_like_executable_path,
    normalize_key,
    number_value,
    numeric_total,
)

SRUM_APP_COLUMNS = ("app", "appid", "application", "applicationname", "executable", "executablepath")
SRUM_BYTES_SENT_COLUMNS = ("bytessent", "sendbytes", "sentbytes", "networkbytessent")
# "BytesRecvd" is the column name in the SRUM Network Data Usage table itself.
SRUM_BYTES_RECEIVED_COLUMNS = ("bytesreceived", "bytesrecvd", "receivebytes", "receivedbytes", "networkbytesreceived")
SRUM_CPU_COLUMNS = ("cputime", "cpu", "cpucycletime")
SRUM_ENERGY_COLUMNS = ("energy", "energyusage", "energyusagemwh")
# Application Resource Usage table columns, each kept under its own name and
# unit: cycle counts are not CPU time, and FaceTime's unit is not asserted.
SRUM_APP_RESOURCE_COUNTERS: dict[str, tuple[str, str]] = {
    "foregroundcycletime": ("foreground_cycle_time", "cpu-cycles"),
    "backgroundcycletime": ("background_cycle_time", "cpu-cycles"),
    "facetime": ("face_time", "source-unit-unverified"),
    "foregroundcontextswitches": ("foreground_context_switches", "count"),
    "backgroundcontextswitches": ("background_context_switches", "count"),
    "foregroundbytesread": ("foreground_bytes_read", "bytes"),
    "foregroundbyteswritten": ("foreground_bytes_written", "bytes"),
    "backgroundbytesread": ("background_bytes_read", "bytes"),
    "backgroundbyteswritten": ("background_bytes_written", "bytes"),
    "foregroundnumreadoperations": ("foreground_read_operations", "count"),
    "foregroundnumwriteoperations": ("foreground_write_operations", "count"),
    "backgroundnumreadoperations": ("background_read_operations", "count"),
    "backgroundnumwriteoperations": ("background_write_operations", "count"),
    "foregroundnumberofflushes": ("foreground_flushes", "count"),
    "backgroundnumberofflushes": ("background_flushes", "count"),
}
SRUM_COUNTER_COLUMNS = (
    *SRUM_BYTES_SENT_COLUMNS,
    *SRUM_BYTES_RECEIVED_COLUMNS,
    *SRUM_CPU_COLUMNS,
    *SRUM_ENERGY_COLUMNS,
    *SRUM_APP_RESOURCE_COUNTERS,
)


def srum_export_row_has_required_columns(row: Mapping[str, object]) -> bool:
    """A path containing 'srum' is only a hint: the row itself must carry an
    application column and at least one SRUM usage counter column."""
    columns = {normalize_key(key) for key in row}
    return bool(columns.intersection(SRUM_APP_COLUMNS)) and bool(columns.intersection(SRUM_COUNTER_COLUMNS))


def collect_srum_imports(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in SRUM_IMPORT_SUFFIXES:
            continue
        if "srum" not in str(path).lower() and "srudb" not in str(path).lower():
            continue
        rows = iter_csv_rows(path) if path.suffix.lower() == ".csv" else iter_json_rows(path)
        for index, row in enumerate(rows):
            if isinstance(row, Mapping) and srum_export_row_has_required_columns(row):
                yield build_srum_record(path, row, index)


def build_srum_record(path: Path, row: Mapping[str, object], index: int) -> ArtifactRecord:
    lowered = {normalize_key(key): value for key, value in row.items()}
    app_id = str(first_value(lowered, *SRUM_APP_COLUMNS) or "")
    user = str(first_value(lowered, "user", "username", "useraccount", "sid") or "")
    timestamp = str(first_value(lowered, "timestamp", "eventtime", "starttime", "endtime", "time") or "").replace("Z", "+00:00")
    raw_counters = {
        "bytes_sent": first_value(lowered, *SRUM_BYTES_SENT_COLUMNS),
        "bytes_received": first_value(lowered, *SRUM_BYTES_RECEIVED_COLUMNS),
        "cpu_time": first_value(lowered, *SRUM_CPU_COLUMNS),
        "energy_usage": first_value(lowered, *SRUM_ENERGY_COLUMNS),
    }
    # Which source column fed each counter, so a cited value traces back to the
    # export's own column name (BytesRecvd vs BytesReceived).
    original_columns = {normalize_key(key): str(key) for key in row}
    counter_aliases = {
        "bytes_sent": SRUM_BYTES_SENT_COLUMNS,
        "bytes_received": SRUM_BYTES_RECEIVED_COLUMNS,
        "cpu_time": SRUM_CPU_COLUMNS,
        "energy_usage": SRUM_ENERGY_COLUMNS,
    }
    counter_source_columns = {
        name: next(original_columns[key] for key in aliases if lowered.get(key) not in (None, ""))
        for name, aliases in counter_aliases.items()
        if raw_counters[name] not in (None, "")
    }
    app_resource_counters: dict[str, dict[str, object]] = {}
    for column, (name, unit) in SRUM_APP_RESOURCE_COUNTERS.items():
        value = lowered.get(column)
        if value in (None, ""):
            continue
        raw_counters[name] = value
        counter_source_columns[name] = original_columns[column]
        app_resource_counters[name] = {"value": number_value(value), "unit": unit, "source_column": original_columns[column]}
    counter_presence = {name: counter_presence_state(value) for name, value in raw_counters.items()}
    bytes_sent = number_value(raw_counters["bytes_sent"])
    bytes_received = number_value(raw_counters["bytes_received"])
    bytes_total = numeric_total(bytes_sent, bytes_received)
    cpu_time = number_value(raw_counters["cpu_time"])
    energy = number_value(raw_counters["energy_usage"])
    interface_luid = str(first_value(lowered, "interfaceluid", "interface", "networkinterface") or "")
    network_profile = str(first_value(lowered, "networkprofile", "profile", "ssid") or "")
    has_network_counters = any(counter_presence[name] != "absent" for name in ("bytes_sent", "bytes_received"))
    has_resource_counters = bool(app_resource_counters) or any(
        counter_presence[name] != "absent" for name in ("cpu_time", "energy_usage")
    )
    artifact_type = "srum-network-usage" if has_network_counters else "srum-app-resource-usage"
    risk_flags = [f"suspicious-app:{term}" for term in SUSPICIOUS_COMMAND_TERMS if term.split()[0] in app_id.lower()]
    validation_checks = {
        "has_timestamp": bool(timestamp),
        "has_app_id": bool(app_id),
        "has_user": bool(user),
        "has_network_counters": has_network_counters,
        "has_resource_counters": has_resource_counters,
        "counter_fields_normalized": "invalid" not in counter_presence.values(),
        "source_tool_export_validation_required": True,
    }
    report_grade = execution_report_grade_assessment(
        execution_validation_matrix(validation_checks),
        validation_required=False,
        gap_ids=["#10"],
        extra_blockers=["source-tool-export-validation-required"],
    )
    core_accuracy_gates = execution_core_accuracy_gates(
        artifact_type,
        {
            "source_path": str(path.resolve()),
            "source_hashes": file_hashes(path),
            "source_index": index,
            "source_format": path.suffix.lower().lstrip("."),
            "app_id": app_id,
            "executable_path": app_id if looks_like_executable_path(app_id) else "",
            "user": user,
            "timestamp": timestamp,
            "bytes_sent": bytes_sent,
            "bytes_received": bytes_received,
            "energy_usage": energy,
            "cpu_time": cpu_time,
            "validation_checks": validation_checks,
        },
    )
    srum_manifest = srum_report_citation_manifest(
        source_path=str(path.resolve()),
        source_hashes=file_hashes(path),
        artifact_type=artifact_type,
        artifact_scope="source-tool-export",
        source_format=path.suffix.lower().lstrip("."),
        source_index=index,
        table_family="network-usage" if artifact_type == "srum-network-usage" else "app-resource",
        app_id=app_id,
        timestamp=timestamp,
        counters={
            "bytes_sent": bytes_sent,
            "bytes_received": bytes_received,
            "bytes_total": bytes_total,
            "cpu_time": cpu_time,
            "energy_usage": energy,
            **{name: item["value"] for name, item in app_resource_counters.items()},
        },
        source_offset=0,
        row_cluster_evidence={},
        report_grade=report_grade,
        user=user,
        interface_luid=interface_luid,
        network_profile=network_profile,
        reported_counters=[
            *(name for name, state in counter_presence.items() if state == "present"),
            *(["bytes_total"] if bytes_total != "" else []),
        ],
    )
    core_accuracy_gates = execution_core_accuracy_gates(
        artifact_type,
        {
            "source_path": str(path.resolve()),
            "source_hashes": file_hashes(path),
            "source_index": index,
            "source_format": path.suffix.lower().lstrip("."),
            "app_id": app_id,
            "executable_path": app_id if looks_like_executable_path(app_id) else "",
            "user": user,
            "timestamp": timestamp,
            "bytes_sent": bytes_sent,
            "bytes_received": bytes_received,
            "energy_usage": energy,
            "cpu_time": cpu_time,
            "validation_checks": validation_checks,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": srum_execution_caveat("source-tool-export"),
        },
    )
    details = {
        "parser": "windows-srum-import",
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "source_path": str(path.resolve()),
        "source_format": path.suffix.lower().lstrip("."),
        "source_hashes": file_hashes(path),
        "source_index": index,
        "app_id": app_id,
        "executable_path": app_id if looks_like_executable_path(app_id) else "",
        "user": user,
        "timestamp": timestamp,
        "timestamp_source": "srum_import_timestamp",
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "bytes_total": bytes_total,
        "cpu_time": cpu_time,
        "energy_usage": energy,
        "interface_luid": interface_luid,
        "network_profile": network_profile,
        "srum_counter_presence": counter_presence,
        "srum_counter_source_columns": counter_source_columns,
        "srum_app_resource_counters": app_resource_counters,
        "srum_table_family": "network-usage" if artifact_type == "srum-network-usage" else "app-resource",
        "srum_usage_evidence": srum_usage_evidence(
            artifact_type=artifact_type,
            app_id=app_id,
            user=user,
            timestamp=timestamp,
            bytes_sent=bytes_sent,
            bytes_received=bytes_received,
            cpu_time=cpu_time,
            energy=energy,
            interface_luid=interface_luid,
            network_profile=network_profile,
            counter_presence=counter_presence,
        ),
        "srum_report_citation_manifest": srum_manifest,
        "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
        "execution_caveat": srum_execution_caveat("source-tool-export"),
        "parser_confidence": 0.82,
        "evidence_strength": "application-resource-usage-indicator",
        "validation_required": False,
        "validation_checks": validation_checks,
        "execution_validation_matrix": execution_validation_matrix(validation_checks),
        "execution_report_grade_assessment": report_grade,
        "core_accuracy_gates": core_accuracy_gates,
        "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
        "execution_analyst_review_profile": execution_analyst_review_profile(
            artifact_type=artifact_type,
            source_format=path.suffix.lower().lstrip("."),
            validation_checks=validation_checks,
            report_grade=report_grade,
            risk_flags=risk_flags,
            evidence_fields={
                "app_id": app_id,
                "executable_path": app_id if looks_like_executable_path(app_id) else "",
                "user": user,
                "timestamp": timestamp,
                "bytes_total": bytes_total,
                "network_profile": network_profile,
            },
        ),
        "forensic_review": build_forensic_review(
            gap_id="#10",
            artifact_goal="SRUM source-tool usage export",
            primary_evidence=[
                f"app={app_id}" if app_id else "",
                f"timestamp={timestamp}" if timestamp else "",
                f"bytes_total={bytes_total}" if bytes_total != "" else "",
                f"user={user}" if user else "",
            ],
            validation_required=False,
            report_grade_assessment=report_grade,
            commercial_grade_ready=False,
            caveats=["Source-tool SRUM exports still require provenance validation for testimony."],
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": report_grade["blockers"],
        "risk_flags": risk_flags,
        "risk_score": min(100, len(risk_flags) * 20),
        "raw": dict(row),
        "raw_preview": json.dumps(row, ensure_ascii=False, sort_keys=True)[:2000],
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details=details,
    )


def iter_csv_rows(path: Path) -> Iterable[Mapping[str, object]]:
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            yield from csv.DictReader(handle)
    except (OSError, UnicodeError, csv.Error):
        return


def iter_json_rows(path: Path) -> Iterable[Mapping[str, object]]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, Mapping):
                yield row
        return
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return
    rows = payload if isinstance(payload, list) else payload.get("rows", []) if isinstance(payload, Mapping) else []
    for row in rows:
        if isinstance(row, Mapping):
            yield row


def counter_presence_state(value: object) -> str:
    if value is None or value == "":
        return "absent"
    return "invalid" if isinstance(number_value(value), str) else "present"
