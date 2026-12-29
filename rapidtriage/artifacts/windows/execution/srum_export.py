"""SRUM usage rows from source-tool CSV/JSON exports."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._export_columns import column as export_column
from ..._export_columns import export_fields
from ..._export_rows import ExportRows
from ..._places import EvidencePlaces
from ..._shared import (
    SNAPSHOT_MEMORY_LIMIT,
    hashed_source_or_refusal,
    normalize_key,
)
from ..._walk import sorted_evidence_files
from ..common import build_forensic_review
from ..row_values import first_value, split_export_time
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
from .values import looks_like_executable_path, number_value, numeric_total

# WHY: the SrumECmd export format puts the program path in ExeInfo and the SruDbIdMapTable index (e.g. 301) in AppId, so
# ExeInfo comes first and a purely numeric AppId is used only when no column names the program.
SRUM_APP_COLUMNS = ("exeinfo", "app", "appid", "application", "applicationname", "executable", "executablepath")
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
    columns = set(export_fields(row, "srum"))
    return bool(columns.intersection(SRUM_APP_COLUMNS)) and bool(columns.intersection(SRUM_COUNTER_COLUMNS))


SRUM_NAMES = ("srum", "srudb")


def _names_srum(place: str) -> bool:
    return any(name in place for name in SRUM_NAMES)


def _has_usage_columns(path: Path) -> bool:
    with path.open("rb") as stream:
        return any(map(srum_export_row_has_required_columns, ExportRows(stream, path.suffix)))


def collect_srum_imports(root: Path, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    place = EvidencePlaces(root, SRUM_NAMES, "SRUM 기록으로")
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in SRUM_IMPORT_SUFFIXES:
            continue
        if not _names_srum(place(path)):
            place.leave_out(path, lambda whole, path=path: _names_srum(whole) and _has_usage_columns(path))
            continue
        snapshot = hashed_source_or_refusal(
            PROVIDER_NAME, path, algorithms=("sha256",), memory_limit=SNAPSHOT_MEMORY_LIMIT
        )
        if isinstance(snapshot, ArtifactRecord):
            yield snapshot
            continue
        with snapshot, snapshot.open() as stream:
            rows = ExportRows(stream, path.suffix)
            for index, row in enumerate(rows):
                if srum_export_row_has_required_columns(row):
                    yield build_srum_record(path, snapshot.hashes, row, index, rows.encoding)
        error = rows.error_record(PROVIDER_NAME, path)
        if error is not None:
            yield error
    place.tell(notes)


def srum_export_counters(
    row: Mapping[str, object], lowered: Mapping[str, object]
) -> tuple[dict[str, object], dict[str, str], dict[str, dict[str, object]]]:
    """``(raw values, source column names, application resource counters)`` of one export row, by counter name."""
    raw_counters = {
        "bytes_sent": first_value(lowered, *SRUM_BYTES_SENT_COLUMNS),
        "bytes_received": first_value(lowered, *SRUM_BYTES_RECEIVED_COLUMNS),
        "cpu_time": first_value(lowered, *SRUM_CPU_COLUMNS),
        "energy_usage": first_value(lowered, *SRUM_ENERGY_COLUMNS),
    }
    # Which source column fed each counter, so a cited value traces back to the
    # export's own column name (BytesRecvd vs BytesReceived).
    original_columns = {normalize_key(key): str(key) for key in row}
    for key in row:
        if not key.isascii() and export_column(key) in SRUM_COUNTER_COLUMNS:
            original_columns.setdefault(export_column(key), key)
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
    return raw_counters, counter_source_columns, app_resource_counters


def srum_app_identity(lowered: Mapping[str, object]) -> str:
    """The first application column that names the program; a numeric SRUM id only when none does."""
    values = [str(lowered[key]) for key in SRUM_APP_COLUMNS if lowered.get(key) is not None and str(lowered[key]).strip()]
    return next((value for value in values if not value.strip().isdigit()), values[0] if values else "")


def build_srum_record(
    path: Path, source_hashes: Mapping[str, str], row: Mapping[str, object], index: int, source_encoding: str
) -> ArtifactRecord:
    source_path = str(path.resolve())
    source_format = path.suffix.lower().lstrip(".")
    lowered = export_fields(row, "srum")
    app_id = srum_app_identity(lowered)
    executable_path = app_id if looks_like_executable_path(app_id) else ""
    user_sid = str(first_value(lowered, "usersid", "sid") or "")
    user = next(
        (name for key in ("user", "username", "useraccount") if (name := str(lowered.get(key) or "")).strip()), user_sid
    )
    timestamp = str(first_value(lowered, "timestamp", "eventtime", "starttime", "endtime") or "")
    joined = split_export_time(lowered) if not timestamp else None
    timestamp = (timestamp or (joined[1] if joined else str(lowered.get("time") or ""))).replace("Z", "+00:00")
    raw_counters, counter_source_columns, app_resource_counters = srum_export_counters(row, lowered)
    counter_presence = {name: counter_presence_state(value) for name, value in raw_counters.items()}
    bytes_sent = number_value(raw_counters["bytes_sent"])
    bytes_received = number_value(raw_counters["bytes_received"])
    bytes_total = numeric_total(bytes_sent, bytes_received)
    cpu_time = number_value(raw_counters["cpu_time"])
    energy = number_value(raw_counters["energy_usage"])
    interface_luid = str(first_value(lowered, "interfaceluid", "interface", "networkinterface") or "")
    # WHY: the SrumECmd export format names the network profile (SSID) column ProfileName.
    network_profile = str(first_value(lowered, "networkprofile", "profilename", "profile", "ssid") or "")
    has_network_counters = any(counter_presence[name] != "absent" for name in ("bytes_sent", "bytes_received"))
    has_resource_counters = bool(app_resource_counters) or any(
        counter_presence[name] != "absent" for name in ("cpu_time", "energy_usage")
    )
    network = has_network_counters
    resource = has_resource_counters
    if not network and not resource:
        network = not lowered.keys().isdisjoint((*SRUM_BYTES_SENT_COLUMNS, *SRUM_BYTES_RECEIVED_COLUMNS))
        resource = not lowered.keys().isdisjoint((*SRUM_CPU_COLUMNS, *SRUM_ENERGY_COLUMNS, *SRUM_APP_RESOURCE_COUNTERS))
    if network and (not resource or has_network_counters):
        artifact_type, table_family = "srum-network-usage", "network-usage"
    elif resource and not network:
        artifact_type, table_family = "srum-app-resource-usage", "app-resource"
    else:
        # WHY: evidence: without a value in either family the table stays unknown; the row type keeps it in the tree and the timeline.
        artifact_type, table_family = "srum-app-resource-usage", "unknown"
    execution_caveat = srum_execution_caveat("source-tool-export")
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
    validation_matrix = execution_validation_matrix(validation_checks)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=False,
        gap_ids=["#10"],
        extra_blockers=["source-tool-export-validation-required"],
    )
    srum_manifest = srum_report_citation_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        artifact_type=artifact_type,
        artifact_scope="source-tool-export",
        source_format=source_format,
        source_index=index,
        table_family=table_family,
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
            "source_path": source_path,
            "source_hashes": source_hashes,
            "source_index": index,
            "source_format": source_format,
            "app_id": app_id,
            "executable_path": executable_path,
            "user": user,
            "timestamp": timestamp,
            "bytes_sent": bytes_sent,
            "bytes_received": bytes_received,
            "energy_usage": energy,
            "cpu_time": cpu_time,
            "validation_checks": validation_checks,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": execution_caveat,
        },
    )
    details = {
        "parser": "windows-srum-import",
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "source_path": source_path,
        "source_format": source_format,
        "source_encoding": source_encoding,
        "source_hashes": source_hashes,
        "source_index": index,
        "app_id": app_id,
        "executable_path": executable_path,
        "user": user,
        "user_sid": user_sid,
        "timestamp": timestamp,
        "timestamp_source": "srum_import_timestamp",
        **({"timestamp_original": joined[0]} if joined else {}),
        **({"timestamp_status": joined[2], "timestamp_timezone": "local-unknown"} if joined and joined[2] else {}),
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
        "srum_table_family": table_family,
        "srum_usage_evidence": srum_usage_evidence(
            table_family=table_family,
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
        "execution_caveat": execution_caveat,
        "parser_confidence": 0.82,
        "evidence_strength": "application-resource-usage-indicator",
        "validation_required": False,
        "validation_checks": validation_checks,
        "execution_validation_matrix": validation_matrix,
        "execution_report_grade_assessment": report_grade,
        "core_accuracy_gates": core_accuracy_gates,
        "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
        "execution_analyst_review_profile": execution_analyst_review_profile(
            artifact_type=artifact_type,
            source_format=source_format,
            validation_checks=validation_checks,
            report_grade=report_grade,
            risk_flags=risk_flags,
            evidence_fields={
                "app_id": app_id,
                "executable_path": executable_path,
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
        path=source_path,
        supported=True,
        details=details,
    )


def counter_presence_state(value: object) -> str:
    if value is None or value == "":
        return "absent"
    return "invalid" if isinstance(number_value(value), str) else "present"
