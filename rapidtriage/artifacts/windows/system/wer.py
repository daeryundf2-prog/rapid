"""Windows Error Reporting reports and minidump headers."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.evidence_json import decimal_number
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_zeroed_start
from ..._shared import unreadable_source_record
from ..._walk import iter_evidence_paths
from ..common import isoformat_from_timestamp
from ..registry.values import filetime_to_iso_ticks
from .constants import (
    PROVIDER_NAME,
    WER_REPORT_GRADE_BLOCKERS,
)
from .manifest import with_system_deep_parser_manifest
from .review import (
    system_review_fields,
)
from .values import parse_key_value_file, preview_text, source_details

WER_ROOTS = (
    ("ProgramData", "Microsoft", "Windows", "WER"),
    ("Users",),
)


def collect_wer_reports(root: Path) -> Iterable[ArtifactRecord]:
    candidates: list[Path] = []
    programdata = root.joinpath(*WER_ROOTS[0])
    if programdata.is_dir():
        candidates.extend(path for path in iter_evidence_paths(programdata, "Report.wer") if path.is_file())
    users = root / "Users"
    if users.is_dir():
        candidates.extend(path for path in iter_evidence_paths(users, "Report.wer") if path.is_file() and "wer" in {part.casefold() for part in path.relative_to(users).parts[1:-1]})
    for path in sorted(set(candidates), key=lambda item: str(item).lower()):
        try:
            note_zeroed_start(path)
            fields = parse_key_value_file(path, limit=None)
            stat_result = path.stat()
            source_hashes = {"sha256": compute_sha256(path)}
            normalized = normalized_wer_report(path, fields, source_hashes, root=root)
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="wer-report",
                path=str(path.resolve()),
                supported=True,
                details=with_system_deep_parser_manifest("wer", {
                    **source_details(path, "wer"),
                    "event_type": fields.get("EventType", ""),
                    "application": normalized["application_name"],
                    "module": fields.get("FaultModuleName", ""),
                    "bucket": fields.get("Bucket", fields.get("Response.BucketId", "")),
                    **normalized,
                    "fields": fields,
                    # Host mtime of the acquired copy: provenance only, never an event.
                    **file_modified(path, stat_result).fields("source_file_mtime"),
                    "source_hashes": source_hashes,
                    "raw_preview": preview_text(path),
                }),
            )
        except OSError as exc:
            yield unreadable_source_record(PROVIDER_NAME, path, exc)


WER_SIGNATURE_NAMES = {
    "application_name": ("응용 프로그램 이름", "application name", "appname"),
    "application_version": ("응용 프로그램 버전", "application version", "appversion"),
    "application_timestamp": ("응용 프로그램 타임스탬프", "application timestamp", "apptimestamp"),
    "fault_module_name": ("오류 모듈 이름", "fault module name", "modname"),
    "fault_module_version": ("오류 모듈 버전", "fault module version", "modversion"),
    "fault_module_timestamp": ("오류 모듈 타임스탬프", "fault module timestamp", "modtimestamp"),
    "exception_code": ("예외 코드", "exception code"),
    "exception_offset": ("예외 오프셋", "exception offset", "offset"),
    "package_full_name": ("패키지 전체 이름", "package full name"),
}


def wer_signature_fields(fields: Mapping[str, str]) -> dict[str, str]:
    """Problem-signature values keyed by their (localized) Sig[n].Name, not by position."""
    by_name: dict[str, str] = {}
    for index in range(32):
        name = fields.get(f"Sig[{index}].Name", "").strip().lower()
        if name:
            by_name.setdefault(name, fields.get(f"Sig[{index}].Value", ""))
    result: dict[str, str] = {}
    for key, names in WER_SIGNATURE_NAMES.items():
        for name in names:
            if by_name.get(name):
                result[key] = by_name[name]
                break
    return result


def normalized_wer_report(
    path: Path, fields: dict[str, str], source_hashes: Mapping[str, object], *, root: Path
) -> dict[str, object]:
    signature = wer_signature_fields(fields)
    app_name = first_field(fields, "AppName", "ApplicationName") or signature.get("application_name", "")
    module_name = first_field(fields, "FaultModuleName", "FaultingModule") or signature.get("fault_module_name", "")
    exception_code = first_field(fields, "ExceptionCode", "Exception Code") or signature.get("exception_code", "")
    event_time_raw = first_field(fields, "EventTime", "ReportTime")
    event_time = wer_time_to_iso(event_time_raw)
    report_id = first_field(fields, "ReportIdentifier", "ReportId")
    bucket = first_field(fields, "Bucket", "Response.BucketId", "BucketId")
    validation_checks = {
        "has_event_type": bool(first_field(fields, "EventType")),
        "has_application": bool(app_name),
        "has_fault_module": bool(module_name),
        "has_exception_code": bool(exception_code),
        "has_bucket": bool(bucket),
        "has_report_identifier": bool(report_id),
        "has_event_time": bool(event_time),
        "dump_file_correlated": False,
        "cab_metadata_validated": False,
        "reportqueue_state_validated": False,
    }
    return {
        "coverage_status": "wer-key-value-normalized",
        "reportability": "triage",
        "evidence_strength": "application-fault-report",
        "parser_confidence": "high" if app_name and first_field(fields, "EventType") else "medium",
        "report_id": report_id,
        "report_store": wer_report_store(path, root),
        "application_name": app_name,
        "application_path": first_field(fields, "ApplicationPath", "AppPath"),
        "target_app_id": first_field(fields, "TargetAppId"),
        "fault_module_name": module_name,
        "fault_module_path": first_field(fields, "FaultModulePath", "ModulePath"),
        "exception_code": exception_code,
        "event_time": event_time,
        "event_time_raw": event_time_raw,
        "event_time_encoding": "filetime-utc" if (decimal_number(event_time_raw.strip()) or 0) > 10_000_000_000 else "text",
        "timestamp": event_time or "",
        "timestamp_source": "wer_event_time" if event_time else "missing_wer_event_time",
        "timestamp_kind": "event" if event_time else "",
        "upload_time": wer_time_to_iso(first_field(fields, "UploadTime")),
        "event_type_name": first_field(fields, "EventType"),
        "friendly_event_name": first_field(fields, "FriendlyEventName"),
        "signature_application_name": signature.get("application_name", ""),
        "application_version": signature.get("application_version", ""),
        "fault_module_version": signature.get("fault_module_version", ""),
        "exception_offset": signature.get("exception_offset", ""),
        "package_full_name": signature.get("package_full_name", ""),
        "loaded_module_count": sum(1 for key in fields if key.startswith("LoadedModule[")),
        "bucket_id": bucket,
        "cab_id": first_field(fields, "CabId"),
        "problem_signature": wer_problem_signature(fields),
        "validation_required": True,
        **system_review_fields(
            "wer",
            path,
            source_hashes,
            validation_checks,
            gate_evidence={},
            primary_evidence=[
                f"application={app_name}",
                f"fault_module={module_name}",
                f"exception_code={exception_code}",
                f"report_id={report_id}",
            ],
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": WER_REPORT_GRADE_BLOCKERS,
        "validation_guidance": (
            "Report.wer key/value fields are normalized for triage. Correlate dumps, ReportQueue/ReportArchive state, "
            "cab metadata, and application/event-log timelines before report-grade crash attribution."
        ),
    }


def first_field(fields: dict[str, str], *names: str) -> str:
    for name in names:
        value = fields.get(name, "")
        if value:
            return value
    return ""


def wer_problem_signature(fields: dict[str, str]) -> list[dict[str, str]]:
    signatures: list[dict[str, str]] = []
    for index in range(10):
        name = fields.get(f"Sig[{index}].Name", "")
        value = fields.get(f"Sig[{index}].Value", "")
        if name or value:
            signatures.append({"name": name, "value": value})
    return signatures


def wer_report_store(path: Path, root: Path) -> str:
    lowered = [part.lower() for part in path.relative_to(root).parts]
    for i, store in enumerate(lowered):
        if i and lowered[i-1] == "wer" and store in {"reportarchive", "reportqueue", "reporttemp"}:
            return store
    if "users" in lowered:
        return "user-wer"
    return "unknown"


def wer_time_to_iso(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    if cleaned.isdigit():
        try:
            number = int(cleaned)
        except ValueError:
            return ""
        if number > 10_000_000_000:
            stamp = filetime_to_iso_ticks(number)
            return stamp if number % 10 or "." not in stamp else stamp[:-7] + stamp[-6:]
        return isoformat_from_timestamp(number) or ""
    if len(cleaned) == 10:
        return ""
    try:
        parsed = dt.datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        # Text times without an offset are not documented as UTC: keep them
        # naive (timezone unknown) instead of assuming UTC or the host zone.
        return parsed.isoformat()
    try:
        return parsed.astimezone(dt.timezone.utc).isoformat()
    except OverflowError:
        return ""
