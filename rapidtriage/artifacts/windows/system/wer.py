"""Windows Error Reporting reports and minidump headers."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.models import ArtifactRecord
from ..._walk import iter_evidence_paths
from ..common import isoformat_from_timestamp
from .constants import (
    PROVIDER_NAME,
    SYSTEM_NATIVE_CAPABILITIES,
    WER_REPORT_GRADE_BLOCKERS,
)
from .manifest import with_system_deep_parser_manifest
from .review import (
    system_commercial_uplift_evidence,
    system_core_accuracy_gates,
    system_forensic_review,
    system_report_grade_assessment,
    system_validation_matrix,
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
        candidates.extend(path for path in iter_evidence_paths(users, "Report.wer") if path.is_file() and "WER" in str(path))
    for path in sorted(set(candidates), key=lambda item: str(item).lower()):
        fields = parse_key_value_file(path, limit=None)
        stat_result = path.stat()
        normalized = normalized_wer_report(path, fields)
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="wer-report",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("wer", {
                **source_details(path, "wer"),
                "event_type": fields.get("EventType", ""),
                "application": fields.get("AppName", fields.get("FriendlyEventName", "")),
                "module": fields.get("FaultModuleName", ""),
                "bucket": fields.get("Bucket", fields.get("Response.BucketId", "")),
                **normalized,
                "fields": fields,
                # Host mtime of the acquired copy: provenance only, never an event.
                "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
                "source_hashes": {"sha256": compute_sha256(path)},
                "raw_preview": preview_text(path),
            }),
        )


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


def normalized_wer_report(path: Path, fields: dict[str, str]) -> dict[str, object]:
    signature = wer_signature_fields(fields)
    app_name = first_field(fields, "AppName", "ApplicationName") or signature.get("application_name", "") or first_field(fields, "FriendlyEventName")
    module_name = first_field(fields, "FaultModuleName", "FaultingModule") or signature.get("fault_module_name", "")
    exception_code = first_field(fields, "ExceptionCode", "Exception Code") or signature.get("exception_code", "")
    event_time_raw = first_field(fields, "EventTime", "ReportTime")
    event_time = wer_time_to_iso(event_time_raw)
    report_id = first_field(fields, "ReportIdentifier", "ReportId", "CabId") or path.parent.name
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
        "report_store": wer_report_store(path),
        "application_name": app_name,
        "application_path": first_field(fields, "ApplicationPath", "AppPath", "TargetAppId"),
        "fault_module_name": module_name,
        "fault_module_path": first_field(fields, "FaultModulePath", "ModulePath"),
        "exception_code": exception_code,
        "event_time": event_time,
        "event_time_raw": event_time_raw,
        "event_time_encoding": "filetime-utc" if event_time_raw.strip().isdigit() and int(event_time_raw.strip()) > 10_000_000_000 else "text",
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
        "validation_checks": validation_checks,
        "core_accuracy_gates": system_core_accuracy_gates(
            "wer",
            {
                "source_path": str(path.resolve()),
                "source_hashes": {"sha256": compute_sha256(path)},
                "validation_checks": validation_checks,
                "report_id": report_id,
                "problem_signature": wer_problem_signature(fields),
            },
        ),
        "system_validation_matrix": system_validation_matrix("wer", validation_checks),
        "system_report_grade_assessment": system_report_grade_assessment("wer", validation_checks),
        "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
        "commercial_uplift_evidence": system_commercial_uplift_evidence(
            "wer",
            {
                "source_path": str(path.resolve()),
                "source_hashes": {"sha256": compute_sha256(path)},
                "artifact_type": "wer-report",
                "system_validation_matrix": system_validation_matrix("wer", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("wer", validation_checks),
            },
        ),
        "forensic_review": system_forensic_review(
            "wer",
            [
                f"application={app_name}",
                f"fault_module={module_name}",
                f"exception_code={exception_code}",
                f"report_id={report_id}",
            ],
            validation_checks,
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


def wer_report_store(path: Path) -> str:
    lowered = [part.lower() for part in path.parts]
    for store in ("reportarchive", "reportqueue", "reporttemp"):
        if store in lowered:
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
            try:
                base = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
                return (base + dt.timedelta(microseconds=number // 10)).isoformat()
            except (OverflowError, ValueError):
                return ""
        return isoformat_from_timestamp(number) or ""
    try:
        parsed = dt.datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        # Text times without an offset are not documented as UTC: keep them
        # naive (timezone unknown) instead of assuming UTC or the host zone.
        return parsed.isoformat()
    return parsed.astimezone(dt.timezone.utc).isoformat()


MINIDUMP_SIGNATURE = b"MDMP"
MINIDUMP_STREAM_TYPES = {
    3: "ThreadListStream",
    4: "ModuleListStream",
    5: "MemoryListStream",
    6: "ExceptionStream",
    7: "SystemInfoStream",
    9: "Memory64ListStream",
    12: "HandleDataStream",
    14: "UnloadedModuleListStream",
    15: "MiscInfoStream",
    16: "MemoryInfoListStream",
    17: "ThreadInfoListStream",
    21: "SystemMemoryInfoStream",
    22: "ProcessVmCountersStream",
}
MINIDUMP_ARCHITECTURES = {0: "x86", 5: "arm", 6: "ia64", 9: "x64", 12: "arm64", 0xFFFF: "unknown"}
MINIDUMP_MAX_MODULES = 4096


def parse_minidump_header(data: bytes) -> dict[str, object]:
    """Decode MINIDUMP_HEADER and the core streams of a user-mode minidump.

    Shared helper (stdlib only) so every provider that emits minidump rows
    (``artifacts/memory.py``) reports the same header data. Reads only fixed
    structures; never string-scans. ``data`` may be the whole file or a
    prefix; streams outside the buffer are reported as ``out-of-buffer``.
    """
    if len(data) < 32 or data[:4] != MINIDUMP_SIGNATURE:
        return {"minidump_parse_status": "not-minidump"}
    version = read_u32_le(data, 4)
    stream_count = read_u32_le(data, 8)
    directory_rva = read_u32_le(data, 12)
    time_date_stamp = read_u32_le(data, 20)
    flags = int.from_bytes(data[24:32], "little")
    result: dict[str, object] = {
        "minidump_parse_status": "parsed",
        "minidump_version": version & 0xFFFF,
        "minidump_implementation_version": version >> 16,
        "minidump_stream_count": stream_count,
        "minidump_flags_hex": f"0x{flags:016x}",
        "minidump_time_date_stamp": time_date_stamp,
        "minidump_created_at": (UNIX_EPOCH + dt.timedelta(seconds=time_date_stamp)).isoformat() if time_date_stamp else "",
        "minidump_streams": [],
    }
    streams: list[dict[str, object]] = []
    for index in range(min(stream_count, 4096)):
        base = directory_rva + index * 12
        if base + 12 > len(data):
            result["minidump_directory_status"] = "out-of-buffer"
            break
        stream_type = read_u32_le(data, base)
        size = read_u32_le(data, base + 4)
        rva = read_u32_le(data, base + 8)
        streams.append(
            {
                "type": stream_type,
                "name": MINIDUMP_STREAM_TYPES.get(stream_type, f"stream-{stream_type}"),
                "size": size,
                "rva": rva,
                "in_buffer": rva + size <= len(data),
            }
        )
    result["minidump_streams"] = streams
    for stream in streams:
        if not stream["in_buffer"] or not stream["size"]:
            continue
        rva, size, stream_type = int(stream["rva"]), int(stream["size"]), int(stream["type"])
        if stream_type == 7 and size >= 32:
            architecture = read_u16_le(data, rva)
            major, minor, build = read_u32_le(data, rva + 8), read_u32_le(data, rva + 12), read_u32_le(data, rva + 16)
            result.update(
                {
                    "minidump_processor_architecture": MINIDUMP_ARCHITECTURES.get(architecture, f"0x{architecture:04x}"),
                    "minidump_processor_count": data[rva + 6],
                    "minidump_product_type": data[rva + 7],
                    "minidump_os_version": f"{major}.{minor}.{build}",
                    "minidump_os_platform_id": read_u32_le(data, rva + 20),
                    "minidump_csd_version": read_minidump_string(data, read_u32_le(data, rva + 24)),
                }
            )
        elif stream_type == 15 and size >= 24:
            misc_flags = read_u32_le(data, rva + 4)
            if misc_flags & 0x1:
                result["minidump_process_id"] = read_u32_le(data, rva + 8)
            if misc_flags & 0x2:
                create_time = read_u32_le(data, rva + 12)
                result["minidump_process_create_time"] = (
                    (UNIX_EPOCH + dt.timedelta(seconds=create_time)).isoformat() if create_time else ""
                )
                result["minidump_process_user_time_s"] = read_u32_le(data, rva + 16)
                result["minidump_process_kernel_time_s"] = read_u32_le(data, rva + 20)
        elif stream_type == 6 and size >= 168:
            result.update(
                {
                    "minidump_exception_thread_id": read_u32_le(data, rva),
                    "minidump_exception_code": f"0x{read_u32_le(data, rva + 8):08X}",
                    "minidump_exception_flags": read_u32_le(data, rva + 12),
                    "minidump_exception_address": f"0x{int.from_bytes(data[rva + 24 : rva + 32], 'little'):016X}",
                }
            )
        elif stream_type == 3 and size >= 4:
            result["minidump_thread_count"] = read_u32_le(data, rva)
        elif stream_type == 4 and size >= 4:
            count = read_u32_le(data, rva)
            modules: list[dict[str, object]] = []
            for module_index in range(min(count, MINIDUMP_MAX_MODULES)):
                base = rva + 4 + module_index * 108
                if base + 108 > len(data):
                    break
                version_ms = read_u32_le(data, base + 24 + 8)
                version_ls = read_u32_le(data, base + 24 + 12)
                stamp = read_u32_le(data, base + 16)
                modules.append(
                    {
                        "name": read_minidump_string(data, read_u32_le(data, base + 20)),
                        "base_of_image": f"0x{int.from_bytes(data[base : base + 8], 'little'):016X}",
                        "size_of_image": read_u32_le(data, base + 8),
                        "checksum": read_u32_le(data, base + 12),
                        # PE TimeDateStamp; reproducible Windows builds store a hash here, not a time.
                        "time_date_stamp": stamp,
                        "file_version": (
                            f"{version_ms >> 16}.{version_ms & 0xFFFF}.{version_ls >> 16}.{version_ls & 0xFFFF}"
                            if read_u32_le(data, base + 24) == 0xFEEF04BD
                            else ""
                        ),
                    }
                )
            result["minidump_module_count"] = count
            result["minidump_modules"] = modules
            result["minidump_modules_truncated"] = count > len(modules)
    return result


def read_minidump_string(data: bytes, rva: int) -> str:
    """MINIDUMP_STRING: u32 byte length + UTF-16LE buffer."""
    if not rva or rva + 4 > len(data):
        return ""
    length = read_u32_le(data, rva)
    if length > 0x10000 or rva + 4 + length > len(data):
        return ""
    return data[rva + 4 : rva + 4 + length].decode("utf-16le", errors="replace")


def read_u32_le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little") if 0 <= offset and offset + 4 <= len(data) else 0


def read_u16_le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little") if 0 <= offset and offset + 2 <= len(data) else 0


UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
