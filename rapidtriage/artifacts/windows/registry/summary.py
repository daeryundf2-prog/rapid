"""Case-level registry summary row."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.report_grade import as_mapping
from ..._shared import counter_items
from .constants import (
    MAX_COMPONENTS_RECOVERY_CELLS,
    PARSER_VERSION,
    PROVIDER_NAME,
    REGISTRY_NATIVE_CAPABILITIES,
    REGISTRY_REPORT_GRADE_BLOCKERS,
)
from .hive_rows import IN_LOG

SUMMARY_LIST_LIMIT = 100
RECOVERY_ROW_TYPES = frozenset(
    {"registry-deleted-cell-candidate", "registry-key-recovery-candidate", "registry-value-recovery-candidate"}
)
RECOVERY_SUMMARY_FIELDS = (
    "source_path",
    "source_format",
    "hive_hint",
    "cell_kind",
    "cell_offset",
    "name",
    "last_written_at",
    "value_type",
    "decoded_data_preview",
    "key_path_candidate",
    "key_path_confidence",
    "parent_key_path_candidate",
    "parent_key_confidence",
    "risk_flags",
    "risk_score",
    "validation_required",
)
EXPORT_KEY_TYPES = ("registry-key", "registry-run-key", "registry-usb")


def registry_summary_input(record: ArtifactRecord) -> ArtifactRecord:
    """``record`` as the summary keeps it: a deleted cell row with only the fields the summary reads.

    WHY: evidence of a Windows 7 COMPONENTS hive has over 100,000 deleted cells at about 8 KB per row, so keeping
    whole rows until the last hive takes more than 1.5 GB.
    """
    if record.artifact_type not in RECOVERY_ROW_TYPES:
        return record
    details = {field: record.details[field] for field in RECOVERY_SUMMARY_FIELDS if field in record.details}
    assessment = as_mapping(record.details.get("registry_report_grade_assessment"))
    if assessment:
        details["registry_report_grade_assessment"] = {"status": assessment.get("status")}
    return ArtifactRecord(record.provider, record.artifact_type, record.path, record.supported, details)


def build_registry_summary(
    root: Path,
    records: Sequence[ArtifactRecord],
    *,
    key_tree_counts: Mapping[str, int] | None = None,
    export_depth: Sequence[Mapping[str, object]] = (),
) -> ArtifactRecord | None:
    """Summary of ``records``; key-tree rows are not passed, only counted per hive in ``key_tree_counts``."""
    if not records and not key_tree_counts:
        return None
    native_facts = registry_native_summary_facts(records)
    key_tree_counts = key_tree_counts or {}
    hive_counts: Counter[str] = Counter()
    artifact_type_counts: Counter[str] = Counter()
    source_format_counts: Counter[str] = Counter()
    source_paths: set[str] = set()
    persistence_entries: list[dict[str, object]] = []
    usb_devices: list[dict[str, object]] = []
    suspicious_entries: list[dict[str, object]] = []
    hive_string_hits: list[dict[str, object]] = []
    rows: dict[str, list[dict[str, object]]] = {artifact_type: [] for artifact_type in SUMMARY_ROW_BUILDERS}
    report_grade_status_counts: Counter[str] = Counter()

    for record in records:
        details = record.details
        artifact_type_counts[record.artifact_type] += 1
        source_format_counts[str(details.get("source_format") or "unknown")] += 1
        hive = str(details.get("hive_hint") or "")
        if hive:
            hive_counts[hive] += 1
        source_paths.add(str(details.get("source_path") or record.path))
        if record.artifact_type == "registry-hive-strings":
            for item in details.get("suspicious_strings") or []:
                if isinstance(item, Mapping):
                    hive_string_hits.append({"source_path": details.get("source_path", record.path), **item})
        elif record.artifact_type in {"registry-key-recovery-candidate", "registry-value-recovery-candidate"}:
            report_grade = as_mapping(details.get("registry_report_grade_assessment"))
            if report_grade:
                report_grade_status_counts[str(report_grade.get("status") or "unknown")] += 1
        build_row = SUMMARY_ROW_BUILDERS.get(record.artifact_type)
        if build_row is not None:
            rows[record.artifact_type].append({"source_path": details.get("source_path", record.path), **build_row(details)})
        for item in details.get("persistence_values") or []:
            if isinstance(item, Mapping):
                persistence_entries.append({"key": details.get("key", ""), **item})
        usb_device = details.get("usb_device")
        if isinstance(usb_device, Mapping) and usb_device:
            usb_devices.append({"key": details.get("key", ""), **usb_device})
        if details.get("risk_flags"):
            suspicious_entries.append(
                {
                    "key": details.get("key", ""),
                    "artifact_type": record.artifact_type,
                    "risk_flags": list(details.get("risk_flags") or []),
                    "risk_score": details.get("risk_score", 0),
                    "source_path": details.get("source_path", record.path),
                }
            )

    exported_key_count = sum(artifact_type_counts[artifact_type] for artifact_type in EXPORT_KEY_TYPES)
    key_tree_node_count = sum(key_tree_counts.values())
    deleted_cell_candidates = rows["registry-deleted-cell-candidate"]
    key_recovery_candidates = rows["registry-key-recovery-candidate"]
    value_recovery_candidates = rows["registry-value-recovery-candidate"]
    user_activity_entries = rows["registry-user-activity"]
    details = {
        "parser": "windows-registry-summary",
        "parser_version": PARSER_VERSION,
        "coverage_status": "summarized",
        "reportability": "triage",
        "source_path": str(root.resolve()),
        "source_format": "summary",
        "record_count": len(records),
        "key_count": native_facts["native_key_count"] + exported_key_count,
        "exported_key_count": exported_key_count,
        "native_key_count": native_facts["native_key_count"],
        "native_value_count": native_facts["native_value_count"],
        "hive_file_count": artifact_type_counts["registry-hive"],
        "hive_string_row_count": artifact_type_counts["registry-hive-strings"],
        "hive_cell_row_count": 0,
        "key_tree_node_count": key_tree_node_count,
        "key_tree_node_counts_by_hive": dict(sorted(key_tree_counts.items())),
        "deleted_cell_candidate_count": artifact_type_counts["registry-deleted-cell-candidate"],
        "key_recovery_candidate_count": artifact_type_counts["registry-key-recovery-candidate"],
        "deleted_cell_found_count": native_facts["deleted_cell_found_count"],
        "deleted_cell_row_limits": native_facts["deleted_cell_row_limits"],
        "value_recovery_candidate_count": artifact_type_counts["registry-value-recovery-candidate"],
        "user_activity_count": artifact_type_counts["registry-user-activity"],
        "source_files": sorted(source_paths),
        "artifact_type_counts": counter_items(artifact_type_counts),
        "source_format_counts": counter_items(source_format_counts),
        "hive_counts": counter_items(hive_counts),
        "native_capabilities": REGISTRY_NATIVE_CAPABILITIES,
        "native_report_grade_status_counts": counter_items(report_grade_status_counts),
        "native_report_grade_blockers": REGISTRY_REPORT_GRADE_BLOCKERS,
        "hive_files": rows["registry-hive"][:SUMMARY_LIST_LIMIT],
        "hive_string_hits": sorted(hive_string_hits, key=lambda item: len(item.get("risk_flags", [])), reverse=True)[
            :SUMMARY_LIST_LIMIT
        ],
        "hive_cell_hits": [],
        "key_tree_nodes": [],
        "deleted_cell_candidates": _highest_risk(deleted_cell_candidates),
        "key_recovery_candidates": sorted(
            key_recovery_candidates,
            key=lambda item: str(item.get("key_path_candidate") or ""),
        )[:SUMMARY_LIST_LIMIT],
        "value_recovery_candidates": sorted(
            value_recovery_candidates,
            key=lambda item: str(item.get("parent_key_path_candidate") or ""),
        )[:SUMMARY_LIST_LIMIT],
        "user_activity_entries": sorted(
            user_activity_entries,
            key=lambda item: (str(item.get("user_activity_category") or ""), str(item.get("key") or "")),
        )[:SUMMARY_LIST_LIMIT],
        "persistence_entries": [*persistence_entries, *native_facts["persistence_entries"]],
        "usb_devices": [*usb_devices, *native_facts["usb_devices"]],
        "computer_name": native_facts["computer_name"],
        "timezone": native_facts["timezone"],
        "current_control_set": native_facts["current_control_set"],
        "last_shutdown_at": native_facts["last_shutdown_at"],
        "os_version": native_facts["os_version"],
        "hives": native_facts["hives"],
        "transaction_log_disclosures": native_facts["transaction_log_disclosures"],
        "reg_export_depth": [dict(item) for item in export_depth],
        "summary_list_limit": SUMMARY_LIST_LIMIT,
        "summary_list_totals": {
            "hive_string_hits": len(hive_string_hits),
            "hive_cell_hits": 0,
            "key_tree_nodes": key_tree_node_count,
            "deleted_cell_candidates": len(deleted_cell_candidates),
            "key_recovery_candidates": len(key_recovery_candidates),
            "value_recovery_candidates": len(value_recovery_candidates),
            "user_activity_entries": len(user_activity_entries),
            "suspicious_entries": len(suspicious_entries),
        },
        "cap_disclosure": (
            "요약 목록(hive_string_hits·key_tree_nodes·deleted_cell_candidates·recovery·user_activity_entries·"
            "suspicious_entries)은 미리보기로 최대 100개만 담고 총계는 summary_list_totals에 기록합니다. "
            "persistence_entries·usb_devices·hives는 전수입니다. 하이브 키/값 해석에는 읽기·셀 상한이 없습니다."
        ),
        "suspicious_entries": _highest_risk(suspicious_entries),
        "summary_notes": [
            "Registry hives are walked natively from the root cell (nk/vk/lf/lh/li/ri/db, no read or cell cap); key paths use the logical mount (HKLM\\SYSTEM, HKU\\<SID>, HKU\\<SID>_Classes) and never repeat the root key name.",
            "Free (deleted) nk/vk cells are listed as recovery candidates over the whole hive; a COMPONENTS hive lists at most "
            f"{MAX_COMPONENTS_RECOVERY_CELLS:,} cells and deleted_cell_row_limits has the number found; transaction logs are detected and disclosed, never replayed.",
            "Run-key command hints are triage pivots, not proof that a program executed.",
        ],
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="registry-summary",
        path=str(root.resolve()),
        supported=True,
        details=details,
    )


def _highest_risk(rows: Sequence[Mapping[str, object]]) -> list[Mapping[str, object]]:
    return sorted(rows, key=lambda item: int(item.get("risk_score") or 0), reverse=True)[:SUMMARY_LIST_LIMIT]


def _hive_row(details: Mapping[str, object]) -> dict[str, object]:
    native_header = as_mapping(details.get("native_header"))
    return {
        "hive_name": details.get("hive_name", ""),
        "hive_hint": str(details.get("hive_hint") or ""),
        "size": details.get("size", 0),
        "regf_valid": native_header.get("regf_valid", False),
        "dirty": native_header.get("dirty", False),
        "last_written_at": native_header.get("last_written_at", ""),
        "sha256": as_mapping(details.get("source_hashes")).get("sha256", ""),
        "coverage_status": details.get("coverage_status", ""),
        "hive_completeness_status": details.get("hive_completeness_status", ""),
        "key_tree_status": details.get("key_tree_status", ""),
    }


def _deleted_cell_row(details: Mapping[str, object]) -> dict[str, object]:
    return {
        "hive_hint": details.get("hive_hint", ""),
        "cell_kind": details.get("cell_kind", ""),
        "cell_offset": details.get("cell_offset", 0),
        "name": details.get("name", ""),
        "last_written_at": details.get("last_written_at", ""),
        "value_type": details.get("value_type", ""),
        "risk_flags": list(details.get("risk_flags") or []),
        "risk_score": details.get("risk_score", 0),
        "validation_required": details.get("validation_required", True),
    }


def _key_recovery_row(details: Mapping[str, object]) -> dict[str, object]:
    return {
        "hive_hint": details.get("hive_hint", ""),
        "key_path_candidate": details.get("key_path_candidate", ""),
        "key_path_confidence": details.get("key_path_confidence", ""),
        "name": details.get("name", ""),
        "last_written_at": details.get("last_written_at", ""),
        "cell_offset": details.get("cell_offset", 0),
        "risk_flags": list(details.get("risk_flags") or []),
        "validation_required": details.get("validation_required", True),
        "report_grade_status": as_mapping(details.get("registry_report_grade_assessment")).get("status", ""),
    }


def _value_recovery_row(details: Mapping[str, object]) -> dict[str, object]:
    return {
        "hive_hint": details.get("hive_hint", ""),
        "parent_key_path_candidate": details.get("parent_key_path_candidate", ""),
        "parent_key_confidence": details.get("parent_key_confidence", ""),
        "name": details.get("name", ""),
        "value_type": details.get("value_type", ""),
        "decoded_data_preview": details.get("decoded_data_preview", ""),
        "cell_offset": details.get("cell_offset", 0),
        "risk_flags": list(details.get("risk_flags") or []),
        "validation_required": details.get("validation_required", True),
        "report_grade_status": as_mapping(details.get("registry_report_grade_assessment")).get("status", ""),
    }


def _user_activity_row(details: Mapping[str, object]) -> dict[str, object]:
    return {
        "source_format": details.get("source_format", ""),
        "coverage_status": details.get("coverage_status", ""),
        "hive_hint": details.get("hive_hint", ""),
        "user_hive_scope": details.get("user_hive_scope", ""),
        "user_activity_category": details.get("user_activity_category", ""),
        "activity_label": details.get("activity_label", ""),
        "key": details.get("key", details.get("string_value", "")),
        "value_names": list(details.get("value_names") or []),
        "risk_flags": list(details.get("risk_flags") or []),
        "validation_required": details.get("validation_required", False),
    }


SUMMARY_ROW_BUILDERS = {
    "registry-hive": _hive_row,
    "registry-deleted-cell-candidate": _deleted_cell_row,
    "registry-key-recovery-candidate": _key_recovery_row,
    "registry-value-recovery-candidate": _value_recovery_row,
    "registry-user-activity": _user_activity_row,
}


SERVICE_PROCESS_TYPES = {0x10, 0x20, 0x50, 0x60, 0x110, 0x120}


def registry_native_summary_facts(records: Sequence[ArtifactRecord]) -> dict[str, object]:
    """Report-facing facts (computer name, TZ, CCS, USB, persistence) from native plugin rows."""
    facts: dict[str, object] = {
        "native_key_count": 0,
        "native_value_count": 0,
        "computer_name": "",
        "timezone": {},
        "current_control_set": "",
        "last_shutdown_at": "",
        "os_version": {},
        "deleted_cell_found_count": 0,
        "deleted_cell_row_limits": [],
        "hives": [],
        "transaction_log_disclosures": [],
        "persistence_entries": [],
        "usb_devices": [],
    }
    hives: list[dict[str, object]] = []
    row_limits: list[dict[str, object]] = []
    disclosures: list[dict[str, object]] = []
    persistence: list[dict[str, object]] = []
    usb_devices: list[dict[str, object]] = []
    for record in records:
        details = record.details
        artifact_type = record.artifact_type
        if artifact_type == "registry-hive" and details.get("native_walk"):
            facts["native_key_count"] = int(facts["native_key_count"]) + int(details.get("key_count") or 0)
            walk = as_mapping(details["native_walk"])
            found = int(walk.get("free_cell_candidate_count") or 0)
            facts["deleted_cell_found_count"] = int(facts["deleted_cell_found_count"]) + found
            if details.get("deleted_cell_rows_truncated"):
                row_limits.append(
                    {
                        "source_path": details.get("source_path", record.path),
                        "found": found,
                        "shown": walk.get("free_cell_shown_count"),
                        "message_ko": details.get("deleted_cell_row_disclosure", ""),
                    }
                )
            facts["native_value_count"] = int(facts["native_value_count"]) + int(details.get("value_count") or 0)
            hives.append(
                {
                    "source_path": details.get("source_path", record.path),
                    "hive_name": details.get("hive_name", ""),
                    "hive_mount": details.get("hive_mount", ""),
                    "root_key_name": details.get("root_key_name", ""),
                    "key_count": details.get("key_count", 0),
                    "value_count": details.get("value_count", 0),
                    "key_tree_status": details.get("key_tree_status", ""),
                    "coverage_status": details.get("coverage_status", ""),
                    "hive_completeness_status": details.get("hive_completeness_status", ""),
                    "transaction_log_status": details.get("transaction_log_disclosure_status", ""),
                }
            )
            if details.get("transaction_log_disclosure_status") in {
                "newer-sequence-not-replayed",
                "dirty-hive-log-not-replayed",
                IN_LOG,
            }:
                disclosures.append(
                    {
                        "hive_mount": details.get("hive_mount", ""),
                        "source_path": details.get("source_path", record.path),
                        "message_ko": details.get("transaction_log_disclosure", ""),
                        "keys_not_read": details.get("transaction_log_disclosure_status") == IN_LOG,
                    }
                )
        elif artifact_type == "windows-computer-name" and not facts["computer_name"]:
            facts["computer_name"] = str(details.get("computer_name") or details.get("active_computer_name") or "")
        elif artifact_type == "windows-timezone" and not facts["timezone"]:
            facts["timezone"] = {
                "time_zone_key_name": details.get("time_zone_key_name", ""),
                "time_zone_label_ko": details.get("time_zone_label_ko", ""),
                "standard_name": details.get("standard_name", ""),
                "bias_minutes": details.get("bias_minutes"),
                "active_time_bias_minutes": details.get("active_time_bias_minutes"),
                "utc_offset": details.get("utc_offset", ""),
                "utc_offset_minutes": details.get("utc_offset_minutes"),
                "source_key": details.get("key_path", ""),
            }
        elif artifact_type == "windows-control-set" and not facts["current_control_set"]:
            facts["current_control_set"] = str(details.get("current_control_set") or "")
            facts["last_shutdown_at"] = str(details.get("last_shutdown_at") or "")
        elif artifact_type == "windows-os-version" and not facts["os_version"]:
            facts["os_version"] = {
                key: details.get(key)
                for key in ("os_name", "product_name", "display_version", "current_build", "edition_id", "install_date")
            }
        elif artifact_type == "registry-persistence-entry":
            persistence.append(
                {
                    "category": details.get("persistence_category", ""),
                    "key": details.get("key_path", ""),
                    "value_name": details.get("value_name", ""),
                    "command": details.get("command", ""),
                    "key_last_written_at": details.get("key_last_written_at", ""),
                    "user_sid": details.get("user_sid", ""),
                    "risk_flags": list(details.get("risk_flags") or []),
                }
            )
        elif artifact_type == "windows-service-config" and details.get("autostart"):
            if details.get("service_type") in SERVICE_PROCESS_TYPES:
                persistence.append(
                    {
                        "category": "service",
                        "key": details.get("key_path", ""),
                        "value_name": details.get("service_name", ""),
                        "command": details.get("image_path", ""),
                        "service_dll": details.get("service_dll", ""),
                        "start_label": details.get("start_label", ""),
                        "key_last_written_at": details.get("key_last_written_at", ""),
                        "risk_flags": list(details.get("risk_flags") or []),
                    }
                )
        elif artifact_type == "windows-usb-device":
            usb_devices.append(
                {
                    "key": details.get("key_path", ""),
                    "vendor": details.get("vendor", ""),
                    "product": details.get("product", ""),
                    "friendly_name": details.get("friendly_name", ""),
                    "serial_number": details.get("serial_number", ""),
                    "serial_hint": details.get("serial_number", ""),
                    "vid": details.get("vid", ""),
                    "pid": details.get("pid", ""),
                    "first_install_at": details.get("first_install_at", ""),
                    "last_arrival_at": details.get("last_arrival_at", ""),
                    "last_removal_at": details.get("last_removal_at", ""),
                    "drive_letters": list(details.get("drive_letters") or []),
                    "volume_guids": list(details.get("volume_guids") or []),
                }
            )
    facts["hives"] = hives
    facts["deleted_cell_row_limits"] = row_limits
    facts["transaction_log_disclosures"] = disclosures
    facts["persistence_entries"] = persistence
    facts["usb_devices"] = usb_devices
    return facts
