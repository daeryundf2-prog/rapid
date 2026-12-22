"""Case-level registry summary row."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import counter_items
from .constants import (
    PARSER_VERSION,
    PROVIDER_NAME,
    REGISTRY_NATIVE_CAPABILITIES,
    REGISTRY_REPORT_GRADE_BLOCKERS,
)


def build_registry_summary(
    root: Path,
    records: Sequence[ArtifactRecord],
    *,
    key_tree_counts: Mapping[str, int] | None = None,
) -> ArtifactRecord | None:
    if not records and not key_tree_counts:
        return None
    native_facts = registry_native_summary_facts(records)
    hive_counts: Counter[str] = Counter()
    artifact_type_counts: Counter[str] = Counter()
    source_format_counts: Counter[str] = Counter()
    source_paths: set[str] = set()
    persistence_entries: list[dict[str, object]] = []
    usb_devices: list[dict[str, object]] = []
    suspicious_entries: list[dict[str, object]] = []
    hive_files: list[dict[str, object]] = []
    hive_string_hits: list[dict[str, object]] = []
    hive_cell_hits: list[dict[str, object]] = []
    key_tree_nodes: list[dict[str, object]] = []
    deleted_cell_candidates: list[dict[str, object]] = []
    key_recovery_candidates: list[dict[str, object]] = []
    value_recovery_candidates: list[dict[str, object]] = []
    user_activity_entries: list[dict[str, object]] = []
    native_report_grade_status_counts: Counter[str] = Counter()

    for record in records:
        details = record.details
        hive = str(details.get("hive_hint") or "")
        artifact_type_counts[record.artifact_type] += 1
        source_format_counts[str(details.get("source_format") or "unknown")] += 1
        if hive:
            hive_counts[hive] += 1
        source_paths.add(str(details.get("source_path") or record.path))
        if record.artifact_type == "registry-hive":
            native_header = details.get("native_header") if isinstance(details.get("native_header"), Mapping) else {}
            hive_files.append(
                {
                    "source_path": details.get("source_path", record.path),
                    "hive_name": details.get("hive_name", ""),
                    "hive_hint": hive,
                    "size": details.get("size", 0),
                    "regf_valid": native_header.get("regf_valid", False),
                    "dirty": native_header.get("dirty", False),
                    "last_written_at": native_header.get("last_written_at", ""),
                    "sha256": (details.get("source_hashes") or {}).get("sha256", "")
                    if isinstance(details.get("source_hashes"), Mapping)
                    else "",
                    "coverage_status": details.get("coverage_status", ""),
                    "hive_completeness_status": details.get("hive_completeness_status", ""),
                    "key_tree_status": details.get("key_tree_status", ""),
                }
            )
        if record.artifact_type == "registry-hive-strings":
            for item in details.get("suspicious_strings") or []:
                if isinstance(item, Mapping):
                    hive_string_hits.append({"source_path": details.get("source_path", record.path), **dict(item)})
        if record.artifact_type == "registry-hive-cell":
            cell_hit = {
                "source_path": details.get("source_path", record.path),
                "hive_hint": details.get("hive_hint", ""),
                "cell_kind": details.get("cell_kind", ""),
                "cell_offset": details.get("cell_offset", 0),
                "allocation_status": details.get("allocation_status", ""),
                "name": details.get("name", ""),
                "last_written_at": details.get("last_written_at", ""),
                "risk_flags": list(details.get("risk_flags") or []),
                "risk_score": details.get("risk_score", 0),
            }
            if cell_hit["name"] or cell_hit["risk_flags"] or cell_hit["allocation_status"] == "free-or-deleted-candidate":
                hive_cell_hits.append(cell_hit)
        if record.artifact_type == "registry-deleted-cell-candidate":
            deleted_cell_candidates.append(
                {
                    "source_path": details.get("source_path", record.path),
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
            )
        if record.artifact_type == "registry-key-tree-node":
            report_grade = (
                details.get("registry_report_grade_assessment")
                if isinstance(details.get("registry_report_grade_assessment"), Mapping)
                else {}
            )
            if report_grade:
                native_report_grade_status_counts[str(report_grade.get("status") or "unknown")] += 1
            key_tree_nodes.append(
                {
                    "source_path": details.get("source_path", record.path),
                    "hive_hint": details.get("hive_hint", ""),
                    "key_path": details.get("key_path", ""),
                    "key_path_confidence": details.get("key_path_confidence", ""),
                    "cell_offset": details.get("cell_offset", 0),
                    "parent_cell_offset": details.get("parent_cell_offset", 0),
                    "allocation_status": details.get("allocation_status", ""),
                    "value_names": list(details.get("value_names") or []),
                    "linked_subkey_count": details.get("linked_subkey_count", 0),
                    "linked_value_count": details.get("linked_value_count", 0),
                    "last_written_at": details.get("last_written_at", ""),
                    "validation_required": details.get("validation_required", False),
                    "validation_flags": list(details.get("validation_flags") or []),
                    "report_grade_status": report_grade.get("status", ""),
                }
            )
        if record.artifact_type == "registry-key-recovery-candidate":
            report_grade = (
                details.get("registry_report_grade_assessment")
                if isinstance(details.get("registry_report_grade_assessment"), Mapping)
                else {}
            )
            if report_grade:
                native_report_grade_status_counts[str(report_grade.get("status") or "unknown")] += 1
            key_recovery_candidates.append(
                {
                    "source_path": details.get("source_path", record.path),
                    "hive_hint": details.get("hive_hint", ""),
                    "key_path_candidate": details.get("key_path_candidate", ""),
                    "key_path_confidence": details.get("key_path_confidence", ""),
                    "name": details.get("name", ""),
                    "last_written_at": details.get("last_written_at", ""),
                    "cell_offset": details.get("cell_offset", 0),
                    "risk_flags": list(details.get("risk_flags") or []),
                    "validation_required": details.get("validation_required", True),
                    "report_grade_status": report_grade.get("status", ""),
                }
            )
        if record.artifact_type == "registry-value-recovery-candidate":
            report_grade = (
                details.get("registry_report_grade_assessment")
                if isinstance(details.get("registry_report_grade_assessment"), Mapping)
                else {}
            )
            if report_grade:
                native_report_grade_status_counts[str(report_grade.get("status") or "unknown")] += 1
            value_recovery_candidates.append(
                {
                    "source_path": details.get("source_path", record.path),
                    "hive_hint": details.get("hive_hint", ""),
                    "parent_key_path_candidate": details.get("parent_key_path_candidate", ""),
                    "parent_key_confidence": details.get("parent_key_confidence", ""),
                    "name": details.get("name", ""),
                    "value_type": details.get("value_type", ""),
                    "decoded_data_preview": details.get("decoded_data_preview", ""),
                    "cell_offset": details.get("cell_offset", 0),
                    "risk_flags": list(details.get("risk_flags") or []),
                    "validation_required": details.get("validation_required", True),
                    "report_grade_status": report_grade.get("status", ""),
                }
            )
        if record.artifact_type == "registry-user-activity":
            user_activity_entries.append(
                {
                    "source_path": details.get("source_path", record.path),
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
            )
        for item in details.get("persistence_values") or []:
            if isinstance(item, Mapping):
                persistence_entries.append({"key": details.get("key", ""), **dict(item)})
        usb_device = details.get("usb_device")
        if isinstance(usb_device, Mapping) and usb_device:
            usb_devices.append({"key": details.get("key", ""), **dict(usb_device)})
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

    details = {
        "parser": "windows-registry-summary",
        "parser_version": PARSER_VERSION,
        "coverage_status": "summarized",
        "reportability": "triage",
        "source_path": str(root.resolve()),
        "source_format": "summary",
        "record_count": len(records),
        "key_count": native_facts["native_key_count"]
        + sum(1 for record in records if record.artifact_type in {"registry-key", "registry-run-key", "registry-usb"}),
        "exported_key_count": sum(
            1 for record in records if record.artifact_type in {"registry-key", "registry-run-key", "registry-usb"}
        ),
        "native_key_count": native_facts["native_key_count"],
        "native_value_count": native_facts["native_value_count"],
        "hive_file_count": sum(1 for record in records if record.artifact_type == "registry-hive"),
        "hive_string_row_count": sum(1 for record in records if record.artifact_type == "registry-hive-strings"),
        "hive_cell_row_count": sum(1 for record in records if record.artifact_type == "registry-hive-cell"),
        "key_tree_node_count": sum(1 for record in records if record.artifact_type == "registry-key-tree-node")
        + sum((key_tree_counts or {}).values()),
        "key_tree_node_counts_by_hive": dict(sorted((key_tree_counts or {}).items())),
        "deleted_cell_candidate_count": sum(1 for record in records if record.artifact_type == "registry-deleted-cell-candidate"),
        "key_recovery_candidate_count": sum(1 for record in records if record.artifact_type == "registry-key-recovery-candidate"),
        "value_recovery_candidate_count": sum(1 for record in records if record.artifact_type == "registry-value-recovery-candidate"),
        "user_activity_count": sum(1 for record in records if record.artifact_type == "registry-user-activity"),
        "source_files": sorted(source_paths),
        "artifact_type_counts": counter_items(artifact_type_counts),
        "source_format_counts": counter_items(source_format_counts),
        "hive_counts": counter_items(hive_counts),
        "native_capabilities": REGISTRY_NATIVE_CAPABILITIES,
        "native_report_grade_status_counts": counter_items(native_report_grade_status_counts),
        "native_report_grade_blockers": REGISTRY_REPORT_GRADE_BLOCKERS,
        "hive_files": hive_files[:100],
        "hive_string_hits": sorted(hive_string_hits, key=lambda item: len(item.get("risk_flags", [])), reverse=True)[:100],
        "hive_cell_hits": sorted(
            hive_cell_hits,
            key=lambda item: int(item.get("risk_score") or 0),
            reverse=True,
        )[:100],
        "key_tree_nodes": sorted(
            key_tree_nodes,
            key=lambda item: (str(item.get("hive_hint") or ""), str(item.get("key_path") or "")),
        )[:100],
        "deleted_cell_candidates": sorted(
            deleted_cell_candidates,
            key=lambda item: int(item.get("risk_score") or 0),
            reverse=True,
        )[:100],
        "key_recovery_candidates": sorted(
            key_recovery_candidates,
            key=lambda item: str(item.get("key_path_candidate") or ""),
        )[:100],
        "value_recovery_candidates": sorted(
            value_recovery_candidates,
            key=lambda item: str(item.get("parent_key_path_candidate") or ""),
        )[:100],
        "user_activity_entries": sorted(
            user_activity_entries,
            key=lambda item: (str(item.get("user_activity_category") or ""), str(item.get("key") or "")),
        )[:100],
        "persistence_entries": [*persistence_entries, *native_facts["persistence_entries"]],
        "usb_devices": [*usb_devices, *native_facts["usb_devices"]],
        "computer_name": native_facts["computer_name"],
        "timezone": native_facts["timezone"],
        "current_control_set": native_facts["current_control_set"],
        "last_shutdown_at": native_facts["last_shutdown_at"],
        "os_version": native_facts["os_version"],
        "hives": native_facts["hives"],
        "transaction_log_disclosures": native_facts["transaction_log_disclosures"],
        "summary_list_limit": 100,
        "summary_list_totals": {
            "hive_string_hits": len(hive_string_hits),
            "hive_cell_hits": len(hive_cell_hits),
            "key_tree_nodes": len(key_tree_nodes) + sum((key_tree_counts or {}).values()),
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
        "suspicious_entries": sorted(
            suspicious_entries,
            key=lambda item: int(item.get("risk_score") or 0),
            reverse=True,
        )[:100],
        "summary_notes": [
            "Registry hives are walked natively from the root cell (nk/vk/lf/lh/li/ri/db, no read or cell cap); key paths use the logical mount (HKLM\\SYSTEM, HKU\\<SID>, HKU\\<SID>_Classes) and never repeat the root key name.",
            "Free (deleted) nk/vk cells are listed as recovery candidates over the whole hive; transaction logs are detected and disclosed, never replayed.",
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
        "hives": [],
        "transaction_log_disclosures": [],
        "persistence_entries": [],
        "usb_devices": [],
    }
    hives: list[dict[str, object]] = []
    disclosures: list[dict[str, object]] = []
    persistence: list[dict[str, object]] = []
    usb_devices: list[dict[str, object]] = []
    for record in records:
        details = record.details
        artifact_type = record.artifact_type
        if artifact_type == "registry-hive" and details.get("native_walk"):
            facts["native_key_count"] = int(facts["native_key_count"]) + int(details.get("key_count") or 0)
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
            if details.get("transaction_log_disclosure_status") == "newer-sequence-not-replayed":
                disclosures.append(
                    {
                        "hive_mount": details.get("hive_mount", ""),
                        "source_path": details.get("source_path", record.path),
                        "message_ko": details.get("transaction_log_disclosure", ""),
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
                for key in ("product_name", "display_version", "current_build", "edition_id", "install_date")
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
    facts["transaction_log_disclosures"] = disclosures
    facts["persistence_entries"] = persistence
    facts["usb_devices"] = usb_devices
    return facts
