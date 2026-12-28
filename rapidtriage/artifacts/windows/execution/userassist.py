"""UserAssist decoding and records from NTUSER.DAT hives."""

from __future__ import annotations

import codecs
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..common import build_forensic_review
from ..registry.values import filetime_to_iso_ticks
from .constants import (
    NTUSER_HIVE_NAME,
    PARSER_VERSION,
    PROVIDER_NAME,
    USERASSIST_GUID_PATH_MAPPINGS,
    USERASSIST_METADATA_NAMES,
)
from .hives import collect_hive_records, decode_native_hive
from .validation import (
    execution_correlation_targets,
    execution_path_risk_flags,
    execution_report_grade_assessment,
    execution_risk_flags,
    execution_validation_matrix,
)
from .values import RegistryBinary, looks_like_executable_path, without_userassist_event


def userassist_reg_export_rows(guid: str, values: Mapping[str, str]) -> list[dict[str, object]]:
    """Per-value UserAssist rows of one exported ``Count`` key (``hex:`` data already joined)."""
    rows: list[dict[str, object]] = []
    for raw_name, value in values.items():
        decoded_name = decode_userassist_name(raw_name)
        if decoded_name.upper() in USERASSIST_METADATA_NAMES:
            continue
        try:
            # WHY: A literal left as "hex:..." has damaged octets; its program is still evidence, without counters.
            data = bytes.fromhex(value) if isinstance(value, RegistryBinary) else b""
        except ValueError:
            continue
        size = len(data)
        if value.lower().startswith("hex:") and value.endswith("\\"):
            for octet in value[4:-1].split(","):
                if len(octet.strip()) != 2 or not all(c in "0123456789abcdefABCDEF" for c in octet.strip()):
                    break
                size += 1
        display_name, folder_guid = resolve_userassist_known_folder(decoded_name)
        entry: dict[str, object] = {
            "guid": guid,
            "raw_value_name": raw_name,
            "decoded_name": decoded_name,
            "display_path": display_name,
            "known_folder_guid": folder_guid,
            "known_folder_resolved": bool(folder_guid),
            "value_data_size": size,
            **userassist_value_layout(data),
        }
        rows.append(entry)
    return rows


def collect_native_userassist_ntuser_hives(root: Path) -> Iterable[ArtifactRecord]:
    return collect_hive_records(root, NTUSER_HIVE_NAME, build_native_userassist_records)


def build_native_userassist_records(path: Path, *, hive: object = None) -> Iterable[ArtifactRecord]:
    if not path.is_file():
        return
    source_hashes = file_hashes(path)
    rows, _profile = decode_userassist_schema(path if hive is None else hive)
    for index, row in enumerate(rows):
        yield build_userassist_schema_entry_record(path, source_hashes, row, index)


def decode_userassist_schema(blob: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    return decode_native_hive(blob, decode_userassist_schema_native)


def build_userassist_schema_entry_record(
    path: Path,
    source_hashes: Mapping[str, str],
    row: Mapping[str, object],
    index: int,
    *,
    source_format: str = "ntuser-native-userassist-decode",
    source_key: str = "",
    user_sid: str = "",
) -> ArtifactRecord:
    display_path = str(row.get("display_path") or "")
    executable_path = without_userassist_event(display_path) if looks_like_executable_path(display_path) else ""
    timestamp = str(row.get("timestamp") or "")
    count_key = source_key or f"NTUSER\\Explorer\\UserAssist\\{row.get('guid', '')}\\Count"
    validation_checks = {
        "has_decoded_name": bool(row.get("decoded_name")),
        "has_executable_path": bool(executable_path),
        "has_run_counter": row.get("run_counter") is not None,
        "has_timestamp": bool(timestamp),
        "has_source_offset": bool(row.get("value_cell_offset")),
        "layout_recognized": row.get("layout") in {"win7-plus", "winxp"},
        "requires_correlation": True,
        "requires_second_parser_validation": True,
        "native_binary_layout_decoding_available": True,
        "correlation_targets": execution_correlation_targets("userassist-entry"),
    }
    source_path = str(path.resolve())
    validation_matrix = execution_validation_matrix(validation_checks)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#8"],
        extra_blockers=["userassist-field-semantics-validation-required"],
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="userassist-schema-entry",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-userassist-schema-entry",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-schema-decode",
            "reportability": "review",
            "source_path": source_path,
            "source_format": source_format,
            "source_hashes": dict(source_hashes),
            "source_key": count_key,
            "user_sid": user_sid,
            # Per-value identity for timeline dedupe when no hive cell offset exists (.reg exports):
            # an offset of 0 would make every value of the export one record. Not ``key_path``: that
            # names a registry key (registry-tree links, cross-tool keys), and this is a value.
            "registry_value_path": f"{count_key}\\{row.get('raw_value_name', '')}",
            "source_index": index,
            "guid": row.get("guid", ""),
            "count_key_cell_offset": row.get("count_key_cell_offset", ""),
            "value_cell_offset": row.get("value_cell_offset", ""),
            "raw_value_name": row.get("raw_value_name", ""),
            "decoded_name": row.get("decoded_name", ""),
            "executable_path": executable_path,
            "display_path": display_path,
            "layout": row.get("layout", ""),
            "layout_label": row.get("layout_label", ""),
            "known_folder_guid": row.get("known_folder_guid", ""),
            "known_folder_resolved": bool(row.get("known_folder_resolved")),
            "session_id": row.get("session_id", ""),
            "run_counter": row.get("run_counter", ""),
            **({"run_counter_raw": row["run_counter_raw"]} if "run_counter_raw" in row else {}),
            "focus_count": row.get("focus_count", ""),
            "total_focus_time_ms": row.get("total_focus_time_ms", ""),
            "timestamp": timestamp,
            "timestamp_source": "native-userassist-value-filetime" if timestamp else "not_present_in_value",
            "timestamp_label": "last_run" if timestamp else "",
            "key_last_written_at": row.get("key_last_written_at", ""),
            "value_data_size": row.get("value_data_size", 0),
            "native_binary_layout_decoding_available": True,
            "evidence_strength": "user-execution-indicator-candidate",
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
            "execution_report_grade_assessment": report_grade,
            "forensic_review": build_forensic_review(
                gap_id="#8",
                artifact_goal="UserAssist entry reconstruction",
                primary_evidence=[
                    f"path={display_path}" if display_path else "",
                    f"run_counter={row.get('run_counter', '')}",
                    f"timestamp={timestamp}" if timestamp else "",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                caveats=[
                    "UserAssist records GUI launches via Explorer; focus/run counters and timestamp semantics require trusted-tool confirmation",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": execution_risk_flags("userassist-entry", display_path, {}),
            "risk_score": min(100, len(execution_path_risk_flags(executable_path or display_path)) * 25 + 10),
            "raw_preview": display_path,
        },
    )


def decode_userassist_name(value: str) -> str:
    try:
        return codecs.decode(value, "rot_13")
    except Exception:
        return value


USERASSIST_LAYOUT_LABELS = {
    "win7-plus": "Windows 7 이상(72바이트 레코드, Windows 10/11 포함)",
    "winxp": "Windows XP/Vista(16바이트 레코드)",
    "unrecognized": "인식하지 못한 레이아웃",
}


def resolve_userassist_known_folder(name: str) -> tuple[str, str]:
    lowered = name.lower()
    for guid, mapped in USERASSIST_GUID_PATH_MAPPINGS.items():
        position = lowered.find(guid.lower())
        if position == 0 or (position > 0 and lowered[:position].startswith("ueme_") and lowered[position - 1] == ":"):
            return name[:position] + mapped + name[position + len(guid) :], guid
    return name, ""


def decode_userassist_schema_native(hive: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    profile: dict[str, object] = {"decode_status": "no-key", "count_keys_seen": 0, "reader": "native-regf-tree-walk"}
    rows: list[dict[str, object]] = []
    base = hive.open_key(r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")  # type: ignore[attr-defined]
    if base is None:
        # A partial hive can start at Explorer, but an unrelated application's
        # key of the same name is not an execution history.
        base = hive.open_key(r"Explorer\UserAssist")
        if base is None:
            root = hive.open_key("")
            if root and root.name.casefold() == "userassist":
                base = root
        profile["key_location"] = "searched" if base is not None else "not-found"
    for guid_key in hive.subkeys(base) if base is not None else []:  # type: ignore[attr-defined]
        count_key = hive.subkey(guid_key, "Count")  # type: ignore[attr-defined]
        if count_key is None:
            continue
        profile["count_keys_seen"] = int(profile["count_keys_seen"]) + 1
        for value in hive.values(count_key):  # type: ignore[attr-defined]
            raw_name = str(value.name)
            decoded_name = decode_userassist_name(raw_name)
            if decoded_name.upper() in USERASSIST_METADATA_NAMES:
                continue
            display_name, folder_guid = resolve_userassist_known_folder(decoded_name)
            data = hive.value_bytes(value)  # type: ignore[attr-defined]
            entry: dict[str, object] = {
                "guid": str(guid_key.name),
                "count_key_cell_offset": 4096 + int(count_key.offset or 0),
                "value_cell_offset": 4096 + int(value.offset or 0),
                "raw_value_name": raw_name,
                "decoded_name": decoded_name,
                "display_path": display_name,
                "known_folder_guid": folder_guid,
                "known_folder_resolved": bool(folder_guid),
                "key_last_written_at": count_key.last_written_at,
                "value_data_size": int(value.data_size or 0),
                **userassist_value_layout(data if value.value_type == 3 else b""),
                "registry_value_type": value.value_type,
            }
            rows.append(entry)
    profile["decode_status"] = "decoded" if rows else "no-decodable-rows"
    profile["schema_row_count"] = len(rows)
    return rows, profile


# WHY: value format: the Windows 2000/XP/2003 counter starts at 5, so a stored 6 is the first run
# (https://github.com/keydet89/RegRipper3.0/blob/master/plugins/userassist.pl,
# https://www.aldeid.com/wiki/Windows-userassist-keys). A stored value below 5 has no documented meaning.
USERASSIST_XP_COUNTER_START = 5


def userassist_value_layout(data: bytes) -> dict[str, object]:
    """Counters and last-run FILETIME of one UserAssist ``Count`` value (Win7+ 72-byte or XP 16-byte)."""
    if len(data) == 72:
        fields: dict[str, object] = {
            "layout": "win7-plus",
            "session_id": int.from_bytes(data[0:4], "little"),
            "run_counter": int.from_bytes(data[4:8], "little"),
            "focus_count": int.from_bytes(data[8:12], "little"),
            "total_focus_time_ms": int.from_bytes(data[12:16], "little"),
            "timestamp": filetime_to_iso_ticks(int.from_bytes(data[60:68], "little")),
        }
    elif len(data) == 16:
        raw_counter = int.from_bytes(data[4:8], "little")
        fields = {
            "layout": "winxp",
            "session_id": int.from_bytes(data[0:4], "little"),
            "run_counter": raw_counter - USERASSIST_XP_COUNTER_START if raw_counter >= USERASSIST_XP_COUNTER_START else None,
            "run_counter_raw": raw_counter,
            "timestamp": filetime_to_iso_ticks(int.from_bytes(data[8:16], "little")),
        }
    else:
        fields = {"layout": "unrecognized", "run_counter": None}
    fields["layout_label"] = USERASSIST_LAYOUT_LABELS.get(str(fields["layout"]), "")
    return fields
