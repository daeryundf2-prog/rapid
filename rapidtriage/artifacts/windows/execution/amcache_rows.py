"""Structural Amcache.hve rows and their named fields."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping, Sequence

from ....core.evidence_json import decimal_number
from ..registry.values import filetime_to_iso_ticks, registry_unix_time_iso
from .constants import (
    AMCACHE_EXTENDED_SECTIONS,
    AMCACHE_INVENTORY_SECTIONS,
    AMCACHE_MASKED_VALUE_NAMES,
)
from .hives import decode_native_hive


def decode_amcache_schema_rows(blob: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    return decode_native_hive(blob, decode_amcache_schema_rows_native)


# WHY: format of Windows 8 to 10 1511 (Root\File, Root\Programs): the value names are hexadecimal field numbers.
AMCACHE_LEGACY_VALUE_NAMES = {
    "File": {
        "0": "ProductName",
        "1": "Publisher",
        "5": "Version",
        "6": "Size",
        "f": "LinkDate",
        "15": "LowerCaseLongPath",
        "100": "ProgramId",
        "101": "FileId",
    },
    "Programs": {"0": "Name", "1": "Version", "2": "Publisher"},
}


AMCACHE_SHA1_BYTES = 31_457_280
AMCACHE_PARTIAL_SHA1_NOTE = "파일 앞 31,457,280바이트의 SHA-1입니다. 파일이 더 커서 파일 전체의 SHA-1과 다릅니다."


def amcache_file_id_sha1(file_id: str) -> str:
    """SHA-1 of a ``FileId`` (``0000`` + 40 hexadecimal digits, or the bare digits)."""
    if not re.fullmatch(r"(?:0000)?[0-9A-Fa-f]{40}", file_id):
        return ""
    if len(file_id) == 44:
        return file_id[4:].lower()
    return file_id.lower() if len(file_id) == 40 else ""


def amcache_schema_row_fields(row: Mapping[str, object]) -> dict[str, str]:
    values = row.get("values") if isinstance(row.get("values"), Mapping) else {}
    section = str(row.get("section") or "")
    legacy_names = AMCACHE_LEGACY_VALUE_NAMES.get(section)
    if legacy_names:
        named = {name: values.get(number) for number, name in legacy_names.items()}  # type: ignore[union-attr]
        if section == "Programs":
            named["ProgramId"] = row.get("key_name")
        values = {**values, **{name: value for name, value in named.items() if value}}  # type: ignore[dict-item]
    file_id = str(values.get("FileId") or "")
    sha1 = amcache_file_id_sha1(file_id)
    size = str(values.get("Size") or "")
    # WHY: evidence semantics: Windows hashes at most this many bytes (NVISO Labs, 2022-03-07, measured on Windows 10).
    partial = bool(sha1) and section == "InventoryApplicationFile" and (decimal_number(size) or 0) > AMCACHE_SHA1_BYTES
    return {
        "executable_path": str(values.get("LowerCaseLongPath") or values.get("FullPath") or ""),
        "program_name": str(values.get("Name") or ""),
        "sha1": sha1,
        "sha1_note": AMCACHE_PARTIAL_SHA1_NOTE if partial else "",
        "file_id": file_id,
        "size_bytes": size,
        "link_date_raw": str(values.get("LinkDate") or ""),
        "product_name": str(values.get("ProductName") or ""),
        "version": str(values.get("ProductVersion") or values.get("Version") or ""),
        "publisher": str(values.get("Publisher") or ""),
        "program_id": str(values.get("ProgramId") or ""),
        "binary_type": str(values.get("BinaryType") or ""),
        "original_file_name": str(values.get("OriginalFileName") or ""),
    }


def amcache_legacy_file_times(row: Mapping[str, object]) -> dict[str, str]:
    """File system times that a Root\\File row stores as FILETIME numbers (values ``11``, ``12`` and ``17``)."""
    if row.get("section") != "File":
        return {}
    values = row.get("values") if isinstance(row.get("values"), Mapping) else {}
    values = {key: value for key, value in values.items() if key not in row.get("invalid_qwords", [])}
    return {
        "file_modified_at": filetime_to_iso_ticks(values.get("11")),  # type: ignore[union-attr]
        "file_created_at": filetime_to_iso_ticks(values.get("12")),  # type: ignore[union-attr]
        # WHY: format: most rows of a Windows 10 hive have only 17, a second last-modified time.
        "file_modified_second_at": filetime_to_iso_ticks(values.get("17")),  # type: ignore[union-attr]
    }


def amcache_us_datetime_iso(value: str) -> str:
    """``MM/DD/YYYY HH:MM:SS`` / ``MM-DD-YYYY`` Amcache strings -> ISO (UTC as recorded)."""
    text = str(value or "").strip()
    for pattern in ("%m/%d/%Y %H:%M:%S", "%m-%d-%Y", "%m/%d/%Y", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            parsed = dt.datetime.strptime(text, pattern)
        except ValueError:
            continue
        if pattern in ("%m-%d-%Y", "%m/%d/%Y"):
            return parsed.date().isoformat()
        return parsed.replace(tzinfo=dt.timezone.utc).isoformat()
    return ""


def amcache_masked_values(values: Mapping[str, object]) -> dict[str, str]:
    from ..registry import RegistryValueMap

    masked = RegistryValueMap()
    for name, value in values.items():
        text = str(value or "")
        if name.lower() in AMCACHE_MASKED_VALUE_NAMES and text and text != "#":
            text = "*****-" * 4 + text[-5:]
        masked[name] = text
    return masked  # type: ignore[return-value]


def amcache_inventory_fields(section: str, key_name: str, values: Mapping[str, str]) -> dict[str, object]:
    """Section-specific named fields plus labelled secondary timestamps for an extended inventory row."""

    def get(name: str) -> str:
        value = values.get(name)
        return "" if value is None else str(value)

    def flag(name: str) -> bool | None:
        return {"0": False, "1": True}.get(get(name))

    if section == "InventoryDriverBinary":
        link_seconds = decimal_number(get("DriverTimeStamp")) or 0
        link_time = ""
        if 0 < link_seconds < 0xFFFFFFFF:
            link_time = dt.datetime.fromtimestamp(link_seconds, tz=dt.timezone.utc).isoformat()
        return {
            "driver_path": key_name,
            "driver_name": get("DriverName"),
            "driver_version": get("DriverVersion"),
            "driver_company": get("DriverCompany"),
            "product_name": get("Product"),
            "product_version": get("ProductVersion"),
            "service": get("Service"),
            "inf": get("Inf"),
            "driver_signed": flag("DriverSigned"),
            "driver_in_box": flag("DriverInBox"),
            "driver_is_kernel_mode": flag("DriverIsKernelMode"),
            "sha1": amcache_file_id_sha1(get("DriverId")),
            "driver_last_write_time": amcache_us_datetime_iso(get("DriverLastWriteTime")),
            "driver_link_time": link_time,
        }
    if section == "InventoryDriverPackage":
        return {
            "driver_package": key_name,
            "inf": get("Inf"),
            "provider": get("Provider"),
            "driver_version": get("Version"),
            "driver_date": get("Date"),
            "device_class": get("Class"),
            "hardware_ids": get("Hwids"),
            "is_active": flag("IsActive"),
        }
    if section == "InventoryDevicePnp":
        return {
            "device_instance_id": key_name,
            "device_model": get("Model"),
            "manufacturer": get("Manufacturer"),
            "description": get("Description"),
            "device_class": get("Class"),
            "enumerator": get("Enumerator"),
            "driver_name": get("DriverName"),
            "service": get("Service"),
            "inf": get("Inf"),
            "container_id": get("ContainerId"),
            "parent_id": get("ParentId"),
            "hardware_ids": get("HWID"),
            "install_date": amcache_us_datetime_iso(get("InstallDate")),
            "first_install_date": amcache_us_datetime_iso(get("FirstInstallDate")),
            "driver_version_date": amcache_us_datetime_iso(get("DriverVerDate")),
        }
    if section == "InventoryDeviceContainer":
        return {
            "container_id": key_name,
            "model_name": get("ModelName"),
            "friendly_name": get("FriendlyName"),
            "manufacturer": get("Manufacturer"),
            "primary_category": get("PrimaryCategory"),
            "categories": get("Categories"),
            "is_connected": flag("IsConnected"),
        }
    if section == "InventoryApplicationShortcut":
        return {
            "shortcut_path": get("ShortcutPath"),
            "shortcut_target_path": get("ShortcutTargetPath"),
            "shortcut_aumid": get("ShortcutAumid"),
            "program_id": get("ShortcutProgramId"),
        }
    if section == "DeviceCensus":
        last_full_sync = decimal_number(get("lastFullSync"))
        return {
            "census_category": key_name or "(root)",
            "os_version": get("OsVersion"),
            "last_full_sync_at": filetime_to_iso_ticks(last_full_sync) if last_full_sync is not None else "",
            "os_oobe_at": amcache_us_datetime_iso(get("OSOOBEDateTime")),
        }
    return {}


def amcache_entry_cell_allocation(
    hive: object,
    ancestors: Sequence[object],
    entry: object,
    values: Sequence[object],
) -> dict[str, object]:
    """Real allocation state (cell-size sign) of an Amcache entry key, its ancestors, value list,
    value (vk) cells and data cells. Any free cell makes the row a recovery candidate."""
    value_list_allocated = (
        hive.cell_allocated(int(entry.value_list_offset or 0)) if entry.value_count else None  # type: ignore[attr-defined]
    )
    free_parent_keys = [
        {"key_name": str(key.name), "cell_offset": 4096 + int(key.offset or 0)}  # type: ignore[attr-defined]
        for key in ancestors
        if not key.allocated  # type: ignore[attr-defined]
    ]
    free_value_cells = [
        {"value_name": str(value.name), "cell_offset": 4096 + int(value.offset or 0)}  # type: ignore[attr-defined]
        for value in values
        if not value.allocated  # type: ignore[attr-defined]
    ]
    free_data_cells = [
        {"value_name": str(value.name), "cell_offset": 4096 + int(value.data_offset or 0)}  # type: ignore[attr-defined]
        for value in values
        if hive.value_data_allocated(value) is False  # type: ignore[attr-defined]
    ]
    allocated = (
        bool(entry.allocated)  # type: ignore[attr-defined]
        and value_list_allocated is not False
        and not free_parent_keys
        and not free_value_cells
        and not free_data_cells
    )
    return {
        "allocation_status": "allocated" if allocated else "free-or-deleted-candidate",
        "source": "regf-cell-size-sign",
        "key_cell_offset": 4096 + int(entry.offset or 0),  # type: ignore[attr-defined]
        "key_cell_allocated": bool(entry.allocated),  # type: ignore[attr-defined]
        "value_list_cell_allocated": value_list_allocated,
        "free_parent_key_cells": free_parent_keys,
        "free_value_cells": free_value_cells,
        "free_data_cells": free_data_cells,
    }


def decode_amcache_schema_rows_native(hive: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    from ..registry import RegistryValueMap, registry_value_text

    profile: dict[str, object] = {"decode_status": "no-key", "sections": {}, "reader": "native-regf-tree-walk"}
    rows: list[dict[str, object]] = []
    root = hive.open_key("Root")  # type: ignore[attr-defined]
    if root is None:
        profile["decode_status"] = "no-root-key"
        return rows, profile

    def entry_row(section: str, ancestors: Sequence[object], entry: object, key_name: str) -> dict[str, object] | None:
        native_values = hive.values(entry)  # type: ignore[attr-defined]
        values = RegistryValueMap(
            ((str(value.name) or "(default)"), registry_value_text(hive.value_data(value)))  # type: ignore[attr-defined]
            for value in native_values
        )
        if not values:
            return None
        allocation = amcache_entry_cell_allocation(hive, ancestors, entry, native_values)
        return {
            "section": section,
            "invalid_qwords": [str(v.name) for v in native_values if v.value_type == 11 and v.data_size != 8],
            "key_name": key_name,
            "cell_offset": 4096 + int(entry.offset or 0),  # type: ignore[attr-defined]
            "last_written_at": entry.last_written_at,  # type: ignore[attr-defined]
            "allocation_status": allocation["allocation_status"],
            "cell_allocation": allocation,
            "values": values,
        }

    free_count = 0
    for section in AMCACHE_INVENTORY_SECTIONS:
        node = hive.subkey(root, section)  # type: ignore[attr-defined]
        if node is None:
            continue
        entries = [((root, node), entry) for entry in hive.subkeys(node)]  # type: ignore[attr-defined]
        if section == "File":
            # Legacy (Windows 8) layout: Root\File\<volume GUID>\<file id>.
            entries = [((root, node, volume), entry) for _, volume in entries for entry in hive.subkeys(volume)]  # type: ignore[attr-defined]
        decoded = 0
        free_rows = 0
        for ancestors, entry in entries:
            # WHY: a file id is only unique inside its volume, so the evidence locator keeps the volume GUID key.
            key_name = "\\".join(str(key.name) for key in (*ancestors[2:], entry))
            row = entry_row(section, ancestors, entry, key_name)
            if row is None:
                continue
            decoded += 1
            free_rows += row["allocation_status"] != "allocated"
            rows.append(row)
        free_count += free_rows
        profile["sections"][section] = {  # type: ignore[index]
            "declared_subkeys": int(node.subkey_count or 0),
            "decoded_subkey_offsets": len(entries),
            "decoded_rows": decoded,
            "free_cell_candidate_rows": free_rows,
        }
    extended_count = 0
    for section in AMCACHE_EXTENDED_SECTIONS:
        node = hive.subkey(root, section)  # type: ignore[attr-defined]
        if node is None:
            continue
        entries = [((root, node), entry) for entry in hive.subkeys(node)]  # type: ignore[attr-defined]
        if section == "DeviceCensus":
            entries = [((root,), node), *entries]  # root values (lastFullSync, OsVersion) + one row per category
        decoded = 0
        free_rows = 0
        for ancestors, entry in entries:
            row = entry_row(section, ancestors, entry, "" if entry is node else str(entry.name))
            if row is None or set(row["values"]) <= {"WritePermissionsCheck", "ProviderVersion"}:  # type: ignore[arg-type]
                continue
            decoded += 1
            free_rows += row["allocation_status"] != "allocated"
            row["extended_inventory"] = True
            rows.append(row)
        extended_count += decoded
        free_count += free_rows
        profile["sections"][section] = {  # type: ignore[index]
            "declared_subkeys": int(node.subkey_count or 0),
            "decoded_subkey_offsets": len(entries),
            "decoded_rows": decoded,
            "free_cell_candidate_rows": free_rows,
            "artifact_type": AMCACHE_EXTENDED_SECTIONS[section][0],
        }
    profile["decode_status"] = "decoded" if rows else "no-decodable-rows"
    profile["schema_row_count"] = len(rows) - extended_count
    profile["extended_inventory_row_count"] = extended_count
    profile["free_cell_candidate_row_count"] = free_count
    profile["row_cap"] = None
    return rows, profile


def amcache_link_date_iso(value: str) -> str:
    """ISO text of a link date: ``MM/DD/YYYY HH:MM:SS`` text, or Unix seconds in Root\\File."""
    text = str(value or "").strip()
    if (seconds := decimal_number(text)) is not None:
        return registry_unix_time_iso(seconds)
    for pattern in ("%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return dt.datetime.strptime(text, pattern).replace(tzinfo=dt.timezone.utc).isoformat()
        except ValueError:
            continue
    return ""
