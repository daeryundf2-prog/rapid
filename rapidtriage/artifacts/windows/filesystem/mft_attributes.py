"""Decode the attributes of one $MFT FILE record."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping

from ..._shared import flag_names
from .constants import NTFS_FILE_ATTRIBUTE_NAMES
from .values import (
    FILETIME_OUT_OF_RANGE_ISO,
    align8,
    filetime_to_iso,
    int_from,
    split_mft_reference,
)

MFT_RUNLIST_PREVIEW_BYTE_LIMIT = 256
MFT_RUNLIST_PREVIEW_RUN_LIMIT = 64
MFT_ATTRIBUTE_TYPE_NAMES = {
    0x10: "$STANDARD_INFORMATION",
    0x20: "$ATTRIBUTE_LIST",
    0x30: "$FILE_NAME",
    0x40: "$OBJECT_ID",
    0x50: "$SECURITY_DESCRIPTOR",
    0x60: "$VOLUME_NAME",
    0x70: "$VOLUME_INFORMATION",
    0x80: "$DATA",
    0x90: "$INDEX_ROOT",
    0xA0: "$INDEX_ALLOCATION",
    0xB0: "$BITMAP",
    0xC0: "$REPARSE_POINT",
    0xD0: "$EA_INFORMATION",
    0xE0: "$EA",
    0x100: "$LOGGED_UTILITY_STREAM",
}
FILE_NAME_NAMESPACE_NAMES = {
    0: "POSIX",
    1: "WIN32",
    2: "DOS",
    3: "WIN32_AND_DOS",
}


def parse_mft_attributes(record_blob: bytes, first_attribute_offset: int, used_size: int) -> dict[str, object]:
    attributes: list[dict[str, object]] = []
    attribute_types: list[str] = []
    attribute_list_entries: list[dict[str, object]] = []
    file_name_entries: list[dict[str, object]] = []
    data_attributes: list[dict[str, object]] = []
    standard_information: dict[str, object] = {}
    warnings: list[str] = []
    end_marker_seen = False
    limit = used_size if first_attribute_offset < used_size <= len(record_blob) else len(record_blob)
    offset = first_attribute_offset
    seen = 0
    while offset + 8 <= limit and seen < 256:
        attribute_type = int_from(record_blob, offset, 4)
        if attribute_type == 0xFFFFFFFF:
            end_marker_seen = True
            break
        length = int_from(record_blob, offset + 4, 4)
        if length < 24:
            warnings.append(f"invalid-attribute-length:{offset}")
            break
        if offset + length > limit:
            warnings.append(f"attribute-overruns-record:{offset}")
            break
        attribute_blob = record_blob[offset : offset + length]
        parsed = parse_mft_attribute(attribute_blob, offset)
        attributes.append(parsed)
        attribute_types.append(str(parsed["attribute_type_name"]))
        if parsed["attribute_type"] == 0x10 and isinstance(parsed.get("standard_information"), Mapping):
            standard_information = dict(parsed["standard_information"])
        elif parsed["attribute_type"] == 0x20 and isinstance(parsed.get("attribute_list"), Mapping):
            attribute_list_entries.extend(list(parsed["attribute_list"].get("entries") or []))
        elif parsed["attribute_type"] == 0x30 and isinstance(parsed.get("file_name"), Mapping):
            file_name_entries.append(dict(parsed["file_name"]))
            if parsed["file_name"]["name_length"] and not parsed["file_name"]["file_name"]:
                warnings.append(f"file-name-overruns-value:{offset}")
        elif parsed["attribute_type"] == 0x80 and isinstance(parsed.get("data"), Mapping):
            data_attributes.append(dict(parsed["data"]))
        if parsed.get("resident_metadata", {}).get("value_outside_content"):
            warnings.append(f"resident-value-outside-content:{offset}")
        offset += align8(length)
        seen += 1
    if seen >= 256:
        warnings.append("attribute-iteration-limit-reached")
    return {
        "attributes": attributes,
        "attribute_types": attribute_types,
        "attribute_list_entries": attribute_list_entries,
        "standard_information": standard_information,
        "file_name_entries": file_name_entries,
        "data_attributes": data_attributes,
        "end_marker_seen": end_marker_seen,
        "warnings": warnings,
    }


def parse_mft_attribute(attribute_blob: bytes, record_relative_offset: int) -> dict[str, object]:
    attribute_type = int_from(attribute_blob, 0, 4)
    length = int_from(attribute_blob, 4, 4)
    nonresident = bool(int_from(attribute_blob, 8, 1))
    name_length = int_from(attribute_blob, 9, 1)
    name_offset = int_from(attribute_blob, 10, 2)
    name = ""
    if name_length and name_offset + name_length * 2 <= len(attribute_blob):
        name = attribute_blob[name_offset : name_offset + name_length * 2].decode("utf-16le", errors="replace")
    parsed: dict[str, object] = {
        "record_relative_offset": record_relative_offset,
        "attribute_type": attribute_type,
        "attribute_type_name": MFT_ATTRIBUTE_TYPE_NAMES.get(attribute_type, f"0x{attribute_type:08x}"),
        "length": length,
        "nonresident": nonresident,
        "name": name,
        "flags": int_from(attribute_blob, 12, 2),
        "attribute_id": int_from(attribute_blob, 14, 2),
    }
    if nonresident:
        runlist_offset = int_from(attribute_blob, 32, 2)
        runlist_blob = (
            attribute_blob[runlist_offset : min(len(attribute_blob), runlist_offset + MFT_RUNLIST_PREVIEW_BYTE_LIMIT)]
            if runlist_offset < len(attribute_blob)
            else b""
        )
        runlist_decode = decode_mft_runlist(runlist_blob)
        parsed["nonresident_metadata"] = {
            "lowest_vcn": int_from(attribute_blob, 16, 8),
            # WHY: Record format: a VCN is a signed number, and an attribute without clusters ends at VCN -1.
            "highest_vcn": (int_from(attribute_blob, 24, 8) ^ 1 << 63) - (1 << 63),
            "runlist_offset": runlist_offset,
            "compression_unit": int_from(attribute_blob, 34, 2),
            "allocated_size": int_from(attribute_blob, 40, 8),
            "real_size": int_from(attribute_blob, 48, 8),
            "initialized_size": int_from(attribute_blob, 56, 8),
            "data_runs_preview": runlist_blob[:32].hex(),
            "runlist_decode_status": runlist_decode["status"],
            "runlist_decode": runlist_decode,
        }
        if attribute_type == 0x80:
            parsed["data"] = {
                "stream_name": name,
                "resident": False,
                "allocated_size": int_from(attribute_blob, 40, 8),
                "real_size": int_from(attribute_blob, 48, 8),
                "initialized_size": int_from(attribute_blob, 56, 8),
                "runlist_offset": runlist_offset,
                "runlist_preview": list(runlist_decode["runs"]),
                "runlist_decode_status": runlist_decode["status"],
                "runlist_warning_count": len(runlist_decode["warnings"]),
                "runlist_consumed_bytes": runlist_decode["consumed_bytes"],
                "runlist_preview_bytes": runlist_decode["preview_bytes"],
                "runlist_terminator_offset": runlist_decode["terminator_offset"],
            }
        return parsed

    value_length = int_from(attribute_blob, 16, 4)
    value_offset = int_from(attribute_blob, 20, 2)
    # WHY: Record format: the value lies behind the 24-byte header of a resident attribute and behind its name.
    content_start = max(24, name_offset + name_length * 2) if name_length else 24
    outside = value_length > 0 and not content_start <= value_offset <= len(attribute_blob) - value_length
    value = b"" if outside else attribute_blob[value_offset : value_offset + value_length]
    parsed["resident_metadata"] = {
        "value_length": value_length,
        "value_offset": value_offset,
        "indexed_flag": int_from(attribute_blob, 22, 1),
        **({"value_outside_content": True} if outside else {}),
    }
    if attribute_type == 0x10:
        parsed["standard_information"] = parse_standard_information(value)
    elif attribute_type == 0x20:
        parsed["attribute_list"] = parse_attribute_list_attribute(value)
    elif attribute_type == 0x30:
        parsed["file_name"] = parse_file_name_attribute(value)
    elif attribute_type == 0x80:
        sha256 = hashlib.sha256(value).hexdigest() if value else ""
        parsed["data"] = {
            "stream_name": name,
            "resident": True,
            "resident_size": value_length,
            "sha256": sha256,
            "resident_data_hashes": {"sha256": sha256} if sha256 else {},
            "runlist_decode_status": "resident-data-no-runlist",
        }
    return parsed


def parse_attribute_list_attribute(value: bytes) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    warnings: list[str] = []
    offset = 0
    while offset + 26 <= len(value) and len(entries) < 256:
        attribute_type = int_from(value, offset, 4)
        entry_length = int_from(value, offset + 4, 2)
        name_length = int_from(value, offset + 6, 1)
        name_offset = int_from(value, offset + 7, 1)
        if attribute_type == 0 or entry_length == 0:
            break
        if entry_length < 26:
            warnings.append(f"invalid-attribute-list-entry-length:{offset}")
            break
        if offset + entry_length > len(value):
            warnings.append(f"attribute-list-entry-overruns-value:{offset}")
            break
        name = ""
        absolute_name_offset = offset + name_offset
        absolute_name_end = absolute_name_offset + name_length * 2
        if name_length and absolute_name_end <= offset + entry_length:
            name = value[absolute_name_offset:absolute_name_end].decode("utf-16le", errors="replace")
        extension_reference_raw = int_from(value, offset + 16, 8)
        entries.append(
            {
                "entry_index": len(entries),
                "entry_offset": offset,
                "attribute_type": attribute_type,
                "attribute_type_name": MFT_ATTRIBUTE_TYPE_NAMES.get(attribute_type, f"0x{attribute_type:08x}"),
                "entry_length": entry_length,
                "name": name,
                "lowest_vcn": int_from(value, offset + 8, 8),
                "extension_reference_raw": extension_reference_raw,
                "extension_reference_decoded": split_mft_reference(extension_reference_raw),
                "attribute_id": int_from(value, offset + 24, 2),
                "requires_extension_record_resolution": bool(extension_reference_raw),
            }
        )
        offset += align8(entry_length)
    if len(entries) >= 256:
        warnings.append("attribute-list-entry-limit-reached")
    return {
        "status": "decoded" if entries and not warnings else "decoded-with-warnings" if entries else "empty",
        "entries": entries,
        "entry_count": len(entries),
        "warnings": warnings,
        "resolved": False,
        "resolution_status": "extension-record-resolution-not-implemented",
    }


def decode_mft_runlist(
    blob: bytes,
    *,
    run_limit: int = MFT_RUNLIST_PREVIEW_RUN_LIMIT,
) -> dict[str, object]:
    runs: list[dict[str, object]] = []
    warnings: list[str] = []
    offset = 0
    absolute_lcn = 0
    terminator_offset: int | None = None
    preview = blob[:MFT_RUNLIST_PREVIEW_BYTE_LIMIT]
    while offset < len(preview) and len(runs) < run_limit:
        header = preview[offset]
        if header == 0:
            terminator_offset = offset
            offset += 1
            break
        length_size = header & 0x0F
        lcn_delta_size = (header >> 4) & 0x0F
        value_offset = offset + 1
        value_end = value_offset + length_size + lcn_delta_size
        if length_size == 0:
            warnings.append(f"missing-run-length-field:{offset}")
            break
        if length_size > 8 or lcn_delta_size > 8:
            warnings.append(f"oversized-run-field:{offset}")
            break
        if value_end > len(preview):
            warnings.append(f"run-overruns-preview:{offset}")
            break
        cluster_count = int.from_bytes(preview[value_offset : value_offset + length_size], "little", signed=False)
        delta_blob = preview[value_offset + length_size : value_end]
        sparse = lcn_delta_size == 0
        lcn_delta = 0 if sparse else int.from_bytes(delta_blob, "little", signed=True)
        if not sparse:
            absolute_lcn += lcn_delta
        if cluster_count == 0:
            warnings.append(f"zero-cluster-run:{offset}")
        if not sparse and absolute_lcn < 0:
            warnings.append(f"negative-absolute-lcn:{offset}")
        runs.append(
            {
                "run_index": len(runs),
                "header_offset": offset,
                "header_byte": header,
                "length_field_size": length_size,
                "lcn_delta_field_size": lcn_delta_size,
                "cluster_count": cluster_count,
                "lcn_delta": lcn_delta,
                "absolute_lcn": None if sparse else absolute_lcn,
                "sparse": sparse,
                "valid": cluster_count > 0 and (sparse or absolute_lcn >= 0),
            }
        )
        offset = value_end
    if len(runs) >= run_limit and terminator_offset is None:
        warnings.append("run-limit-reached")
    if terminator_offset is None and offset >= len(preview) and preview:
        warnings.append("runlist-terminator-not-seen-in-preview")
    if not preview:
        status = "missing"
    elif runs and not warnings:
        status = "decoded-preview"
    elif runs:
        status = "decoded-preview-with-warnings"
    else:
        status = "invalid-preview"
    return {
        "status": status,
        "runs": runs,
        "run_count": len(runs),
        "warnings": warnings,
        "terminator_offset": terminator_offset,
        "consumed_bytes": offset,
        "preview_bytes": len(preview),
        "preview_sha256": hashlib.sha256(preview).hexdigest() if preview else "",
    }


MFT_TIMESTAMP_STOMPING_FIELDS = ("created_at", "modified_at", "mft_modified_at", "accessed_at")


def mft_attribute_ticks(value: bytes, offset: int) -> dict[str, int]:
    return {field: int_from(value, offset + index * 8, 8) for index, field in enumerate(MFT_TIMESTAMP_STOMPING_FIELDS)}


def parse_standard_information(value: bytes) -> dict[str, object]:
    ticks = mft_attribute_ticks(value, 0)
    timestamps = {field: filetime_to_iso(tick) for field, tick in ticks.items()}
    file_attributes = int_from(value, 32, 4) if len(value) >= 36 else 0
    out_of_range = [name for name, text in timestamps.items() if text == FILETIME_OUT_OF_RANGE_ISO]
    return {
        "timestamps": timestamps,
        "timestamps_filetime": ticks,
        **({"timestamps_out_of_range": out_of_range} if out_of_range else {}),
        "file_attributes": file_attributes,
        "file_attribute_names": flag_names(file_attributes, NTFS_FILE_ATTRIBUTE_NAMES),
    }


def parse_file_name_attribute(value: bytes) -> dict[str, object]:
    parent_reference_raw = int_from(value, 0, 8)
    name_length = int_from(value, 64, 1)
    namespace = int_from(value, 65, 1)
    name_bytes = value[66 : 66 + name_length * 2] if 66 + name_length * 2 <= len(value) else b""
    file_attributes = int_from(value, 56, 4)
    ticks = mft_attribute_ticks(value, 8)
    return {
        "parent_reference": split_mft_reference(parent_reference_raw),
        "parent_reference_raw": parent_reference_raw,
        "timestamps": {field: filetime_to_iso(tick) for field, tick in ticks.items()},
        "timestamps_filetime": ticks,
        "allocated_size": int_from(value, 40, 8),
        "real_size": int_from(value, 48, 8),
        "file_attributes": file_attributes,
        "file_attribute_names": flag_names(file_attributes, NTFS_FILE_ATTRIBUTE_NAMES),
        "name_length": name_length,
        "namespace": FILE_NAME_NAMESPACE_NAMES.get(namespace, str(namespace)),
        "file_name": name_bytes.decode("utf-16le", errors="replace"),
    }


def mft_data_size(record: Mapping[str, object]) -> int | None:
    """Size of the unnamed ``$DATA`` stream; ``None`` when this record does not hold its first extent."""
    for item in record.get("attributes") or []:
        if item.get("attribute_type_name") != "$DATA" or item.get("name"):
            continue
        extent = item.get("nonresident_metadata")
        if extent is None:
            return int(item["resident_metadata"]["value_length"])
        # WHY: Record format: the sizes of an extent whose first VCN is not zero are not valid.
        if extent["lowest_vcn"] == 0:
            return int(extent["real_size"])
    return None
