"""Shell Link (MS-SHLLINK) decoder."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..._shared import file_hashes, filetime_to_iso, flag_names
from ..common import build_forensic_review
from .constants import (
    JUMPLIST_CAPABILITIES,
    LNK_CLSID,
    LNK_EXTRA_DATA_SIGNATURES,
    LNK_FILE_ATTRIBUTE_NAMES,
    LNK_FLAG_NAMES,
    LNK_HEADER_SIZE,
    MAX_LNK_EXTRA_DATA_BLOCKS,
    MAX_LNK_SHELL_ITEMS,
    STRING_DATA_FIELDS,
)
from .link_info import parse_lnk_link_info
from .lnk_review import (
    lnk_analyst_review_profile,
    lnk_commercial_uplift_evidence,
    lnk_core_accuracy_gates,
    lnk_metadata_depth_manifest,
    lnk_target_context_citation_profile,
)
from .property_store import parse_lnk_property_store_data_block
from .report_grade import recent_report_grade_assessment, recent_validation_matrix
from .values import (
    UUID_NODE_MAC_CANDIDATE,
    decode_destlist_hostname,
    decode_lnk_ansi_exact,
    extract_windows_paths,
    filetime_100ns_fields,
    format_guid_le,
    read_c_string,
    read_u16,
    read_u32,
    read_u64,
    uuid_v1_node,
    uuid_v1_time,
)


def parse_lnk_metadata(path: Path, artifact_type: str = "recent-shortcut") -> dict[str, object]:
    try:
        data = path.read_bytes()
    except OSError:
        return {"lnk_parse_status": "read-error"}
    source_hashes = file_hashes(path)
    source_path = str(path.resolve())
    metadata = parse_lnk_metadata_from_bytes(data)
    metadata["source_path"] = source_path
    metadata["source_hashes"] = source_hashes
    metadata["artifact_type"] = artifact_type
    if metadata.get("lnk_parse_status") == "parsed":
        if lnk_structural_length(data) is None:
            metadata["lnk_incomplete"] = True
        citation_profile = lnk_target_context_citation_profile(metadata)
        metadata["lnk_target_context_citation_profile"] = citation_profile
        metadata["lnk_target_context_citation_profile_hash"] = citation_profile["profile_sha256"]
    metadata["core_accuracy_gates"] = lnk_core_accuracy_gates(metadata)
    if metadata.get("lnk_parse_status") == "parsed":
        metadata["commercial_uplift_evidence"] = lnk_commercial_uplift_evidence(metadata)
        metadata["lnk_analyst_review_profile"] = lnk_analyst_review_profile(metadata)
        metadata["lnk_metadata_depth_manifest"] = lnk_metadata_depth_manifest(metadata)
        metadata["lnk_metadata_depth_manifest_hash"] = metadata["lnk_metadata_depth_manifest"]["manifest_sha256"]
    return metadata


def resolve_lnk_target_path(
    link_info: Mapping[str, object],
    relative_path: str,
    id_list_path: str,
    environment_target: str,
    link_flag_names: Sequence[str],
) -> tuple[str, str]:
    """The link's target path and the structure it was read from (``""`` when none names one).

    A path found only by scanning the bytes (``embedded_paths``) can be the icon, the working folder or an argument."""
    link_info_path = str(link_info.get("full_path") or "")
    link_info_source = f"link-info:{link_info.get('full_path_source', '')}"
    # WHY: format: an ID list that starts at a drive is the absolute path; RELATIVE_PATH only means something from the link's
    # own folder and stays in ``relative_path``. The suffix of a LinkInfo whose base path is lost is only a part of the path.
    candidates = [(link_info_path, link_info_source), (id_list_path, "link-target-id-list"), (relative_path, "string-data:relative-path")]
    # WHY: evidence: undecodable units of a path show as U+FFFD, so a complete path of another structure names the target first.
    if link_info.get("full_path_source") == "common-path-suffix-only" or link_info.get("parse_status") == "invalid-path-utf16":
        candidates[:2] = reversed(candidates[:2])
    target_path, source = next(((path, source) for path, source in candidates if path), ("", ""))
    # WHY: The MS-SHLLINK specification (§§2.1.1, 2.5.4) identifies the stored target.
    # A path scan can pick the working directory, and expanding variables would use the analyst's host.
    if (
        environment_target
        and "HasExpString" in link_flag_names
        and "DisableLinkPathTracking" not in link_flag_names
        and (not target_path or "PreferEnvironmentPath" in link_flag_names)
    ):
        return environment_target, "extra-data:environment-variable"
    return target_path, source


def parse_lnk_metadata_from_bytes(data: bytes) -> dict[str, object]:
    embedded_paths = extract_windows_paths(data)
    if len(data) < LNK_HEADER_SIZE or data[:4] != b"\x4c\x00\x00\x00" or data[4:20] != LNK_CLSID:
        return {
            "lnk_parse_status": "unsupported-header",
            "target_path": "",
            "embedded_paths": embedded_paths,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": ["native Shell Link header validation failed"],
        }

    link_flags = read_u32(data, 0x14)
    link_flag_names = flag_names(link_flags, LNK_FLAG_NAMES)
    file_attributes = read_u32(data, 0x18)
    shell_item_metadata = parse_lnk_shell_item_metadata(data, link_flags)
    string_data, string_offset, truncated_strings = parse_lnk_string_data(data, link_flags)
    link_info = parse_lnk_link_info(data, link_flags)
    extra_data_blocks, tracker_data = parse_lnk_extra_data(data, string_offset)
    property_store_blocks = [
        block["property_store_data"]
        for block in extra_data_blocks
        if isinstance(block.get("property_store_data"), dict)
    ]
    id_list_path, id_list_complete = lnk_id_list_path(data, link_flags)
    environment_target = next(
        (str(block["environment_target"]) for block in extra_data_blocks if block.get("environment_target")), ""
    )
    target_path, target_path_source = resolve_lnk_target_path(
        link_info,
        "" if "relative_path" in truncated_strings else string_data.get("relative_path", ""),
        id_list_path if id_list_complete else "",
        environment_target,
        link_flag_names,
    )
    paths = sorted({item for item in [target_path, *embedded_paths] if item})
    created_filetime = read_u64(data, 0x1C)
    accessed_filetime = read_u64(data, 0x24)
    modified_filetime = read_u64(data, 0x2C)
    created_at = filetime_to_iso(created_filetime)
    accessed_at = filetime_to_iso(accessed_filetime)
    modified_at = filetime_to_iso(modified_filetime)
    validation_checks = {
        "has_valid_header": True,
        "has_target_path": bool(target_path),
        "has_timestamps": bool(created_at or accessed_at or modified_at),
        "has_link_info": bool(link_info),
        "has_shell_item_idlist": bool(shell_item_metadata.get("items")),
        "has_tracker_data": bool(tracker_data),
        "has_property_store_data_block": bool(property_store_blocks),
        "extra_data_block_count": len(extra_data_blocks),
        "full_property_store_decode_available": False,
    }
    validation_matrix = recent_validation_matrix(validation_checks)
    report_grade = recent_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#17"],
        blockers=[
            "full-shell-item-property-store-decoding-required",
            "tracker-data-known-answer-corpus-validation-required",
        ],
    )
    return {
        "lnk_parse_status": "parsed",
        **({"lnk_incomplete": True} if "path_raw_hex" in link_info or any("path_raw_hex" in block for block in extra_data_blocks) else {}),
        "lnk_header_size": read_u32(data, 0),
        "link_flags": link_flags,
        "link_flag_names": link_flag_names,
        "file_attributes": file_attributes,
        "file_attribute_names": flag_names(file_attributes, LNK_FILE_ATTRIBUTE_NAMES),
        "target_is_directory": bool(file_attributes & 0x10),
        "target_created_at": created_at,
        "target_accessed_at": accessed_at,
        "target_modified_at": modified_at,
        # Every FILETIME tick (the ISO text above stops at microseconds).
        **filetime_100ns_fields("target_created_at", created_filetime),
        **filetime_100ns_fields("target_accessed_at", accessed_filetime),
        **filetime_100ns_fields("target_modified_at", modified_filetime),
        "target_file_size": read_u32(data, 0x34),
        "show_command": read_u32(data, 0x3C),
        "hot_key": read_u16(data, 0x40),
        "target_path": target_path,
        "target_path_source": target_path_source,
        **({} if id_list_complete else {"id_list_partial_path": id_list_path}),
        "volume_serial_number": link_info.get("volume_serial_number", ""),
        "drive_type": link_info.get("drive_type", ""),
        "drive_type_name": link_info.get("drive_type_name", ""),
        "volume_label": link_info.get("volume_label", ""),
        "local_base_path": link_info.get("local_base_path", ""),
        "common_path_suffix": link_info.get("common_path_suffix", ""),
        "net_name": link_info.get("net_name", ""),
        "device_name": link_info.get("device_name", ""),
        "tracker_machine_id": tracker_data.get("machine_id", ""),
        "tracker_droid_file_mac_address": tracker_data.get("droid_file_mac_address", ""),
        "known_folder_ids": [
            {"id": block.get("known_folder_id", ""), "name": block.get("known_folder_name", "")}
            for block in extra_data_blocks
            if block.get("known_folder_id")
        ],
        "environment_target": environment_target,
        "embedded_paths": paths,
        "description": string_data.get("description", ""),
        "relative_path": string_data.get("relative_path", ""),
        "working_dir": string_data.get("working_dir", ""),
        "command_line_arguments": string_data.get("command_line_arguments", ""),
        "icon_location": string_data.get("icon_location", ""),
        "link_info": link_info,
        "shell_item_metadata": shell_item_metadata,
        "extra_data_blocks": extra_data_blocks,
        "tracker_data": tracker_data,
        "property_store_blocks": property_store_blocks,
        "string_data_offset": string_offset,
        # WHY: evidence completeness: a string cut by the file end is not the stored path or argument list.
        "string_data_truncated_fields": truncated_strings,
        "validation_checks": validation_checks,
        "core_accuracy_gates": lnk_core_accuracy_gates(
            {
                "validation_checks": validation_checks,
                "target_path": target_path,
                "working_dir": string_data.get("working_dir", ""),
                "command_line_arguments": string_data.get("command_line_arguments", ""),
                "link_info": link_info,
                "tracker_data": tracker_data,
                "property_store_blocks": property_store_blocks,
                "target_created_at": created_at,
                "target_accessed_at": accessed_at,
                "target_modified_at": modified_at,
                "link_flag_names": link_flag_names,
                "source_path": "",
                "source_hashes": {},
            }
        ),
        "recent_validation_matrix": validation_matrix,
        "recent_report_grade_assessment": report_grade,
        "recent_native_capabilities": JUMPLIST_CAPABILITIES,
        "forensic_review": build_forensic_review(
            gap_id="#17",
            artifact_goal="Shell Link target, timestamps, LinkInfo, StringData, ExtraData and tracker evidence",
            primary_evidence=[
                f"target_path={target_path}",
                f"embedded_paths={len(paths)}",
                f"extra_data_blocks={len(extra_data_blocks)}",
                f"tracker_present={bool(tracker_data)}",
                f"property_store_blocks={len(property_store_blocks)}",
            ],
            validation_required=True,
            report_grade_assessment=report_grade,
            blockers=report_grade["blockers"],
            caveats=[
                "Full shell item property-store semantics and broad known-answer validation are still required.",
                "Use target timestamps as link metadata, not proof that the target file currently exists.",
            ],
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": report_grade["blockers"],
    }


def lnk_id_list_path(data: bytes, link_flags: int) -> tuple[str, bool]:
    """``(absolute target path, whether the list was read to its end)`` from the LinkTargetIDList
    (drive volume item + file entries).

    Used when LinkInfo is absent. The path is ``""`` unless the list starts at a drive letter and
    every following item is a file-system entry with a decodable name.
    """
    if not (link_flags & 0x00000001) or len(data) < LNK_HEADER_SIZE + 2:
        return "", True
    from ..shellbags import decode_shell_item_entry

    end = LNK_HEADER_SIZE + 2 + read_u16(data, LNK_HEADER_SIZE)
    if end > len(data):
        return "", True
    offset = LNK_HEADER_SIZE + 2
    parts: list[str] = []
    while offset + 2 <= end and len(parts) < MAX_LNK_SHELL_ITEMS:
        size = read_u16(data, offset)
        if size == 0:
            break
        if size < 3 or offset + size > end:
            return "", True
        entry = decode_shell_item_entry(data[offset : offset + size])
        kind = str(entry.get("item_kind") or "")
        name = str(entry.get("name") or "")
        offset += size
        if not parts:
            if kind == "root":
                continue  # "My Computer" root before the drive
            if kind != "volume" or not re.fullmatch(r"[A-Za-z]:\\", name):
                return "", True
            parts.append(name)
            continue
        if kind not in {"file", "directory"} or not name or name.startswith("<") or re.search(r"[\x00-\x1f]", name):
            return "", True
        parts.append(name)
    if len(parts) < 2:
        return "", True
    more = offset + 2 <= end and read_u16(data, offset) != 0
    return parts[0] + "\\".join(parts[1:]), not more


def parse_lnk_shell_item_metadata(data: bytes, link_flags: int) -> dict[str, object]:
    if not (link_flags & 0x00000001):
        return {"parse_status": "not-present", "items": []}
    offset = LNK_HEADER_SIZE
    id_list_size = read_u16(data, offset)
    end = offset + 2 + id_list_size
    if id_list_size <= 0 or end > len(data):
        return {"parse_status": "invalid-idlist", "declared_size": id_list_size, "items": []}
    item_offset = offset + 2
    items: list[dict[str, object]] = []
    while item_offset + 2 <= end and len(items) < MAX_LNK_SHELL_ITEMS:
        item_size = read_u16(data, item_offset)
        if item_size == 0:
            break
        if item_size < 2 or item_offset + item_size > end:
            return {
                "parse_status": "truncated-item",
                "declared_size": id_list_size,
                "items": items,
            }
        item_data = data[item_offset : item_offset + item_size]
        items.append(
            {
                "index": len(items),
                "offset": item_offset,
                "size": item_size,
                "type_hint": shell_item_type_hint(item_data[2] if len(item_data) > 2 else 0),
                "embedded_paths": extract_windows_paths(item_data),
            }
        )
        item_offset += item_size
    more = item_offset + 2 <= end and read_u16(data, item_offset) != 0
    return {
        "parse_status": "item-limit-reached" if more else "parsed",
        "declared_size": id_list_size,
        "item_count": len(items),
        "items": items,
    }


def parse_lnk_extra_data(data: bytes, offset: int) -> tuple[list[dict[str, object]], dict[str, object]]:
    blocks: list[dict[str, object]] = []
    tracker_data: dict[str, object] = {}
    while offset + 4 <= len(data) and len(blocks) < MAX_LNK_EXTRA_DATA_BLOCKS:
        block_size = read_u32(data, offset)
        if block_size < 4:
            # TerminalBlock (size < 4) ends the ExtraData section.
            break
        if block_size < 8 or offset + block_size > len(data):
            blocks.append(
                {
                    "offset": offset,
                    "size": block_size,
                    "signature": "",
                    "type": "InvalidExtraDataBlock",
                    "parse_status": "truncated-or-invalid-size",
                }
            )
            break
        signature = read_u32(data, offset + 4)
        block_data = data[offset : offset + block_size]
        block_type = LNK_EXTRA_DATA_SIGNATURES.get(signature, "UnknownExtraDataBlock")
        block_summary: dict[str, object] = {
            "index": len(blocks),
            "offset": offset,
            "size": block_size,
            "signature": f"0x{signature:08X}",
            "type": block_type,
            "parse_status": "parsed-known" if signature in LNK_EXTRA_DATA_SIGNATURES else "parsed-unknown",
        }
        if signature == 0xA0000003:
            tracker_data = parse_lnk_tracker_data_block(block_data)
            block_summary["tracker_data"] = tracker_data
        elif signature == 0xA0000009:
            block_summary["property_store_data"] = parse_lnk_property_store_data_block(block_data)
        elif signature == 0xA000000B and block_size >= 0x1C:
            folder_id = format_guid_le(block_data[8:24])
            block_summary["known_folder_id"] = folder_id
            block_summary["known_folder_name"] = KNOWN_FOLDER_NAMES.get(folder_id.lower(), "")
            block_summary["known_folder_idlist_offset"] = read_u32(block_data, 24)
        elif signature == 0xA0000005 and block_size >= 0x10:
            block_summary["special_folder_id"] = read_u32(block_data, 8)
            block_summary["special_folder_idlist_offset"] = read_u32(block_data, 12)
        elif signature in (0xA0000001, 0xA0000007, 0xA0000006) and block_size >= 0x314:
            ansi_value = read_c_string(block_data, 8, "lnk-ansi")
            unicode_value = read_c_string(block_data, 268, "utf-16le", damaged=block_summary)
            key = {0xA0000001: "environment_target", 0xA0000007: "icon_environment_target", 0xA0000006: "darwin_data"}[signature]
            if "path_raw_hex" not in block_summary:
                block_summary[key] = unicode_value or ansi_value
        blocks.append(block_summary)
        offset += block_size
    return blocks, tracker_data


def lnk_structural_length(data: bytes) -> int | None:
    """Byte length of the Shell Link starting at ``data[0]``: header, IDList, LinkInfo,
    StringData and ExtraData through the TerminalBlock; ``None`` when the structure overruns
    the buffer or never terminates."""
    if len(data) < LNK_HEADER_SIZE:
        return None
    _strings, offset, _truncated = parse_lnk_string_data(data, read_u32(data, 0x14))
    for _ in range(MAX_LNK_EXTRA_DATA_BLOCKS + 1):
        if offset + 4 > len(data):
            return None
        block_size = read_u32(data, offset)
        if block_size < 4:
            return offset + 4
        if block_size < 8 or offset + block_size > len(data):
            return None
        offset += block_size
    return None


KNOWN_FOLDER_NAMES = {
    "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
    "fdd39ad0-238f-46af-adb4-6c85480369c7": "Documents",
    "374de290-123f-4565-9164-39c4925e467b": "Downloads",
    "33e28130-4e1e-4676-835a-98395c3bc3bb": "Pictures",
    "4bd8d571-6d19-48d3-be97-422220080e43": "Music",
    "18989b1d-99b5-455b-841c-ab7c74e4ddfc": "Videos",
    "905e63b6-c1bf-494e-b29c-65b732d3d21a": "ProgramFiles",
    "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e": "ProgramFilesX86",
    "1ac14e77-02e7-4e5d-b744-2eb1ae5198b7": "System",
    "f38bf404-1d43-42f2-9305-67de0b28fc23": "Windows",
    "a77f5d77-2e2b-44c3-a6a2-aba601054a51": "Programs",
    "625b53c3-ab48-4ec1-ba1f-a1ef4146fc19": "StartMenu",
    "8983036c-27c0-404b-8f08-102d10dcfd74": "SendTo",
    "ae50c081-ebd2-438a-8655-8a092e34987a": "Recent",
    "5e6c858f-0e22-4760-9afe-ea3317b67173": "Profile",
    "3eb685db-65f9-4cf6-a03a-e3ef65729f3d": "RoamingAppData",
    "f1b32785-6fba-4fcf-9d55-7b8e7f157091": "LocalAppData",
    "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97": "ProgramData",
    "c4aa340d-f20f-4863-afef-f87ef2e6ba25": "PublicDesktop",
    "ed4824af-dce4-45a8-81e2-fc7965083634": "PublicDocuments",
    "1777f761-68ad-4d8a-87bd-30b759fa33dd": "Favorites",
}


def parse_lnk_tracker_data_block(block_data: bytes) -> dict[str, object]:
    # NetBIOS machine name in the writer's ANSI code page (cp949 on Korean systems: 진료실1),
    # decoded exactly like DestList hostnames.
    machine_id, machine_id_encoding = (
        decode_destlist_hostname(block_data[0x10:0x20]) if len(block_data) >= 0x20 else ("", "empty")
    )
    droid_file = format_guid_le(block_data[0x30:0x40])
    birth_droid_file = format_guid_le(block_data[0x50:0x60])
    droid_node, droid_node_kind = uuid_v1_node(block_data[0x30:0x40])
    birth_node, birth_node_kind = uuid_v1_node(block_data[0x50:0x60])
    return {
        "parse_status": "parsed-candidate" if len(block_data) >= 0x60 else "truncated-candidate",
        "machine_id": machine_id,
        "machine_id_encoding": machine_id_encoding,
        "droid_volume_identifier": format_guid_le(block_data[0x20:0x30]),
        "droid_file_identifier": droid_file,
        "birth_droid_volume_identifier": format_guid_le(block_data[0x40:0x50]),
        "birth_droid_file_identifier": birth_droid_file,
        "droid_file_mac_address": droid_node if droid_node_kind == UUID_NODE_MAC_CANDIDATE else "",
        "droid_file_node": droid_node,
        "droid_file_node_kind": droid_node_kind,
        "droid_file_timestamp": uuid_v1_time(block_data[0x30:0x40]),
        "birth_droid_file_mac_address": birth_node if birth_node_kind == UUID_NODE_MAC_CANDIDATE else "",
        "birth_droid_file_node": birth_node,
        "birth_droid_file_node_kind": birth_node_kind,
        "birth_droid_file_timestamp": uuid_v1_time(block_data[0x50:0x60]),
        "validation_status": "candidate-requires-known-answer-corpus",
    }


def shell_item_type_hint(value: int) -> str:
    if (value & 0x70) == 0x30:
        return "file-system"
    if (value & 0x70) == 0x20:
        return "volume"
    if (value & 0x70) == 0x40:
        return "network"
    return f"unknown-0x{value:02X}"


def parse_lnk_string_data(data: bytes, link_flags: int) -> tuple[dict[str, str], int, list[str]]:
    """``(strings by field, offset after them, fields whose string runs past the data)``."""
    offset = LNK_HEADER_SIZE
    if link_flags & 0x00000001:
        id_list_size = read_u16(data, offset)
        offset += 2 + id_list_size
    if link_flags & 0x00000002:
        link_info_size = read_u32(data, offset)
        offset += link_info_size
    strings: dict[str, str] = {}
    truncated: list[str] = []
    is_unicode = bool(link_flags & 0x00000080)
    for flag, name in STRING_DATA_FIELDS:
        if not (link_flags & flag):
            continue
        if offset + 2 + read_u16(data, offset) * (2 if is_unicode else 1) > len(data):
            truncated.append(name)
        value, offset = read_lnk_counted_string(data, offset, is_unicode)
        strings[name] = value
    return strings, offset, truncated


def read_lnk_counted_string(data: bytes, offset: int, is_unicode: bool) -> tuple[str, int]:
    if offset + 2 > len(data):
        return "", len(data)
    char_count = read_u16(data, offset)
    offset += 2
    byte_count = char_count * 2 if is_unicode else char_count
    raw = data[offset : offset + byte_count]
    # WHY: evidence of padding: arguments pushed out of view with leading white space keep that white space.
    text = raw.decode("utf-16le", errors="replace") if is_unicode else decode_lnk_ansi_exact(raw)
    return text.rstrip("\x00"), min(len(data), offset + byte_count)
