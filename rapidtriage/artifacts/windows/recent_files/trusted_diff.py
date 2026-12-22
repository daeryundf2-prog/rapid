"""Row-level diff of LNK and Jump List output against trusted parsers."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .constants import JUMPLIST_TRUSTED_TOOLS, LNK_TRUSTED_TOOLS


def build_jumplist_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_jumplist_diff_payload(
        index_jumplist_rows(rapid_rows),
        index_jumplist_rows(trusted_rows),
        trusted_tool=trusted_tool,
    )


def build_lnk_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_lnk_diff_payload(index_lnk_rows(rapid_rows), index_lnk_rows(trusted_rows), trusted_tool=trusted_tool)


def index_lnk_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        payload = lnk_diff_row_payload(row)
        link_info = payload.get("link_info") if isinstance(payload.get("link_info"), Mapping) else {}
        tracker = payload.get("tracker_data") if isinstance(payload.get("tracker_data"), Mapping) else {}
        property_store_blocks = payload.get("property_store_blocks")
        first_property_store = (
            property_store_blocks[0]
            if isinstance(property_store_blocks, Sequence)
            and not isinstance(property_store_blocks, (str, bytes, bytearray))
            and property_store_blocks
            and isinstance(property_store_blocks[0], Mapping)
            else {}
        )

        target = normalized_diff_value(
            first_alias(payload, "target_path", "target", "local_base_path", "path", "targetpath")
            or first_alias(link_info, "local_base_path", "local_base_path_unicode", "common_path_suffix")
        )
        working_dir = normalized_diff_value(first_alias(payload, "working_dir", "working_directory"))
        arguments = normalized_diff_value(first_alias(payload, "command_line_arguments", "arguments", "commandlinearguments"))
        key = target or normalized_diff_value(first_alias(payload, "source_path", "entry_name", "filename"))
        if not key:
            continue
        indexed[key] = {
            "target_path": target,
            "working_dir": working_dir,
            "arguments": arguments,
            "created": normalized_diff_value(first_alias(payload, "target_created_at", "created", "creation_time", "creationtime")),
            "accessed": normalized_diff_value(first_alias(payload, "target_accessed_at", "accessed", "accessed_time", "accesstime")),
            "modified": normalized_diff_value(first_alias(payload, "target_modified_at", "modified", "modified_time", "modifiedtime")),
            "description": normalized_diff_value(first_alias(payload, "description", "name")),
            "relative_path": normalized_diff_value(first_alias(payload, "relative_path", "relativepath")),
            "icon_location": normalized_diff_value(first_alias(payload, "icon_location", "iconlocation")),
            "link_flags": normalized_diff_list(first_alias(payload, "link_flag_names", "link_flags", "flags")),
            "file_attributes": normalized_diff_list(first_alias(payload, "file_attribute_names", "file_attributes", "attributes")),
            "target_file_size": normalized_int_text(first_alias(payload, "target_file_size", "file_size", "filesize")),
            "show_command": normalized_int_text(first_alias(payload, "show_command", "showcommand")),
            "hot_key": normalized_int_text(first_alias(payload, "hot_key", "hotkey")),
            "link_info_local_base_path": normalized_diff_value(
                first_alias(link_info, "local_base_path", "localbasepath")
                or first_alias(payload, "local_base_path", "localbasepath")
            ),
            "link_info_common_path_suffix": normalized_diff_value(
                first_alias(link_info, "common_path_suffix", "commonpathsuffix")
                or first_alias(payload, "common_path_suffix", "commonpathsuffix")
            ),
            "tracker_machine": normalized_diff_value(
                first_alias(payload, "machine_id", "tracker_machine_id")
                or first_alias(tracker, "machine_id", "tracker_machine_id")
            ),
            "tracker_droid_file": normalized_diff_value(
                first_alias(payload, "droid_file_identifier")
                or first_alias(tracker, "droid_file_identifier", "droid_file")
            ),
            "tracker_birth_droid_file": normalized_diff_value(
                first_alias(payload, "birth_droid_file_identifier")
                or first_alias(tracker, "birth_droid_file_identifier", "birth_droid_file")
            ),
            "property_store_paths": normalized_diff_list(
                first_alias(payload, "property_store_paths", "property_store_embedded_paths")
                or first_alias(first_property_store, "embedded_paths", "path")
            ),
            "property_store_strings": normalized_diff_list(
                first_alias(payload, "property_store_strings", "string_candidates")
                or first_alias(first_property_store, "string_candidates", "strings")
            ),
        }
    return indexed


def lnk_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def build_lnk_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in LNK_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({"lnk_key": key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "lnk-trusted-parser-diff-v1",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-lnk-output-as-final",
            "blockers": [] if status == "pass" else ["lnk-trusted-parser-diff-required"],
        },
    }


def index_jumplist_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for candidate in jumplist_diff_candidate_rows(row):
            app_id = normalized_diff_value(first_alias(candidate, "application_id_hash", "appid", "app_id", "application_id"))
            entry_id = normalized_int_text(
                first_alias(
                    candidate,
                    "entry_id",
                    "entry_number",
                    "destlist_entry_id",
                    "destlist_entry_index_candidate",
                    "stream_path",
                    "entrynumber",
                    "index",
                )
            )
            target_path = normalized_diff_value(
                first_alias(candidate, "target_path", "destlist_path_candidate", "path_candidate", "path", "file_path", "filename")
            )
            stream_path = normalized_diff_value(first_alias(candidate, "stream_path", "stream", "lnk_stream", "stream_name"))
            entry_offset = normalized_int_text(
                first_alias(candidate, "destlist_entry_offset_candidate", "entry_offset", "destlist_entry_offset", "offset")
            )
            key = jumplist_diff_key(app_id=app_id, entry_id=entry_id, target_path=target_path, stream_path=stream_path, entry_offset=entry_offset)
            if not key:
                continue
            indexed[key] = {
                "application_id_hash": app_id,
                "entry_id": entry_id,
                "stream_path": stream_path,
                "target_path": target_path,
                "timestamp": normalized_diff_value(
                    first_alias(
                        candidate,
                        "timestamp",
                        "last_modified",
                        "last_accessed",
                        "accessed_at",
                        "last_access_time",
                        "lastaccesstime",
                    )
                ),
                "mru": normalized_diff_value(first_alias(candidate, "mru", "rank", "pin_status", "pinned")),
                "entry_offset": entry_offset,
                "hostname": normalized_diff_list(
                    first_alias(candidate, "hostname", "host_name", "machine_id", "destlist_hostname_candidates", "hostname_candidates")
                ),
                "validation_status": normalized_diff_value(
                    first_alias(candidate, "destlist_validation_status", "validation_status", "entry_validation_status")
                ),
            }
    return indexed


def jumplist_diff_candidate_rows(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = jumplist_diff_row_payload(row)
    candidates: list[Mapping[str, object]] = []
    destinations = payload.get("destinations")
    if isinstance(destinations, Sequence) and not isinstance(destinations, (str, bytes, bytearray)):
        for destination in destinations:
            if isinstance(destination, Mapping):
                candidates.append(merge_jumplist_candidate(payload, destination))
    destlist_metadata = payload.get("destlist_metadata") if isinstance(payload.get("destlist_metadata"), Mapping) else payload
    entry_candidates = destlist_metadata.get("destlist_entry_candidates") if isinstance(destlist_metadata, Mapping) else None
    if isinstance(entry_candidates, Sequence) and not isinstance(entry_candidates, (str, bytes, bytearray)):
        for entry in entry_candidates:
            if isinstance(entry, Mapping):
                candidates.append(merge_jumplist_candidate(payload, entry))
    return candidates or [payload]


def jumplist_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def merge_jumplist_candidate(parent: Mapping[str, object], child: Mapping[str, object]) -> Mapping[str, object]:
    merged = dict(parent)
    merged.update(child)
    merged.setdefault("application_id_hash", parent.get("application_id_hash", ""))
    merged.setdefault("entry_id", child.get("destlist_entry_index_candidate", child.get("index", "")))
    merged.setdefault("entry_offset", child.get("destlist_entry_offset_candidate", child.get("entry_offset", "")))
    merged.setdefault("target_path", child.get("target_path", child.get("destlist_path_candidate", child.get("path_candidate", ""))))
    return merged


def jumplist_diff_key(*, app_id: str, entry_id: str, target_path: str, stream_path: str, entry_offset: str) -> str:
    if app_id and entry_id and target_path:
        return f"{app_id}|{entry_id}|{target_path}"
    if app_id and stream_path and target_path:
        return f"{app_id}|{stream_path}|{target_path}"
    if app_id and entry_offset and target_path:
        return f"{app_id}|{entry_offset}|{target_path}"
    return "|".join(item for item in (app_id, entry_id, stream_path, target_path, entry_offset) if item)


def build_jumplist_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in JUMPLIST_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append(
                    {
                        "destlist_key": key,
                        "field": field,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "jumplist-destlist-trusted-diff-v1",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-destlist-output-as-final",
            "blockers": [] if status == "pass" else ["jumplist-destlist-trusted-diff-required"],
        },
    }


def first_alias(row: Mapping[str, object], *aliases: str) -> object:
    normalized = {normalize_key(key): value for key, value in row.items()}
    for alias in aliases:
        value = normalized.get(normalize_key(alias))
        if value not in (None, ""):
            return value
    return ""


def normalize_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def normalized_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())


def normalized_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return normalized_diff_value(text)


def normalized_diff_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[,;|]", value) if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [normalize_jumplist_list_item(item) for item in value]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))


def normalize_jumplist_list_item(value: object) -> str:
    if isinstance(value, Mapping):
        return str(
            first_alias(
                value,
                "hostname_candidate",
                "hostname",
                "machine_id",
                "path",
                "embedded_path",
                "string",
                "string_candidate",
                "guid",
                "value",
                "name",
            )
            or ""
        ).strip()
    return str(value).strip()
