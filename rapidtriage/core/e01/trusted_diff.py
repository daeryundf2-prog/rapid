"""Comparison of image workflow rows with a trusted tool."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence

from .contract import mapping_or_empty

IMAGE_WORKFLOW_TRUSTED_TOOLS = {
    "ewfverify",
    "libewf",
    "mmls",
    "fls",
    "tsk_recover",
    "sleuth kit",
    "qemu-img",
    "ftk imager",
    "encase",
    "x-ways",
    "magnet axiom",
    "axiom",
    "afflib",
    "aff4imager",
    "vendor export manifest",
}
IMAGE_WORKFLOW_TRUSTED_DIFF_BLOCKERS = {
    22: "e01-ex01-trusted-workflow-diff-required",
    23: "raw-split-trusted-recovery-diff-required",
    24: "virtual-disk-trusted-conversion-diff-required",
    25: "forensic-container-verified-export-manifest-required",
}


def build_image_workflow_trusted_diff(
    number: int,
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
    rapid_truncated: bool = False,
    trusted_truncated: bool = False,
) -> dict[str, object]:
    blocker = IMAGE_WORKFLOW_TRUSTED_DIFF_BLOCKERS.get(number, "image-workflow-trusted-diff-required")
    rapid_index = index_image_workflow_rows(rapid_rows)
    trusted_index = index_image_workflow_rows(trusted_rows)
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in IMAGE_WORKFLOW_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field_name, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field_name, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append(
                    {
                        "image_workflow_key": key,
                        "field": field_name,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
                break
    # WHY: rows behind the row cap were never compared, so matching evidence rows before it prove nothing about them.
    cap_blockers = [
        *(["rapid-output-row-cap-truncated"] if rapid_truncated else []),
        *(["reference-output-row-cap-truncated"] if trusted_truncated else []),
    ]
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    if status == "pass" and cap_blockers:
        status = "incomplete-row-cap-reached"
    return {
        "mode": "image-workflow-trusted-diff-v1",
        "gap_id": f"#{number}",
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
        "rapid_truncated": rapid_truncated,
        "trusted_truncated": trusted_truncated,
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-image-workflow-output-as-final",
            "blockers": [] if status == "pass" else [blocker, *cap_blockers],
        },
    }


def index_image_workflow_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for payload in image_workflow_diff_payloads(row):
            fields = _image_workflow_diff_fields(payload)
            key = "|".join(filter(None, (fields[name] for name in _DIFF_KEY_FIELDS)))
            if key:
                indexed[key] = fields
    return indexed


def _image_workflow_diff_fields(payload: Mapping[str, object]) -> dict[str, str]:
    lookups = {"payload": _alias_lookup(payload), "source_integrity": _alias_lookup(image_source_integrity_payload(payload))}
    for name in _NESTED_DIFF_SOURCES:
        lookups[name] = _alias_lookup(mapping_or_empty(payload, name))
    fields: dict[str, str] = {}
    for name, normalize, sources in _DIFF_FIELDS:
        value = first_present(
            *(lookups[source].get(normalize_image_key(alias)) for source, aliases in sources for alias in aliases)
        )
        if name == "recovery_mode" and not value:
            value = "partition-offset" if fields["partition_start_sector"] else ""
        fields[name] = normalize(value)
    return fields


def image_workflow_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = image_workflow_row_payload(row)
    raw_extraction = mapping_or_empty(payload, "raw_extraction")
    if raw_extraction:
        raw_payload = dict(raw_extraction)
        if payload.get("source_path"):
            raw_payload["source_path"] = payload.get("source_path")
        if payload.get("source_integrity"):
            raw_payload["source_integrity"] = payload.get("source_integrity")
        for key in (
            "converted_raw_path",
            "converted_raw_integrity",
            "conversion_tool",
            "virtual_disk_chain_profile",
            "qemu_img_info_profile",
            "container_type",
            "detected_format",
        ):
            raw_payload.setdefault(key, payload.get(key))
        expanded_raw = image_workflow_diff_payloads(raw_payload)
        if expanded_raw:
            return expanded_raw
    files = mapping_or_empty(payload, "recovered_root_manifest").get("files")
    if isinstance(files, Sequence) and not isinstance(files, (str, bytes, bytearray)):
        expanded: list[Mapping[str, object]] = []
        for item in files:
            if not isinstance(item, Mapping):
                continue
            child = dict(item)
            if child.get("sha256") and not child.get("extracted_sha256"):
                child["extracted_sha256"] = child.get("sha256")
                child.pop("sha256", None)
            for key in (
                "source_path",
                "source_integrity",
                "converted_raw_path",
                "converted_raw_integrity",
                "conversion_tool",
                "virtual_disk_chain_profile",
                "qemu_img_info_profile",
                "partition_start_sector",
                "partition_selection",
                "recovery_mode",
                "segment_set_profile",
                "split_set_profile",
                "recovered_root_manifest",
                "container_type",
                "detected_format",
            ):
                child.setdefault(key, payload.get(key))
            expanded.append(child)
        if expanded:
            return expanded
    return [payload]


def image_workflow_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def image_source_integrity_payload(payload: Mapping[str, object]) -> Mapping[str, object]:
    source_integrity = payload.get("source_integrity")
    if isinstance(source_integrity, Mapping):
        return source_integrity
    if isinstance(source_integrity, Sequence) and not isinstance(source_integrity, (str, bytes, bytearray)):
        source_path = normalized_image_diff_value(
            first_image_alias(payload, "source_path", "source", "source_file", "image_path", "container_path")
        )
        first_mapping: Mapping[str, object] | None = None
        for item in source_integrity:
            if not isinstance(item, Mapping):
                continue
            if first_mapping is None:
                first_mapping = item
            item_path = normalized_image_diff_value(first_image_alias(item, "path", "source_path"))
            if source_path and item_path == source_path:
                return item
        if first_mapping is not None:
            return first_mapping
    return {}


def first_present(*values: object) -> object:
    for value in values:
        if value not in (None, ""):
            return value
    return ""


def normalized_image_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return normalized_image_diff_value(text)


def normalized_image_bool_text(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalized_image_diff_value(value)
    if text in {"1", "yes", "y", "true", "contiguous"}:
        return "true"
    if text in {"0", "no", "n", "false", "not-contiguous"}:
        return "false"
    return text


def normalized_image_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[\r\n,;|]", value) if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [str(item).strip() for item in value if str(item).strip()]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_image_diff_value(part) for part in parts if part}))


def _alias_lookup(row: Mapping[str, object]) -> dict[str, object]:
    return {normalize_image_key(key): value for key, value in row.items()}


def first_image_alias(row: Mapping[str, object], *aliases: str) -> object:
    lookup = _alias_lookup(row)
    return first_present(*(lookup.get(normalize_image_key(alias)) for alias in aliases))


def normalize_image_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def normalized_image_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())


_DIFF_KEY_FIELDS = ("source_path", "partition_start_sector", "recovery_mode", "container_type", "extracted_file_path")
_NESTED_DIFF_SOURCES = (
    "partition_selection",
    "segment_set_profile",
    "split_set_profile",
    "recovered_root_manifest",
    "converted_raw_integrity",
    "virtual_disk_chain_profile",
    "verified_export_manifest_profile",
)
# WHY: tools name one evidence fact differently; the first non-empty alias wins, and a mismatch reports
# only the first differing field, so row order and alias order are both part of the diff output.
_DIFF_FIELDS: tuple[tuple[str, Callable[[object], str], tuple[tuple[str, tuple[str, ...]], ...]], ...] = (
    ("source_path", normalized_image_diff_value, (
        ("payload", ("source_path", "source", "source_file", "image_path", "container_path")),
        ("source_integrity", ("path", "source_path")),
    )),
    ("source_sha256", normalized_image_diff_value, (
        ("payload", ("source_sha256", "sha256", "source_hash")),
        ("source_integrity", ("sha256", "source_sha256", "source_hash")),
    )),
    ("partition_start_sector", normalized_image_int_text, (
        ("payload", ("partition_start_sector", "start_sector", "offset_sector")),
        ("partition_selection", ("selected_start_sector", "start_sector", "offset_sector")),
    )),
    ("recovery_mode", normalized_image_diff_value, (("payload", ("recovery_mode", "mode", "workflow")),)),
    ("converted_raw_sha256", normalized_image_diff_value, (
        ("payload", ("converted_raw_sha256", "converted_sha256", "raw_sha256")),
        ("converted_raw_integrity", ("sha256",)),
    )),
    ("container_type", normalized_image_diff_value, (
        ("payload", ("container_type", "detected_format", "format", "virtual_disk_format")),
        ("virtual_disk_chain_profile", ("detected_format", "format")),
    )),
    ("export_manifest_sha256", normalized_image_diff_value, (
        ("payload", ("export_manifest_sha256", "manifest_sha256", "vendor_manifest_sha256")),
        ("verified_export_manifest_profile", ("manifest_sha256",)),
    )),
    ("extracted_file_path", normalized_image_diff_value, (
        ("payload", ("extracted_file_path", "file_path", "relative_path", "path", "name")),
    )),
    ("extracted_sha256", normalized_image_diff_value, (
        ("payload", ("extracted_sha256", "file_sha256", "recovered_sha256", "sha256")),
    )),
    ("virtual_disk_format", normalized_image_diff_value, (
        ("payload", ("virtual_disk_format",)),
        ("virtual_disk_chain_profile", ("detected_format",)),
    )),
    ("virtual_disk_chain_status", normalized_image_diff_value, (
        ("payload", ("virtual_disk_chain_status", "chain_status")),
        ("virtual_disk_chain_profile", ("chain_validation_status",)),
    )),
    ("suspected_snapshot_or_differencing_member", normalized_image_bool_text, (
        ("payload", ("suspected_snapshot_or_differencing_member", "snapshot_member")),
        ("virtual_disk_chain_profile", ("suspected_snapshot_or_differencing_member",)),
    )),
    ("parent_chain_resolution", normalized_image_diff_value, (
        ("payload", ("parent_chain_resolution",)),
        ("virtual_disk_chain_profile", ("parent_chain_resolution",)),
    )),
    ("ewf_segment_count", normalized_image_int_text, (
        ("payload", ("ewf_segment_count", "segment_count")),
        ("segment_set_profile", ("segment_count",)),
    )),
    ("ewf_segment_numbers", normalized_image_list, (
        ("payload", ("ewf_segment_numbers", "segment_numbers")),
        ("segment_set_profile", ("segment_numbers",)),
    )),
    ("ewf_segments_contiguous", normalized_image_bool_text, (
        ("payload", ("ewf_segments_contiguous", "contiguous")),
        ("segment_set_profile", ("contiguous",)),
    )),
    ("selected_is_first_segment", normalized_image_bool_text, (
        ("payload", ("selected_is_first_segment", "first_segment")),
        ("segment_set_profile", ("selected_is_first_segment",)),
        ("split_set_profile", ("selected_is_first_segment",)),
    )),
    ("split_part_count", normalized_image_int_text, (
        ("payload", ("split_part_count", "part_count")),
        ("split_set_profile", ("part_count",)),
    )),
    ("split_segment_numbers", normalized_image_list, (
        ("payload", ("split_segment_numbers", "split_part_numbers")),
        ("split_set_profile", ("segment_numbers",)),
    )),
    ("split_set_contiguous", normalized_image_bool_text, (
        ("payload", ("split_set_contiguous",)),
        ("split_set_profile", ("contiguous",)),
    )),
    ("recovered_file_count", normalized_image_int_text, (
        ("payload", ("recovered_file_count", "visited_file_count")),
        ("recovered_root_manifest", ("visited_file_count",)),
    )),
    ("hashed_file_count", normalized_image_int_text, (
        ("payload", ("hashed_file_count",)),
        ("recovered_root_manifest", ("hashed_file_count",)),
    )),
)
