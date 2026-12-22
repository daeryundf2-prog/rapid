"""Compare ShellBags rows with the export of a trusted parser."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

SHELLBAG_TRUSTED_TOOLS = {"shellbagsexplorer", "sbecmd", "recmd", "registryexplorer", "regripper"}


def build_shellbag_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_shellbag_diff_payload(
        index_shellbag_rows(rapid_rows),
        index_shellbag_rows(trusted_rows),
        trusted_tool=trusted_tool,
    )


def index_shellbag_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        payload = shellbag_diff_row_payload(row)
        fields = normalized_fields(payload)
        evidence = payload.get("shellbag_evidence") if isinstance(payload.get("shellbag_evidence"), Mapping) else {}
        key_evidence = normalized_fields(evidence.get("key_evidence") if isinstance(evidence.get("key_evidence"), Mapping) else {})
        relationship = normalized_fields(evidence.get("relationship_evidence") if isinstance(evidence.get("relationship_evidence"), Mapping) else {})
        activity = normalized_fields(evidence.get("activity_evidence") if isinstance(evidence.get("activity_evidence"), Mapping) else {})

        source_key_path = normalized_diff_value(
            first_present(
                first_alias(fields, "source_key_path", "key_path", "registry_path", "keypath"),
                first_alias(key_evidence, "source_key_path", "key_path", "registry_path", "keypath"),
            )
        )
        folder_path = normalized_diff_list(
            first_present(
                first_alias(fields, "folder_path", "shellbag_path", "path", "target_path", "shellbag_path_candidates", "path_candidates"),
                first_alias(activity, "folder_path", "shellbag_path", "path", "target_path", "path_candidates"),
            )
        )
        bag_id = normalized_diff_list(
            first_present(
                first_alias(fields, "bag_id", "bag", "bag_id_candidates", "bagid"),
                first_alias(relationship, "bag_id", "bag", "bag_id_candidates", "bagid"),
            )
        )
        node_id = normalized_diff_list(
            first_present(
                first_alias(fields, "node_id", "node", "node_id_candidates", "nodeid"),
                first_alias(relationship, "node_id", "node", "node_id_candidates", "nodeid"),
            )
        )
        key = source_key_path or "|".join(item for item in (folder_path, bag_id, node_id) if item)
        if not key:
            continue
        indexed[key] = {
            "source_key_path": source_key_path,
            "folder_path": folder_path,
            "bag_id": bag_id,
            "node_id": node_id,
            "timestamp": normalized_diff_value(
                first_present(
                    first_alias(fields, "timestamp", "key_last_written_at", "last_write_time", "lastwritetime"),
                    first_alias(activity, "primary_timestamp", "timestamp", "key_last_written_at", "last_write_time"),
                )
            ),
            "hive": normalized_diff_value(first_alias(fields, "hive_name", "hive", "source_hive")),
            "section": normalized_diff_value(
                first_present(
                    first_alias(fields, "shellbag_section", "section"),
                    first_alias(key_evidence, "shellbag_section", "section"),
                )
            ),
            "cell_offset": normalized_int_text(
                first_present(
                    first_alias(fields, "cell_offset", "key_cell_offset", "source_offset"),
                    first_alias(key_evidence, "cell_offset", "key_cell_offset", "source_offset"),
                )
            ),
            "hbin_offset": normalized_int_text(
                first_present(
                    first_alias(fields, "hbin_offset", "hbin"),
                    first_alias(key_evidence, "hbin_offset", "hbin"),
                )
            ),
            "allocation_status": normalized_diff_value(
                first_present(
                    first_alias(fields, "allocation_status", "allocated", "cell_state"),
                    first_alias(key_evidence, "allocation_status", "allocated", "cell_state"),
                )
            ),
            "transaction_status": normalized_diff_value(
                first_present(
                    first_alias(fields, "transaction_log_status", "transaction_status"),
                    first_alias(key_evidence, "transaction_log_status", "transaction_status"),
                )
            ),
        }
    return indexed


def shellbag_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def build_shellbag_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in SHELLBAG_TRUSTED_TOOLS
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
                        "shellbag_key": key,
                        "field": field,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "shellbags-trusted-diff-v1",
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
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-shellbags-output-as-final",
            "blockers": [] if status == "pass" else ["shellbags-trusted-diff-required"],
        },
    }


def normalized_fields(row: Mapping[str, object]) -> dict[str, object]:
    """``row`` keyed by :func:`normalize_key`, ready for :func:`first_alias`."""
    return {normalize_key(key): value for key, value in row.items()}


def first_alias(fields: Mapping[str, object], *aliases: str) -> object:
    """First non-empty value of ``aliases`` in :func:`normalized_fields` output, else ``""``."""
    for alias in aliases:
        value = fields.get(normalize_key(alias))
        if value not in (None, ""):
            return value
    return ""


def normalize_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def normalized_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())


def first_present(*values: object) -> object:
    for value in values:
        if value not in (None, ""):
            return value
    return ""


def normalized_diff_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[,;|]", value) if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [normalize_shellbag_list_item(item) for item in value]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))


def normalize_shellbag_list_item(value: object) -> str:
    if isinstance(value, Mapping):
        fields = normalized_fields(value)
        return str(first_alias(fields, "path", "folder_path", "timestamp", "value", "id", "name") or "").strip()
    return str(value).strip()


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
