"""Compare ShellBags rows with the export of a trusted parser."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from ....core.trusted_diff import compare_trusted_rows
from ..._shared import normalized_diff_value
from ..row_values import (
    diff_row_payload,
    first_alias,
    first_present,
    first_value,
    normalized_fields,
    normalized_int_text,
)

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
        payload = diff_row_payload(row)
        fields = normalized_fields(payload)
        evidence = payload.get("shellbag_evidence") if isinstance(payload.get("shellbag_evidence"), Mapping) else {}
        key_evidence = normalized_fields(evidence.get("key_evidence") if isinstance(evidence.get("key_evidence"), Mapping) else {})
        relationship = normalized_fields(evidence.get("relationship_evidence") if isinstance(evidence.get("relationship_evidence"), Mapping) else {})
        activity = normalized_fields(evidence.get("activity_evidence") if isinstance(evidence.get("activity_evidence"), Mapping) else {})

        source_key_path = normalized_diff_value(
            first_present(
                first_value(fields, "source_key_path", "key_path", "registry_path", "keypath"),
                first_value(key_evidence, "source_key_path", "key_path", "registry_path", "keypath"),
            )
        )
        folder_path = normalized_diff_list(
            first_present(
                first_value(fields, "folder_path", "shellbag_path", "path", "target_path", "shellbag_path_candidates", "path_candidates"),
                first_value(activity, "folder_path", "shellbag_path", "path", "target_path", "path_candidates"),
            )
        )
        bag_id = normalized_diff_list(
            first_present(
                first_value(fields, "bag_id", "bag", "bag_id_candidates", "bagid"),
                first_value(relationship, "bag_id", "bag", "bag_id_candidates", "bagid"),
            )
        )
        node_id = normalized_diff_list(
            first_present(
                first_value(fields, "node_id", "node", "node_id_candidates", "nodeid"),
                first_value(relationship, "node_id", "node", "node_id_candidates", "nodeid"),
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
                    first_value(fields, "timestamp", "key_last_written_at", "last_write_time", "lastwritetime"),
                    first_value(activity, "primary_timestamp", "timestamp", "key_last_written_at", "last_write_time"),
                )
            ),
            "hive": normalized_diff_value(first_value(fields, "hive_name", "hive", "source_hive")),
            "section": normalized_diff_value(
                first_present(
                    first_value(fields, "shellbag_section", "section"),
                    first_value(key_evidence, "shellbag_section", "section"),
                )
            ),
            "cell_offset": normalized_int_text(
                first_present(
                    first_value(fields, "cell_offset", "key_cell_offset", "source_offset"),
                    first_value(key_evidence, "cell_offset", "key_cell_offset", "source_offset"),
                )
            ),
            "hbin_offset": normalized_int_text(
                first_present(
                    first_value(fields, "hbin_offset", "hbin"),
                    first_value(key_evidence, "hbin_offset", "hbin"),
                )
            ),
            "allocation_status": normalized_diff_value(
                first_present(
                    first_value(fields, "allocation_status", "allocated", "cell_state"),
                    first_value(key_evidence, "allocation_status", "allocated", "cell_state"),
                )
            ),
            "transaction_status": normalized_diff_value(
                first_present(
                    first_value(fields, "transaction_log_status", "transaction_status"),
                    first_value(key_evidence, "transaction_log_status", "transaction_status"),
                )
            ),
        }
    return indexed


def build_shellbag_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return compare_trusted_rows(
        rapid_index,
        trusted_index,
        trusted_tool=trusted_tool,
        recognized_tools=SHELLBAG_TRUSTED_TOOLS,
        mode="shellbags-trusted-diff-v1",
        key_label="shellbag_key",
        failed_decision="do-not-use-shellbags-output-as-final",
        blockers=["shellbags-trusted-diff-required"],
        identity={"source_key_path", "bag_id", "node_id", "hive", "section"},
    )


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
        return str(first_alias(value, "path", "folder_path", "timestamp", "value", "id", "name") or "").strip()
    return str(value).strip()
