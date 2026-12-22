"""Windows system artifact comparison against trusted tool rows."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

SYSTEM_TRUSTED_TOOLS = {
    "velociraptor",
    "chainsaw",
    "hayabusa",
    "autoruns",
    "sysinternals autoruns",
    "task scheduler",
    "mpcmdrun",
    "windows defender",
    "wmi explorer",
}


def build_system_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_system_diff_payload(
        index_system_rows(rapid_rows),
        index_system_rows(trusted_rows),
        trusted_tool=trusted_tool,
    )


def index_system_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        payload = system_diff_row_payload(row)
        family = system_diff_family(payload)
        key = system_diff_key(payload, family)
        if not key:
            continue
        row_payload: dict[str, str] = {
            "family": family,
            "timestamp": normalized_diff_value(first_alias(payload, "timestamp", "event_time", "created_at", "start_boundary")),
            "source_path": normalized_diff_value(first_alias(payload, "source_path", "source", "file_path")),
            "risk": normalized_diff_list(first_alias(payload, "risk_flag", "risk_flags", "severity")),
        }
        row_payload.update(system_family_diff_fields(payload, family))
        indexed[key] = row_payload
    return indexed


def system_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def system_diff_family(row: Mapping[str, object]) -> str:
    explicit = normalized_diff_value(first_alias(row, "artifact_family", "family", "type"))
    artifact_type = normalized_diff_value(first_alias(row, "artifact_type", "artifacttype"))
    if explicit:
        explicit = explicit.replace(" ", "-")
    if explicit in {"task", "taskscheduler", "task-scheduler-task"}:
        return "task-scheduler"
    if explicit in {"windows-defender", "defender-support-log"}:
        return "defender"
    if explicit in {"windows-firewall", "firewall-log-row"}:
        return "firewall"
    if explicit in {"windows-error-reporting", "wer-report"}:
        return "wer"
    if explicit in {"wmi-repository", "wmi-repository-inventory"}:
        return "wmi"
    if explicit:
        return explicit
    if "task-scheduler" in artifact_type or artifact_type.startswith("task-"):
        return "task-scheduler"
    if "defender" in artifact_type:
        return "defender"
    if "firewall" in artifact_type:
        return "firewall"
    if "wer" in artifact_type or "error-report" in artifact_type:
        return "wer"
    if "wmi" in artifact_type:
        return "wmi"
    if "zone-identifier" in artifact_type:
        return "zone-identifier"
    return artifact_type


def system_diff_key(row: Mapping[str, object], family: str) -> str:
    if family == "task-scheduler":
        identity = first_present(
            first_alias(row, "task_uri", "taskuri", "uri", "task_name", "name"),
            first_alias(row, "command_line", "command", "executable_name"),
        )
    elif family == "defender":
        identity = first_present(
            first_alias(row, "threat_name", "threat", "source_path", "log_path", "name"),
            first_list_value(first_alias(row, "interesting_entries", "interesting_entry", "entries")),
        )
    elif family == "firewall":
        identity = "|".join(
            item
            for item in (
                normalized_diff_value(first_alias(row, "timestamp", "date_time", "date", "time")),
                normalized_diff_value(first_alias(row, "src_ip", "source_ip", "source", "src")),
                normalized_diff_value(first_alias(row, "dst_ip", "destination_ip", "destination", "dst")),
                normalized_int_text(first_alias(row, "dst_port", "destination_port", "dpt")),
                normalized_diff_value(first_alias(row, "action")),
            )
            if item
        )
    elif family == "wer":
        identity = "|".join(
            item
            for item in (
                normalized_diff_value(first_alias(row, "application_name", "application", "app_name", "app")),
                normalized_diff_value(first_alias(row, "event_name", "eventname", "problem_event_name")),
                normalized_diff_value(first_alias(row, "event_time", "timestamp", "created_at")),
                normalized_diff_value(first_alias(row, "bucket_id", "report_id", "cab_id", "bucket")),
            )
            if item
        )
    elif family == "wmi":
        identity = first_present(
            first_alias(row, "source_path", "repository_file", "path"),
            normalized_diff_list(first_alias(row, "wmi_persistence_terms", "persistence_terms", "consumer", "filter")),
        )
    else:
        identity = first_present(
            first_alias(row, "name", "path", "source_path", "target_path"),
            first_alias(row, "command", "command_line"),
        )
    normalized_identity = normalized_diff_value(identity)
    return "|".join(item for item in (family, normalized_identity) if item)


def system_family_diff_fields(row: Mapping[str, object], family: str) -> dict[str, str]:
    if family == "task-scheduler":
        return {
            "task_uri": normalized_diff_value(first_alias(row, "task_uri", "taskuri", "uri", "task_name")),
            "command": normalized_diff_value(first_alias(row, "command_line", "command", "action_command", "executable_name")),
            "arguments": normalized_diff_value(first_alias(row, "arguments", "args", "action_arguments")),
            "working_directory": normalized_diff_value(first_alias(row, "working_directory", "working_dir")),
            "user_id": normalized_diff_value(first_alias(row, "user_id", "userid", "sid", "run_as")),
            "run_level": normalized_diff_value(first_alias(row, "run_level", "runlevel")),
            "logon_type": normalized_diff_value(first_alias(row, "logon_type", "logontype")),
            "hidden": normalized_bool_text(first_alias(row, "hidden", "is_hidden")),
            "trigger_types": normalized_diff_list(first_alias(row, "trigger_types", "triggers", "trigger")),
        }
    if family == "defender":
        return {
            "interesting_entry_count": normalized_int_text(
                first_alias(row, "interesting_entry_count", "entry_count", "detections", "count")
            ),
            "interesting_entries": normalized_diff_list(first_alias(row, "interesting_entries", "entries", "message")),
            "threat": normalized_diff_value(first_alias(row, "threat_name", "threat", "malware_name")),
            "action": normalized_diff_value(first_alias(row, "action", "remediation_action", "status")),
        }
    if family == "firewall":
        return {
            "action": normalized_diff_value(first_alias(row, "action")),
            "protocol": normalized_diff_value(first_alias(row, "protocol", "proto")),
            "src_ip": normalized_diff_value(first_alias(row, "src_ip", "source_ip", "source", "src")),
            "dst_ip": normalized_diff_value(first_alias(row, "dst_ip", "destination_ip", "destination", "dst")),
            "src_port": normalized_int_text(first_alias(row, "src_port", "source_port", "sport")),
            "dst_port": normalized_int_text(first_alias(row, "dst_port", "destination_port", "dport")),
            "direction": normalized_diff_value(first_alias(row, "direction", "dir")),
            "application": normalized_diff_value(first_alias(row, "application", "app", "path")),
        }
    if family == "wer":
        return {
            "application_name": normalized_diff_value(first_alias(row, "application_name", "application", "app_name", "app")),
            "event_name": normalized_diff_value(first_alias(row, "event_name", "eventname", "problem_event_name")),
            "exception_code": normalized_diff_value(first_alias(row, "exception_code", "exception", "fault_code")),
            "event_time": normalized_diff_value(first_alias(row, "event_time", "timestamp", "created_at")),
            "bucket_id": normalized_diff_value(first_alias(row, "bucket_id", "bucket", "report_id", "cab_id")),
            "module_path": normalized_diff_value(first_alias(row, "fault_module_path", "module_path", "application_path")),
        }
    if family == "wmi":
        return {
            "persistence_terms": normalized_diff_list(
                first_alias(row, "wmi_persistence_terms", "persistence_terms", "consumer", "filter", "binding")
            ),
            "path_pivots": normalized_diff_list(first_alias(row, "path_pivots", "paths", "command_paths", "command")),
            "url_pivots": normalized_diff_list(first_alias(row, "url_pivots", "urls", "url")),
        }
    return {
        "name": normalized_diff_value(first_alias(row, "name", "path", "source_path")),
        "command": normalized_diff_value(first_alias(row, "command_line", "command", "target_path")),
    }


def build_system_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in SYSTEM_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({"system_key": key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "windows-system-trusted-artifact-diff-v1",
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
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-system-artifact-output-as-final",
            "blockers": [] if status == "pass" else ["windows-system-trusted-artifact-diff-required"],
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


def first_present(*values: object) -> object:
    for value in values:
        if value not in (None, ""):
            return value
    return ""


def first_list_value(value: object) -> object:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[\r\n;|]", value) if part.strip()]
        return parts[0] if parts else value
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        for item in value:
            if item not in (None, ""):
                return normalize_system_list_item(item)
        return ""
    return value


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


def normalized_bool_text(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalized_diff_value(value)
    if text in {"1", "yes", "y", "true", "enabled"}:
        return "true"
    if text in {"0", "no", "n", "false", "disabled"}:
        return "false"
    return text


def normalized_diff_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[\r\n,;|]", value) if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [normalize_system_list_item(item) for item in value]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))


def normalize_system_list_item(value: object) -> str:
    if isinstance(value, Mapping):
        return str(
            first_alias(
                value,
                "type",
                "name",
                "value",
                "path",
                "command",
                "message",
                "entry",
                "term",
                "url",
                "trigger_type",
            )
        )
    return str(value)
