"""Windows Task Scheduler XML tasks."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.models import ArtifactRecord
from ....core.safe_xml import UnsafeXmlError, safe_xml_parse
from ..._walk import sorted_evidence_files
from ..common import isoformat_from_timestamp
from .constants import PROVIDER_NAME, SYSTEM_NATIVE_CAPABILITIES
from .manifest import with_system_deep_parser_manifest
from .review import (
    system_commercial_uplift_evidence,
    system_core_accuracy_gates,
    system_forensic_review,
    system_report_grade_assessment,
    system_validation_matrix,
)
from .values import (
    all_text,
    find_children,
    first_element,
    first_text,
    local_name,
    parse_bool_text,
    preview_text,
    source_details,
    unique_preserve_order,
)

TASKS_ROOT = ("Windows", "System32", "Tasks")
TASK_SUSPICIOUS_TERMS = (
    "powershell",
    "pwsh",
    "-enc",
    "-encodedcommand",
    "executionpolicy bypass",
    "hidden",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "curl",
    "http://",
    "https://",
)
TASK_USER_WRITABLE_PATH_TERMS = (
    "\\users\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\temp\\",
    "%appdata%",
    "%localappdata%",
    "%temp%",
    "%tmp%",
)
TASK_LOLBINS = {
    "bitsadmin.exe",
    "certutil.exe",
    "cscript.exe",
    "mshta.exe",
    "powershell.exe",
    "pwsh.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "schtasks.exe",
    "wscript.exe",
}


def collect_task_scheduler(root: Path) -> Iterable[ArtifactRecord]:
    tasks_root = root.joinpath(*TASKS_ROOT)
    if not tasks_root.is_dir():
        return
    for path in sorted_evidence_files(tasks_root):
        try:
            xml_root = safe_xml_parse(path).getroot()
        except (ET.ParseError, UnsafeXmlError, OSError):
            continue
        stat_result = path.stat()
        action_details = task_action_details(xml_root)
        # The summary fields come from one Exec node (command, arguments and
        # working directory together), never from the first such element in
        # the whole document, which would splice two actions into a command
        # line the task does not contain.
        primary_action = next((action for action in action_details if action["command"]), {})
        command = str(primary_action.get("command") or "")
        arguments = str(primary_action.get("arguments") or "")
        working_directory = str(primary_action.get("working_directory") or "")
        uri = first_text(xml_root, "URI") or "\\" + str(path.relative_to(tasks_root)).replace("/", "\\")
        triggers = [local_name(child.tag) for child in find_children(xml_root, "Triggers")]
        trigger_details = task_trigger_details(xml_root)
        principal_details = task_principal_details(xml_root)
        temporal_profile = task_temporal_profile(xml_root, stat_result.st_mtime, trigger_details)
        risk_flags = task_scheduler_risk_flags(command, arguments, working_directory, uri)
        validation_checks = task_scheduler_validation_checks(
            command=command,
            arguments=arguments,
            working_directory=working_directory,
            uri=uri,
            risk_flags=risk_flags,
            trigger_details=trigger_details,
            action_details=action_details,
            principal_details=principal_details,
            temporal_profile=temporal_profile,
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="task-scheduler-task",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("task-scheduler", {
                **source_details(path, "task-xml"),
                "task_uri": uri,
                "command": command,
                "arguments": arguments,
                "working_directory": working_directory,
                "action_preview": " ".join(item for item in (command, arguments) if item).strip(),
                "command_line": " ".join(item for item in (command, arguments) if item).strip(),
                "executable_name": windows_executable_name(command),
                "normalized_action": normalized_task_action(command, arguments, working_directory),
                "actions": action_details,
                "action_count": len(action_details),
                "author": first_text(xml_root, "Author"),
                "user_id": first_text(xml_root, "UserId"),
                "run_level": first_text(xml_root, "RunLevel"),
                "logon_type": first_text(xml_root, "LogonType"),
                "principals": principal_details,
                "principal_count": len(principal_details),
                "hidden": parse_bool_text(first_text(xml_root, "Hidden")),
                "trigger_types": triggers,
                "trigger_details": trigger_details,
                "trigger_count": len(trigger_details),
                "start_boundaries": all_text(xml_root, "StartBoundary"),
                "task_temporal_profile": temporal_profile,
                "coverage_status": "task-xml-normalized",
                "evidence_strength": "persistence-configuration",
                "reportability": "triage",
                "parser_confidence": "high" if command and uri else "medium",
                "validation_required": True,
                "validation_checks": validation_checks,
                "core_accuracy_gates": system_core_accuracy_gates(
                    "task-scheduler",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": {"sha256": compute_sha256(path)},
                        "validation_checks": validation_checks,
                        "risk_flags": risk_flags,
                        "actions": action_details,
                        "trigger_details": trigger_details,
                        "task_temporal_profile": temporal_profile,
                        "normalized_action": normalized_task_action(command, arguments, working_directory),
                    },
                ),
                "system_validation_matrix": system_validation_matrix("task-scheduler", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("task-scheduler", validation_checks),
                "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
                "commercial_uplift_evidence": system_commercial_uplift_evidence(
                    "task-scheduler",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": {"sha256": compute_sha256(path)},
                        "artifact_type": "task-scheduler-task",
                        "system_validation_matrix": system_validation_matrix("task-scheduler", validation_checks),
                        "system_report_grade_assessment": system_report_grade_assessment("task-scheduler", validation_checks),
                    },
                ),
                "forensic_review": system_forensic_review(
                    "task-scheduler",
                    [
                        f"task_uri={uri}",
                        f"command={command}",
                        f"trigger_count={len(trigger_details)}",
                        f"principal_count={len(principal_details)}",
                    ],
                    validation_checks,
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "task-cache-registry-correlation-not-implemented",
                    "task-security-descriptor-validation-not-implemented",
                    "task-history-event-correlation-not-implemented",
                ],
                "validation_guidance": (
                    "Task XML is normalized for triage. Correlate with TaskCache registry keys, task security descriptors, "
                    "and task operational events before report-grade conclusions about creation, tampering, or execution."
                ),
                "risk_flags": risk_flags,
                "risk_score": min(100, len(risk_flags) * 12),
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "task_file_modified_at",
                "source_hashes": {"sha256": compute_sha256(path)},
                "raw_preview": preview_text(path),
            }),
        )


def task_scheduler_risk_flags(command: str, arguments: str, working_directory: str, uri: str) -> list[str]:
    haystack = " ".join((command, arguments, working_directory, uri)).lower()
    flags: list[str] = []
    for term in TASK_SUSPICIOUS_TERMS:
        if term in haystack:
            flags.append(f"task-string:{term.strip('-').replace('://', '')}")
    normalized_command = command.strip().lower().replace("/", "\\").rsplit("\\", 1)[-1]
    if normalized_command in TASK_LOLBINS:
        flags.append(f"task-lolbin:{normalized_command}")
    if any(term in haystack for term in TASK_USER_WRITABLE_PATH_TERMS):
        flags.append("task-user-writable-path")
    if uri.lower().startswith(r"\microsoft\windows") and "task-user-writable-path" in flags:
        flags.append("task-microsoft-path-user-payload")
    return unique_preserve_order(flags)


def task_action_details(root: ET.Element) -> list[dict[str, object]]:
    actions_element = first_element(root, "Actions")
    if actions_element is None:
        return []
    context = actions_element.attrib.get("Context", "")
    actions: list[dict[str, object]] = []
    for action in list(actions_element):
        action_type = local_name(action.tag)
        command = first_text(action, "Command")
        arguments = first_text(action, "Arguments")
        working_directory = first_text(action, "WorkingDirectory")
        actions.append(
            {
                "action_type": action_type,
                "context": context,
                "command": command,
                "arguments": arguments,
                "working_directory": working_directory,
                "command_line": " ".join(item for item in (command, arguments) if item).strip(),
                "executable_name": windows_executable_name(command),
                "path_category": windows_path_category(command, " ".join((arguments, working_directory))),
            }
        )
    return actions


def task_trigger_details(root: ET.Element) -> list[dict[str, object]]:
    triggers_element = first_element(root, "Triggers")
    if triggers_element is None:
        return []
    details: list[dict[str, object]] = []
    for trigger in list(triggers_element):
        details.append(
            {
                "trigger_type": local_name(trigger.tag),
                "enabled": parse_bool_text(first_text(trigger, "Enabled")),
                "start_boundary": first_text(trigger, "StartBoundary"),
                "end_boundary": first_text(trigger, "EndBoundary"),
                "subscription": first_text(trigger, "Subscription"),
                "delay": first_text(trigger, "Delay"),
            }
        )
    return details


def task_principal_details(root: ET.Element) -> list[dict[str, str]]:
    principals_element = first_element(root, "Principals")
    if principals_element is None:
        return []
    principals: list[dict[str, str]] = []
    for principal in list(principals_element):
        principals.append(
            {
                "id": principal.attrib.get("id", ""),
                "user_id": first_text(principal, "UserId"),
                "group_id": first_text(principal, "GroupId"),
                "run_level": first_text(principal, "RunLevel"),
                "logon_type": first_text(principal, "LogonType"),
            }
        )
    return principals


def task_temporal_profile(
    root: ET.Element,
    file_modified_timestamp: float,
    trigger_details: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    registration_date = first_text(root, "Date")
    start_boundaries = [str(item.get("start_boundary") or "") for item in trigger_details if item.get("start_boundary")]
    end_boundaries = [str(item.get("end_boundary") or "") for item in trigger_details if item.get("end_boundary")]
    enabled_values = [item.get("enabled") for item in trigger_details if item.get("enabled") is not None]
    return {
        "profile_version": "task-temporal-profile-v1",
        "registration_date": registration_date,
        "file_modified_at": isoformat_from_timestamp(file_modified_timestamp),
        "start_boundaries": start_boundaries,
        "end_boundaries": end_boundaries,
        "enabled_trigger_count": sum(1 for value in enabled_values if bool(value)),
        "disabled_trigger_count": sum(1 for value in enabled_values if not bool(value)),
        "timestamp_sources": [
            item
            for item in [
            "RegistrationInfo/Date" if registration_date else "",
            "Triggers/*/StartBoundary" if start_boundaries else "",
            "Triggers/*/EndBoundary" if end_boundaries else "",
            "task_file_modified_at",
            ]
            if item
        ],
        "validation_status": "xml-time-candidates-not-execution-proof",
        "reportability_warning": "Task XML times describe configuration metadata and trigger schedule candidates; correlate with TaskScheduler Operational EVTX before claiming execution.",
    }


def normalized_task_action(command: str, arguments: str, working_directory: str) -> dict[str, str]:
    return {
        "command": command,
        "arguments": arguments,
        "working_directory": working_directory,
        "command_line": " ".join(item for item in (command, arguments) if item).strip(),
        "executable_name": windows_executable_name(command),
        "path_category": windows_path_category(command, " ".join((arguments, working_directory))),
    }


def task_scheduler_validation_checks(
    *,
    command: str,
    arguments: str,
    working_directory: str,
    uri: str,
    risk_flags: list[str],
    trigger_details: list[dict[str, object]],
    action_details: list[dict[str, object]],
    principal_details: list[dict[str, str]],
    temporal_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    haystack = " ".join((command, arguments, working_directory)).lower()
    temporal_profile = temporal_profile or {}
    return {
        "xml_parsed": True,
        "has_task_uri": bool(uri),
        "has_exec_action": any(action.get("action_type") == "Exec" for action in action_details),
        "has_command": bool(command),
        "has_arguments": bool(arguments),
        "has_trigger": bool(trigger_details),
        "has_principal": bool(principal_details),
        "has_task_temporal_metadata": bool(
            temporal_profile.get("registration_date")
            or temporal_profile.get("start_boundaries")
            or temporal_profile.get("file_modified_at")
        ),
        "microsoft_namespace": uri.lower().startswith(r"\microsoft\windows"),
        "command_uses_lolbin": any(flag.startswith("task-lolbin:") for flag in risk_flags),
        "references_user_writable_path": any(term in haystack for term in TASK_USER_WRITABLE_PATH_TERMS),
        "taskcache_registry_validated": False,
        "security_descriptor_validated": False,
        "task_history_events_correlated": False,
    }


def windows_executable_name(command: str) -> str:
    cleaned = command.strip().strip('"').strip("'")
    if not cleaned:
        return ""
    return cleaned.replace("/", "\\").rsplit("\\", 1)[-1]


def windows_path_category(command: str, working_directory: str = "") -> str:
    haystack = " ".join((command, working_directory)).lower().replace("/", "\\")
    if any(term in haystack for term in TASK_USER_WRITABLE_PATH_TERMS):
        return "user-writable"
    if "\\windows\\system32\\" in haystack or haystack.startswith(r"c:\windows\system32\\"):
        return "windows-system32"
    if "\\" not in command and "/" not in command:
        return "path-search"
    return "other"
