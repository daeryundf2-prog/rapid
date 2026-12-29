"""Windows Task Scheduler XML tasks."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.files.recorded_times import FileTime, file_modified
from ....core.models import ArtifactRecord
from ....core.safe_xml import UnsafeXmlError, safe_xml_parse
from ..._shared import local_name, unreadable_source_record
from ..._walk import sorted_evidence_files
from .constants import PROVIDER_NAME
from .manifest import with_system_deep_parser_manifest
from .review import (
    system_review_fields,
)
from .values import (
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
    "%userprofile%",
    "%homepath%",
    "%public%",
    "%programdata%",
    "%allusersprofile%",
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


def _task_text(root: ET.Element, field: str) -> str:
    namespace, _, _ = root.tag.rpartition("}")
    return root.findtext(field, default="", namespaces={"": namespace[1:]} if namespace else None).strip()


def collect_task_scheduler(root: Path) -> Iterable[ArtifactRecord]:
    tasks_root = root.joinpath(*TASKS_ROOT)
    if not tasks_root.is_dir():
        return
    for path in sorted_evidence_files(tasks_root):
        path_uri = "\\" + str(path.relative_to(tasks_root)).replace("/", "\\")
        try:
            xml_root = safe_xml_parse(path).getroot()
        except OSError as exc:
            record = unreadable_source_record(PROVIDER_NAME, path, exc)
            # WHY: the task file is in the evidence; the TaskCache comparison must not call it missing.
            record.details["task_uri"] = path_uri
            yield record
            continue
        except (ET.ParseError, UnsafeXmlError, LookupError, ValueError) as exc:
            yield damaged_task_record(path, exc, path_uri)
            continue
        if local_name(xml_root.tag) != "Task":
            yield damaged_task_record(path, ValueError("Task 루트가 없습니다"), path_uri)
            continue
        stat_result = path.stat()
        source_hashes = {"sha256": compute_sha256(path)}
        action_details = task_action_details(xml_root)
        # The summary fields come from one Exec node (command, arguments and
        # working directory together), never from the first such element in
        # the whole document, which would splice two actions into a command
        # line the task does not contain.
        primary_action = next((action for action in action_details if action["command"]), {})
        command = str(primary_action.get("command") or "")
        arguments = str(primary_action.get("arguments") or "")
        working_directory = str(primary_action.get("working_directory") or "")
        normalized_action = normalized_task_action(command, arguments, working_directory)
        uri = _task_text(xml_root, "RegistrationInfo/URI") or path_uri
        trigger_details = task_trigger_details(xml_root)
        principal_details = task_principal_details(xml_root)
        settings = {local_name(child.tag): (child.text or "").strip() for child in xml_root.findall("./{*}Settings/*")}
        # WHY: task schema: Actions/@Context names the principal the task runs as ([MS-TSCH] 2.5.8); a UserId in Triggers is only
        # the user whose logon or session change starts it.
        context = action_details[0]["context"] if action_details else ""
        sole = principal_details[0] if len(principal_details) == 1 else {}
        matching = [item for item in principal_details if item["id"] == context]
        principal = (matching[0] if len(matching) == 1 else {}) if context else sole
        temporal_profile = task_temporal_profile(xml_root, file_modified(path, stat_result), trigger_details)
        # WHY: every action of the task artifact runs; an Exec appended after a benign one is judged as the first is.
        risk_flags = unique_preserve_order([
            flag
            for action in ([item for item in action_details if item["command"]] or [primary_action])
            for flag in task_scheduler_risk_flags(
                str(action.get("command") or ""), str(action.get("arguments") or ""), str(action.get("working_directory") or ""), uri
            )
        ])
        validation_checks = task_scheduler_validation_checks(
            command=command,
            arguments=arguments,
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
                "action_preview": normalized_action["command_line"],
                "command_line": normalized_action["command_line"],
                "executable_name": normalized_action["executable_name"],
                "normalized_action": normalized_action,
                "actions": action_details,
                "action_count": len(action_details),
                "author": _task_text(xml_root, "RegistrationInfo/Author"),
                "user_id": principal.get("user_id", ""),
                "run_level": principal.get("run_level", ""),
                "logon_type": principal.get("logon_type", ""),
                "principals": principal_details,
                "principal_count": len(principal_details),
                # WHY: schema defaults of Settings: Enabled is true and Hidden is false ([MS-TSCH] 2.5.6).
                "enabled": parse_bool_text(settings.get("Enabled") or "true"),
                "hidden": parse_bool_text(settings.get("Hidden") or "false"),
                "trigger_types": [item["trigger_type"] for item in trigger_details],
                "trigger_details": trigger_details,
                "trigger_count": len(trigger_details),
                "start_boundaries": temporal_profile["start_boundaries"],
                "task_temporal_profile": temporal_profile,
                "coverage_status": "task-xml-normalized",
                "evidence_strength": "persistence-configuration",
                "reportability": "triage",
                "parser_confidence": "high" if command and uri else "medium",
                "validation_required": True,
                **system_review_fields(
                    "task-scheduler",
                    path,
                    source_hashes,
                    validation_checks,
                    gate_evidence={"risk_flags": risk_flags},
                    primary_evidence=[
                        f"task_uri={uri}",
                        f"command={command}",
                        f"trigger_count={len(trigger_details)}",
                        f"principal_count={len(principal_details)}",
                    ],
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
                **file_modified(path, stat_result).fields("modified_at", "timestamp"),
                "timestamp_source": "task_file_modified_at",
                "source_hashes": source_hashes,
                "raw_preview": preview_text(path),
            }),
        )


def damaged_task_record(path: Path, exc: Exception, uri: str) -> ArtifactRecord:
    """Row for a task file that is not readable XML: the task exists, its actions could not be decoded.
    ``uri`` is the task path below the Tasks folder (the XML's own URI could not be read)."""
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="collection-error",
        path=str(path.resolve()),
        supported=True,
        details={
            **source_details(path, "task-xml"),
            "parser_error": True,
            "reason": "invalid-task-xml",
            "task_uri": uri,
            "error": str(exc)[:300],
            "collection_status": "unreadable-partial",
            "source_hashes": {"sha256": compute_sha256(path)},
            "raw_preview": preview_text(path),
        },
    )


def _windows_task_uri(uri: str) -> bool:
    return (uri.casefold() + "\\").startswith("\\microsoft\\windows\\")


def task_scheduler_risk_flags(command: str, arguments: str, working_directory: str, uri: str) -> list[str]:
    haystack = " ".join((command, arguments, working_directory, uri)).lower()
    flags: list[str] = []
    for term in TASK_SUSPICIOUS_TERMS:
        if term in haystack:
            flags.append(f"task-string:{term.strip('-').replace('://', '')}")
    # WHY: Task XML format: <Command> is often quoted ("C:\Windows\System32\schtasks.exe"); the quote is not part of
    # the executable name.
    normalized_command = windows_executable_name(command).lower()
    if normalized_command in TASK_LOLBINS:
        flags.append(f"task-lolbin:{normalized_command}")
    if any(term in haystack for term in TASK_USER_WRITABLE_PATH_TERMS):
        flags.append("task-user-writable-path")
    if _windows_task_uri(uri) and "task-user-writable-path" in flags:
        flags.append("task-microsoft-path-user-payload")
    return unique_preserve_order(flags)


def task_action_details(root: ET.Element) -> list[dict[str, object]]:
    actions_element = root.find("./{*}Actions")
    if actions_element is None:
        return []
    context = actions_element.attrib.get("Context", "")
    actions: list[dict[str, object]] = []
    for action in list(actions_element):
        action_type = local_name(action.tag)
        command, arguments, working_directory = (
            (_task_text(action, "Command"), _task_text(action, "Arguments"), _task_text(action, "WorkingDirectory"))
            if action_type == "Exec" else ("", "", "")
        )
        actions.append(
            {
                "action_type": action_type,
                "context": context,
                **normalized_task_action(command, arguments, working_directory),
                "class_id": _task_text(action, "ClassId"),
            }
        )
    return actions


def task_trigger_details(root: ET.Element) -> list[dict[str, object]]:
    triggers_element = root.find("./{*}Triggers")
    if triggers_element is None:
        return []
    details: list[dict[str, object]] = []
    for trigger in list(triggers_element):
        details.append(
            {
                "trigger_type": local_name(trigger.tag),
                "user_id": _task_text(trigger, "UserId"),
                # WHY: the schema default of a trigger's Enabled is true ([MS-TSCH] 2.5.3).
                "enabled": parse_bool_text(_task_text(trigger, "Enabled") or "true"),
                "start_boundary": _task_text(trigger, "StartBoundary"),
                "end_boundary": _task_text(trigger, "EndBoundary"),
                "subscription": _task_text(trigger, "Subscription"),
                "delay": _task_text(trigger, "Delay"),
                "repetition_interval": _task_text(trigger, "Repetition/Interval"),
            }
        )
    return details


def task_principal_details(root: ET.Element) -> list[dict[str, str]]:
    principals_element = root.find("./{*}Principals")
    if principals_element is None:
        return []
    principals: list[dict[str, str]] = []
    for principal in list(principals_element):
        principals.append(
            {
                "id": principal.attrib.get("id", ""),
                "user_id": _task_text(principal, "UserId"),
                "group_id": _task_text(principal, "GroupId"),
                "run_level": _task_text(principal, "RunLevel"),
                "logon_type": _task_text(principal, "LogonType"),
            }
        )
    return principals


def task_temporal_profile(
    root: ET.Element,
    task_file_modified: FileTime,
    trigger_details: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    registration_date = _task_text(root, "RegistrationInfo/Date")
    start_boundaries = [str(item.get("start_boundary") or "") for item in trigger_details if item.get("start_boundary")]
    end_boundaries = [str(item.get("end_boundary") or "") for item in trigger_details if item.get("end_boundary")]
    enabled_values = [item.get("enabled") for item in trigger_details if item.get("enabled") is not None]
    return {
        "profile_version": "task-temporal-profile-v1",
        "registration_date": registration_date,
        **task_file_modified.fields("file_modified_at"),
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
    uri: str,
    risk_flags: list[str],
    trigger_details: list[dict[str, object]],
    action_details: list[dict[str, object]],
    principal_details: list[dict[str, str]],
    temporal_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    haystack = " ".join(
        str(action.get(key) or "") for action in action_details for key in ("command", "arguments", "working_directory")
    ).lower()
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
        "microsoft_namespace": _windows_task_uri(uri),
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
