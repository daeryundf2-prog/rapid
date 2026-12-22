"""The common event row built from any event log source."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ....core.filetime import event_timestamp_utc_ticks
from .constants import PARSER_VERSION
from .messages import render_event_message
from .provider_identity import (
    PROVIDER_EVENTLOG,
    PROVIDER_SECURITY_AUDITING,
    PROVIDER_SERVICE_CONTROL_MANAGER,
    PROVIDER_SYSMON,
    PROVIDER_TERMINAL_LSM,
    PROVIDER_TERMINAL_RCM,
    recorded_provider_identity,
    resolved_event_provider,
)
from .semantics import event_semantics_profile
from .taxonomy import (
    EVENT_CATEGORY_LABELS_KO,
    HIGH_RISK_EVENT_CATEGORIES,
    channel_family,
    event_category_for,
    event_risk_score,
    event_tags,
    inferred_event_family,
    parser_confidence_score,
    suspicious_terms,
    triage_recommendation,
)
from .values import (
    data_text_picker,
    filetime_to_iso_100ns,
    first_value,
    int_text,
    normalize_event_id,
    normalize_key,
    normalize_timestamp,
    resolved_path_text,
    split_tags,
)


def details_from_mapping(
    row: Mapping[str, object],
    *,
    parser: str,
    source_format: str,
    source_path: Path,
    source_index: int,
    source_hashes: Mapping[str, str],
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
) -> dict[str, object]:
    lowered = {normalize_key(key): value for key, value in row.items()}
    event_id = first_value(lowered, "eventid", "event_id", "id", "eid")
    details = normalize_event_details(
        parser=parser,
        source_format=source_format,
        source_path=source_path,
        source_index=source_index,
        source_hashes=source_hashes,
        provider_name=str(first_value(lowered, "provider", "providername", "provider_name", "source") or ""),
        provider_guid=str(first_value(lowered, "providerguid") or ""),
        event_id=str(event_id or ""),
        record_id=str(first_value(lowered, "recordid", "record_id", "eventrecordid") or ""),
        channel=str(first_value(lowered, "channel", "logname", "evtxchannel") or ""),
        level=str(first_value(lowered, "level", "severity") or ""),
        computer=str(first_value(lowered, "computer", "computername", "hostname") or ""),
        event_created_at=str(first_value(lowered, "timestamp", "timecreated", "eventcreatedat", "datetime", "date") or ""),
        data=dict(row),
        raw_preview=json.dumps(row, ensure_ascii=False, sort_keys=True)[:2000],
        user_sid=str(first_value(lowered, "usersid", "user_sid", "subjectusersid", "targetusersid") or ""),
        user_name=str(first_value(lowered, "user", "username", "user_name", "subjectusername", "targetusername") or ""),
        process_id=str(first_value(lowered, "processid", "process_id") or ""),
        process_name=str(first_value(lowered, "processname", "process_name", "image") or ""),
        command_line=str(first_value(lowered, "commandline", "command_line", "processcommandline") or ""),
        task=str(first_value(lowered, "task", "taskcategory") or ""),
        opcode=str(first_value(lowered, "opcode") or ""),
        keywords=str(first_value(lowered, "keywords") or ""),
        rule_title=str(first_value(lowered, "ruletitle", "rule_title", "title", "detections", "detection") or ""),
        rule_id=str(first_value(lowered, "ruleid", "rule_id", "sigmaid", "sigma_id") or ""),
        rule_level=str(first_value(lowered, "rulelevel", "rule_level", "level", "severity", "criticality") or ""),
        mitre_tags=split_tags(first_value(lowered, "mitretags", "mitre_tags", "mitre", "tags")),
        message_catalog=message_catalog,
    )
    return details


def normalize_event_details(
    *,
    parser: str,
    source_format: str,
    source_path: Path,
    source_index: int,
    source_hashes: Mapping[str, str],
    provider_name: str,
    event_id: str,
    record_id: str,
    channel: str,
    level: str,
    computer: str,
    event_created_at: str,
    data: Mapping[str, object],
    raw_preview: str,
    provider_guid: str = "",
    user_sid: str = "",
    user_name: str = "",
    process_id: str = "",
    thread_id: str = "",
    process_name: str = "",
    command_line: str = "",
    task: str = "",
    opcode: str = "",
    keywords: str = "",
    rule_title: str = "",
    rule_id: str = "",
    rule_level: str = "",
    mitre_tags: list[str] | None = None,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    rendered_message: str = "",
) -> dict[str, object]:
    normalized_event_id = normalize_event_id(event_id)
    pick_data_text = data_text_picker(data)
    identity = resolve_event_identity(
        provider_name, channel, normalized_event_id, pick_data_text, provider_guid=provider_guid
    )
    target_user_name = identity["target_user_name"]
    subject_user_name = identity["subject_user_name"]
    target_domain_name = pick_data_text("TargetDomainName", "AccountDomain")
    logon_type = pick_data_text("LogonType")
    source_ip = identity["source_ip"] or pick_data_text("IpAddress", "SourceAddress", "SourceIp", "SourceNetworkAddress")
    source_port = pick_data_text("IpPort", "SourcePort")
    service_name = pick_data_text("ServiceName")
    service_file_name = pick_data_text("ServiceFileName", "ImagePath")
    service_account_name = identity["service_account_name"]
    new_process_name = pick_data_text("NewProcessName", "ProcessName", "Image")
    parent_process_name = pick_data_text("ParentProcessName", "CreatorProcessName")
    parent_command_line = pick_data_text("ParentCommandLine", "ParentProcessCommandLine")
    script_block_text = pick_data_text("ScriptBlockText")
    destination_ip = pick_data_text("DestinationIp", "DestAddress", "DestinationAddress")
    destination_hostname = pick_data_text("DestinationHostname", "DestinationHostName", "DestHost")
    destination_port = pick_data_text("DestinationPort", "DestPort")
    query_name = pick_data_text("QueryName", "Query", "DnsQuery")
    target_object = pick_data_text("TargetObject", "ObjectName", "ObjectValueName")
    image_loaded = pick_data_text("ImageLoaded", "LoadedImage")
    task_name = pick_data_text("TaskName", "TaskContent")
    workstation_name = pick_data_text("WorkstationName", "Workstation")
    logon_process_name = pick_data_text("LogonProcessName")
    authentication_package_name = pick_data_text("AuthenticationPackageName")
    status_code = pick_data_text("Status", "SubStatus", "ErrorCode")
    failure_reason = pick_data_text("FailureReason")
    share_name = pick_data_text("ShareName")
    relative_target_name = pick_data_text("RelativeTargetName", "FileName")
    device_instance_id = pick_data_text("DeviceInstanceId", "DeviceInstanceID", "DeviceId", "DeviceID")
    ssid = pick_data_text("SSID", "Ssid", "ProfileName", "ConnectionName")
    interface_guid = pick_data_text("InterfaceGuid", "InterfaceGUID", "InterfaceGuidString")
    document_name = pick_data_text("DocumentName", "Param1")
    printer_name = pick_data_text("PrinterName", "Param2")
    job_id = pick_data_text("JobId", "JobID", "TransferId", "TransferID", "DisplayName")
    url = pick_data_text("URL", "Url", "RemoteName", "OwnerUrl")
    remote_name = pick_data_text("RemoteName", "RemoteFileName", "RemoteUrl", "URL", "Url")
    local_file = pick_data_text("LocalFile", "LocalName", "FileName", "Path")
    if not user_sid:
        user_sid = pick_data_text("TargetUserSid", "SubjectUserSid", "UserSid")
    user_name_source = "caller"
    if not user_name:
        user_name = identity["user_name"]
        user_name_source = identity["user_name_source"]
    if not process_name:
        process_name = new_process_name
    if not command_line:
        command_line = pick_data_text("CommandLine", "ProcessCommandLine") or script_block_text
    category, description = event_category_for(normalized_event_id, channel, provider_name, data, provider_guid=provider_guid)
    channel_family_value = channel_family(channel)
    logon_id = identity["logon_id"]
    event_family = inferred_event_family(category, channel_family_value)
    detected_terms = suspicious_terms(data, command_line)
    risk_flags = []
    if category in HIGH_RISK_EVENT_CATEGORIES:
        risk_flags.append(f"high-value-event-id:{normalized_event_id}")
    if detected_terms:
        risk_flags.extend(f"suspicious-term:{term}" for term in detected_terms)
    if rule_title or rule_id:
        risk_flags.append("detection-rule-hit")
    is_native_evtx = parser == "windows-eventlog-evtx-native"
    reportability = "triage" if is_native_evtx else ("reportable" if source_format != "evtx" else "inventory-only")
    parser_confidence = parser_confidence_score(parser, source_format)
    normalized_timestamp = normalize_timestamp(event_created_at)
    # Integer UTC instant (FILETIME ticks) for ordering; native EVTX rows set it from the record FILETIME.
    timestamp_fields: dict[str, object] = {}
    if not is_native_evtx and str(event_created_at or "").strip():
        ticks, basis = event_timestamp_utc_ticks(event_created_at)
        timestamp_fields["timestamp_original"] = str(event_created_at).strip()
        timestamp_fields["timestamp_utc_basis"] = basis
        if ticks is not None:
            timestamp_fields["timestamp_utc_ticks"] = ticks
            timestamp_fields["timestamp_100ns"] = filetime_to_iso_100ns(ticks)
    message_rendering = render_event_message(
        provider_name=provider_name,
        provider_guid=provider_guid,
        event_id=normalized_event_id,
        category=category,
        data=data,
        raw_preview=raw_preview,
        is_native_evtx=is_native_evtx,
        message_catalog=message_catalog,
        rendered_message=rendered_message,
    )
    source_viewer_locator = eventlog_record_source_viewer_locator(
        source_path=source_path,
        source_format=source_format,
        source_hashes=source_hashes,
        record_id=str(record_id or ""),
        channel=channel,
        provider_name=provider_name,
        event_id=normalized_event_id,
        data=data,
        is_native_evtx=is_native_evtx,
    )
    normalized_field_values = {
        "computer": computer,
        "event_created_at": normalized_timestamp,
        "user_sid": user_sid,
        "user_name": user_name,
        "subject_user_name": subject_user_name,
        "target_user_name": target_user_name,
        "target_domain_name": target_domain_name,
        "logon_type": logon_type,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_hostname": destination_hostname,
        "destination_port": destination_port,
        "service_name": service_name,
        "service_file_name": service_file_name,
        "process_id": process_id,
        "thread_id": thread_id,
        "process_name": process_name,
        "new_process_name": new_process_name,
        "parent_process_name": parent_process_name,
        "parent_command_line": parent_command_line,
        "command_line": command_line,
        "script_block_text": script_block_text,
        "query_name": query_name,
        "target_object": target_object,
        "image_loaded": image_loaded,
        "task_name": task_name,
        "workstation_name": workstation_name,
        "logon_process_name": logon_process_name,
        "authentication_package_name": authentication_package_name,
        "status_code": status_code,
        "failure_reason": failure_reason,
        "share_name": share_name,
        "relative_target_name": relative_target_name,
        "device_instance_id": device_instance_id,
        "device_id": device_instance_id,
        "ssid": ssid,
        "interface_guid": interface_guid,
        "document_name": document_name,
        "printer_name": printer_name,
        "job_id": job_id,
        "url": url,
        "remote_name": remote_name,
        "local_file": local_file,
    }
    semantics_profile = event_semantics_profile(
        event_id=normalized_event_id,
        provider_name=provider_name,
        channel=channel,
        category=category,
        event_family=event_family,
        channel_family_value=channel_family_value,
        data=data,
        normalized_fields=normalized_field_values,
        detected_terms=detected_terms,
        risk_flags=risk_flags,
        is_native_evtx=is_native_evtx,
    )
    return {
        "parser": parser,
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-binary-partial" if is_native_evtx else ("detected-by-rule" if rule_title or rule_id else "mapped"),
        "reportability": reportability,
        "parser_confidence": parser_confidence,
        "evidence_strength": "partial-event-record" if is_native_evtx else "event-log-record",
        "source_path": resolved_path_text(source_path),
        "source_format": source_format,
        "source_index": source_index,
        "source_hashes": dict(source_hashes),
        "provider_name": provider_name,
        # WHY: native EVTX rows insert this field with their BinXML metadata, keeping the established JSONL order.
        **({"provider_guid": provider_guid} if provider_guid and not is_native_evtx else {}),
        "event_id": normalized_event_id,
        "event_category": category,
        "event_family": event_family,
        "event_tags": event_tags(normalized_event_id, category, event_family, channel_family_value, detected_terms),
        "event_description": description,
        "event_label_ko": EVENT_CATEGORY_LABELS_KO.get(category, EVENT_CATEGORY_LABELS_KO["event"]),
        "event_semantics_profile": semantics_profile,
        "event_message": message_rendering.get("message") or "",
        "message_rendering": message_rendering,
        "source_viewer_locator": source_viewer_locator,
        "eventlog_record_locator_profile": source_viewer_locator,
        "record_id": str(record_id or ""),
        "channel": channel,
        "channel_family": channel_family_value,
        "level": level,
        "computer": computer,
        "user_sid": user_sid,
        "user_name": user_name,
        "user_name_source": user_name_source,
        "subject_user_name": subject_user_name,
        "target_user_name": target_user_name,
        "target_domain_name": target_domain_name,
        "logon_type": logon_type,
        "logon_id": logon_id,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_hostname": destination_hostname,
        "destination_port": destination_port,
        "service_name": service_name,
        "service_file_name": service_file_name,
        "service_account_name": service_account_name,
        "process_id": process_id,
        "thread_id": thread_id,
        "process_name": process_name,
        "new_process_name": new_process_name,
        "parent_process_name": parent_process_name,
        "parent_command_line": parent_command_line,
        "command_line": command_line,
        "script_block_text": script_block_text,
        "query_name": query_name,
        "target_object": target_object,
        "image_loaded": image_loaded,
        "task_name": task_name,
        "workstation_name": workstation_name,
        "logon_process_name": logon_process_name,
        "authentication_package_name": authentication_package_name,
        "status_code": status_code,
        "failure_reason": failure_reason,
        "share_name": share_name,
        "relative_target_name": relative_target_name,
        "device_instance_id": device_instance_id,
        "device_id": device_instance_id,
        "ssid": ssid,
        "interface_guid": interface_guid,
        "document_name": document_name,
        "printer_name": printer_name,
        "job_id": job_id,
        "url": url,
        "remote_name": remote_name,
        "local_file": local_file,
        "task": task,
        "opcode": opcode,
        "keywords": keywords,
        "event_created_at": normalized_timestamp,
        "timestamp": normalized_timestamp,
        **timestamp_fields,
        "rule": {
            "title": rule_title,
            "id": rule_id,
            "level": rule_level,
            "mitre_tags": mitre_tags or [],
        },
        "risk_flags": risk_flags,
        "risk_score": event_risk_score(category, detected_terms, bool(rule_title or rule_id)),
        "triage_recommendation": triage_recommendation(category, detected_terms),
        "data": dict(data),
        "raw_preview": raw_preview,
    }


# Identity fields come from decoded/imported event fields only, chosen by
# (provider, EventID) semantics. "-" and empty values are no identity.
_IDENTITY_TARGET_EVENT_IDS = frozenset({"4624", "4625", "4634", "4647", "4768", "4769", "4771", "4776"})
_IDENTITY_SUBJECT_EVENT_IDS = frozenset(
    {
        "4616", "4648", "4656", "4663", "4672", "4688", "4697", "4698", "4699", "4700", "4701", "4702",
        "4719", "4720", "4722", "4724", "4725", "4726", "4728", "4732", "4738", "4740", "4741", "4756",
        "4800", "4801", "5140", "5145", "6416", "1102", "104",
    }
)
_IDENTITY_PLACEHOLDERS = frozenset({"", "-", "n/a", "null"})


def _identity_value(value: str) -> str:
    text = str(value or "").strip()
    return "" if text.lower() in _IDENTITY_PLACEHOLDERS else text


def resolve_event_identity(
    provider_name: str, channel: str, event_id: str, pick, *, provider_guid: str = ""
) -> dict[str, str]:
    """user_name / target / subject / logon_id by event semantics (no string guessing)."""
    provider = resolved_event_provider(provider_name, provider_guid)
    channel_only = not provider and not recorded_provider_identity(provider_guid)
    channel_key = normalize_key(channel)
    target = _identity_value(pick("TargetUserName", "TargetUser"))
    subject = _identity_value(pick("SubjectUserName", "SubjectUser"))
    result = {
        "user_name": "",
        "user_name_source": "",
        "target_user_name": target,
        "subject_user_name": subject,
        "logon_id": "",
        "source_ip": "",
        "service_account_name": "",
    }
    security = provider == PROVIDER_SECURITY_AUDITING.casefold() or (channel_only and channel_key == "security")
    eventlog = provider == PROVIDER_EVENTLOG.casefold()
    if security or eventlog:
        if event_id in {"4778", "4779"}:
            account = _identity_value(pick("AccountName"))
            result.update(user_name=account, user_name_source="AccountName", target_user_name=target or account)
            result["logon_id"] = _identity_value(pick("LogonID", "LogonId"))
            result["source_ip"] = _identity_value(pick("ClientAddress"))
            return result
        if event_id in _IDENTITY_TARGET_EVENT_IDS:
            result.update(user_name=target, user_name_source="TargetUserName" if target else "")
            result["logon_id"] = _identity_value(pick("TargetLogonId"))
            return result
        if event_id in _IDENTITY_SUBJECT_EVENT_IDS:
            result.update(user_name=subject, user_name_source="SubjectUserName" if subject else "")
            result["logon_id"] = _identity_value(pick("SubjectLogonId"))
            return result
    if provider == PROVIDER_SERVICE_CONTROL_MANAGER.casefold() or (
        channel_only and channel_key == "system" and event_id == "7045"
    ):
        # 7045 AccountName is the service run-as account, not the actor.
        result["service_account_name"] = _identity_value(pick("AccountName"))
        result["target_user_name"] = target
        return result
    if provider == PROVIDER_TERMINAL_LSM.casefold():
        user = _identity_value(pick("User", "UserData.User"))
        result.update(user_name=user, user_name_source="User" if user else "")
        address = _identity_value(pick("Address", "UserData.Address"))
        result["source_ip"] = "" if address.upper() == "LOCAL" else address
        return result
    if provider == PROVIDER_TERMINAL_RCM.casefold():
        user = _identity_value(pick("Param1", "UserData.Param1"))
        domain = _identity_value(pick("Param2", "UserData.Param2"))
        result.update(user_name=f"{domain}\\{user}" if user and domain else user, user_name_source="Param1" if user else "")
        result["source_ip"] = _identity_value(pick("Param3", "UserData.Param3"))
        return result
    if provider == PROVIDER_SYSMON.casefold():
        user = _identity_value(pick("User"))
        result.update(user_name=user, user_name_source="User" if user else "")
        return result
    for key in ("TargetUserName", "SubjectUserName", "UserName", "User", "AccountName", "Owner"):
        value = _identity_value(pick(key))
        if value:
            result.update(user_name=value, user_name_source=key)
            break
    if not result["target_user_name"] and result["user_name_source"] == "AccountName":
        result["target_user_name"] = result["user_name"]
    result["logon_id"] = _identity_value(pick("TargetLogonId", "LogonId", "SubjectLogonId"))
    return result


def eventlog_record_source_viewer_locator(
    *,
    source_path: Path,
    source_format: str,
    source_hashes: Mapping[str, str],
    record_id: str,
    channel: str,
    provider_name: str,
    event_id: str,
    data: Mapping[str, object],
    is_native_evtx: bool,
) -> dict[str, object]:
    offset = data.get("evtx_record_offset")
    offset_int = int_text(offset)
    source_sha256 = str(source_hashes.get("sha256") or "")
    validation_warnings = [
        "validate record locator with EvtxECmd/Hayabusa record-level diff before report use",
        "provider message rendering may require Windows provider resources",
    ]
    if is_native_evtx:
        validation_warnings.append("native EVTX BinXML parsing is partial and validation-required")
    if offset_int is None:
        validation_warnings.append("record byte offset unavailable for this exported event format")
    return {
        "profile_version": "eventlog-record-source-viewer-locator-v1",
        "qc_prep_item": 7,
        "viewer": "eventlog-record",
        "source_path": resolved_path_text(source_path),
        "source_format": source_format,
        "source_sha256": source_sha256,
        "record_id": str(record_id or ""),
        "channel": channel,
        "provider_name": provider_name,
        "event_id": event_id,
        "record_offset": offset_int,
        "record_offset_hex": f"0x{offset_int:x}" if offset_int is not None else "",
        "record_offset_available": offset_int is not None,
        "source_hash_available": bool(source_sha256),
        "validation_warning": " | ".join(validation_warnings),
        "required_before_report": [
            "open source viewer",
            "confirm record ID/channel/provider/event ID",
            "verify source hash",
            "attach trusted-tool record diff for report-grade EVTX claims",
        ],
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "trusted-tool-record-diff-required",
            "provider-message-rendering-diff-required",
        ],
    }
