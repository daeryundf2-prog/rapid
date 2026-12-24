"""The common event row built from any event log source."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path

from ....core.filetime import event_timestamp_utc_ticks, unix_to_iso
from .constants import EVTX_NATIVE_PARSER, PARSER_VERSION
from .messages import render_event_message
from .provider_identity import (
    PROVIDER_EVENTLOG,
    PROVIDER_SECURITY_AUDITING,
    PROVIDER_SERVICE_CONTROL_MANAGER,
    PROVIDER_SYSMON,
    PROVIDER_TERMINAL_LSM,
    PROVIDER_TERMINAL_RCM,
    is_print_service_event,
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
    nested = nested_event_export(row)
    data = nested[1] if nested is not None else dict(row)
    payload = row.get("Payload")
    if nested is None and isinstance(payload, str) and payload.startswith("{"):
        try:
            parsed = json.loads(payload)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, Mapping):
            fields = {**export_payload_fields(parsed.get("EventData")), **export_payload_fields(parsed.get("UserData"))}
            data = {**fields, **data}
    lowered = {normalize_key(key): value for key, value in (nested[0] if nested is not None else row).items()}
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
        event_created_at=str(first_value(lowered, "timestamp", "timecreated", "eventcreatedat", "datetime", "dateandtime", "date") or ""),
        data=data,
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
    pivots = _event_pivot_fields(
        pick_data_text,
        identity,
        user_sid=user_sid,
        user_name=user_name,
        process_id=process_id,
        thread_id=thread_id,
        process_name=process_name,
        command_line=command_line,
    )
    if normalized_event_id == "307" and is_print_service_event(provider_name, provider_guid, channel):
        _add_printed_document(pivots, pick_data_text)
    category, description = event_category_for(normalized_event_id, channel, provider_name, data, provider_guid=provider_guid)
    channel_family_value = channel_family(channel)
    event_family = inferred_event_family(category, channel_family_value)
    detected_terms = suspicious_terms(data, pivots["command_line"])
    has_rule = bool(rule_title or rule_id)
    risk_flags = []
    if category in HIGH_RISK_EVENT_CATEGORIES:
        risk_flags.append(f"high-value-event-id:{normalized_event_id}")
    risk_flags.extend(f"suspicious-term:{term}" for term in detected_terms)
    if has_rule:
        risk_flags.append("detection-rule-hit")
    is_native_evtx = parser == EVTX_NATIVE_PARSER
    normalized_timestamp = normalize_timestamp(event_created_at)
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
    semantics_profile = event_semantics_profile(
        event_id=normalized_event_id,
        provider_name=provider_name,
        channel=channel,
        category=category,
        event_family=event_family,
        channel_family_value=channel_family_value,
        data=data,
        normalized_fields={"computer": computer, "event_created_at": normalized_timestamp, **pivots},
        detected_terms=detected_terms,
        risk_flags=risk_flags,
        is_native_evtx=is_native_evtx,
    )
    return {
        "parser": parser,
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-binary-partial" if is_native_evtx else ("detected-by-rule" if has_rule else "mapped"),
        "reportability": "triage" if is_native_evtx else ("reportable" if source_format != "evtx" else "inventory-only"),
        "parser_confidence": parser_confidence_score(parser, source_format),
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
        **pivots,
        "task": task,
        "opcode": opcode,
        "keywords": keywords,
        "event_created_at": normalized_timestamp,
        "timestamp": normalized_timestamp,
        **({} if is_native_evtx else _export_timestamp_fields(event_created_at)),
        "rule": {
            "title": rule_title,
            "id": rule_id,
            "level": rule_level,
            "mitre_tags": mitre_tags or [],
        },
        "risk_flags": risk_flags,
        "risk_score": event_risk_score(category, detected_terms, has_rule),
        "triage_recommendation": triage_recommendation(category, detected_terms),
        "data": dict(data),
        "raw_preview": raw_preview,
    }


def _event_pivot_fields(
    pick: Callable[..., str],
    identity: Mapping[str, str],
    *,
    user_sid: str,
    user_name: str,
    process_id: str,
    thread_id: str,
    process_name: str,
    command_line: str,
) -> dict[str, str]:
    """Search and correlation pivots in row order; values the caller read itself win over the event data."""
    new_process_name = pick("NewProcessName", "ProcessName", "Image")
    script_block_text = pick("ScriptBlockText")
    device_instance_id = pick("DeviceInstanceId", "DeviceInstanceID", "DeviceId", "DeviceID")
    return {
        "user_sid": user_sid or pick("TargetUserSid", "SubjectUserSid", "UserSid"),
        "user_name": user_name or identity["user_name"],
        "user_name_source": "caller" if user_name else identity["user_name_source"],
        "subject_user_name": identity["subject_user_name"],
        "target_user_name": identity["target_user_name"],
        "target_domain_name": pick("TargetDomainName", "AccountDomain"),
        "logon_type": pick("LogonType"),
        "logon_id": identity["logon_id"],
        "source_ip": identity["source_ip"] or pick("IpAddress", "SourceAddress", "SourceIp", "SourceNetworkAddress"),
        "source_port": pick("IpPort", "SourcePort"),
        "destination_ip": pick("DestinationIp", "DestAddress", "DestinationAddress"),
        "destination_hostname": pick("DestinationHostname", "DestinationHostName", "DestHost"),
        "destination_port": pick("DestinationPort", "DestPort"),
        "service_name": pick("ServiceName"),
        "service_file_name": pick("ServiceFileName", "ImagePath"),
        "service_account_name": identity["service_account_name"],
        "process_id": process_id,
        "thread_id": thread_id,
        "process_name": process_name or new_process_name,
        "new_process_name": new_process_name,
        "parent_process_name": pick("ParentProcessName", "CreatorProcessName"),
        "parent_command_line": pick("ParentCommandLine", "ParentProcessCommandLine"),
        "command_line": command_line or pick("CommandLine", "ProcessCommandLine") or script_block_text,
        "script_block_text": script_block_text,
        "query_name": pick("QueryName", "Query", "DnsQuery"),
        "target_object": pick("TargetObject", "ObjectName", "ObjectValueName"),
        "image_loaded": pick("ImageLoaded", "LoadedImage"),
        "task_name": pick("TaskName", "TaskContent"),
        "workstation_name": pick("WorkstationName", "Workstation"),
        "logon_process_name": pick("LogonProcessName"),
        "authentication_package_name": pick("AuthenticationPackageName"),
        "status_code": pick("Status", "SubStatus", "ErrorCode"),
        "failure_reason": pick("FailureReason"),
        "share_name": pick("ShareName"),
        "relative_target_name": pick("RelativeTargetName", "FileName"),
        "device_instance_id": device_instance_id,
        "device_id": device_instance_id,
        "ssid": pick("SSID", "Ssid", "ProfileName", "ConnectionName"),
        "interface_guid": pick("InterfaceGuid", "InterfaceGUID", "InterfaceGuidString"),
        "document_name": pick("DocumentName"),
        "printer_name": pick("PrinterName"),
        "job_id": pick("JobId", "JobID", "TransferId", "TransferID", "DisplayName"),
        "url": pick("URL", "Url", "RemoteName", "OwnerUrl"),
        "remote_name": pick("RemoteName", "RemoteFileName", "RemoteUrl", "URL", "Url"),
        "local_file": pick("LocalFile", "LocalName", "FileName", "Path"),
    }


def _add_printed_document(pivots: dict[str, str], pick: Callable[..., str]) -> None:
    # WHY: the artifact PrintService 307 (DocumentPrinted) is Param1 job ID, Param2 document, Param3 owner, Param4 client,
    # Param5 printer; other providers' Param1/Param2 (SCM 7036 service and state, RDP 1149 user) are no print job.
    pivots["document_name"] = pivots["document_name"] or pick("Param2")
    pivots["printer_name"] = pivots["printer_name"] or pick("Param5")
    pivots["job_id"] = pivots["job_id"] or pick("Param1")
    if not pivots["user_name"] and (owner := pick("Param3")):
        pivots.update(user_name=owner, user_name_source="Param3")


def _export_timestamp_fields(event_created_at: str) -> dict[str, object]:
    """Integer UTC instant (FILETIME ticks) for ordering; native EVTX rows set it from the record FILETIME."""
    original = str(event_created_at or "").strip()
    if not original:
        return {}
    ticks, basis = event_timestamp_utc_ticks(event_created_at)
    fields: dict[str, object] = {"timestamp_original": original, "timestamp_utc_basis": basis}
    if ticks is not None:
        fields["timestamp_utc_ticks"] = ticks
        fields["timestamp_100ns"] = filetime_to_iso_100ns(ticks)
    return fields


# Identity fields come from decoded/imported event fields only, chosen by
# (provider, EventID) semantics. "-" and empty values are no identity.
_IDENTITY_TARGET_EVENT_IDS = frozenset({"4624", "4625", "4634", "4647", "4768", "4769", "4771", "4776", "4800", "4801"})
_IDENTITY_SUBJECT_EVENT_IDS = frozenset(
    {
        "4616", "4648", "4656", "4663", "4672", "4688", "4697", "4698", "4699", "4700", "4701", "4702",
        "4719", "4720", "4722", "4724", "4725", "4726", "4728", "4732", "4738", "4740", "4741", "4756",
        "5140", "5145", "6416", "1102", "104",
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


def export_payload_fields(section: object) -> dict[str, object]:
    """Name -> value of a JSON ``EventData``/``UserData`` object (``Data`` lists keep their element names)."""
    fields: dict[str, object] = {}
    if not isinstance(section, Mapping):
        return fields
    for key, value in section.items():
        if str(key).startswith(("#", "@")):
            continue
        if key == "Data" and isinstance(value, (list, Mapping)):
            for index, item in enumerate(value if isinstance(value, list) else [value]):
                fields[str(export_node(item, "Name") or f"Data{index}")] = export_node(item)
        elif isinstance(value, Mapping) and not {"#text", "Value"} & set(value):
            fields.update(export_payload_fields(value))
        else:
            fields[str(key)] = export_node(value)
    return fields


def nested_event_export(row: Mapping[str, object]) -> tuple[dict[str, object], dict[str, object]] | None:
    """``(System fields, EventData/UserData fields)`` of an ``evtx_dump``/Velociraptor row, which keeps the
    event's XML nesting; ``None`` for a flat row."""
    event = row.get("Event") if isinstance(row.get("Event"), Mapping) else row
    system = event.get("System")  # type: ignore[union-attr]
    if not isinstance(system, Mapping) or "EventID" not in system:
        return None
    created = export_node(system.get("TimeCreated"), "SystemTime") or export_node(system.get("TimeCreated"))
    if isinstance(created, (int, float)):
        created = unix_to_iso(created)
    fields: dict[str, object] = {
        **{name: export_node(system.get(name, "")) for name in ("EventID", "EventRecordID", "Channel", "Computer", "Level", "Task", "Opcode", "Keywords")},
        "ProviderName": export_node(system.get("Provider"), "Name"),
        "ProviderGuid": export_node(system.get("Provider"), "Guid"),
        "TimeCreated": created,
        "UserSid": export_node(system.get("Security"), "UserID"),
        "ProcessID": export_node(system.get("Execution"), "ProcessID"),
    }
    data = {**export_payload_fields(event.get("EventData")), **export_payload_fields(event.get("UserData"))}  # type: ignore[union-attr]
    message = event.get("Message") or row.get("Message")  # type: ignore[union-attr]
    return fields, {**data, "Message": message} if message else data


def export_node(value: object, name: str = "") -> object:
    """Text or attribute of one element in the JSON forms event tools write: a plain value, ``{"#text"}``/
    ``{"Value"}``, and attributes inline, ``@``-prefixed or under ``#attributes``."""
    if not isinstance(value, Mapping):
        return "" if name else value
    if not name:
        return next((value[key] for key in ("#text", "Value") if key in value), "")
    attributes = value.get("#attributes")
    for holder in (attributes, value):
        if isinstance(holder, Mapping):
            for key in (name, f"@{name}"):
                if key in holder:
                    return holder[key]
    return ""
