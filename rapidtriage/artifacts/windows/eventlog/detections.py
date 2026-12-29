"""Builtin event log detection rules and the rows they produce."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.command_terms import term_in
from ....core.models import ArtifactRecord
from ..._shared import mapping_field
from .constants import EVTX_NATIVE_PARSER, PARSER_VERSION
from .provider_identity import (
    PROVIDER_DEFENDER,
    PROVIDER_EVENTLOG,
    PROVIDER_FIREWALL,
    PROVIDER_POWERSHELL,
    PROVIDER_POWERSHELL_CORE,
    PROVIDER_SECURITY_AUDITING,
    PROVIDER_SERVICE_CONTROL_MANAGER,
    PROVIDER_SYSMON,
    PROVIDER_TERMINAL_LSM,
    PROVIDER_TERMINAL_RCM,
    PROVIDER_WMI_ACTIVITY,
    recorded_provider_identity,
    resolved_event_provider,
)
from .values import decoded_event_fields, event_order_ticks, event_record

BUILTIN_RULEPACK_VERSION = "eventlog-builtin-rules-v2"

BUILTIN_EVENT_RULES = (
    {
        "id": "RT-EVTX-LOG-CLEARED",
        "providers": {PROVIDER_EVENTLOG},
        "title": "Windows event log was cleared",
        "level": "high",
        "event_ids": {"1102", "104"},
        "categories": {"audit-log-cleared", "system-log-cleared"},
        "mitre_tags": ["attack.defense-evasion", "attack.t1070.001"],
        "risk_flags": ["log-clear"],
        "description": "Security or system event logs were cleared; validate operator activity and nearby process/account events.",
    },
    {
        "id": "RT-EVTX-PS-ENCODED",
        "providers": {PROVIDER_POWERSHELL, PROVIDER_POWERSHELL_CORE, PROVIDER_SECURITY_AUDITING, PROVIDER_SYSMON},
        "title": "Suspicious encoded PowerShell activity",
        "level": "high",
        "event_ids": {"4103", "4104", "4688", "1"},
        "categories": {"powershell-module", "powershell-script-block", "process-created", "sysmon-process-created"},
        "terms": {"powershell -enc", "encodedcommand", "frombase64string", "invoke-expression", "iex "},
        "mitre_tags": ["attack.execution", "attack.t1059.001"],
        "risk_flags": ["powershell-encoded-command"],
        "description": "PowerShell script block, module, or process creation text contains encoded or dynamic execution indicators.",
    },
    {
        "id": "RT-EVTX-RDP-LOGON",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Remote interactive logon",
        "level": "medium",
        "event_ids": {"4624"},
        "categories": {"logon-success"},
        "logon_types": {"10"},
        "mitre_tags": ["attack.lateral-movement", "attack.t1021.001"],
        "risk_flags": ["rdp-logon"],
        "description": "Successful logon with LogonType 10, commonly associated with RDP remote interactive sessions.",
    },
    {
        "id": "RT-EVTX-FAILED-LOGON",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Failed account logon",
        "level": "low",
        "event_ids": {"4625"},
        "categories": {"logon-failure"},
        "mitre_tags": ["attack.credential-access", "attack.t1110"],
        "risk_flags": ["failed-logon"],
        "description": "Failed logon activity detected; correlate repeated failures by account, host, and source IP.",
    },
    {
        "id": "RT-EVTX-PRIVILEGED-LOGON",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Privileged logon rights assigned",
        "level": "medium",
        "event_ids": {"4672"},
        "categories": {"privileged-logon"},
        "mitre_tags": ["attack.privilege-escalation"],
        "risk_flags": ["privileged-logon"],
        "description": "Special privileges were assigned to a new logon; review account legitimacy and adjacent logon events.",
    },
    {
        "id": "RT-EVTX-SERVICE-INSTALLED",
        "providers": {PROVIDER_SECURITY_AUDITING, PROVIDER_SERVICE_CONTROL_MANAGER},
        "title": "Service installation event",
        "level": "medium",
        "event_ids": {"4697", "7045"},
        "categories": {"service-installed"},
        "mitre_tags": ["attack.persistence", "attack.privilege-escalation", "attack.t1543.003"],
        "risk_flags": ["service-install"],
        "description": "A service was installed; inspect service name, binary path, signer, and parent activity.",
    },
    {
        "id": "RT-EVTX-SCHEDULED-TASK",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Scheduled task created or updated",
        "level": "medium",
        "event_ids": {"4698", "4702"},
        "categories": {"scheduled-task-created", "scheduled-task-updated"},
        "mitre_tags": ["attack.persistence", "attack.t1053.005"],
        "risk_flags": ["scheduled-task-change"],
        "description": "A scheduled task was created or updated; verify command path, author, trigger, and timestamp.",
    },
    {
        "id": "RT-EVTX-ACCOUNT-CREATED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Windows account created",
        "level": "medium",
        "event_ids": {"4720"},
        "categories": {"user-created"},
        "mitre_tags": ["attack.persistence", "attack.t1136.001"],
        "risk_flags": ["account-created"],
        "description": "A local or domain account was created; confirm expected administration or onboarding activity.",
    },
    {
        "id": "RT-EVTX-GROUP-MEMBER-ADDED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Security group membership changed",
        "level": "medium",
        "event_ids": {"4728", "4732"},
        "categories": {"group-member-added", "local-group-member-added"},
        "mitre_tags": ["attack.persistence", "attack.privilege-escalation", "attack.t1098"],
        "risk_flags": ["group-member-added"],
        "description": "A member was added to a security group; inspect target group, subject account, and business justification.",
    },
    {
        "id": "RT-EVTX-SYSMON-NETWORK",
        "providers": {PROVIDER_SYSMON},
        "title": "Sysmon network connection event",
        "level": "info",
        "event_ids": {"3"},
        "categories": {"sysmon-network-connection"},
        "mitre_tags": ["attack.command-and-control"],
        "risk_flags": ["sysmon-network"],
        "description": "Sysmon network connection observed; use as a pivot for process, DNS, and destination review.",
    },
    {
        "id": "RT-EVTX-EXPLICIT-CREDS",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Explicit credential logon",
        "level": "medium",
        "event_ids": {"4648"},
        "categories": {"explicit-credential-logon"},
        "mitre_tags": ["attack.credential-access", "attack.lateral-movement"],
        "risk_flags": ["explicit-credentials"],
        "description": "A process used explicit credentials; review target server, account, and nearby process activity.",
    },
    {
        "id": "RT-EVTX-SUSPICIOUS-PROCESS",
        "providers": {PROVIDER_SECURITY_AUDITING, PROVIDER_SYSMON},
        "title": "Suspicious process creation command",
        "level": "high",
        "event_ids": {"4688", "1"},
        "categories": {"process-created", "sysmon-process-created"},
        "terms": {"rundll32", "regsvr32", "wmic", "bitsadmin", "certutil", "procdump"},
        "mitre_tags": ["attack.execution", "attack.defense-evasion"],
        "risk_flags": ["suspicious-process-command"],
        "description": "Process creation text includes common living-off-the-land or credential-access tooling.",
    },
    {
        "id": "RT-EVTX-ACCOUNT-DELETED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Windows account deleted",
        "level": "medium",
        "event_ids": {"4726"},
        "categories": {"user-deleted"},
        "mitre_tags": ["attack.impact"],
        "risk_flags": ["account-deleted"],
        "description": "A user account was deleted; validate expected administration and adjacent logon activity.",
    },
    {
        "id": "RT-EVTX-ACCOUNT-DISABLED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Windows account disabled",
        "level": "low",
        "event_ids": {"4725"},
        "categories": {"user-disabled"},
        "mitre_tags": ["attack.impact"],
        "risk_flags": ["account-disabled"],
        "description": "A user account was disabled; useful for account lifecycle reconstruction.",
    },
    {
        "id": "RT-EVTX-PASSWORD-RESET",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Password reset attempted",
        "level": "medium",
        "event_ids": {"4724"},
        "categories": {"password-reset"},
        "mitre_tags": ["attack.persistence", "attack.credential-access"],
        "risk_flags": ["password-reset"],
        "description": "A password reset was attempted; inspect subject account and target account.",
    },
    {
        "id": "RT-EVTX-ACCOUNT-LOCKED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Account lockout",
        "level": "low",
        "event_ids": {"4740"},
        "categories": {"account-locked"},
        "mitre_tags": ["attack.credential-access", "attack.t1110"],
        "risk_flags": ["account-lockout"],
        "description": "An account lockout occurred; correlate with failed logons by source host/account.",
    },
    {
        "id": "RT-EVTX-KERBEROS-PREAUTH-FAIL",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Kerberos pre-authentication failure",
        "level": "low",
        "event_ids": {"4771"},
        "categories": {"kerberos-preauth-failure"},
        "mitre_tags": ["attack.credential-access", "attack.t1110"],
        "risk_flags": ["kerberos-preauth-failure"],
        "description": "Kerberos pre-authentication failed; correlate repeated failures by client and account.",
    },
    {
        "id": "RT-EVTX-SYSTEM-TIME-CHANGED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "System time changed",
        "level": "medium",
        "event_ids": {"4616"},
        "categories": {"system-time-changed"},
        "mitre_tags": ["attack.defense-evasion"],
        "risk_flags": ["system-time-change"],
        "description": "System time changed; validate expected time synchronization versus timestomping or log confusion.",
    },
    {
        "id": "RT-EVTX-AUDIT-POLICY-CHANGED",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Audit policy changed",
        "level": "high",
        "event_ids": {"4719"},
        "categories": {"audit-policy-changed"},
        "mitre_tags": ["attack.defense-evasion"],
        "risk_flags": ["audit-policy-change"],
        "description": "Audit policy changed; review whether logging was weakened or redirected.",
    },
    {
        "id": "RT-EVTX-RDP-SESSION",
        "providers": {PROVIDER_TERMINAL_LSM, PROVIDER_TERMINAL_RCM},
        "title": "Terminal Services RDP session activity",
        "level": "medium",
        "event_ids": {"1149", "21", "22", "24", "25"},
        "categories": {
            "rdp-authentication-succeeded",
            "rdp-session-logon",
            "rdp-shell-start",
            "rdp-session-reconnected",
            "rdp-session-disconnected",
        },
        "mitre_tags": ["attack.lateral-movement", "attack.t1021.001"],
        "risk_flags": ["rdp-session-activity"],
        "description": "RDP session activity was observed; pivot by user, host, and source address.",
    },
    {
        "id": "RT-EVTX-WMI-ACTIVITY",
        "providers": {PROVIDER_WMI_ACTIVITY},
        "title": "WMI activity of interest",
        "level": "medium",
        "event_ids": {"5857", "5858", "5861"},
        "categories": {"wmi-activity", "wmi-activity-error", "wmi-permanent-event"},
        "mitre_tags": ["attack.execution", "attack.persistence", "attack.t1047"],
        "risk_flags": ["wmi-activity"],
        "description": "WMI provider or permanent consumer activity observed; inspect query/consumer details.",
    },
    {
        "id": "RT-EVTX-DEFENDER-DETECTION",
        "providers": {PROVIDER_DEFENDER},
        "title": "Microsoft Defender malware detection",
        "level": "high",
        "event_ids": {"1116", "1117"},
        "categories": {"defender-malware-detected", "defender-remediation-action"},
        "mitre_tags": ["attack.execution"],
        "risk_flags": ["defender-detection"],
        "description": "Defender reported malware detection/remediation; preserve threat name, path, and action.",
    },
    {
        "id": "RT-EVTX-DEFENDER-CONFIG",
        "providers": {PROVIDER_DEFENDER},
        "title": "Microsoft Defender configuration changed",
        "level": "medium",
        "event_ids": {"5007"},
        "categories": {"defender-config-changed"},
        "mitre_tags": ["attack.defense-evasion"],
        "risk_flags": ["defender-config-change"],
        "description": "Defender configuration changed; inspect exclusions, disabled features, and responsible process/user.",
    },
    {
        "id": "RT-EVTX-FIREWALL-RULE-CHANGE",
        "providers": {PROVIDER_FIREWALL},
        "title": "Windows Firewall rule changed",
        "level": "medium",
        "event_ids": {"2004", "2005", "2006", "2097", "2099", "2052"},
        "categories": {"firewall-rule-added", "firewall-rule-modified", "firewall-rule-deleted"},
        "mitre_tags": ["attack.defense-evasion", "attack.command-and-control"],
        "risk_flags": ["firewall-rule-change"],
        "description": "A firewall rule was added, modified, or deleted; inspect application, direction, and port.",
    },
    {
        "id": "RT-EVTX-USB-DEVICE",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "External device recognized",
        "level": "info",
        "event_ids": {"6416"},
        "categories": {"external-device-recognized", "usb-device-event"},
        "mitre_tags": ["attack.exfiltration"],
        "risk_flags": ["external-device"],
        "description": "An external device was recognized; correlate with USB registry and file access artifacts.",
    },
    {
        "id": "RT-EVTX-USB-PROVIDER",
        "title": "USB or Plug-and-Play device event",
        "level": "info",
        "categories": {"usb-device-event"},
        "mitre_tags": ["attack.exfiltration"],
        "risk_flags": ["usb-provider-event"],
        "description": "USB/PnP provider activity was observed; correlate with USBSTOR, MountedDevices, SetupAPI, MFT, and USN.",
    },
    {
        "id": "RT-EVTX-WLAN-AUTOCONFIG",
        "title": "WLAN AutoConfig event",
        "level": "info",
        "categories": {"wlan-autoconfig-event"},
        "mitre_tags": ["attack.discovery"],
        "risk_flags": ["wlan-autoconfig-event"],
        "description": "Wireless profile/connection event was observed; correlate SSID/interface with WLAN profile XML and NetworkList registry.",
    },
    {
        "id": "RT-EVTX-PRINTSERVICE",
        "title": "PrintService document or queue event",
        "level": "info",
        "categories": {"print-service-event"},
        "mitre_tags": ["attack.collection", "attack.exfiltration"],
        "risk_flags": ["printservice-event"],
        "description": "PrintService activity was observed; correlate with SPL/SHD spool files, source documents, and user activity.",
    },
    {
        "id": "RT-EVTX-BITS-CLIENT",
        "title": "BITS Client transfer event",
        "level": "medium",
        "categories": {"bits-client-event"},
        "mitre_tags": ["attack.command-and-control", "attack.exfiltration"],
        "risk_flags": ["bits-client-event"],
        "description": "BITS transfer activity was observed; correlate with qmgr stores, URLs, process creation, and network artifacts.",
    },
    {
        "id": "RT-EVTX-SHARE-ACCESS",
        "providers": {PROVIDER_SECURITY_AUDITING},
        "title": "Network share access",
        "level": "info",
        "event_ids": {"5140", "5145"},
        "categories": {"network-share-accessed", "network-share-detailed-access"},
        "mitre_tags": ["attack.collection", "attack.lateral-movement"],
        "risk_flags": ["network-share-access"],
        "description": "Network share access was observed; pivot by share, relative path, user, and source address.",
    },
    {
        "id": "RT-EVTX-SYSMON-DNS",
        "providers": {PROVIDER_SYSMON},
        "title": "Sysmon DNS query",
        "level": "info",
        "event_ids": {"22"},
        "categories": {"sysmon-dns-query"},
        "mitre_tags": ["attack.command-and-control"],
        "risk_flags": ["sysmon-dns"],
        "description": "Sysmon DNS query observed; correlate query name with process and network connections.",
    },
    {
        "id": "RT-EVTX-SYSMON-REGISTRY",
        "providers": {PROVIDER_SYSMON},
        "title": "Sysmon registry value set",
        "level": "medium",
        "event_ids": {"13"},
        "categories": {"sysmon-registry-value-set"},
        "mitre_tags": ["attack.persistence", "attack.defense-evasion"],
        "risk_flags": ["sysmon-registry"],
        "description": "Sysmon registry value set event observed; inspect target object and process.",
    },
    {
        "id": "RT-EVTX-SYSMON-IMAGELOAD",
        "providers": {PROVIDER_SYSMON},
        "title": "Sysmon image load",
        "level": "info",
        "event_ids": {"7"},
        "categories": {"sysmon-image-loaded"},
        "terms": {"\\temp\\", "appdata", "rundll32", "regsvr32"},
        "mitre_tags": ["attack.defense-evasion"],
        "risk_flags": ["sysmon-image-load-interest"],
        "description": "Sysmon image load contains location/process hints that may deserve review.",
    },
    {
        "id": "RT-EVTX-VSC-DELETION",
        "providers": {PROVIDER_POWERSHELL, PROVIDER_POWERSHELL_CORE, PROVIDER_SECURITY_AUDITING, PROVIDER_SYSMON},
        "title": "Volume shadow copy deletion command",
        "level": "critical",
        "event_ids": {"4103", "4104", "4688", "1"},
        "categories": {"powershell-module", "powershell-script-block", "process-created", "sysmon-process-created"},
        # WHY: process creation evidence holds the image as its parent typed it: with .exe, and with a closing quote;
        # term_in reads those forms of the command (command_terms.VSS_DELETE_COMMAND).
        "terms": {"vssadmin delete shadows"},
        "mitre_tags": ["attack.impact", "attack.t1490"],
        "risk_flags": ["vsc-deletion-command"],
        "description": "Command text indicates volume shadow copy deletion; correlate with VSC deltas and ransomware indicators.",
    },
)

RULE_LEVEL_SCORES = {"info": 15, "low": 25, "medium": 45, "high": 70, "critical": 90}


def _builtin_rules_by_category() -> dict[str, tuple[Mapping[str, object], ...]]:
    index: dict[str, list[Mapping[str, object]]] = defaultdict(list)
    for rule in BUILTIN_EVENT_RULES:
        for category in rule.get("categories", ()):
            index[str(category)].append(rule)
    return {key: tuple(value) for key, value in index.items()}


_BUILTIN_RULES_BY_CATEGORY = _builtin_rules_by_category()
_BUILTIN_RULES_WITHOUT_CATEGORY = tuple(rule for rule in BUILTIN_EVENT_RULES if not rule.get("categories"))


def build_builtin_detection_records(records: Sequence[ArtifactRecord]) -> list[ArtifactRecord]:
    detections: list[ArtifactRecord] = []
    for record in records:
        if record.artifact_type != "eventlog-event" or not isinstance(record.details, Mapping):
            continue
        # Classic EVT identifiers are scoped to their source's message file.
        if record.details.get("source_format") == "evt":
            continue
        category = str(record.details.get("event_category") or "")
        candidates = (*_BUILTIN_RULES_BY_CATEGORY.get(category, ()), *_BUILTIN_RULES_WITHOUT_CATEGORY)
        # Keep the declared rule order for rows matching several rules.
        for rule in sorted(candidates, key=BUILTIN_EVENT_RULES.index) if len(candidates) > 1 else candidates:
            if builtin_rule_matches(rule, record.details):
                detections.append(build_builtin_detection_record(record, rule))
    return detections


def builtin_rule_matches(rule: Mapping[str, object], details: Mapping[str, object]) -> bool:
    event_id = str(details.get("event_id") or "")
    category = str(details.get("event_category") or "")
    providers = {str(item).casefold() for item in rule.get("providers", set())}
    guid = recorded_provider_identity(str(details.get("provider_guid") or ""))
    provider = resolved_event_provider(str(details.get("provider_name") or ""), guid)
    # WHY: only EVTX exports without either identifier rely on their (channel, EventID) category.
    if providers and (provider or guid) and provider not in providers:
        return False
    event_ids = {str(item) for item in rule.get("event_ids", set())}
    categories = {str(item) for item in rule.get("categories", set())}
    if event_ids and event_id not in event_ids:
        return False
    if categories and category not in categories:
        return False

    logon_types = {str(item) for item in rule.get("logon_types", set())}
    if logon_types and str(details.get("logon_type") or "") not in logon_types:
        return False

    terms = {str(item).lower() for item in rule.get("terms", set())}
    if terms:
        haystack = " ".join(
            str(details.get(key) or "")
            for key in ("command_line", "script_block_text", "process_name", "new_process_name", "raw_preview")
        ).lower()
        haystack = f"{haystack} {json.dumps(decoded_event_fields(details.get('data') or {}), ensure_ascii=False, sort_keys=True, default=str).lower()}"
        if not any(term_in(term, haystack) for term in terms):
            return False

    return True


def build_builtin_detection_record(source_record: ArtifactRecord, rule: Mapping[str, object]) -> ArtifactRecord:
    details = source_record.details
    rule_level = str(rule.get("level") or "")
    rule_flags = [str(item) for item in rule.get("risk_flags", []) if str(item)]
    risk_flags = sorted(set(list(details.get("risk_flags") or []) + [f"builtin-rule:{rule.get('id')}", *rule_flags]))
    risk_score = max(int(details.get("risk_score") or 0), RULE_LEVEL_SCORES.get(rule_level.lower(), 40))
    detection_details = {
        "parser": "windows-eventlog-builtin-rulepack",
        "parser_version": PARSER_VERSION,
        "rulepack_version": BUILTIN_RULEPACK_VERSION,
        "coverage_status": "detected-by-rule",
        "reportability": "triage",
        "source_path": details.get("source_path") or source_record.path,
        "source_format": details.get("source_format") or "",
        "source_index": details.get("source_index"),
        "source_hashes": dict(details.get("source_hashes") or {}),
        "provider_name": details.get("provider_name") or "",
        "event_id": details.get("event_id") or "",
        "event_category": details.get("event_category") or "",
        "event_family": details.get("event_family") or "",
        "event_tags": list(details.get("event_tags") or []),
        "event_description": details.get("event_description") or "",
        "record_id": details.get("record_id") or "",
        "channel": details.get("channel") or "",
        "channel_family": details.get("channel_family") or "",
        "level": details.get("level") or "",
        "computer": details.get("computer") or "",
        "user_sid": details.get("user_sid") or "",
        **{key: details[key] for key in ("record_user_sid", "record_process_id") if details.get(key)},
        "user_name": details.get("user_name") or "",
        "subject_user_name": details.get("subject_user_name") or "",
        "target_user_name": details.get("target_user_name") or "",
        "target_domain_name": details.get("target_domain_name") or "",
        "logon_type": details.get("logon_type") or "",
        "source_ip": details.get("source_ip") or "",
        "source_port": details.get("source_port") or "",
        "destination_ip": details.get("destination_ip") or "",
        "destination_hostname": details.get("destination_hostname") or "",
        "destination_port": details.get("destination_port") or "",
        "service_name": details.get("service_name") or "",
        "service_file_name": details.get("service_file_name") or "",
        "process_id": details.get("process_id") or "",
        "thread_id": details.get("thread_id") or "",
        "process_name": details.get("process_name") or "",
        "new_process_name": details.get("new_process_name") or "",
        "parent_process_name": details.get("parent_process_name") or "",
        "parent_command_line": details.get("parent_command_line") or "",
        "command_line": details.get("command_line") or "",
        "script_block_text": details.get("script_block_text") or "",
        "query_name": details.get("query_name") or "",
        "target_object": details.get("target_object") or "",
        "image_loaded": details.get("image_loaded") or "",
        "task_name": details.get("task_name") or "",
        "workstation_name": details.get("workstation_name") or "",
        "logon_process_name": details.get("logon_process_name") or "",
        "authentication_package_name": details.get("authentication_package_name") or "",
        "status_code": details.get("status_code") or "",
        "failure_reason": details.get("failure_reason") or "",
        "share_name": details.get("share_name") or "",
        "relative_target_name": details.get("relative_target_name") or "",
        "device_instance_id": details.get("device_instance_id") or "",
        "device_id": details.get("device_id") or "",
        "ssid": details.get("ssid") or "",
        "interface_guid": details.get("interface_guid") or "",
        "document_name": details.get("document_name") or "",
        "printer_name": details.get("printer_name") or "",
        "job_id": details.get("job_id") or "",
        "url": details.get("url") or "",
        "remote_name": details.get("remote_name") or "",
        "local_file": details.get("local_file") or "",
        "event_created_at": details.get("event_created_at") or "",
        "timestamp": details.get("timestamp") or "",
        "timestamp_status": details.get("timestamp_status") or "ok",
        "timestamp_utc_ticks": event_order_ticks(details),
        "timestamp_100ns": details.get("timestamp_100ns") or "",
        "evtx_record_state": details.get("evtx_record_state") or "",
        "evtx_record_offset": details.get("evtx_record_offset"),
        "logon_id": details.get("logon_id") or "",
        "event_label_ko": details.get("event_label_ko") or "",
        "rule": {
            "title": rule.get("title") or "",
            "id": rule.get("id") or "",
            "level": rule_level,
            "mitre_tags": list(rule.get("mitre_tags") or []),
            "description": rule.get("description") or "",
            "source": "rapidtriage-builtin",
        },
        "risk_flags": risk_flags,
        "risk_score": min(100, risk_score),
        "matched_fields": rule_matched_fields(rule, details),
        "false_positive_note": rule.get("false_positive_note") or "Validate expected administration, source host, account owner, and nearby activity before reporting.",
        "triage_recommendation": rule.get("triage_recommendation") or details.get("triage_recommendation") or "",
        "matched_event": {
            "artifact_type": source_record.artifact_type,
            "path": source_record.path,
            "source_index": details.get("source_index"),
            "record_id": details.get("record_id") or "",
            "evtx_record_state": details.get("evtx_record_state") or "",
            "evtx_record_offset": details.get("evtx_record_offset"),
            "source_hashes": dict(details.get("source_hashes") or {}),
        },
    }
    if details.get("parser") == EVTX_NATIVE_PARSER:
        # WHY: The viewer needs EVTX field and timestamp provenance to distinguish decoded
        # System values from inferred values when explaining a detection.
        indicators = mapping_field(details, "native_indicators")
        detection_details["evtx_binxml_status"] = str(details.get("evtx_binxml_status") or "")
        detection_details["evtx_channel_hint_source"] = str(
            details.get("evtx_channel_hint_source") or indicators.get("channel_hint_source") or "unknown"
        )
        detection_details["timestamp_source"] = str(details.get("timestamp_source") or "")
        if detection_details["timestamp_source"] == "record-header" and details.get("record_header_filetime"):
            detection_details["record_header_filetime"] = details.get("record_header_filetime")
            detection_details["timestamp_filetime"] = details.get("timestamp_filetime")
        if legacy_timestamp := details.get("evtx_legacy_display_timestamp"):
            detection_details["evtx_legacy_display_timestamp"] = legacy_timestamp
    return event_record(Path(source_record.path), "eventlog-detection", detection_details)


def rule_matched_fields(rule: Mapping[str, object], details: Mapping[str, object]) -> list[str]:
    fields: list[str] = []
    if rule.get("event_ids"):
        fields.append("event_id")
    if rule.get("categories"):
        fields.append("event_category")
    if rule.get("logon_types"):
        fields.append("logon_type")
    terms = {str(item).lower() for item in rule.get("terms", set())}
    if terms:
        for field in ("command_line", "script_block_text", "process_name", "new_process_name", "raw_preview", "data"):
            value = details.get(field)
            text = json.dumps(value, ensure_ascii=False, sort_keys=True).lower() if isinstance(value, Mapping) else str(value or "").lower()
            if any(term_in(term, text) for term in terms):
                fields.append(field)
    return sorted(set(fields))
