"""What an event means for an examiner: questions, pivots and correlation targets."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .taxonomy import EVENT_CATEGORY_DESCRIPTIONS, HIGH_RISK_EVENT_CATEGORIES
from .values import first_data_text

EVENT_SEMANTICS_CATALOG = {
    "logon-success": {
        "severity": "info",
        "summary": "Successful authentication; verify source, logon type, account, and session context.",
        "analyst_questions": [
            "Is this logon type expected for the account and host?",
            "Does the source IP/workstation match normal user activity?",
            "Are nearby 4625, 4648, 4672, RDP, or process events present?",
        ],
        "primary_pivots": ["target_user_name", "subject_user_name", "source_ip", "workstation_name", "logon_type"],
        "correlation_targets": ["failed-logons", "privileged-logons", "rdp-session-events", "process-creation", "browser-downloads"],
        "risk_tags": ["authentication"],
    },
    "logon-failure": {
        "severity": "low",
        "summary": "Failed authentication; cluster by account, source, status, and time window.",
        "analyst_questions": [
            "Is the failure repeated from one source or sprayed across accounts?",
            "Does a successful 4624 follow the failed attempts?",
            "Do status/substatus values indicate bad password, disabled account, or lockout?",
        ],
        "primary_pivots": ["target_user_name", "source_ip", "workstation_name", "status_code", "failure_reason"],
        "correlation_targets": ["successful-logons", "account-lockouts", "kerberos-failures", "rdp-authentication"],
        "risk_tags": ["credential-access", "bruteforce-review"],
    },
    "explicit-credential-logon": {
        "severity": "medium",
        "summary": "Explicit credentials were used; inspect process, target server, and lateral movement context.",
        "analyst_questions": [
            "Which process supplied the credentials?",
            "Was the target server expected for this user?",
            "Did a new network connection, service, or scheduled task follow?",
        ],
        "primary_pivots": ["subject_user_name", "target_user_name", "process_name", "command_line", "source_ip"],
        "correlation_targets": ["process-creation", "network-connections", "remote-logons", "service-installation"],
        "risk_tags": ["credential-use", "lateral-movement"],
    },
    "privileged-logon": {
        "severity": "medium",
        "summary": "Special privileges were assigned at logon; review admin legitimacy and subsequent actions.",
        "analyst_questions": [
            "Is the account expected to receive administrative privileges?",
            "What process, service, or task activity follows this logon?",
            "Is this paired with a suspicious source host or explicit credential use?",
        ],
        "primary_pivots": ["target_user_name", "subject_user_name", "source_ip", "logon_type"],
        "correlation_targets": ["account-management", "process-creation", "service-installation", "scheduled-tasks"],
        "risk_tags": ["privilege-escalation", "admin-session"],
    },
    "process-created": {
        "severity": "medium",
        "summary": "Process creation; preserve image, command line, parent, user, and execution lineage.",
        "analyst_questions": [
            "Is the command line consistent with normal software behavior?",
            "Does the parent process explain the child process?",
            "Can Prefetch, Amcache, BAM, SRUM, MFT, or USN corroborate execution?",
        ],
        "primary_pivots": ["new_process_name", "process_name", "command_line", "parent_process_name", "user_name"],
        "correlation_targets": ["prefetch", "amcache", "shimcache", "bam-dam", "srum", "mft-usn", "network-connections"],
        "risk_tags": ["execution"],
    },
    "powershell-script-block": {
        "severity": "high",
        "summary": "PowerShell script block content; decode, deobfuscate, and correlate with process and file activity.",
        "analyst_questions": [
            "Is encoded, compressed, downloaded, or in-memory execution present?",
            "What user and process context executed the script block?",
            "Do Defender, Sysmon, file, or network artifacts corroborate the action?",
        ],
        "primary_pivots": ["script_block_text", "command_line", "user_name", "process_id"],
        "correlation_targets": ["process-creation", "defender-events", "sysmon-network", "dns", "mft-usn", "download-history"],
        "risk_tags": ["execution", "script-content", "defense-evasion-review"],
    },
    "service-installed": {
        "severity": "medium",
        "summary": "Service installation; verify binary path, account, signer, and persistence legitimacy.",
        "analyst_questions": [
            "Is the service name and binary path expected?",
            "Was the binary recently created, downloaded, or moved?",
            "Which account installed or runs the service?",
        ],
        "primary_pivots": ["service_name", "service_file_name", "subject_user_name", "user_name"],
        "correlation_targets": ["mft-usn", "prefetch", "amcache", "registry-services", "defender-events"],
        "risk_tags": ["persistence", "service-install"],
    },
    "scheduled-task-created": {
        "severity": "medium",
        "summary": "Scheduled task created; inspect command, author, trigger, and TaskCache registry consistency.",
        "analyst_questions": [
            "What action will the task execute?",
            "Who created it and when?",
            "Does Task Scheduler XML match TaskCache registry and operational events?",
        ],
        "primary_pivots": ["task_name", "command_line", "subject_user_name", "user_name"],
        "correlation_targets": ["task-scheduler-xml", "taskcache-registry", "process-creation", "mft-usn"],
        "risk_tags": ["persistence", "scheduled-task"],
    },
    "audit-log-cleared": {
        "severity": "critical",
        "summary": "Security log cleared; treat as high-priority defense evasion until proven administrative.",
        "analyst_questions": [
            "Which account cleared the log?",
            "What activity occurred immediately before and after the clear event?",
            "Are copied EVTX, VSC, EDR, or remote log sources available?",
        ],
        "primary_pivots": ["subject_user_name", "user_name", "computer", "event_created_at"],
        "correlation_targets": ["vsc-snapshots", "remote-logs", "security-events-before-gap", "account-logons"],
        "risk_tags": ["defense-evasion", "log-clearing"],
    },
    "defender-malware-detected": {
        "severity": "high",
        "summary": "Defender detection/remediation; preserve threat name, path, action, signature state, and quarantine context.",
        "analyst_questions": [
            "What threat name, path, and action were recorded?",
            "Was the file quarantined, allowed, or remediated?",
            "Do filesystem, browser download, or process artifacts identify origin and execution?",
        ],
        "primary_pivots": ["process_name", "command_line", "relative_target_name", "user_name"],
        "correlation_targets": ["defender-mplog", "quarantine", "browser-downloads", "mft-usn", "prefetch"],
        "risk_tags": ["malware", "defender"],
    },
    "defender-config-changed": {
        "severity": "medium",
        "summary": "Defender configuration changed; review exclusions, disabled controls, responsible process, and user.",
        "analyst_questions": [
            "Was an exclusion or protection setting changed?",
            "Which user/process initiated the change?",
            "Was malware, script execution, or service/task activity nearby?",
        ],
        "primary_pivots": ["user_name", "process_name", "command_line", "target_object"],
        "correlation_targets": ["registry-defender-policy", "powershell", "process-creation", "defender-detections"],
        "risk_tags": ["defense-evasion", "defender"],
    },
    "wmi-permanent-event": {
        "severity": "medium",
        "summary": "WMI permanent event activity; inspect consumer/filter/binding persistence details.",
        "analyst_questions": [
            "Which consumer, filter, or command is present?",
            "Was it created by expected management software?",
            "Do repository files, registry, and process events corroborate persistence?",
        ],
        "primary_pivots": ["command_line", "process_name", "user_name", "target_object"],
        "correlation_targets": ["wmi-repository", "process-creation", "registry", "mft-usn"],
        "risk_tags": ["persistence", "wmi"],
    },
    "firewall-rule-added": {
        "severity": "medium",
        "summary": "Firewall rule added; review application, direction, port, actor, and network exposure.",
        "analyst_questions": [
            "Which application or port did the rule affect?",
            "Was the rule expected for installed software?",
            "Did network connections follow the change?",
        ],
        "primary_pivots": ["process_name", "command_line", "destination_port", "user_name"],
        "correlation_targets": ["firewall-policy", "network-connections", "sysmon-network", "installed-programs"],
        "risk_tags": ["network", "defense-evasion"],
    },
    "sysmon-network-connection": {
        "severity": "info",
        "summary": "Sysmon network connection; pivot by image, destination, port, user, and DNS context.",
        "analyst_questions": [
            "Is the destination expected for the process?",
            "Is there a matching DNS query or browser record?",
            "Does the process execution chain look legitimate?",
        ],
        "primary_pivots": ["process_name", "destination_ip", "destination_hostname", "destination_port", "user_name"],
        "correlation_targets": ["dns", "process-creation", "browser-history", "ioc-ti"],
        "risk_tags": ["network"],
    },
    "usb-device-event": {
        "severity": "info",
        "summary": "USB or Plug-and-Play device event; treat as a connection/configuration lead and corroborate with registry and filesystem timelines.",
        "analyst_questions": [
            "Which device instance, vendor/product, serial, or class is present?",
            "Does USBSTOR, Enum USB, MountedDevices, and SetupAPI agree on the device identity?",
            "Did file copy, shortcut, JumpList, MFT, or USN activity occur near this timestamp?",
        ],
        "primary_pivots": ["device_instance_id", "device_id", "user_name", "computer", "event_created_at"],
        "correlation_targets": ["usbstor-registry", "mounteddevices", "setupapi.dev.log", "mft-usn", "lnk-jumplist"],
        "risk_tags": ["device", "usb-review"],
    },
    "wlan-autoconfig-event": {
        "severity": "info",
        "summary": "WLAN AutoConfig event; use SSID/interface pivots to connect network profile evidence with actual connection events.",
        "analyst_questions": [
            "Which SSID/profile/interface was involved?",
            "Is this a connection, disconnection, failure, or profile/configuration event in the provider-rendered message?",
            "Does NetworkList registry, WLAN profile XML, browser, VPN, or cloud-sync activity corroborate presence on that network?",
        ],
        "primary_pivots": ["ssid", "interface_guid", "user_name", "computer", "event_created_at"],
        "correlation_targets": ["wlan-profile-xml", "networklist-registry", "dns", "browser-history", "cloud-sync"],
        "risk_tags": ["network", "wireless-review"],
    },
    "print-service-event": {
        "severity": "info",
        "summary": "PrintService event; use document/printer/user pivots to validate printed-output or print-queue activity.",
        "analyst_questions": [
            "Which document, printer, and user are recorded?",
            "Is there a matching SPL/SHD spool file pair and source document metadata?",
            "Does filesystem, email, cloud-sync, or USB activity explain where the printed file came from?",
        ],
        "primary_pivots": ["document_name", "printer_name", "user_name", "computer", "event_created_at"],
        "correlation_targets": ["print-spooler", "source-document", "mft-usn", "email-attachments", "cloud-sync"],
        "risk_tags": ["print", "data-exfil-review"],
    },
    "bits-client-event": {
        "severity": "medium",
        "summary": "BITS Client transfer event; inspect job, URL/path, owner, state, and neighboring process/network activity.",
        "analyst_questions": [
            "Which URL, remote name, local file, owner, and job state are present?",
            "Is the transfer expected software update behavior or suspicious background transfer?",
            "Do qmgr stores, process creation, DNS, proxy, firewall, or browser artifacts corroborate the transfer?",
        ],
        "primary_pivots": ["url", "remote_name", "local_file", "job_id", "user_name"],
        "correlation_targets": ["bits-qmgr", "process-creation", "dns", "proxy-logs", "firewall", "browser-downloads"],
        "risk_tags": ["network-transfer", "bits-review"],
    },
}

EVENT_SEMANTICS_ALIASES = {
    "scheduled-task-updated": "scheduled-task-created",
    "scheduled-task-deleted": "scheduled-task-created",
    "scheduled-task-registered": "scheduled-task-created",
    "system-log-cleared": "audit-log-cleared",
    "powershell-module": "powershell-script-block",
    "sysmon-process-created": "process-created",
    "defender-remediation-action": "defender-malware-detected",
    "firewall-rule-modified": "firewall-rule-added",
    "firewall-rule-deleted": "firewall-rule-added",
    "wmi-activity": "wmi-permanent-event",
    "wmi-activity-error": "wmi-permanent-event",
    "external-device-recognized": "usb-device-event",
}


def event_semantics_profile(
    *,
    event_id: str,
    provider_name: str,
    channel: str,
    category: str,
    event_family: str,
    channel_family_value: str,
    data: Mapping[str, object],
    normalized_fields: Mapping[str, object],
    detected_terms: Sequence[str],
    risk_flags: Sequence[str],
    is_native_evtx: bool,
) -> dict[str, object]:
    catalog_key = EVENT_SEMANTICS_ALIASES.get(category, category)
    catalog = EVENT_SEMANTICS_CATALOG.get(catalog_key, {})
    severity = str(catalog.get("severity") or ("high" if category in HIGH_RISK_EVENT_CATEGORIES else "info"))
    primary_pivots = [str(item) for item in catalog.get("primary_pivots", []) if str(item)]
    source_values: dict[str, str] = {}
    for pivot in primary_pivots:
        value = str(normalized_fields.get(pivot) or "").strip()
        if not value:
            value = first_data_text(data, pivot, pivot[:1].upper() + pivot[1:])
        if value:
            source_values[pivot] = value[:500]

    semantic_risk_tags = [str(item) for item in catalog.get("risk_tags", []) if str(item)]
    if detected_terms:
        semantic_risk_tags.append("suspicious-text-present")
    if any(str(flag).startswith("high-value-event-id:") for flag in risk_flags):
        semantic_risk_tags.append("high-value-windows-event")
    if any("suspicious-term:" in str(flag) for flag in risk_flags):
        semantic_risk_tags.append("content-risk-term")

    validation_requirements = [
        "verify provider-rendered message text before quoting",
        "correlate with at least one independent artifact family for conclusions",
        "preserve source path, source hash, record ID, and timestamp in report citations",
    ]
    if is_native_evtx:
        validation_requirements.insert(0, "attach trusted EVTX parser diff for native row final reporting")

    return {
        "profile_version": "eventlog-analyst-semantics-v1",
        "event_id": event_id,
        "provider_name": provider_name,
        "channel": channel,
        "category": category,
        "catalog_key": catalog_key if catalog else "",
        "event_family": event_family,
        "channel_family": channel_family_value,
        "severity": severity,
        "summary": str(
            catalog.get("summary")
            or EVENT_CATEGORY_DESCRIPTIONS.get(category)
            or "Windows event of interest"
        ),
        "analyst_questions": list(catalog.get("analyst_questions") or generic_event_questions(event_family)),
        "primary_pivots": primary_pivots or generic_event_pivots(event_family),
        "source_field_values": source_values,
        "correlation_targets": list(catalog.get("correlation_targets") or generic_correlation_targets(event_family)),
        "risk_tags": sorted(set(semantic_risk_tags)),
        "detected_terms": list(detected_terms),
        "validation_requirements": validation_requirements,
        "report_guidance": (
            "Use this profile to decide what to review next; final testimony still depends on source hash, "
            "provider-rendered message validation, and cross-artifact corroboration."
        ),
    }


def generic_event_questions(event_family: str) -> list[str]:
    if event_family == "authentication":
        return [
            "Is the account/source/timing expected?",
            "Do failed and successful authentication events form a suspicious sequence?",
            "Is there corroborating process, RDP, or network activity?",
        ]
    if event_family == "execution":
        return [
            "What executable or script ran and under which account?",
            "Can execution be corroborated by Prefetch, Amcache, BAM, SRUM, MFT, or USN?",
            "Does the command line contain living-off-the-land or obfuscation indicators?",
        ]
    if event_family == "persistence":
        return [
            "What persistence object was created or modified?",
            "Which user/process made the change?",
            "Does registry, filesystem, task/service, or WMI evidence corroborate it?",
        ]
    return [
        "What entity, file, account, process, host, or network value is the main pivot?",
        "Is the activity expected for this user and system?",
        "Which independent artifact family can corroborate the event?",
    ]


def generic_event_pivots(event_family: str) -> list[str]:
    if event_family == "authentication":
        return ["user_name", "source_ip", "workstation_name", "logon_type"]
    if event_family == "execution":
        return ["process_name", "command_line", "parent_process_name", "user_name"]
    if event_family == "network":
        return ["process_name", "destination_ip", "destination_hostname", "destination_port"]
    return ["user_name", "computer", "process_name", "command_line"]


def generic_correlation_targets(event_family: str) -> list[str]:
    targets = {
        "authentication": ["security-logons", "rdp-events", "process-creation", "network-connections"],
        "execution": ["prefetch", "amcache", "bam-dam", "srum", "mft-usn"],
        "persistence": ["registry", "task-scheduler", "services", "wmi", "mft-usn"],
        "network": ["dns", "browser-history", "sysmon-network", "firewall", "ioc-ti"],
        "malware": ["defender-mplog", "quarantine", "mft-usn", "browser-downloads"],
    }
    return list(targets.get(event_family, ["timeline", "filesystem", "registry", "search-index"]))
