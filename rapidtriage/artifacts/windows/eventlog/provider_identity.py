"""Event provider names and the published manifest GUIDs that identify them."""

from __future__ import annotations

from ....core.eventlog_channels import SCM_PROVIDERS

# Event categories are keyed by (provider, EventID); exports without a
# provider fall back to (channel, EventID). An EventID alone never selects a
# category: 104 from Kernel-Cache, 1/3/22 from non-Sysmon providers, or 21/24
# from non-TerminalServices providers stay generic "event" (parser-quality r1 C3).
PROVIDER_SECURITY_AUDITING = "Microsoft-Windows-Security-Auditing"
PROVIDER_EVENTLOG = "Microsoft-Windows-Eventlog"
PROVIDER_SERVICE_CONTROL_MANAGER = "Service Control Manager"
PROVIDER_TERMINAL_LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager"
PROVIDER_TERMINAL_RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager"
PROVIDER_SYSMON = "Microsoft-Windows-Sysmon"
PROVIDER_FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security"
PROVIDER_DEFENDER = "Microsoft-Windows-Windows Defender"
PROVIDER_WMI_ACTIVITY = "Microsoft-Windows-WMI-Activity"
PROVIDER_POWERSHELL = "Microsoft-Windows-PowerShell"
PROVIDER_TASK_SCHEDULER = "Microsoft-Windows-TaskScheduler"

# WHY: published manifest GUIDs identify the provider of an EVTX record that has no Name.
EVENT_PROVIDER_BY_GUID = {
    "54849625-5478-4994-a5ba-3e3b0328c30d": PROVIDER_SECURITY_AUDITING,
    "fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148": PROVIDER_EVENTLOG,
    "555908d1-a6d7-4695-8e1e-26931d2012f4": PROVIDER_SERVICE_CONTROL_MANAGER,
    "de7b24ea-73c8-4a09-985d-5bdadcfa9017": PROVIDER_TASK_SCHEDULER,
    "5d896912-022d-40aa-a3a8-4fa5515c76d7": PROVIDER_TERMINAL_LSM,
    "c76baa63-ae81-421c-b425-340b4b24157f": PROVIDER_TERMINAL_RCM,
    "11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78": PROVIDER_DEFENDER,
    "d1bc9aff-2abf-4d71-9146-ecb2a986eb85": PROVIDER_FIREWALL,
    "1418ef04-b0b4-4623-bf7e-d74ab47bbdaa": PROVIDER_WMI_ACTIVITY,
    "a0c1853b-5c40-4b15-8766-3cf1c58f985a": PROVIDER_POWERSHELL,
    "5770385f-c22a-43e0-bf4c-06f5698ffbd9": PROVIDER_SYSMON,
    "9c205a39-1250-487d-abd7-e831c6290539": "Microsoft-Windows-Kernel-PnP",
    "2e35aaeb-857f-4beb-a418-2e6c0e54d988": "Microsoft-Windows-DriverFrameworks-UserMode",
    "412bdff2-a8c4-470d-8f33-63fe0d8c20e2": "Microsoft-Windows-Partition",
    "9580d7dd-0379-4658-9870-d5be7d52d6de": "Microsoft-Windows-WLAN-AutoConfig",
    "747ef6fd-e535-4d16-b510-42c90f6873a1": "Microsoft-Windows-PrintService",
    "ef1cc15b-46c1-414e-bb95-e76b077bd51e": "Microsoft-Windows-Bits-Client",
}

PROVIDER_MESSAGE_FAMILIES = {
    PROVIDER_SYSMON.casefold(): "sysmon",
    PROVIDER_DEFENDER.casefold(): "defender",
    PROVIDER_WMI_ACTIVITY.casefold(): "wmi",
    PROVIDER_FIREWALL.casefold(): "firewall",
    "microsoft-windows-kernel-pnp": "kernelpnp",
    "microsoft-windows-driverframeworks-usermode": "driverframeworksusermode",
    "microsoft-windows-partition": "partition",
    "microsoft-windows-wlan-autoconfig": "wlanautoconfig",
    "microsoft-windows-printservice": "printservice",
    "microsoft-windows-bits-client": "bitsclient",
}


def recorded_provider_identity(value: str) -> str:
    """A provider name or GUID as recorded. Exports write ``-`` for a missing value (the console reads it
    the same way); it identifies no provider."""
    text = value.strip()
    return "" if text == "-" else text


def resolved_event_provider(provider_name: str, provider_guid: str = "") -> str:
    """Prefer an explicit provider name. Resolve GUIDs only for nameless records."""
    name = recorded_provider_identity(provider_name).casefold()
    if name in SCM_PROVIDERS:
        return PROVIDER_SERVICE_CONTROL_MANAGER.casefold()
    if name:
        return name
    guid = recorded_provider_identity(provider_guid).casefold()
    if guid.startswith("{") and guid.endswith("}"):
        guid = guid[1:-1]
    return EVENT_PROVIDER_BY_GUID.get(guid, "").casefold()


def is_print_service_event(provider_name: str, provider_guid: str, channel: str) -> bool:
    source = resolved_event_provider(provider_name, provider_guid)
    if not source and not recorded_provider_identity(provider_guid):
        source = channel.partition("/")[0].strip().casefold()
    return PROVIDER_MESSAGE_FAMILIES.get(source) == "printservice"
