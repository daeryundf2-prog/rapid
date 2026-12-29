"""Rendered event messages, their templates and provenance."""

from __future__ import annotations

import re
from collections.abc import Mapping

from ..._shared import mapping_field
from .message_catalog import event_message_catalog_entry, normalize_manifest_map_value
from .provider_identity import PROVIDER_MESSAGE_FAMILIES, resolved_event_provider
from .values import first_data_text, list_field, normalize_key, unique_texts

# Built-in message templates keyed by EventID, each bound to the category that
# EVENT_CATEGORY_TABLE assigns from (provider, EventID). An EventID alone never
# selects a template: a third-party provider's 104 is not "event log cleared".
EVENT_MESSAGE_TEMPLATES: dict[str, tuple[str, str]] = {
    "4624": ("logon-success", "An account successfully logged on. User={TargetUserName|SubjectUserName}; logon_type={LogonType}; source={IpAddress|SourceAddress|SourceIp|SourceNetworkAddress}."),
    "4625": ("logon-failure", "An account failed to log on. User={TargetUserName|SubjectUserName}; status={Status|SubStatus|ErrorCode}; source={IpAddress|SourceAddress|SourceIp|SourceNetworkAddress}."),
    "4648": ("explicit-credential-logon", "A logon used explicit credentials. Account={SubjectUserName|TargetUserName}; target={TargetServerName|TargetInfo}; process={ProcessName}."),
    "4688": ("process-created", "A process was created. Process={NewProcessName|ProcessName|Image}; command={CommandLine|ProcessCommandLine}; parent={ParentProcessName|CreatorProcessName}."),
    "4697": ("service-installed", "A service was installed. Service={ServiceName}; image={ServiceFileName|ImagePath}."),
    "4698": ("scheduled-task-created", "A scheduled task was created. Task={TaskName}; content={TaskContent|CommandLine}."),
    "4720": ("user-created", "A user account was created. User={TargetUserName|AccountName}; actor={SubjectUserName}."),
    "4726": ("user-deleted", "A user account was deleted. User={TargetUserName|AccountName}; actor={SubjectUserName}."),
    "4732": ("local-group-member-added", "A member was added to a local group. Member={MemberName}; member_sid={MemberSid}; group={TargetUserName|GroupName}; actor={SubjectUserName}."),
    "4738": ("user-changed", "A user account was changed. User={TargetUserName|AccountName}; actor={SubjectUserName}."),
    "4103": ("powershell-module", "PowerShell module logging recorded command activity. Command={CommandLine|Payload|ScriptBlockText}."),
    "4104": ("powershell-script-block", "PowerShell script block was recorded. Script={ScriptBlockText|CommandLine|Payload}."),
    "7045": ("service-installed", "A service was installed. Service={ServiceName}; image={ServiceFileName|ImagePath}; account={AccountName|User}."),
    "1149": ("rdp-authentication-succeeded", "An RDP authentication succeeded. User={User|TargetUserName|Param1}; domain={Param2}; source={SourceNetworkAddress|IpAddress|SourceIp|Param3}."),
    "1102": ("audit-log-cleared", "The Security audit log was cleared. Subject={SubjectUserName|User}."),
    "104": ("system-log-cleared", "An event log was cleared. Channel={Channel}; user={SubjectUserName|User}."),
}

_UMDF_DEVICE = "Device={InstanceId|instance|DeviceInstanceId}; lifetime={LifetimeId|lifetime}"
_UMDF_REQUEST = (
    f"{_UMDF_DEVICE}; major={{RequestMajorCode|MajorCode}}; minor={{RequestMinorCode|MinorCode}}; status={{Status}}"
)
# WHY: Windows driver kit specification (wdm.h): IRP_MJ_PNP is 27 (0x1b); its minor codes below start and remove a device.
UMDF_PNP_MAJOR_CODE = "27"
UMDF_PNP_MINOR_LABELS = {
    "0": "IRP_MN_START_DEVICE, 장치 시작(연결)",
    "2": "IRP_MN_REMOVE_DEVICE, 장치 제거(분리)",
    "23": "IRP_MN_SURPRISE_REMOVAL, 예고 없는 제거(분리)",
}

PROVIDER_EVENT_MESSAGE_TEMPLATES = {
    "sysmon": {
        "1": "Sysmon process creation. Image={Image|ProcessName}; command={CommandLine}; parent={ParentImage|ParentProcessName}.",
        "3": "Sysmon network connection. Image={Image|ProcessName}; destination={DestinationIp|DestinationHostname}:{DestinationPort}.",
        "7": "Sysmon image loaded. Image={Image|ProcessName}; loaded={ImageLoaded}.",
        "11": "Sysmon file created. Image={Image|ProcessName}; target={TargetFilename|FileName}.",
        "13": "Sysmon registry value set. Image={Image|ProcessName}; target={TargetObject|ObjectName}.",
        "22": "Sysmon DNS query. Image={Image|ProcessName}; query={QueryName|Query}.",
    },
    "defender": {
        "1116": "Microsoft Defender detected malware. Threat={ThreatName}; path={Path|FileName}; action={ActionName}.",
        "5007": "Microsoft Defender configuration changed. Setting={NewValue|OldValue|SettingName}; actor={User|SubjectUserName}.",
    },
    "wmi": {
        "5857": "WMI provider activity was recorded. Provider={ProviderName}; operation={Operation|Query}.",
        "5861": "WMI permanent event consumer activity was recorded. Consumer={Consumer|ConsumerName}; command={CommandLine|ExecutablePath}.",
    },
    "firewall": {
        "2004": "Windows Firewall rule was added. Rule={RuleName|Name}; application={ApplicationPath|AppPath}; action={Action}.",
        "2005": "Windows Firewall rule was modified. Rule={RuleName|Name}; application={ApplicationPath|AppPath}; action={Action}.",
        "2006": "Windows Firewall rule was deleted. Rule={RuleName|Name}; application={ApplicationPath|AppPath}; action={Action}.",
    },
    "kernelpnp": {
        "410": "Kernel-PnP recorded device activity. Device={DeviceInstanceId|DeviceInstanceID|DeviceId|DeviceID}; status={Status|ProblemCode}.",
        "400": "Kernel-PnP recorded device configuration. Device={DeviceInstanceId|DeviceInstanceID|DeviceId|DeviceID}; driver={DriverName|ServiceName}.",
    },
    # WHY: evidence: these rows carry the device instance id (USBSTOR\…\<serial>) that the registry and SetupAPI name too.
    # The event IDs alone do not say plugged in or pulled out: 2100 is written for both, with the request codes telling
    # which (https://github.com/Silv3rHorn/evtx2json/blob/master/resources/events.py).
    "driverframeworksusermode": {
        "2003": f"UMDF host was asked to load drivers for a device (연결 시 기록). {_UMDF_DEVICE}.",
        "2004": f"UMDF host is loading a driver for a device (연결 시 기록). {_UMDF_DEVICE}.",
        "2100": f"UMDF received a Pnp or Power operation for a device. {_UMDF_REQUEST}.",
        "2101": f"UMDF completed a Pnp or Power operation for a device. {_UMDF_REQUEST}.",
        "2102": f"UMDF forwarded a finished Pnp or Power operation to the lower driver. {_UMDF_REQUEST}.",
        "2105": f"UMDF forwarded a Pnp or Power operation to the lower driver. {_UMDF_REQUEST}.",
    },
    "partition": {
        "1006": "A storage device was attached or detached. Device={DeviceGuid|Guid|ParentId}; serial={SerialNumber|Serial}; capacity={Capacity|DiskSize}; vendor={VendorId|Vendor|Manufacturer}; product={ProductId|Product|Model}.",
    },
    "wlanautoconfig": {
        "8001": "WLAN AutoConfig recorded wireless activity. SSID={SSID|Ssid|ProfileName}; interface={InterfaceGuid|InterfaceGUID}; reason={Reason|FailureReason|ReasonCode}.",
        "8002": "WLAN AutoConfig recorded wireless activity. SSID={SSID|Ssid|ProfileName}; interface={InterfaceGuid|InterfaceGUID}; reason={Reason|FailureReason|ReasonCode}.",
        "8003": "WLAN AutoConfig recorded wireless activity. SSID={SSID|Ssid|ProfileName}; interface={InterfaceGuid|InterfaceGUID}; reason={Reason|FailureReason|ReasonCode}.",
    },
    "printservice": {
        "307": "PrintService recorded document activity. Document={DocumentName|Param2}; printer={PrinterName|Param5}; user={UserName|Param3}; computer={Param4}; port={Param6}; bytes={Param7}; pages={Pages|Param8}; job={Param1}.",
    },
    "bitsclient": {
        "59": "BITS Client recorded transfer activity. Job={JobId|JobID|DisplayName|name|Id}; URL={RemoteName|Url|URL}; owner={Owner|UserName}; state={State|JobState}.",
        "60": "BITS Client recorded transfer activity. Job={JobId|JobID|DisplayName|name|Id}; URL={RemoteName|Url|URL}; owner={Owner|UserName}; state={State|JobState}.",
    },
}


def render_event_message(
    *,
    provider_name: str,
    provider_guid: str = "",
    event_id: str,
    category: str,
    data: Mapping[str, object],
    raw_preview: str,
    is_native_evtx: bool,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    rendered_message: str = "",
) -> dict[str, object]:
    # An exported XML event's RenderingInfo/Message is the sentence the exporting
    # system rendered; it outranks any payload item that only shares the name.
    if rendered_message:
        external_message = rendered_message
        message_source = "xml-renderinginfo-message"
        renderer = "xml-renderinginfo"
    else:
        external_message = first_data_text(data, "RenderedMessage", "Message", "MapDescription", "EventMessage")
        message_source = "imported-export-field"
        renderer = "external-export-field"
    identity = {
        "provider_name": provider_name,
        "event_id": event_id,
        "event_category": category,
        "template_ids": native_evtx_template_ids(data),
    }
    if external_message:
        rendering: dict[str, object] = {
            "status": "external-message",
            "message": external_message[:4000],
            "message_source": message_source,
            "rendering_confidence": 0.98,
            "provider_resource_required": False,
            **identity,
            "validation_required": False,
            "rendering_limitations": [],
            "warnings": [],
            "provenance": event_message_provenance(
                data=data,
                is_native_evtx=is_native_evtx,
                message_source=message_source,
                renderer=renderer,
                validation_required=False,
            ),
        }
        if rendered_message:
            rendering["source_xml_path"] = "Event/RenderingInfo/Message"
        return rendering

    provider = resolved_event_provider(provider_name, provider_guid)
    catalog_entry = event_message_catalog_entry(message_catalog or {}, provider_name, event_id, provider_guid=provider_guid)
    if catalog_entry:
        return _catalog_message_rendering(catalog_entry, data, identity, is_native_evtx=is_native_evtx)
    template = event_message_template(provider, event_id, category)
    if template:
        if PROVIDER_MESSAGE_FAMILIES.get(provider) == "driverframeworksusermode":
            template += umdf_request_text(data)
        return _builtin_message_rendering(template, data, identity, is_native_evtx=is_native_evtx)
    preview = str(data.get("native_message_preview") or raw_preview or "")
    return _unresolved_message_rendering(preview, data, identity, is_native_evtx=is_native_evtx)


def umdf_request_text(data: Mapping[str, object]) -> str:
    """What the request codes of a UMDF event mean (``""`` for codes that neither start nor remove a device)."""
    if first_data_text(data, "RequestMajorCode", "MajorCode") != UMDF_PNP_MAJOR_CODE:
        return ""
    label = UMDF_PNP_MINOR_LABELS.get(first_data_text(data, "RequestMinorCode", "MinorCode"))
    return f" Operation={label}." if label else ""


def _catalog_message_rendering(
    catalog_entry: Mapping[str, object],
    data: Mapping[str, object],
    identity: Mapping[str, object],
    *,
    is_native_evtx: bool,
) -> dict[str, object]:
    message, missing_fields, used_fields = render_message_template(
        str(catalog_entry["message"]),
        data,
        field_value_maps=mapping_field(catalog_entry, "manifest_field_value_maps"),
    )
    validation_required = bool(catalog_entry.get("validation_required", False))
    message_source = "provider-message-catalog"
    return {
        "status": "rendered-provider-catalog-template",
        "message": message[:4000],
        "message_source": message_source,
        "rendering_confidence": 0.91 if is_native_evtx else 0.94,
        "provider_resource_required": False,
        **identity,
        "used_fields": used_fields,
        "missing_fields": missing_fields,
        "available_field_summary": event_message_field_summary(data),
        "validation_required": validation_required,
        "rendering_limitations": [],
        "warnings": [str(item) for item in list_field(catalog_entry, "warnings") if str(item)],
        "provenance": event_message_provenance(
            data=data,
            is_native_evtx=is_native_evtx,
            message_source=message_source,
            renderer="provider-message-catalog",
            validation_required=validation_required,
            provider_message_resource_resolved=True,
            provider_message_resource_source=_catalog_entry_source(catalog_entry),
        ),
    }


def _catalog_entry_source(catalog_entry: Mapping[str, object]) -> dict[str, object]:
    return {
        "catalog_path": str(catalog_entry.get("catalog_path") or ""),
        "source": str(catalog_entry.get("source") or catalog_entry.get("version") or ""),
        "source_type": str(catalog_entry.get("source_type") or ""),
        "locale": str(catalog_entry.get("locale") or ""),
        "message_id": str(catalog_entry.get("message_id") or catalog_entry.get("resource_id") or ""),
        "manifest_template_id": str(catalog_entry.get("manifest_template_id") or ""),
        "manifest_template_fields": list(list_field(catalog_entry, "manifest_template_fields")),
        "manifest_template_field_specs": list(list_field(catalog_entry, "manifest_template_field_specs")),
        "manifest_value_map_fields": sorted(
            str(key)
            for key in (catalog_entry.get("manifest_field_value_maps") or {})
            if isinstance(catalog_entry.get("manifest_field_value_maps"), Mapping)
            and str(key)
            and normalize_key(str(key)) != str(key)
        )[:100],
        "extraction_tool": str(catalog_entry.get("extraction_tool") or ""),
        "template_sha256": str(catalog_entry.get("template_sha256") or ""),
    }


def _builtin_message_rendering(
    template: str, data: Mapping[str, object], identity: Mapping[str, object], *, is_native_evtx: bool
) -> dict[str, object]:
    message, missing_fields, used_fields = render_message_template(template, data)
    message_source = "rapidtriage-builtin-event-template"
    return {
        "status": "rendered-builtin-template",
        "message": message[:4000],
        "message_source": message_source,
        "rendering_confidence": 0.72 if is_native_evtx else 0.84,
        "provider_resource_required": is_native_evtx,
        **identity,
        "used_fields": used_fields,
        "missing_fields": missing_fields,
        "available_field_summary": event_message_field_summary(data),
        "validation_required": is_native_evtx,
        "rendering_limitations": ["provider-resource-not-used"] if is_native_evtx else [],
        "warnings": ["validate-against-provider-message-resource"] if is_native_evtx else [],
        "provenance": event_message_provenance(
            data=data,
            is_native_evtx=is_native_evtx,
            message_source=message_source,
            renderer="rapidtriage-builtin-template",
            validation_required=is_native_evtx,
        ),
    }


def _unresolved_message_rendering(
    preview: str, data: Mapping[str, object], identity: Mapping[str, object], *, is_native_evtx: bool
) -> dict[str, object]:
    warnings = ["provider-message-resource-not-resolved"] if is_native_evtx else []
    if identity["template_ids"] and is_native_evtx:
        warnings.append("native-template-id-preserved")
    message_source = "binxml-rendered-preview" if preview else "unavailable"
    return {
        "status": "unresolved-provider-template" if is_native_evtx else "no-template-available",
        "message": preview[:4000],
        "message_source": message_source,
        "rendering_confidence": 0.42 if is_native_evtx and preview else 0.2,
        "provider_resource_required": is_native_evtx,
        **identity,
        "available_field_summary": event_message_field_summary(data),
        "validation_required": is_native_evtx,
        "rendering_limitations": ["provider-message-resource-not-resolved"] if is_native_evtx else [],
        "warnings": warnings,
        "provenance": event_message_provenance(
            data=data,
            is_native_evtx=is_native_evtx,
            message_source=message_source,
            renderer="native-binxml-preview" if is_native_evtx and preview else "unresolved",
            validation_required=is_native_evtx,
        ),
    }


def event_message_provenance(
    *,
    data: Mapping[str, object],
    is_native_evtx: bool,
    message_source: str,
    renderer: str,
    validation_required: bool,
    provider_message_resource_resolved: bool = False,
    provider_message_resource_source: Mapping[str, object] | None = None,
) -> dict[str, object]:
    provenance: dict[str, object] = {
        "message_source": message_source,
        "renderer": renderer,
        "provider_message_resource_resolved": provider_message_resource_resolved,
        "validation_required": validation_required,
    }
    if provider_message_resource_source:
        provenance["provider_message_resource_source"] = dict(provider_message_resource_source)
    if not is_native_evtx:
        provenance["provider_message_resource_resolved"] = (
            provider_message_resource_resolved
            or message_source in {"imported-export-field", "xml-renderinginfo-message"}
        )
        return provenance

    binxml = mapping_field(data, "evtx_binxml")
    provenance.update(
        {
            "native_binxml_status": str(data.get("evtx_binxml_status") or ""),
            "native_field_fidelity": str(data.get("evtx_field_fidelity") or ""),
            "native_recovery_status": str(data.get("evtx_recovery_status") or ""),
            "native_allocation_status": str(data.get("evtx_allocation_status") or ""),
            "template_ids": native_evtx_template_ids(data),
            "template_value_count": int(binxml.get("template_value_count") or 0) if isinstance(binxml, Mapping) else 0,
        }
    )
    return provenance


def event_message_field_summary(data: Mapping[str, object]) -> dict[str, object]:
    binxml = mapping_field(data, "evtx_binxml")
    system_fields = mapping_field(data, "binxml_system_fields")
    event_data_fields = mapping_field(data, "binxml_event_data_fields")
    user_data_fields = mapping_field(data, "binxml_user_data_fields")
    event_data_sequence = list_field(data, "binxml_event_data_sequence")
    value_field_map = mapping_field(binxml, "value_field_map")
    return {
        "system_field_names": sorted(str(key) for key in system_fields),
        "event_data_field_names": sorted(str(key) for key in event_data_fields),
        "user_data_field_names": sorted(str(key) for key in user_data_fields),
        "event_data_sequence_count": len(event_data_sequence),
        "binxml_value_field_paths": sorted(str(key) for key in value_field_map)[:100],
        "template_substitution_count": int(binxml.get("template_substitution_count") or 0) if isinstance(binxml, Mapping) else 0,
    }


# WHY: FormatMessage escape sequences of a message template (Win32 FormatMessage docs): %n line break, %r carriage
# return, %t tab, %. and %! the literal character, %0 (end of text, no newline) adds nothing; "%1!s!" is insertion 1
# with a printf format. "% " is left as text: the spaces are collapsed below and "50% done" keeps its percent sign.
_FORMAT_MESSAGE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", ".": ".", "!": "!", "0": ""}


def render_message_template(
    template: str,
    data: Mapping[str, object],
    *,
    field_value_maps: Mapping[str, object] | None = None,
) -> tuple[str, list[str], list[dict[str, str]]]:
    missing_fields: list[str] = []
    used_fields: list[dict[str, str]] = []
    positional_values = event_message_positional_values(data)
    value_maps = field_value_maps if isinstance(field_value_maps, Mapping) else {}

    def replace_field(expression: str) -> str:
        keys = [key.strip() for key in expression.split("|") if key.strip()]
        for key in keys:
            value = first_data_text(data, key)
            if value:
                rendered_value, mapping = render_manifest_mapped_value(key, value, value_maps)
                used_field = {"expression": expression, "field": key}
                if mapping:
                    used_field.update(mapping)
                used_fields.append(used_field)
                return rendered_value
        missing_fields.append(expression)
        return ""

    def replace_position(expression: str) -> str:
        index = int(expression[1:]) - 1
        if 0 <= index < len(positional_values) and positional_values[index]:
            used_fields.append({"expression": expression, "field": f"positional[{index + 1}]"})
            return positional_values[index]
        missing_fields.append(expression)
        return ""

    def replace(match: re.Match[str]) -> str:
        if match.group(1):
            return replace_field(match.group(1))
        if match.group(2):
            return replace_position(f"%{match.group(2)}")
        return "%" if match.group() == "%%" else _FORMAT_MESSAGE_ESCAPES[match.group(3)]

    # WHY: evidence values are inserted literally: "%20" or "%%1833" inside one is not a template escape.
    rendered = re.sub(r"\{([^{}]+)\}|%%|%([1-9]\d*)(?:![^!\s]{1,16}!)?|%([nrt0.!])", replace, template)
    return re.sub(r"\s+", " ", rendered).strip(), missing_fields, used_fields


def render_manifest_mapped_value(
    field_name: str,
    raw_value: str,
    field_value_maps: Mapping[str, object],
) -> tuple[str, dict[str, str]]:
    field_map = field_value_maps.get(field_name) or field_value_maps.get(normalize_key(field_name))
    if not isinstance(field_map, Mapping):
        return raw_value, {}
    entries = field_map.get("entries")
    if not isinstance(entries, Mapping):
        return raw_value, {}
    kind = str(field_map.get("kind") or "valuemap").lower()
    normalized_value = normalize_manifest_map_value(raw_value)
    if kind == "bitmap":
        labels = manifest_bitmap_labels(raw_value, entries)
        if labels:
            return ", ".join(labels), {
                "raw_value": raw_value,
                "mapped_value": ", ".join(labels),
                "manifest_map": str(field_map.get("map") or ""),
                "manifest_map_kind": kind,
            }
    entry = entries.get(normalized_value)
    if isinstance(entry, Mapping) and entry.get("label"):
        label = str(entry.get("label") or "")
        return label, {
            "raw_value": raw_value,
            "mapped_value": label,
            "manifest_map": str(field_map.get("map") or ""),
            "manifest_map_kind": kind,
        }
    return raw_value, {}


def manifest_bitmap_labels(raw_value: str, entries: Mapping[str, object]) -> list[str]:
    value = parse_manifest_int(raw_value)
    if value is None:
        return []
    labels: list[str] = []
    exact_entry = entries.get(str(value))
    if isinstance(exact_entry, Mapping) and exact_entry.get("label"):
        labels.append(str(exact_entry.get("label") or ""))
    for key, entry in entries.items():
        bit = parse_manifest_int(key)
        if bit is None or bit == value or bit == 0:
            continue
        if value & bit and isinstance(entry, Mapping) and entry.get("label"):
            labels.append(str(entry.get("label") or ""))
    return unique_texts(labels)


def parse_manifest_int(value: object) -> int | None:
    text = str(value or "").strip().lower()
    if not text:
        return None
    try:
        return int(text, 16) if text.startswith("0x") else int(text, 10)
    except ValueError:
        return None


def event_message_positional_values(data: Mapping[str, object]) -> list[str]:
    """Values of ``%1``, ``%2``...; an empty value keeps its position."""
    values: list[str] = []
    event_data_sequence = data.get("binxml_event_data_sequence")
    if isinstance(event_data_sequence, list):
        for item in event_data_sequence:
            if not isinstance(item, Mapping):
                continue
            values.append(str(item.get("value") or item.get("text") or "").strip())
    if values:
        return values

    binxml = mapping_field(data, "evtx_binxml")
    template_values = list_field(binxml, "template_values")
    for item in template_values:
        if not isinstance(item, Mapping):
            continue
        values.append(str(item.get("text") or item.get("value") or "").strip())
    return values


def event_message_template(provider_name: str, event_id: str, category: str) -> str:
    family = PROVIDER_MESSAGE_FAMILIES.get(provider_name.strip().casefold(), "")
    family_template = PROVIDER_EVENT_MESSAGE_TEMPLATES.get(family, {}).get(event_id)
    if family_template:
        return family_template
    template_category, template = EVENT_MESSAGE_TEMPLATES.get(event_id, ("", ""))
    return template if template_category and template_category == category else ""


def native_evtx_template_ids(data: Mapping[str, object]) -> list[str]:
    binxml = data.get("evtx_binxml") if isinstance(data, Mapping) else {}
    if not isinstance(binxml, Mapping):
        return []
    candidates = [str(item) for item in list_field(binxml, "template_ids") if str(item)]
    template_id = str(binxml.get("template_id") or "")
    if template_id:
        candidates.append(template_id)
    for item in list_field(binxml, "value_fields"):
        if isinstance(item, Mapping) and item.get("template_id"):
            candidates.append(str(item.get("template_id")))
    return sorted(set(candidates))
