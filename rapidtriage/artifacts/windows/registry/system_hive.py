"""SYSTEM hive rows: control set, computer name, services and network interfaces."""

from __future__ import annotations

from collections.abc import Iterable

from ....core.models import ArtifactRecord
from .hive import NativeRegistryHive
from .hive_rows import NativeHiveRowContext
from .indicators import suspicious_value_flags
from .timezone import timezone_records
from .usb import usb_and_mounted_device_records
from .values import registry_filetime_from_bytes, registry_text, registry_unix_time_iso

# ---------------------------------------------------------------------------
# Semantic plugins over the native reader.
# ---------------------------------------------------------------------------

SERVICE_START_LABELS = {0: "부팅(Boot)", 1: "시스템(System)", 2: "자동(Auto)", 3: "수동(Manual)", 4: "사용 안 함(Disabled)"}
SERVICE_TYPE_LABELS = {
    0x1: "커널 드라이버",
    0x2: "파일 시스템 드라이버",
    0x4: "어댑터",
    0x8: "인식기 드라이버",
    0x10: "독립 프로세스 서비스",
    0x20: "공유 프로세스 서비스",
    0x50: "사용자 독립 프로세스 서비스",
    0x60: "사용자 공유 프로세스 서비스",
    0x110: "대화형 독립 프로세스 서비스",
    0x120: "대화형 공유 프로세스 서비스",
}


def resolve_current_control_set(hive: NativeRegistryHive) -> tuple[str, dict[str, object]]:
    select = hive.open_key("Select")
    values = hive.values_dict(select) if select is not None else {}
    current = values.get("Current")
    if isinstance(current, int) and current > 0:
        name = f"ControlSet{current:03d}"
        if hive.open_key(name) is not None:
            return name, {"source": "Select\\Current", **{str(k): v for k, v in values.items() if isinstance(v, int)}}
    root = hive.root
    for child in hive.subkeys(root) if root is not None else []:
        if str(child.name).lower().startswith("controlset"):
            return str(child.name), {"source": "first-controlset-fallback"}
    return "", {"source": "not-found"}


def system_hive_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    hive = context.hive
    ccs, select_info = resolve_current_control_set(hive)
    select_key = hive.open_key("Select")
    shutdown_key = hive.open_key(f"{ccs}\\Control\\Windows") if ccs else None
    shutdown_value = hive.value(shutdown_key, "ShutdownTime") if shutdown_key is not None else None
    shutdown_at = registry_filetime_from_bytes(hive.value_bytes(shutdown_value)) if shutdown_value is not None else ""
    yield context.row(
        "windows-control-set",
        label="현재 컨트롤 세트",
        relative_key="Select",
        key=select_key,
        fields={
            "current_control_set": ccs,
            "resolution_source": select_info.get("source", ""),
            "select_values": {k: v for k, v in select_info.items() if k != "source"},
            "last_shutdown_at": shutdown_at,
        },
        timestamp=shutdown_at,
        timestamp_label="shutdown",
        raw_preview=f"CurrentControlSet = {ccs}" if ccs else "CurrentControlSet 미확인",
    )
    if not ccs:
        return
    name_key = hive.open_key(f"{ccs}\\Control\\ComputerName\\ComputerName")
    active_key = hive.open_key(f"{ccs}\\Control\\ComputerName\\ActiveComputerName")
    tcpip_key = hive.open_key(f"{ccs}\\Services\\Tcpip\\Parameters")
    computer_name = registry_text(hive.values_dict(name_key).get("ComputerName")) if name_key is not None else ""
    tcpip = hive.values_dict(tcpip_key) if tcpip_key is not None else {}
    if name_key is not None or active_key is not None:
        yield context.row(
            "windows-computer-name",
            label="컴퓨터 이름",
            relative_key=f"{ccs}\\Control\\ComputerName\\ComputerName",
            key=name_key,
            fields={
                "computer_name": computer_name,
                "active_computer_name": registry_text(hive.values_dict(active_key).get("ComputerName"))
                if active_key is not None
                else "",
                "tcpip_hostname": registry_text(tcpip.get("Hostname")),
                "tcpip_domain": registry_text(tcpip.get("Domain")),
                "current_control_set": ccs,
            },
            raw_preview=f"컴퓨터 이름: {computer_name}",
        )
    yield from terminal_server_records(context, ccs)
    yield from timezone_records(context, ccs)
    yield from service_records(context, ccs)
    yield from network_interface_records(context, ccs)
    yield from usb_and_mounted_device_records(context, ccs)


def service_records(context: NativeHiveRowContext, ccs: str) -> Iterable[ArtifactRecord]:
    hive = context.hive
    services = hive.open_key(f"{ccs}\\Services")
    if services is None:
        return
    for service in hive.subkeys(services):
        values = hive.values_dict(service)
        parameters = hive.subkey(service, "Parameters")
        service_dll = registry_text(values.get("ServiceDll"))
        if not service_dll and parameters is not None:
            service_dll = registry_text(hive.values_dict(parameters).get("ServiceDll"))
        start = values.get("Start") if isinstance(values.get("Start"), int) else None
        service_type = values.get("Type") if isinstance(values.get("Type"), int) else None
        image_path = registry_text(values.get("ImagePath"))
        flags = service_risk_flags_native(image_path, service_dll, start)
        name = str(service.name)
        yield context.row(
            "windows-service-config",
            label="서비스 설정",
            relative_key=f"{ccs}\\Services\\{name}",
            key=service,
            fields={
                "service_name": name,
                "display_name": registry_text(values.get("DisplayName")),
                "image_path": image_path,
                "service_dll": service_dll,
                "start": start,
                "start_label": SERVICE_START_LABELS.get(start, "") if start is not None else "",
                "service_type": service_type,
                "service_type_label": SERVICE_TYPE_LABELS.get(service_type, "") if service_type is not None else "",
                "object_name": registry_text(values.get("ObjectName")),
                "group": registry_text(values.get("Group")),
                "description": registry_text(values.get("Description")),
                "control_set": ccs,
                "autostart": start in (0, 1, 2),
            },
            timestamp=service.last_written_at,
            timestamp_label="last_written",
            raw_preview=f"{name}: {image_path or service_dll}",
            risk_flags=flags,
        )


def service_risk_flags_native(image_path: str, service_dll: str, start: int | None) -> list[str]:
    flags = []
    for candidate in (image_path, service_dll):
        lowered = candidate.lower()
        if not lowered:
            continue
        flags.extend(suspicious_value_flags(candidate))
        system_like = any(
            token in lowered
            for token in ("\\windows\\", "system32\\", "\\systemroot\\", "%systemroot%", "\\program files", "\\driverstore\\")
        )
        if not system_like and start in (0, 1, 2):
            flags.append("autostart-service-outside-system-dirs")
    return sorted(set(flags))


def network_interface_records(context: NativeHiveRowContext, ccs: str) -> Iterable[ArtifactRecord]:
    hive = context.hive
    interfaces = hive.open_key(f"{ccs}\\Services\\Tcpip\\Parameters\\Interfaces")
    if interfaces is None:
        return
    connection_names: dict[str, str] = {}
    network = hive.open_key(f"{ccs}\\Control\\Network\\{{4D36E972-E325-11CE-BFC1-08002BE10318}}")
    for adapter in hive.subkeys(network) if network is not None else []:
        connection = hive.subkey(adapter, "Connection")
        if connection is not None:
            connection_names[str(adapter.name).lower()] = registry_text(hive.values_dict(connection).get("Name"))
    for interface in hive.subkeys(interfaces):
        values = hive.values_dict(interface)
        name = str(interface.name)
        fields = {
            "interface_guid": name,
            "connection_name": connection_names.get(name.lower(), ""),
            "dhcp_enabled": bool(values.get("EnableDHCP")) if isinstance(values.get("EnableDHCP"), int) else None,
            "ip_address": registry_text(values.get("IPAddress")),
            "subnet_mask": registry_text(values.get("SubnetMask")),
            "default_gateway": registry_text(values.get("DefaultGateway")),
            "name_server": registry_text(values.get("NameServer")),
            "domain": registry_text(values.get("Domain")),
            "dhcp_ip_address": registry_text(values.get("DhcpIPAddress")),
            "dhcp_subnet_mask": registry_text(values.get("DhcpSubnetMask")),
            "dhcp_server": registry_text(values.get("DhcpServer")),
            "dhcp_default_gateway": registry_text(values.get("DhcpDefaultGateway")),
            "dhcp_name_server": registry_text(values.get("DhcpNameServer")),
            "dhcp_domain": registry_text(values.get("DhcpDomain")),
            "lease_obtained_at": registry_unix_time_iso(values.get("LeaseObtainedTime")),
            "lease_terminates_at": registry_unix_time_iso(values.get("LeaseTerminatesTime")),
        }
        address = fields["ip_address"] or fields["dhcp_ip_address"]
        yield context.row(
            "windows-network-interface",
            label="네트워크 인터페이스",
            relative_key=f"{ccs}\\Services\\Tcpip\\Parameters\\Interfaces\\{name}",
            key=interface,
            fields=fields,
            timestamp=str(fields["lease_obtained_at"] or ""),
            timestamp_label="dhcp_lease_obtained",
            raw_preview=f"{name} {address}".strip(),
        )


def terminal_server_records(context: NativeHiveRowContext, ccs: str) -> Iterable[ArtifactRecord]:
    """``fDenyTSConnections``: 0 lets Remote Desktop clients connect, 1 (the Windows default) refuses them."""
    relative = f"{ccs}\\Control\\Terminal Server"
    key = context.hive.open_key(relative)
    denied = context.hive.values_dict(key).get("fDenyTSConnections") if key is not None else None
    if not isinstance(denied, int):
        return
    yield context.row(
        "registry-key",
        label="원격 데스크톱 연결 설정",
        relative_key=relative,
        key=key,
        fields={"value_name": "fDenyTSConnections", "value_data": str(denied), "value_names": ["fDenyTSConnections"]},
        raw_preview=f"fDenyTSConnections = {denied} (원격 데스크톱 연결 {'차단' if denied else '허용'})",
    )
