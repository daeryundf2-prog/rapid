"""VMware, VirtualBox and Hyper-V configuration files."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from pathlib import Path

from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._shared import local_name, read_prefix
from .values import (
    MAX_CONFIG_BYTES,
    _is_guid,
    base_details,
    file_size,
    iter_lines,
    make_record,
    read_text,
    user_of,
)

VMX_DISK_KEY = re.compile(r"^(?:scsi|sata|ide|nvme)\d+:\d+\.filename$", re.IGNORECASE)
VMX_MAC_KEY = re.compile(r"^ethernet\d+\.(?:generatedaddress|address)$", re.IGNORECASE)
VMWARE_MRU_KEY = re.compile(r"^pref\.mruvm(?P<index>\d+)\.(?P<field>filename|displayname)$", re.IGNORECASE)
VMLS_KEY = re.compile(r"^vmlist(?P<index>\d+)\.(?P<field>config|displayname)$", re.IGNORECASE)


def parse_vmx_text(text_value: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for _number, raw in iter_lines(text_value, 20_000):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip().lower()] = value.strip().strip('"')
    return values


def vm_details(path: Path, root: Path, *, product: str, product_label: str, source_kind: str, source_label: str) -> dict[str, object]:
    details = base_details(path, source_format=f"vm-{source_kind}")
    details.update(
        {
            "user": user_of(path, root),
            "vm_product": product,
            "vm_product_label": product_label,
            "config_source": source_kind,
            "config_source_label": source_label,
            "file_size": file_size(path),
            **file_modified(path).fields("source_file_mtime"),
            "label": f"가상 머신 구성({product_label})",
        }
    )
    return details


def vmx_is_disk(file_name_key: str, values: dict[str, str]) -> bool:
    """``ide1:0.fileName`` is a disk unless ``ide1:0.deviceType`` is a CD-ROM (``cdrom-image``, ``atapi-cdrom``, ``cdrom-raw``)."""
    return "cdrom" not in values.get(file_name_key.rpartition(".")[0] + ".devicetype", "").lower()


def vmx_records(path: Path, provider: str, root: Path) -> Iterable[ArtifactRecord]:
    values = parse_vmx_text(read_text(path))
    disks = sorted({value for key, value in values.items() if VMX_DISK_KEY.match(key) and value and vmx_is_disk(key, values)})[:20]
    macs = sorted({value.lower() for key, value in values.items() if VMX_MAC_KEY.match(key) and value})[:20]
    details = vm_details(path, root, product="vmware", product_label="VMware", source_kind="vmx", source_label="VMware 구성(.vmx)")
    details.update(
        {
            "vm_name": values.get("displayname", ""),
            "guest_os": values.get("guestos", ""),
            "vm_config_path": str(path.resolve()),
            "disk_paths": disks,
            "mac_addresses": macs,
            "mac_address": macs[0] if macs else "",
            "hardware_version": values.get("virtualhw.version", ""),
            "vm_uuid": values.get("uuid.bios", ""),
            "encrypted": "encryption.keysafe" in values or "encryption.data" in values,
            "shared_folders": sorted({value for key, value in values.items() if key.startswith("sharedfolder") and key.endswith(".hostpath")})[:20],
            "raw_preview": f"{values.get('displayname', path.stem)} ({values.get('guestos', '-')})",
            "evidence_note": "가상 머신 구성 파일입니다. 디스크(.vmdk)·MAC·공유 폴더로 호스트와의 파일 교환 흔적을 확인하십시오.",
        }
    )
    yield make_record(provider, "vm-config", path, details)


def vmware_indexed_entries(path: Path, pattern: re.Pattern[str]) -> list[tuple[int, dict[str, str]]]:
    """``(index, fields)`` of the numbered keys of a VMware settings file, in index order."""
    grouped: dict[int, dict[str, str]] = {}
    for key, value in parse_vmx_text(read_text(path)).items():
        match = pattern.match(key)
        if match:
            grouped.setdefault(int(match.group("index")), {})[match.group("field").lower()] = value
    return sorted(grouped.items())


def vmware_mru_records(path: Path, provider: str, root: Path) -> Iterable[ArtifactRecord]:
    for index, item in vmware_indexed_entries(path, VMWARE_MRU_KEY):
        details = vm_details(path, root, product="vmware", product_label="VMware", source_kind="vmware-mru", source_label="VMware 최근 VM(preferences.ini)")
        details.update(
            {
                "vm_name": item.get("displayname", ""),
                "vm_config_path": item.get("filename", ""),
                "mru_position": index,
                "raw_preview": f"MRU {index}: {item.get('displayname', '')} {item.get('filename', '')}".strip(),
            }
        )
        yield make_record(provider, "vm-config", path, details)


def vmware_inventory_records(path: Path, provider: str, root: Path) -> Iterable[ArtifactRecord]:
    for index, item in vmware_indexed_entries(path, VMLS_KEY):
        if not item.get("config"):
            continue
        details = vm_details(path, root, product="vmware", product_label="VMware", source_kind="vmware-inventory", source_label="VMware 라이브러리(inventory.vmls)")
        details.update(
            {
                "vm_name": item.get("displayname", ""),
                "vm_config_path": item.get("config", ""),
                "inventory_index": index,
                "raw_preview": f"{item.get('displayname', '')} {item.get('config', '')}".strip(),
            }
        )
        yield make_record(provider, "vm-config", path, details)


def _xml_root(path: Path) -> ET.Element:
    from ....core.safe_xml import safe_xml_fromstring

    return safe_xml_fromstring(read_prefix(path, MAX_CONFIG_BYTES))


def virtualbox_registry_records(path: Path, provider: str, root: Path) -> Iterable[ArtifactRecord]:
    document = _xml_root(path)
    for element in document.iter():
        if local_name(element.tag) != "MachineEntry":
            continue
        details = vm_details(path, root, product="virtualbox", product_label="VirtualBox", source_kind="virtualbox-registry", source_label="VirtualBox 등록 VM(VirtualBox.xml)")
        source = element.get("src", "")
        details.update(
            {
                "vm_name": Path(source.replace("\\", "/")).stem if source else "",
                "vm_config_path": source,
                "vm_uuid": element.get("uuid", "").strip("{}"),
                "raw_preview": f"VirtualBox {source}",
            }
        )
        yield make_record(provider, "vm-config", path, details)


def vbox_records(path: Path, provider: str, root: Path) -> Iterable[ArtifactRecord]:
    document = _xml_root(path)
    machine = next((element for element in document.iter() if local_name(element.tag) == "Machine"), None)
    if machine is None:
        return
    disks = sorted({element.get("location", "") for element in document.iter() if local_name(element.tag) == "HardDisk" and element.get("location")})[:20]
    macs = sorted(
        {_format_mac(element.get("MACAddress", "")) for element in document.iter() if local_name(element.tag) == "Adapter" and element.get("MACAddress")}
    )[:20]
    shared = sorted({element.get("hostPath", "") for element in document.iter() if local_name(element.tag) == "SharedFolder" and element.get("hostPath")})[:20]
    last_change = machine.get("lastStateChange", "")
    details = vm_details(path, root, product="virtualbox", product_label="VirtualBox", source_kind="vbox", source_label="VirtualBox 구성(.vbox)")
    details.update(
        {
            "vm_name": machine.get("name", ""),
            "guest_os": machine.get("OSType", ""),
            "vm_uuid": machine.get("uuid", "").strip("{}"),
            "vm_config_path": str(path.resolve()),
            "disk_paths": disks,
            "mac_addresses": macs,
            "mac_address": macs[0] if macs else "",
            "shared_folders": shared,
            "snapshot_count": sum(1 for element in document.iter() if local_name(element.tag) == "Snapshot"),
            "last_state_change_at": last_change,
            "timestamp": last_change,
            "timestamp_kind": "last-updated" if last_change else "",
            "raw_preview": f"{machine.get('name', '')} ({machine.get('OSType', '-')}) 마지막 상태 변경 {last_change or '-'}",
        }
    )
    yield make_record(provider, "vm-config", path, details)


def _format_mac(value: str) -> str:
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", value)
    return ":".join(cleaned[index : index + 2] for index in range(0, 12, 2)).lower() if len(cleaned) == 12 else value


def vmcx_record(path: Path, provider: str, root: Path) -> ArtifactRecord:
    details = vm_details(path, root, product="hyper-v", product_label="Hyper-V", source_kind="vmcx", source_label="Hyper-V 구성(.vmcx, 존재만)")
    details.update(
        {
            "recovery_method": "inventory",
            "vm_uuid": path.stem if _is_guid(path.stem) else "",
            "vm_config_path": str(path.resolve()),
            "vm_name": "",
            "raw_preview": f"Hyper-V {path.name}",
            "evidence_note": "VMCX는 이진 형식이라 이름·디스크는 해석하지 않습니다(존재·GUID·크기만).",
        }
    )
    return make_record(provider, "vm-config", path, details)
