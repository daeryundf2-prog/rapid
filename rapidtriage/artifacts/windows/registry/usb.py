"""USBSTOR, UASP disk, Enum\\USB and MountedDevices rows of the SYSTEM hive."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence

from ....core.models import ArtifactRecord
from .hive import NativeRegistryHive, NativeRegistryKey
from .hive_rows import NativeHiveRowContext
from .values import decode_registry_sz, filetime_to_iso_ticks, registry_text

USB_DEVICE_PROPERTY_GUID = "{83da6326-97a6-4088-9453-a1923f573b29}"
USB_DEVICE_PROPERTY_FIELDS = {
    0x64: "install_at",
    0x65: "first_install_at",
    0x66: "last_arrival_at",
    0x67: "last_removal_at",
}
DEVICE_CLASS_DISK = "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
DEVICE_CLASS_VOLUME = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"


def parse_usbstor_device_class(name: str) -> dict[str, str]:
    parts = {}
    for token in name.split("&"):
        prefix, _, rest = token.partition("_")
        if prefix in {"Ven", "Prod", "Rev"}:
            parts[prefix.lower()] = rest.replace("_", " ").strip()
        elif not parts:
            parts["device_type"] = token
    return {
        "device_type": parts.get("device_type", ""),
        "vendor": parts.get("ven", ""),
        "product": parts.get("prod", ""),
        "revision": parts.get("rev", ""),
    }


def usb_device_property_times(hive: NativeRegistryHive, instance: NativeRegistryKey) -> dict[str, str]:
    times: dict[str, str] = {}
    properties = hive.subkey(instance, "Properties")
    group = hive.subkey(properties, USB_DEVICE_PROPERTY_GUID) if properties is not None else None
    for prop in hive.subkeys(group) if group is not None else []:
        try:
            code = int(str(prop.name), 16)
        except ValueError:
            continue
        field = USB_DEVICE_PROPERTY_FIELDS.get(code)
        if field is None:
            continue
        candidates = [prop, *hive.subkeys(prop)]
        for holder in candidates:
            for value in hive.values(holder):
                raw = hive.value_bytes(value)
                if len(raw) == 8:
                    times[field] = filetime_to_iso_ticks(int.from_bytes(raw, "little"))
                    break
            if field in times:
                break
    return times


def decode_mounted_device_data(raw: bytes) -> dict[str, object]:
    if raw.startswith(b"DMIO:ID:") and len(raw) >= 24:
        import uuid

        return {"data_kind": "gpt-partition-guid", "partition_guid": "{" + str(uuid.UUID(bytes_le=raw[8:24])) + "}"}
    if len(raw) == 12:
        return {
            "data_kind": "mbr-disk-signature",
            "disk_signature": raw[:4][::-1].hex(),
            "partition_offset": int.from_bytes(raw[4:12], "little"),
        }
    text = decode_registry_sz(raw)
    if text and all(ch.isprintable() for ch in text):
        return {"data_kind": "device-path", "device_path": text}
    return {"data_kind": "unknown", "data_hex": raw[:64].hex()}


# WHY: format: Windows gives these ContainerIDs to devices inside the computer and to devices without one; they name no device.
SHARED_CONTAINER_IDS = frozenset({"{00000000-0000-0000-ffff-ffffffffffff}", "{00000000-0000-0000-0000-000000000000}"})


def match_usbstor_to_usb(
    serial_core: str,
    container_id: str,
    usb_by_serial: Mapping[str, Sequence[Mapping[str, str]]],
    usb_by_parent_prefix: Mapping[str, Mapping[str, str]],
    usb_by_container: Mapping[str, Sequence[Mapping[str, str]]],
    *,
    full_serial: str = "",
) -> tuple[Mapping[str, str], str, list[Mapping[str, str]]]:
    """Join a USBSTOR instance to its Enum\\USB parent: ``(usb_entry, join_method, ambiguous)``.

    Order: exact serial, truncated serial prefix (USBSTOR clips long serials), the USB
    instance's ParentIdPrefix (OS-generated ``7&...&0`` serials), then a ContainerID shared by
    exactly one VID/PID. A serial is not an identity on its own: different devices can report
    the same serial, so every Enum\\USB instance carrying it is kept and, when they disagree on
    VID/PID, the USBSTOR ContainerID decides. Without a deciding ContainerID nothing is joined,
    ``join_method`` is ``"ambiguous-serial"`` and the competing instances are returned.
    A serial (or ParentIdPrefix) join is cross-checked against the USBSTOR ContainerID: when
    that ContainerID names a different VID/PID in the same hive, nothing is joined,
    ``join_method`` is ``"conflict-serial-vs-container-id"`` and both sides are returned. The
    same holds when the serial's candidates and the ContainerID's candidates are disjoint sets.
    A ContainerID shared by several VID/PIDs yields ``"ambiguous-container-id"`` with every
    candidate. ``join_method`` is ``""`` when nothing matched.
    """
    container_lower = container_id.lower()
    container_candidates = list(usb_by_container.get(container_lower, [])) if container_id else []
    container_storage = [
        entry for entry in container_candidates if entry.get("usb_service", "").lower() in {"usbstor", "uaspstor"}
    ]
    container_candidates = container_storage or container_candidates

    def checked(
        entry: Mapping[str, str], method: str, alternatives: Sequence[Mapping[str, str]]
    ) -> tuple[Mapping[str, str], str, list[Mapping[str, str]]]:
        if entry.get("container_id", "") == container_lower or not container_candidates:
            return entry, method, []
        rivals = [
            item for item in container_candidates if (item["vid"], item["pid"]) != (entry["vid"], entry["pid"])
        ]
        if not rivals:
            return entry, method, []
        kept = list(alternatives) or [entry]
        return {}, "conflict-serial-vs-container-id", kept + [item for item in rivals if item not in kept]

    def resolve(candidates: Sequence[Mapping[str, str]], method: str) -> tuple[Mapping[str, str], str] | None:
        if not candidates:
            return None
        same_container = (
            [entry for entry in candidates if entry.get("container_id", "") == container_lower]
            if container_lower
            else []
        )
        if len({(entry["vid"], entry["pid"]) for entry in candidates}) == 1:
            return (same_container or candidates)[0], method
        if same_container and len({(entry["vid"], entry["pid"]) for entry in same_container}) == 1:
            return same_container[0], f"{method}+container-id"
        return None

    serial_lower = serial_core.lower()
    ambiguous: list[Mapping[str, str]] = []
    exact = list(usb_by_serial.get(serial_lower, []))
    resolved = resolve(exact, "serial")
    if resolved:
        return checked(resolved[0], resolved[1], exact)
    ambiguous.extend(exact)
    if len(serial_lower) >= 16 and not exact:
        prefixed = [
            entry for name, entries in usb_by_serial.items() if name.startswith(serial_lower) for entry in entries
        ]
        resolved = resolve(prefixed, "serial-prefix")
        if resolved:
            return checked(resolved[0], resolved[1], prefixed)
        ambiguous.extend(prefixed)
    for prefix in (full_serial.lower(), serial_lower):
        if prefix and prefix in usb_by_parent_prefix:
            return checked(usb_by_parent_prefix[prefix], "parent-id-prefix", [])
    candidates = container_candidates
    serial_devices = {(entry["vid"], entry["pid"]) for entry in ambiguous}
    if serial_devices and candidates and serial_devices.isdisjoint((entry["vid"], entry["pid"]) for entry in candidates):
        # The serial names other devices than the ContainerID does: the two
        # identifiers disagree, so neither side is picked and both candidate
        # sets are kept.
        return {}, "conflict-serial-vs-container-id", ambiguous + [item for item in candidates if item not in ambiguous]
    if candidates and len({(entry["vid"], entry["pid"]) for entry in candidates}) == 1:
        usbstor_first = sorted(candidates, key=lambda entry: entry.get("usb_service", "").lower() != "usbstor")
        return usbstor_first[0], "container-id", []
    if ambiguous:
        return {}, "ambiguous-serial", ambiguous
    if candidates:
        return {}, "ambiguous-container-id", candidates
    return {}, "", []


def usb_and_mounted_device_records(context: NativeHiveRowContext, ccs: str) -> Iterable[ArtifactRecord]:
    hive = context.hive
    mounted_key = hive.open_key("MountedDevices")
    mounted = _mounted_devices(hive, mounted_key)
    interface_times = _device_interface_times(hive, ccs)
    usb_parents = _usb_parents(context, ccs)
    matched_mounts: dict[str, tuple[str, str]] = {}
    usbstor = hive.open_key(f"{ccs}\\Enum\\USBSTOR")
    for device_class in hive.subkeys(usbstor) if usbstor is not None else []:
        for instance in hive.subkeys(device_class):
            serial = str(instance.name)
            # WHY: evidence attribution: an instance ID is unique only below its device ID; cheap devices share serials.
            needles = [f"usbstor#{device_class.name}#{serial}#".lower()]
            # WHY: format: Windows XP names the volume of a removable disk by the ParentIdPrefix of the device.
            if parent_prefix := registry_text(hive.values_dict(instance).get("ParentIdPrefix")).lower():
                needles.append(f"storage#removablemedia#{parent_prefix}&rm#")
            mounts = [item for item in mounted if any(needle in str(item.get("device_path") or "").lower() for needle in needles)]
            for item in mounts:
                matched_mounts[str(item["mount_name"])] = serial, str(device_class.name)
            yield _usbstor_record(
                context,
                ccs,
                str(device_class.name),
                instance,
                mounts,
                sorted({stamp for name, stamps in interface_times.items() if any(needle in name for needle in needles) for stamp in stamps}),
                usb_parents,
            )
    for device_class, instance, usb_entries in _uasp_disks(hive, ccs, usb_parents[2]):
        # WHY: ambiguous evidence: which of several devices with one ContainerID the disk is cannot be told.
        serial = usb_entries[0]["usb_instance_id"] if len(usb_entries) == 1 else ""
        needle = f"scsi#{device_class.name}#{instance.name}#".lower()
        mounts = [item for item in mounted if needle in str(item.get("device_path") or "").lower()]
        for item in mounts:
            matched_mounts[str(item["mount_name"])] = serial, str(device_class.name)
        yield _usbstor_record(
            context,
            ccs,
            str(device_class.name),
            instance,
            mounts,
            sorted({stamp for name, stamps in interface_times.items() if needle in name for stamp in stamps}),
            usb_parents,
            uasp_entries=usb_entries,
        )
    for item in mounted:
        name = str(item["mount_name"])
        device_path = str(item.get("device_path") or "")
        match = re.search(r"USBSTOR#([^#]+)#", device_path, re.IGNORECASE)
        serial, device_class_id = matched_mounts.get(name, ("", match.group(1) if match else ""))
        identity = parse_usbstor_device_class(device_class_id) if device_class_id else {}
        yield context.row(
            "windows-mounted-device",
            label="마운트된 장치",
            relative_key="MountedDevices",
            key=mounted_key,
            fields={
                **item,
                "usb_serial_number": serial,
                "usb_vendor": identity.get("vendor", ""),
                "usb_product": identity.get("product", ""),
                "removable_usb": name in matched_mounts or "usbstor#" in device_path.lower(),
                "value_name": name,
            },
            raw_preview=f"{name} → {device_path or item.get('partition_guid') or item.get('disk_signature') or ''}",
        )


def _uasp_disks(
    hive: NativeRegistryHive, ccs: str, usb_by_container: Mapping[str, Sequence[Mapping[str, str]]]
) -> Iterable[tuple[NativeRegistryKey, NativeRegistryKey, list[Mapping[str, str]]]]:
    """Disks below ``Enum\\SCSI`` that are USB storage, with the Enum\\USB instances they can be.

    A USB Attached SCSI disk (driver ``UASPStor``, most external SSDs) has no USBSTOR key; the ContainerID ties its two keys.
    """
    scsi = hive.open_key(f"{ccs}\\Enum\\SCSI")
    for device_class in hive.subkeys(scsi) if scsi is not None else []:
        for instance in hive.subkeys(device_class):
            container = registry_text(hive.values_dict(instance).get("ContainerID")).lower()
            entries = [entry for entry in usb_by_container.get(container, ()) if entry["usb_service"].lower() == "uaspstor"]
            if entries:
                yield device_class, instance, entries


def _mounted_devices(hive: NativeRegistryHive, mounted_key: NativeRegistryKey | None) -> list[dict[str, object]]:
    mounted: list[dict[str, object]] = []
    for value in hive.values(mounted_key) if mounted_key is not None else []:
        name = str(value.name)
        entry: dict[str, object] = {"mount_name": name, **decode_mounted_device_data(hive.value_bytes(value))}
        if name.lower().startswith("\\dosdevices\\"):
            entry["mount_kind"] = "drive-letter"
            entry["drive_letter"] = name[len("\\DosDevices\\") :]
        elif name.lower().startswith("\\??\\volume"):
            entry["mount_kind"] = "volume-guid"
            entry["volume_guid"] = name[len("\\??\\Volume") :]
        else:
            entry["mount_kind"] = "other"
        mounted.append(entry)
    return mounted


def _device_interface_times(hive: NativeRegistryHive, ccs: str) -> dict[str, list[str]]:
    """LastWrite times of the disk and volume device interfaces, by lowercase interface name."""
    times: dict[str, list[str]] = {}
    for class_guid in (DEVICE_CLASS_DISK, DEVICE_CLASS_VOLUME):
        class_key = hive.open_key(f"{ccs}\\Control\\DeviceClasses\\{class_guid}")
        for interface in hive.subkeys(class_key) if class_key is not None else []:
            times.setdefault(str(interface.name).lower(), []).append(interface.last_written_at)
    return times


def _usb_parents(
    context: NativeHiveRowContext, ccs: str
) -> tuple[dict[str, list[dict[str, str]]], dict[str, dict[str, str]], dict[str, list[dict[str, str]]]]:
    """Enum\\USB instances by serial, by ParentIdPrefix and by ContainerID."""
    hive = context.hive
    by_serial: dict[str, list[dict[str, str]]] = {}
    by_parent_prefix: dict[str, dict[str, str]] = {}
    by_container: dict[str, list[dict[str, str]]] = {}
    usb_root = hive.open_key(f"{ccs}\\Enum\\USB")
    for vid_pid in hive.subkeys(usb_root) if usb_root is not None else []:
        vid_match = re.search(r"VID_([0-9A-Fa-f]{4})", str(vid_pid.name))
        pid_match = re.search(r"PID_([0-9A-Fa-f]{4})", str(vid_pid.name))
        for instance in hive.subkeys(vid_pid):
            values = hive.values_dict(instance)
            container = registry_text(values.get("ContainerID")).lower()
            entry = {
                "vid": vid_match.group(1).upper() if vid_match else "",
                "pid": pid_match.group(1).upper() if pid_match else "",
                "usb_key_path": context.key_path(f"{ccs}\\Enum\\USB\\{vid_pid.name}\\{instance.name}"),
                "usb_key_last_written_at": instance.last_written_at,
                "usb_instance_id": str(instance.name),
                "usb_service": registry_text(values.get("Service")),
                "container_id": container,
            }
            by_serial.setdefault(str(instance.name).lower(), []).append(entry)
            parent_prefix = registry_text(values.get("ParentIdPrefix")).lower()
            if parent_prefix:
                by_parent_prefix.setdefault(parent_prefix, entry)
            if container and container not in SHARED_CONTAINER_IDS and "&mi_" not in str(vid_pid.name).lower():
                by_container.setdefault(container, []).append(entry)
    return by_serial, by_parent_prefix, by_container


def _usbstor_record(
    context: NativeHiveRowContext,
    ccs: str,
    device_class_id: str,
    instance: NativeRegistryKey,
    mounts: Sequence[Mapping[str, object]],
    interface_times: Sequence[str],
    usb_parents: tuple[
        Mapping[str, Sequence[Mapping[str, str]]],
        Mapping[str, Mapping[str, str]],
        Mapping[str, Sequence[Mapping[str, str]]],
    ],
    *,
    uasp_entries: Sequence[Mapping[str, str]] = (),
) -> ArtifactRecord:
    """Row of a USBSTOR instance, or of a UASP disk below ``Enum\\SCSI`` that is one of ``uasp_entries``."""
    hive = context.hive
    values = hive.values_dict(instance)
    times = usb_device_property_times(hive, instance)
    container_id = registry_text(values.get("ContainerID"))
    serial = str(instance.name)
    usb: Mapping[str, str]
    usb_ambiguous: Sequence[Mapping[str, str]]
    if uasp_entries:
        # WHY: format: the instance ID of a SCSI disk is made by Windows; only the ContainerID names its USB device.
        single = len(uasp_entries) == 1
        usb, usb_join_method, usb_ambiguous = (
            (uasp_entries[0], "container-id", []) if single else ({}, "ambiguous-container-id", uasp_entries)
        )
        serial = usb.get("usb_instance_id", "")
    else:
        usb, usb_join_method, usb_ambiguous = match_usbstor_to_usb(
            re.sub(r"&\d+$", "", serial), container_id, *usb_parents, full_serial=serial
        )
    friendly = registry_text(values.get("FriendlyName"))
    return context.row(
        "windows-usb-device",
        label="USB 저장장치",
        relative_key=f"{ccs}\\Enum\\{'SCSI' if uasp_entries else 'USBSTOR'}\\{device_class_id}\\{instance.name}",
        key=instance,
        fields={
            **parse_usbstor_device_class(device_class_id),
            "device_class_id": device_class_id,
            "serial_number": serial,
            "serial_is_os_generated": len(serial) > 1 and serial[1] == "&",
            "friendly_name": friendly,
            "container_id": container_id,
            "driver": registry_text(values.get("Driver")),
            "vid": usb.get("vid", ""),
            "pid": usb.get("pid", ""),
            "usb_join_method": usb_join_method,
            "usb_join_ambiguous_candidates": [
                {
                    "vid": item.get("vid", ""),
                    "pid": item.get("pid", ""),
                    "usb_key_path": item.get("usb_key_path", ""),
                    "container_id": item.get("container_id", ""),
                }
                for item in usb_ambiguous
            ],
            "usb_instance_id": usb.get("usb_instance_id", ""),
            "usb_key_path": usb.get("usb_key_path", ""),
            "usb_key_last_written_at": usb.get("usb_key_last_written_at", ""),
            "first_install_at": times.get("first_install_at", ""),
            "install_at": times.get("install_at", ""),
            "last_arrival_at": times.get("last_arrival_at", ""),
            "last_removal_at": times.get("last_removal_at", ""),
            "device_interface_last_written_at": interface_times,
            "drive_letters": sorted(str(item["drive_letter"]) for item in mounts if item.get("drive_letter")),
            "volume_guids": sorted(str(item["volume_guid"]) for item in mounts if item.get("volume_guid")),
            "timeline_events": [
                {"kind": field, "timestamp": times[field]}
                for field in ("first_install_at", "install_at", "last_arrival_at", "last_removal_at")
                if times.get(field)
            ],
            "control_set": ccs,
        },
        timestamp=times.get("last_arrival_at") or times.get("first_install_at") or "",
        timestamp_label="last_arrival" if times.get("last_arrival_at") else "first_install",
        raw_preview=f"{friendly or device_class_id} [{serial}]",
    )
