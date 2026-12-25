"""SOFTWARE hive rows: OS version, profiles, autostart entries and installed programs."""

from __future__ import annotations

import re
from collections.abc import Iterable

from ....core.models import ArtifactRecord
from ....core.windows_versions import windows_os_name
from .hive import NativeRegistryHive, NativeRegistryKey, NativeRegistryValue
from .hive_rows import NativeHiveRowContext
from .indicators import executable_hint, suspicious_value_flags
from .values import (
    filetime_to_iso_ticks,
    registry_filetime_from_bytes,
    registry_int,
    registry_text,
    registry_unix_time_iso,
)

RUN_KEY_SUFFIXES = (
    r"Microsoft\Windows\CurrentVersion\Run",
    r"Microsoft\Windows\CurrentVersion\RunOnce",
    r"Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"Microsoft\Windows\CurrentVersion\RunServices",
    r"Microsoft\Windows\CurrentVersion\RunServicesOnce",
    r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
)
VOLUME_INFO_CACHE = r"Microsoft\Windows Search\VolumeInfoCache"
READYBOOST_VOLUMES = r"Microsoft\Windows NT\CurrentVersion\EMDMgmt"
# WHY: format: the device is a path of its bus that ends in a GUID, or six characters ("TO_B__") that name none.
READYBOOST_KEY = re.compile(r"(?:(?P<device>[^#]*#[^#]*#(?P<instance>[^#]*)#\{[0-9A-Fa-f-]{36}\})|[0-9A-Z_]{4}__)?(?P<label>.*)_(?P<serial>\d{1,10})")
WINLOGON_PERSISTENCE_VALUES = ("Shell", "Userinit", "Taskman", "AppSetup", "GinaDLL", "VmApplet")


def software_hive_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    hive = context.hive
    version_key = hive.open_key(r"Microsoft\Windows NT\CurrentVersion")
    if version_key is not None:
        values = hive.values_dict(version_key)
        product_name = registry_text(values.get("ProductName"))
        current_build = registry_text(values.get("CurrentBuild") or values.get("CurrentBuildNumber"))
        os_name = windows_os_name(product_name, current_build)
        explorer = hive.open_key(r"Microsoft\Internet Explorer")
        explorer_values = hive.values_dict(explorer) if explorer is not None else {}
        install_date = registry_unix_time_iso(values.get("InstallDate"))
        install_time = registry_filetime_from_bytes(values.get("InstallTime"))
        yield context.row(
            "windows-os-version",
            label="운영체제 정보",
            relative_key=r"Microsoft\Windows NT\CurrentVersion",
            key=version_key,
            fields={
                "os_name": os_name,
                "product_name": product_name,
                "display_version": registry_text(values.get("DisplayVersion")),
                "edition_id": registry_text(values.get("EditionID")),
                "current_build": current_build,
                "ubr": registry_int(values.get("UBR")),
                "current_version": registry_text(values.get("CurrentVersion")),
                "service_pack": registry_text(values.get("CSDVersion")),
                "system_root": registry_text(values.get("SystemRoot")),
                # WHY: format: Internet Explorer 10 and 11 state 9.x in "Version" for old programs and their own in "svcVersion".
                "internet_explorer_version": registry_text(explorer_values.get("svcVersion") or explorer_values.get("Version")),
                "registered_owner": registry_text(values.get("RegisteredOwner")),
                "registered_organization": registry_text(values.get("RegisteredOrganization")),
                "install_date": install_date,
                "install_time": install_time,
                # WHY: format: both are UTC; Windows before 10 has only InstallDate, in whole seconds.
                "installed_at": install_time or install_date,
            },
            raw_preview=f"{os_name} {registry_text(values.get('DisplayVersion'))}"
            + (f" (ProductName: {product_name})" if os_name != product_name else ""),
        )
    profile_list = hive.open_key(r"Microsoft\Windows NT\CurrentVersion\ProfileList")
    for profile in hive.subkeys(profile_list) if profile_list is not None else []:
        values = hive.values_dict(profile)
        high, low = values.get("LocalProfileLoadTimeHigh"), values.get("LocalProfileLoadTimeLow")
        load_time = filetime_to_iso_ticks((high << 32) | low) if isinstance(high, int) and isinstance(low, int) else ""
        yield context.row(
            "windows-profile-list-entry",
            label="사용자 프로필(ProfileList)",
            relative_key=f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{profile.name}",
            key=profile,
            fields={
                "sid": str(profile.name),
                "profile_image_path": registry_text(values.get("ProfileImagePath")),
                "state": registry_int(values.get("State")),
                "flags": registry_int(values.get("Flags")),
                "local_profile_load_time": load_time,
            },
            timestamp=load_time or profile.last_written_at,
            timestamp_label="profile_load" if load_time else "last_written",
            raw_preview=f"{profile.name} {registry_text(values.get('ProfileImagePath'))}",
        )
    yield from persistence_records(context, prefix="")
    winlogon = hive.open_key(r"Microsoft\Windows NT\CurrentVersion\Winlogon")
    if winlogon is not None:
        yield from winlogon_records(context, r"Microsoft\Windows NT\CurrentVersion\Winlogon", winlogon)
    for base in (r"Microsoft\Windows\CurrentVersion\Uninstall", r"Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
        yield from installed_program_records(context, base)
    yield from volume_label_records(context)


def volume_label_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    """Names of volumes this Windows has seen: Windows Search keeps the last one per drive letter, ReadyBoost
    (``EMDMgmt``) one key per volume named ``<device><label>_<serial number>``, the serial number in decimal."""
    hive = context.hive
    version = hive.open_key(r"Microsoft\Windows NT\CurrentVersion")
    installed = registry_unix_time_iso(hive.values_dict(version).get("InstallDate")) if version is not None else ""
    for base, source in ((VOLUME_INFO_CACHE, "windows-search-volume-cache"), (READYBOOST_VOLUMES, "readyboost-volume-key")):
        parent = hive.open_key(base)
        for key in hive.subkeys(parent) if parent is not None else []:
            name = str(key.name)
            fields: dict[str, object] = {"mount_name": name, "mount_kind": "volume-label", "data_kind": source}
            if source == "readyboost-volume-key":
                parts = READYBOOST_KEY.fullmatch(name)
                if parts is None or int(parts["serial"]) > 0xFFFFFFFF:
                    continue
                label, serial = parts["label"], f"{int(parts['serial']):08X}"
                fields.update(volume_serial_number=f"{serial[:4]}-{serial[4:]}", device_path=parts["device"] or "", usb_serial_number=parts["instance"] if "USBSTOR#" in (parts["device"] or "").upper() else "")
            else:
                label = registry_text(hive.values_dict(key).get("VolumeLabel"))
                fields["drive_letter"] = name
                if not label:
                    continue
            if installed and key.last_written_at[:19] < installed[:19]:
                fields["evidence_note"] = "키 시각이 이 윈도우의 설치 시각보다 앞섭니다. 설치 원본에 들어 있던 값이고 이 PC에 연결된 볼륨이 아닐 수 있습니다."
            yield context.row(
                "windows-mounted-device",
                label="볼륨 이름",
                relative_key=f"{base}\\{name}",
                key=key,
                fields={**fields, "volume_label": label},
                raw_preview=f"볼륨 이름 {label or '없음'} ({fields.get('drive_letter') or fields['volume_serial_number']})",
            )


def persistence_records(context: NativeHiveRowContext, *, prefix: str) -> Iterable[ArtifactRecord]:
    hive = context.hive
    for suffix in RUN_KEY_SUFFIXES:
        relative = f"{prefix}{suffix}"
        for key_path, key, value in _run_values(hive, relative):
            command = registry_text(hive.value_data(value))
            name = str(value.name) or "(default)"
            yield context.row(
                "registry-persistence-entry",
                label="자동 실행(Run/RunOnce)",
                relative_key=key_path,
                key=key,
                fields={
                    "persistence_category": suffix.rsplit("\\", 1)[-1],
                    "value_name": name,
                    "command": command,
                    "executable_hint": executable_hint(command),
                    "evidence_note": "자동 실행 등록은 실행 증거가 아닙니다(등록 사실).",
                },
                timestamp=key.last_written_at,
                timestamp_label="last_written",
                raw_preview=f"{name} = {command}",
                risk_flags=suspicious_value_flags(command),
            )


def _run_values(
    hive: NativeRegistryHive, relative: str
) -> Iterable[tuple[str, NativeRegistryKey, NativeRegistryValue]]:
    """Values of a Run key with the path and key of each.

    ``RunOnceEx`` keeps its commands in a subkey per section and the libraries of a section in the ``Depend`` key below it;
    the unnamed value of a section is its title.
    """
    key = hive.open_key(relative)
    if key is None:
        return
    for value in hive.values(key):
        yield relative, key, value
    if not relative.endswith("\\RunOnceEx"):
        return
    for section in hive.subkeys(key):
        for path, holder in ((f"{relative}\\{section.name}", section), (f"{relative}\\{section.name}\\Depend", hive.subkey(section, "Depend"))):
            for value in hive.values(holder) if holder is not None else []:
                if value.name:
                    yield path, holder, value


def winlogon_records(context: NativeHiveRowContext, relative: str, key: NativeRegistryKey) -> Iterable[ArtifactRecord]:
    values = context.hive.values_dict(key)
    for name in WINLOGON_PERSISTENCE_VALUES:
        if name not in values:
            continue
        command = registry_text(values[name])
        yield context.row(
            "registry-persistence-entry",
            label="Winlogon 설정",
            relative_key=relative,
            key=key,
            fields={
                "persistence_category": "Winlogon",
                "value_name": name,
                "command": command,
                "executable_hint": executable_hint(command),
                "evidence_note": "Winlogon 값은 기본값(explorer.exe, userinit.exe)과 비교해 판단합니다.",
            },
            timestamp=key.last_written_at,
            timestamp_label="last_written",
            raw_preview=f"{name} = {command}",
            risk_flags=suspicious_value_flags(command),
        )


def installed_program_records(context: NativeHiveRowContext, base: str) -> Iterable[ArtifactRecord]:
    hive = context.hive
    uninstall = hive.open_key(base)
    for program in hive.subkeys(uninstall) if uninstall is not None else []:
        values = hive.values_dict(program)
        display_name = registry_text(values.get("DisplayName"))
        yield context.row(
            "windows-installed-program",
            label="설치된 프로그램",
            relative_key=f"{base}\\{program.name}",
            key=program,
            fields={
                "program_key": str(program.name),
                "display_name": display_name,
                "display_version": registry_text(values.get("DisplayVersion")),
                "publisher": registry_text(values.get("Publisher")),
                "install_date": registry_text(values.get("InstallDate")),
                "install_location": registry_text(values.get("InstallLocation")),
                "install_source": registry_text(values.get("InstallSource")),
                "uninstall_string": registry_text(values.get("UninstallString")),
            },
            timestamp=program.last_written_at,
            timestamp_label="last_written",
            raw_preview=display_name or str(program.name),
        )
