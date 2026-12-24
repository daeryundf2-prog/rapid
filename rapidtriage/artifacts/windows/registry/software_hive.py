"""SOFTWARE hive rows: OS version, profiles, autostart entries and installed programs."""

from __future__ import annotations

from collections.abc import Iterable

from ....core.models import ArtifactRecord
from .hive import NativeRegistryKey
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
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
)
WINLOGON_PERSISTENCE_VALUES = ("Shell", "Userinit", "Taskman", "AppSetup", "GinaDLL", "VmApplet")


def software_hive_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    hive = context.hive
    version_key = hive.open_key(r"Microsoft\Windows NT\CurrentVersion")
    if version_key is not None:
        values = hive.values_dict(version_key)
        yield context.row(
            "windows-os-version",
            label="운영체제 정보",
            relative_key=r"Microsoft\Windows NT\CurrentVersion",
            key=version_key,
            fields={
                "product_name": registry_text(values.get("ProductName")),
                "display_version": registry_text(values.get("DisplayVersion")),
                "edition_id": registry_text(values.get("EditionID")),
                "current_build": registry_text(values.get("CurrentBuild") or values.get("CurrentBuildNumber")),
                "ubr": registry_int(values.get("UBR")),
                "registered_owner": registry_text(values.get("RegisteredOwner")),
                "registered_organization": registry_text(values.get("RegisteredOrganization")),
                "install_date": registry_unix_time_iso(values.get("InstallDate")),
                "install_time": registry_filetime_from_bytes(values.get("InstallTime")),
            },
            raw_preview=f"{registry_text(values.get('ProductName'))} {registry_text(values.get('DisplayVersion'))}",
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


def persistence_records(context: NativeHiveRowContext, *, prefix: str) -> Iterable[ArtifactRecord]:
    hive = context.hive
    for suffix in RUN_KEY_SUFFIXES:
        relative = f"{prefix}{suffix}"
        base = hive.open_key(relative)
        if base is None:
            continue
        holders = [(relative, base)]
        if suffix.endswith("RunOnceEx"):
            holders.extend((f"{relative}\\{section.name}", section) for section in hive.subkeys(base))
        entries = [(holder_relative, holder, value) for holder_relative, holder in holders for value in hive.values(holder)]
        for holder_relative, key, value in entries:
            command = registry_text(hive.value_data(value))
            name = str(value.name) or "(default)"
            yield context.row(
                "registry-persistence-entry",
                label="자동 실행(Run/RunOnce)",
                relative_key=holder_relative,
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
