"""Recognise SAM, SECURITY and SYSTEM registry key paths and the names they carry."""

from __future__ import annotations

import re

from .constants import (
    PROFILE_LIST_KEY,
    SAM_BUILTIN_GROUP_RIDS,
    SAM_BUILTIN_KEY_NAMES,
    SAM_COMMON_GROUP_NAMES,
    SAM_DOMAINS,
)
from .values import canonical_sid


def is_sam_account_key_name(name: str) -> bool:
    if not name or name in SAM_BUILTIN_KEY_NAMES:
        return False
    if len(name) > 128:
        return False
    if is_builtin_group_rid_key_name(name):
        return False
    if is_rid_key_name(name):
        return True
    if name.lower() in SAM_COMMON_GROUP_NAMES:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9._$ -]{1,128}", name))


def is_rid_key_name(name: str) -> bool:
    return bool(re.fullmatch(r"[0-9A-Fa-f]{8}", name))


def is_sam_group_key_name(name: str) -> bool:
    if not name or name in SAM_BUILTIN_KEY_NAMES:
        return False
    if is_builtin_group_rid_key_name(name):
        return True
    return name.lower() in SAM_COMMON_GROUP_NAMES


def is_builtin_group_rid_key_name(name: str) -> bool:
    return name.upper() in SAM_BUILTIN_GROUP_RIDS


def service_name_from_key(key: str) -> str:
    match = re.search(r"\\CurrentControlSet\\Services\\([^\\\]]+)$", key, flags=re.IGNORECASE)
    if not match:
        match = re.search(r"\\ControlSet\d{3}\\Services\\([^\\\]]+)$", key, flags=re.IGNORECASE)
    return match.group(1) if match else ""


def mounted_device_from_key(key: str) -> dict[str, object]:
    lowered = key.lower()
    if "\\mounteddevices" in lowered:
        tail = key.rsplit("\\", 1)[-1]
        drive_letter = tail if re.fullmatch(r"\\DosDevices\\[A-Z]:", tail, flags=re.IGNORECASE) else ""
        volume_guid = tail if "volume{" in tail.lower() else ""
        return {"key": key, "device_id": tail, "drive_letter": drive_letter, "volume_guid": volume_guid, "friendly_name": ""}
    if "\\enum\\usbstor\\" in lowered:
        return {"key": key, "device_id": key.split("\\Enum\\", 1)[-1] if "\\Enum\\" in key else key, "drive_letter": "", "volume_guid": "", "friendly_name": ""}
    return {}


def mounted_device_from_value_name(key: str, name: str) -> dict[str, object]:
    drive_letter = name if re.fullmatch(r"\\DosDevices\\[A-Z]:", name, flags=re.IGNORECASE) else ""
    volume_guid = name if "volume{" in name.lower() else ""
    return {
        "key": f"{key}\\{name}",
        "device_id": name,
        "drive_letter": drive_letter,
        "volume_guid": volume_guid,
        "friendly_name": "",
    }


def lsa_secret_name_from_key(key: str) -> str:
    match = re.search(r"\\Policy\\Secrets\\([^\\\]]+)", key, flags=re.IGNORECASE)
    return match.group(1) if match else ""


def group_name_from_key(key: str) -> str:
    alias_match = re.search(r"\\Aliases\\Names\\([^\\\]]+)", key, flags=re.IGNORECASE)
    if alias_match:
        return alias_match.group(1)
    group_match = re.search(r"\\Groups\\Names\\([^\\\]]+)", key, flags=re.IGNORECASE)
    return group_match.group(1) if group_match else ""


def is_privileged_group_name(group_name: str) -> bool:
    return group_name.lower() in {"administrators", "domain admins", "enterprise admins", "account operators", "backup operators"}


def profile_sid_from_key(key: str) -> str:
    match = PROFILE_LIST_KEY.search(key)
    return canonical_sid(match[1]) if match else ""


def is_sam_user_key(key: str) -> bool:
    return re.fullmatch(SAM_DOMAINS + r"\\Account\\Users\\(?:Names\\[^\\]+|[0-9A-F]{8})", key, re.IGNORECASE) is not None


def account_name_from_key(key: str) -> str:
    match = re.search(r"\\Users\\Names\\([^\\\]]+)$", key, flags=re.IGNORECASE)
    return match.group(1) if match else ""


def account_rid_from_key(key: str) -> str:
    match = re.search(r"\\Users\\([0-9a-fA-F]{8})$", key)
    return match.group(1).upper() if match else ""


def is_account_lifecycle_key(key: str) -> bool:
    lowered = key.lower()
    return "\\sam\\domains\\account\\users\\" in lowered or "\\microsoft\\windows nt\\currentversion\\profilelist\\" in lowered


def account_type_hint(user_name: str) -> str:
    lowered = user_name.lower()
    if lowered.endswith("$"):
        return "machine-account"
    if lowered in {"administrator", "admin"}:
        return "admin-name-hint"
    if lowered in {"defaultaccount", "guest", "wdagutilityaccount"}:
        return "built-in"
    return "user-profile"
