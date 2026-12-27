"""Hive file discovery and logical mounts (HKLM, HKU by SID or profile folder)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from ..._walk import sorted_evidence_files
from .hive import NativeRegistryHive

REGISTRY_HIVE_NAMES = {"NTUSER.DAT", "USRCLASS.DAT", "SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT", "COMPONENTS"}


def earlier_installation_folder(path: Path, root: Path) -> Path | None:
    """The ``Windows.old`` folder that ``path`` lies in, ``None`` for a file of the running Windows."""
    depth = len(root.parts)
    for index, part in enumerate(path.parts[depth:-1], start=depth + 1):
        if part.casefold().startswith("windows.old"):
            return Path(*path.parts[:index])
    return None


def is_earlier_windows_path(path: Path, root: Path) -> bool:
    """A file of an earlier installation (``Windows.old``) or an older copy (``config\\RegBack``, ``repair``)."""
    parts = path.parts[len(root.parts) : -1]
    return any(part.startswith("windows.old") or part in {"regback", "repair", "$windows.~bt"} for part in map(str.casefold, parts))


def candidate_registry_hive_paths(root: Path, *, names: set[str] | None = None) -> Iterable[Path]:
    """Registry hives in path order, the running Windows before backups and earlier installations.

    Readers of the rows take the first computer name, time zone and shutdown time as those of the computer.
    """
    wanted = names if names is not None else REGISTRY_NATIVE_HIVE_NAMES
    seen: set[Path] = set()
    hives = [path for path in sorted_evidence_files(root) if path.name.upper() in wanted]
    for path in sorted(hives, key=lambda item: is_earlier_windows_path(item, root)):
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        yield path


def hive_hint_from_path(path: Path) -> str:
    name = path.name.upper()
    if name in {"NTUSER.DAT", "USRCLASS.DAT"}:
        return "HKEY_CURRENT_USER"
    if name in {"SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT", "COMPONENTS"}:
        return f"HKEY_LOCAL_MACHINE\\{name}"
    return name


def registry_hive_path_hint(path: Path) -> str:
    parts = [part.lower() for part in path.parts]
    if "system32" in parts and "config" in parts:
        return "system-config"
    if path.name.upper() in {"NTUSER.DAT", "USRCLASS.DAT"}:
        return "user-profile"
    return "registry-hive-candidate"


REGISTRY_NATIVE_HIVE_NAMES = REGISTRY_HIVE_NAMES | {"DRIVERS", "ELAM", "BBI", "BCD-TEMPLATE", "USERDIFF"}
REGISTRY_MACHINE_MOUNTS = {
    "SYSTEM": "HKLM\\SYSTEM",
    "SOFTWARE": "HKLM\\SOFTWARE",
    "SAM": "HKLM\\SAM",
    "SECURITY": "HKLM\\SECURITY",
    "COMPONENTS": "HKLM\\COMPONENTS",
    "DRIVERS": "HKLM\\DRIVERS",
    "ELAM": "HKLM\\ELAM",
    "BBI": "HKLM\\BBI",
    "BCD-TEMPLATE": "HKLM\\BCD-Template",
    "USERDIFF": "HKLM\\USERDIFF",
    "DEFAULT": "HKU\\.DEFAULT",
}
REGISTRY_SID_PATTERN = re.compile(r"^S-1-\d+(?:-\d+)+$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Hive mount resolution (HKLM\SYSTEM, HKU\<SID>, HKU\<SID>_Classes ...).
# ---------------------------------------------------------------------------


def find_child_case_insensitive(directory: Path, *names: str) -> Path | None:
    current = directory
    for name in names:
        try:
            match = next((child for child in current.iterdir() if child.name.casefold() == name.casefold()), None)
        except OSError:
            return None
        if match is None:
            return None
        current = match
    return current


def registry_root_key_name(path: Path) -> str:
    hive = NativeRegistryHive.open(path)
    if hive is None:
        return ""
    try:
        root = hive.root
        return str(root.name) if root is not None else ""
    finally:
        hive.close()


class RegistryCollectionContext:
    """Per-collection cache: profile folder -> SID (UsrClass root name / ProfileList)."""

    def __init__(self, root: Path | None) -> None:
        self.root = root
        self._profile_lists: dict[Path, dict[str, str]] = {}

    def _profile_list_sids(self, volume: Path) -> dict[str, str]:
        """Profile folder -> SID of the installation below ``volume`` (the folder that holds ``Users``)."""
        sids = self._profile_lists.get(volume)
        if sids is not None:
            return sids
        sids = self._profile_lists[volume] = {}
        software = find_child_case_insensitive(volume, "Windows", "System32", "config", "SOFTWARE")
        if software is None or not software.is_file():
            return sids
        hive = NativeRegistryHive.open(software)
        if hive is None:
            return sids
        try:
            profile_list = hive.open_key(r"Microsoft\Windows NT\CurrentVersion\ProfileList")
            for key in hive.subkeys(profile_list) if profile_list is not None else []:
                value = hive.value(key, "ProfileImagePath")
                image = str(hive.value_data(value)) if value is not None else ""
                image = image.replace("/", "\\").rstrip("\\").casefold()
                folder = image.rsplit("\\", 1)[-1]
                if folder and REGISTRY_SID_PATTERN.match(str(key.name)):
                    relative = re.sub(r"^(?:[a-z]:|%systemdrive%)\\", "", image)
                    for label in (relative, folder):
                        if sids.setdefault(label, str(key.name)) != str(key.name):
                            sids[label] = ""  # WHY: more than one SID claims this path or basename, so the evidence names no single owner
        finally:
            hive.close()
        return sids

    def user_sid_for_hive(self, path: Path, root_name: str = "") -> tuple[str, str]:
        name = path.name.upper()
        if name == "USRCLASS.DAT":
            if root_name.lower().endswith("_classes") and REGISTRY_SID_PATTERN.match(root_name[: -len("_classes")]):
                return root_name[: -len("_classes")], "usrclass-root-key-name"
        elif name == "NTUSER.DAT":
            profile = path.parent
            usrclass = find_child_case_insensitive(profile, "AppData", "Local", "Microsoft", "Windows", "UsrClass.dat")
            if usrclass is not None and usrclass.is_file():
                classes_root = registry_root_key_name(usrclass)
                if classes_root.lower().endswith("_classes") and REGISTRY_SID_PATTERN.match(classes_root[:-8]):
                    return classes_root[:-8], "sibling-usrclass-root-key-name"
        else:
            return "", ""
        folder = registry_profile_folder(path)
        if self.root is None or not folder:
            return "", ""
        volume = path.parents[2 if name == "NTUSER.DAT" else 6]
        relative = f"users\\{folder}".casefold()
        profiles = self._profile_list_sids(volume)
        sid = profiles.get(relative, profiles.get(folder.casefold()))
        if sid is None and volume != self.root and not is_earlier_windows_path(path, self.root):
            profiles = self._profile_list_sids(self.root)
            sid = profiles.get(relative, profiles.get(folder.casefold()))
        return (sid, "software-profilelist") if sid else ("", "")


def registry_profile_folder(path: Path) -> str:
    """Profile folder name for Users\\<name>\\NTUSER.DAT or ...\\<name>\\AppData\\...\\UsrClass.dat."""
    parents = list(path.parents)
    index = 0 if path.name.upper() == "NTUSER.DAT" else 4
    if index and [part.name.casefold() for part in parents[:4]] != ["windows", "microsoft", "local", "appdata"]:
        return ""
    if len(parents) > index + 1 and parents[index + 1].name.casefold() == "users":
        return parents[index].name
    return ""


def registry_hive_mount(path: Path, hive: NativeRegistryHive, context: RegistryCollectionContext | None) -> dict[str, str]:
    """Logical mount for root-relative key paths; the root key name is never repeated."""
    root = hive.root
    root_name = str(root.name) if root is not None else ""
    upper = path.name.upper()
    sid, sid_source = ("", "")
    if upper in {"NTUSER.DAT", "USRCLASS.DAT"}:
        sid, sid_source = (context or RegistryCollectionContext(None)).user_sid_for_hive(path, root_name)
    if upper in REGISTRY_MACHINE_MOUNTS:
        mount = REGISTRY_MACHINE_MOUNTS[upper]
    elif upper == "NTUSER.DAT":
        profile = registry_profile_folder(path)
        mount = f"HKU\\{sid}" if sid else (f"HKU\\{profile}" if profile else "HKCU")
    elif upper == "USRCLASS.DAT":
        profile = registry_profile_folder(path)
        if sid:
            mount = f"HKU\\{sid}_Classes"
        else:
            mount = f"HKU\\{profile}_Classes" if profile else "HKCU\\Software\\Classes"
    else:
        mount = path.name
    return {"mount": mount, "user_sid": sid, "user_sid_source": sid_source, "root_key_name": root_name}
