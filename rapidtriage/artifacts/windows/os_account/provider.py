"""The Windows account provider: user profiles, .reg exports and SAM hives."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from pathlib import Path

from ....core.evidence_volumes import windows_root_notes, windows_volumes
from ....core.extraction_failures import is_extracted_copy
from ....core.models import ArtifactRecord
from ..._coverage import collect_homes, unreadable_path_record
from ..._shared import file_hashes, hashed_source_or_refusal
from ..._walk import iter_evidence_paths
from .account_records import build_account_lifecycle_records
from .constants import (
    ACCOUNT_HINT_KEYS,
    PARSER_VERSION,
    PROVIDER_NAME,
    REGISTRY_EXPORT_EXT,
    USER_PROFILE_ROOT,
)
from .keys import account_type_hint
from .principals import normalized_group_memberships
from .reg_hints import parse_registry_hints
from .sam_candidates import collect_sam_hive_candidates
from .system_security_records import build_system_security_records
from .values import decode_reg_export


class WindowsOsAccountProvider:
    name = PROVIDER_NAME
    collector_kind = "windows-os-account"
    description = "Windows OS and account summary artifacts"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = windows_root_notes(root)
        for volume in windows_volumes(root):
            yield from collect_user_profiles(volume.path)
        yield from collect_registry_export_hints(root)
        yield from collect_sam_hive_candidates(root)


def collect_user_profiles(root: Path) -> Iterable[ArtifactRecord]:
    # WHY: Windows 2000 and XP, and copies of their evidence, keep the profiles in this folder.
    folders = (root / name for name in (USER_PROFILE_ROOT, "Documents and Settings"))
    users_root = next((folder for folder in folders if folder.is_dir()), None)
    if users_root is None:
        return
    ignored = {"all users", "default", "default user", "public", "desktop.ini"}
    yield from collect_homes(
        PROVIDER_NAME,
        users_root,
        lambda: sorted(
            (path for path in users_root.iterdir() if path.name.lower() not in ignored), key=lambda item: item.name.lower()
        ),
        collect_user_profile,
    )


def collect_user_profile(path: Path) -> Iterable[ArtifactRecord]:
    ntuser = path / "NTUSER.DAT"
    usrclass = path / "AppData" / "Local" / "Microsoft" / "Windows" / "UsrClass.dat"
    details = {
        "parser": "windows-user-profile-inventory",
        "parser_version": PARSER_VERSION,
        "coverage_status": "parsed",
        "reportability": "triage",
        "source_path": str(path.resolve()),
        "user_name": path.name,
        "profile_path": str(path.resolve()),
        # WHY: the extraction restores the times of files only; a copied folder has the day of the analysis, not an evidence time.
        "profile_modified_at": ""
        if is_extracted_copy(path)
        else dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc).isoformat(),
    }
    refusals: list[ArtifactRecord] = []
    for name, hive in (("ntuser_dat", ntuser), ("usrclass_dat", usrclass)):
        try:
            present = hive.is_file()
            details[f"{name}_present"] = present
            details[f"{name}_hashes"] = file_hashes(hive) if present else {}
        except OSError as exc:
            details.setdefault(f"{name}_present", None)
            details[f"{name}_hashes"] = {}
            refusals.append(unreadable_path_record(PROVIDER_NAME, hive, exc, subject_ko="사용자 레지스트리 하이브를"))
    details["account_type_hint"] = account_type_hint(path.name)
    yield ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-user-profile",
        path=str(path.resolve()),
        supported=True,
        details=details,
    )
    yield from refusals


def collect_registry_export_hints(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted(iter_evidence_paths(root, f"*{REGISTRY_EXPORT_EXT}"), key=lambda item: str(item).lower()):
        source = hashed_source_or_refusal(PROVIDER_NAME, path, algorithms=("sha256",))
        if isinstance(source, ArtifactRecord):
            yield source
            continue
        raw, source_hashes = source.read(), source.hashes
        text = decode_reg_export(raw)
        if not any(hint.lower() in text.lower() for hint in ACCOUNT_HINT_KEYS):
            continue
        hints = parse_registry_hints(text)
        if not any(hints.values()):
            continue
        details = {
            "parser": "windows-os-account-reg-export",
            "parser_version": PARSER_VERSION,
            "coverage_status": "mapped",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "reg",
            "source_hashes": source_hashes,
            "computer_names": sorted(hints["computer_names"]),
            "time_zones": sorted(hints["time_zones"]),
            "profile_sids": sorted(hints["profile_sids"]),
            "unresolved_profile_keys": [
                {"key": key, "reason": reason} for key, reason in sorted(hints["unresolved_profile_keys"].items())
            ],
            "admin_group_hints": sorted(hints["admin_group_hints"]),
            "last_boot_times": sorted(hints["last_boot_times"]),
            "shutdown_times": sorted(hints["shutdown_times"]),
            "current_control_sets": sorted(hints["current_control_sets"]),
            "service_count": len(hints["services"]),
            "mounted_device_count": len(hints["mounted_devices"]),
            "lsa_secret_count": len(hints["lsa_policy_locations"]),
            "privilege_assignment_count": len(hints["privilege_assignments"]),
            "group_membership_hint_count": len(hints["group_memberships"]),
            "group_membership_hints": normalized_group_memberships(hints["group_memberships"]),
            "account_lifecycle_hints": sorted(
                hints["account_lifecycle_hints"].values(),
                key=lambda item: (str(item.get("user_name") or ""), str(item.get("rid") or "")),
            ),
            **({"undecoded_values": hints["undecoded_values"]} if hints["undecoded_values"] else {}),
            "raw_preview": text[:2000],
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="windows-os-account-summary",
            path=str(path.resolve()),
            supported=True,
            details=details,
        )
        for record in build_system_security_records(path, hints, source_hashes):
            yield record
        for record in build_account_lifecycle_records(path, hints, source_hashes):
            yield record
