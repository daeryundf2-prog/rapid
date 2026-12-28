"""Presence of Credentials, Vault and Protect files; contents are never decoded."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from ....core.evidence_volumes import windows_volumes
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._coverage import isolated_rows
from ..common import collect_user_homes
from .values import (
    APPDATA_LOCAL,
    APPDATA_ROAMING,
    _is_guid,
    base_details,
    file_size,
    folder_entries,
    make_record,
)

CREDENTIAL_ROOTS: tuple[tuple[tuple[str, ...], str, str], ...] = (
    ((*APPDATA_ROAMING, "Microsoft", "Credentials"), "credential-file", "자격 증명 파일(Credentials)"),
    ((*APPDATA_LOCAL, "Microsoft", "Credentials"), "credential-file", "자격 증명 파일(Credentials)"),
    ((*APPDATA_ROAMING, "Microsoft", "Vault"), "vault", "자격 증명 보관소(Vault)"),
    ((*APPDATA_LOCAL, "Microsoft", "Vault"), "vault", "자격 증명 보관소(Vault)"),
    ((*APPDATA_ROAMING, "Microsoft", "Protect"), "protect", "DPAPI 마스터 키(Protect)"),
)
SYSTEM_PROFILE_HOMES = (
    ("Windows", "System32", "config", "systemprofile"),
    ("Windows", "ServiceProfiles", "LocalService"),
    ("Windows", "ServiceProfiles", "NetworkService"),
)
SYSTEM_CREDENTIAL_ROOTS: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("ProgramData", "Microsoft", "Vault"), "vault", "자격 증명 보관소(Vault, 시스템)"),
    (("Windows", "System32", "Microsoft", "Protect"), "protect", "DPAPI 마스터 키(Protect, 시스템)"),
)
VAULT_SUFFIX_KINDS = {".vcrd": ("vault-credential", "보관소 자격 증명(.vcrd)"), ".vpol": ("vault-policy", "보관소 정책(.vpol)"), ".vsch": ("vault-schema", "보관소 스키마(.vsch)")}
SID_PATTERN = re.compile(r"^S-1-\d+(?:-\d+)+$", re.IGNORECASE)



def _credential_entries(base: Path, family: str) -> Iterator[tuple[Path, str, str, str]]:
    """``(file, store kind, sid, container guid)`` under one Credentials/Vault/Protect root."""
    if family == "credential-file":
        for path in folder_entries(base):
            if path.is_file():
                yield path, "credential-file", "", ""
    elif family == "vault":
        for container in folder_entries(base):
            if not container.is_dir():
                continue
            for path in folder_entries(container):
                if path.is_file():
                    yield path, VAULT_SUFFIX_KINDS.get(path.suffix.lower(), ("vault-other", ""))[0], "", container.name
    else:
        for entry in folder_entries(base):
            if entry.is_file():
                yield entry, "dpapi-credhist" if entry.name.upper() == "CREDHIST" else "protect-other", "", ""
            elif entry.is_dir() and SID_PATTERN.match(entry.name):
                for path in sorted(entry.rglob("*"), key=lambda item: str(item).lower()):
                    if not path.is_file():
                        continue
                    kind = "dpapi-preferred" if path.name.lower() == "preferred" else "dpapi-master-key"
                    yield path, kind, entry.name, ""


CREDENTIAL_KIND_LABELS = {
    "credential-file": "자격 증명 파일",
    "vault-credential": "보관소 자격 증명(.vcrd)",
    "vault-policy": "보관소 정책(.vpol)",
    "vault-schema": "보관소 스키마(.vsch)",
    "vault-other": "보관소 기타 파일",
    "dpapi-master-key": "DPAPI 마스터 키",
    "dpapi-preferred": "DPAPI 기본 마스터 키 지정(Preferred)",
    "dpapi-credhist": "DPAPI 자격 증명 기록(CREDHIST)",
    "protect-other": "Protect 기타 파일",
}


def collect_credential_store_presence(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    yield from collect_user_homes(
        provider, root, lambda home: _credential_home_rows(home, home.name, CREDENTIAL_ROOTS, provider)
    )
    for volume in windows_volumes(root):
        for parts in SYSTEM_PROFILE_HOMES:
            yield from _credential_home_rows(volume.path.joinpath(*parts), parts[-1], CREDENTIAL_ROOTS, provider)
        yield from _credential_home_rows(volume.path, "(시스템)", SYSTEM_CREDENTIAL_ROOTS, provider)


def _credential_home_rows(
    home: Path, owner: str, roots: tuple[tuple[tuple[str, ...], str, str], ...], provider: str
) -> Iterable[ArtifactRecord]:
    for parts, family, family_label in roots:
        base = home.joinpath(*parts)
        yield from isolated_rows(
            provider,
            base,
            lambda base=base, family=family, family_label=family_label: _credential_rows(
                base, provider, owner, family, family_label
            ),
            subject_ko="자격 증명 폴더를",
        )


def _credential_rows(base: Path, provider: str, owner: str, family: str, family_label: str) -> Iterable[ArtifactRecord]:
    if base.is_dir():
        for path, kind, sid, container in _credential_entries(base, family):
            size = file_size(path)
            details = base_details(path, source_format="windows-credential-store", recovery_method="inventory")
            guid = path.name if _is_guid(path.name) or re.fullmatch(r"[0-9A-Fa-f]{32}", path.name) else ""
            details.update(
                {
                    "user": owner,
                    "store_family": family,
                    "store_family_label": family_label,
                    "store_kind": kind,
                    "store_kind_label": CREDENTIAL_KIND_LABELS.get(kind, kind),
                    "file_name": path.name,
                    "file_guid": guid,
                    "vault_guid": container,
                    "user_sid": sid,
                    "file_size": size,
                    **file_modified(path).fields("source_file_mtime"),
                    "contents_stored": False,
                    "dpapi_decrypted": False,
                    "label": "Windows 저장된 자격 증명(존재만)",
                    "evidence_note": "정책상 DPAPI 복호와 blob 내용 해석은 하지 않습니다. 존재·크기·위치·GUID만 기록합니다.",
                    "raw_preview": f"{owner} {CREDENTIAL_KIND_LABELS.get(kind, kind)} {path.name} ({size or 0} bytes)",
                }
            )
            yield make_record(provider, "credential-store-presence", path, details)
