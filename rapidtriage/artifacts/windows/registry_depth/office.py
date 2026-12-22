"""Office MRU lists and signed-in Office identities."""

from __future__ import annotations

import re
from collections.abc import Iterable

from .rows import DepthRow
from .sources import KeySource, KeyView
from .values import base_name, filetime_text, text, value_ci

OFFICE_MRU_KINDS = {"file mru": ("file", "최근 파일"), "place mru": ("place", "최근 폴더")}
OFFICE_ITEM = re.compile(r"^(?:\[F(?P<flags>[0-9A-Fa-f]+)\])?(?:\[T(?P<time>[0-9A-Fa-f]{1,16})\])?(?:\[O(?P<o>[0-9A-Fa-f]+)\])?\*(?P<path>.+)$")
OFFICE_VERSION = re.compile(r"^\d+\.\d+$")


def office_mru_rows(source: KeySource) -> Iterable[DepthRow]:
    office = source.key(r"Software\Microsoft\Office")
    for version in source.subkeys(office) if office is not None else []:
        if not OFFICE_VERSION.match(version.name):
            continue
        for application in source.subkeys(version):
            lists: list[tuple[KeyView, str]] = []
            for child in source.subkeys(application):
                lowered = child.name.casefold()
                if lowered in OFFICE_MRU_KINDS:
                    lists.append((child, ""))
                elif lowered == "user mru":
                    for account in source.subkeys(child):
                        lists.extend(
                            (grandchild, account.name)
                            for grandchild in source.subkeys(account)
                            if grandchild.name.casefold() in OFFICE_MRU_KINDS
                        )
            for mru, account in lists:
                yield from _office_items(mru, version.name, application.name, account)


def _office_items(mru: KeyView, version: str, application: str, account: str) -> Iterable[DepthRow]:
    kind, kind_label = OFFICE_MRU_KINDS[mru.name.casefold()]
    for name, value in mru.values.items():
        match = re.fullmatch(r"(?i)item (\d+)", name)
        if not match:
            continue
        raw = text(value)
        parsed = OFFICE_ITEM.match(raw)
        path = parsed.group("path") if parsed else raw
        ticks = int(parsed.group("time"), 16) if parsed and parsed.group("time") else 0
        opened = filetime_text(ticks) if ticks else ""
        number = int(match.group(1))
        yield DepthRow(
            "registry-office-mru",
            f"Office {kind_label}",
            mru,
            {
                "office_version": version,
                "application": application,
                "mru_kind": kind,
                "mru_kind_label": kind_label,
                "account_id": account,
                "item_number": number,
                "mru_position": number - 1,
                "file_path": path,
                "file_name": base_name(path) if kind == "file" else "",
                "last_opened_at": opened,
                "flags_hex": parsed.group("flags") if parsed and parsed.group("flags") else "",
                "raw_value": raw[:1000],
                "value_name": name,
            },
            timestamp=opened,
            timestamp_label="last_opened" if opened else "",
            preview=f"{application} {path}",
        )


OFFICE_PROVIDER_LABELS = {
    "adal": "회사·학교 계정(Entra ID/ADAL)",
    "liveid": "개인 Microsoft 계정(MSA)",
    "orgid": "회사 계정(OrgId)",
}


def office_identity_rows(source: KeySource) -> Iterable[DepthRow]:
    office = source.key(r"Software\Microsoft\Office")
    for version in source.subkeys(office) if office is not None else []:
        if not OFFICE_VERSION.match(version.name):
            continue
        identities = source.key(f"{version.rel}\\Common\\Identity\\Identities")
        for identity in source.subkeys(identities) if identities is not None else []:
            values = identity.values
            email = text(value_ci(values, "EmailAddress")).strip()
            provider = text(value_ci(values, "ProviderId")).strip()
            sign_in = text(value_ci(values, "SignInName")).strip()
            if not (email or sign_in or provider):
                continue
            yield DepthRow(
                artifact_type="office-identity",
                label="Office 연결 계정",
                view=identity,
                fields={
                    "office_version": version.name,
                    "identity_id": identity.name,
                    "email_address": email,
                    "sign_in_name": sign_in,
                    "friendly_name": text(value_ci(values, "FriendlyName")).strip(),
                    "provider_id": provider,
                    "provider_label": OFFICE_PROVIDER_LABELS.get(provider.casefold(), provider),
                    "tenant_id": text(value_ci(values, "TenantId")).strip(),
                    "identity_provider": text(value_ci(values, "IdP")).strip(),
                    "evidence_note": "Office에 로그인한 계정(회사·개인). 시각은 계정 키 마지막 기록입니다.",
                },
                timestamp=identity.last_written,
                timestamp_label="last_written" if identity.last_written else "",
                preview=f"{email or sign_in} ({OFFICE_PROVIDER_LABELS.get(provider.casefold(), provider) or '-'})",
            )
