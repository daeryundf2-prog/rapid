"""NetworkList and WLAN profiles, network shares and mapped drives."""

from __future__ import annotations

from collections.abc import Iterable

from .constants import EXPLORER, NETWORKLIST
from .rows import DepthRow, last_written_row
from .sources import KeySource, KeyView
from .values import (
    as_bytes,
    as_int,
    mac_text,
    mru_order,
    systemtime_text,
    text,
    unc_host,
)

NETWORK_CATEGORY_LABELS = {0: "공용(Public)", 1: "개인(Private)", 2: "도메인(Domain)"}
NETWORK_NAME_TYPE_LABELS = {6: "유선", 23: "VPN", 71: "무선(Wi-Fi)", 243: "모바일 광대역"}
SHARE_SOURCE_LABELS = {
    "mountpoints2": "MountPoints2(탐색기 마운트 이력)",
    "map-network-drive-mru": "네트워크 드라이브 연결 MRU",
    "network-drive": "매핑 드라이브(Network\\<드라이브>)",
}
SHARE_KIND_LABELS = {
    "network-share": "네트워크 공유",
    "volume-guid": "볼륨 GUID",
    "drive-letter": "드라이브 문자",
    "other": "기타",
}


def network_profile_rows(source: KeySource) -> Iterable[DepthRow]:
    signatures: dict[str, tuple[str, KeyView]] = {}
    for scope in ("Managed", "Unmanaged"):
        parent = source.key(f"{NETWORKLIST}\\Signatures\\{scope}")
        for signature in source.subkeys(parent) if parent is not None else []:
            guid = text(signature.values.get("ProfileGuid")).strip().casefold()
            if guid:
                signatures.setdefault(guid, (scope, signature))
    profiles = source.key(f"{NETWORKLIST}\\Profiles")
    seen: set[str] = set()
    for profile in source.subkeys(profiles) if profiles is not None else []:
        guid = profile.name.casefold()
        seen.add(guid)
        scope, signature = signatures.get(guid, ("", None))
        yield from _network_profile(profile, profile.name, scope, signature)
    for guid, (scope, signature) in sorted(signatures.items()):
        if guid not in seen:  # signature whose profile key is gone (deleted profile)
            yield from _network_profile(signature, text(signature.values.get("ProfileGuid")), scope, signature, orphan=True)


def _network_profile(
    view: KeyView, guid: str, scope: str, signature: KeyView | None, *, orphan: bool = False
) -> Iterable[DepthRow]:
    values = view.values if not orphan else {}
    sig = signature.values if signature is not None else {}
    category = as_int(values.get("Category"))
    name_type = as_int(values.get("NameType"))
    managed = as_int(values.get("Managed"))
    first = systemtime_text(values.get("DateCreated"))
    last = systemtime_text(values.get("DateLastConnected"))
    name = text(values.get("ProfileName")) or text(sig.get("FirstNetwork")) or text(sig.get("Description"))
    fields: dict[str, object] = {
        "profile_guid": guid,
        "profile_name": name,
        "description": text(values.get("Description")) or text(sig.get("Description")),
        "first_connected_at": first,
        "last_connected_at": last,
        "connection_time_zone": "local-unknown",
        "category": category,
        "category_label": NETWORK_CATEGORY_LABELS.get(category, "") if category is not None else "",
        "name_type": name_type,
        "name_type_label": NETWORK_NAME_TYPE_LABELS.get(name_type, "") if name_type is not None else "",
        "managed": bool(managed) if managed is not None else (scope == "Managed" if scope else None),
        "signature_scope": scope,
        "gateway_mac": mac_text(sig.get("DefaultGatewayMac")),
        "dns_suffix": text(sig.get("DnsSuffix")),
        "first_network": text(sig.get("FirstNetwork")),
        "signature_source": as_int(sig.get("Source")),
        "signature_key": signature.rel if signature is not None else "",
        "profile_key_missing": orphan,
        "timestamp_semantics": "DateCreated/DateLastConnected는 SYSTEMTIME 현지 시각입니다(시간대 표시 없음).",
    }
    yield DepthRow(
        "registry-network-profile",
        "네트워크 프로필(NetworkList)",
        view,
        fields,
        timestamp=last or first,
        timestamp_label="last_connected" if last else ("first_connected" if first else ""),
        timestamp_timezone="local-unknown",
        preview=f"{name} ({fields['name_type_label'] or '종류 미상'}) 마지막 연결 {last or '-'}",
    )
    if name_type == 71 and not orphan:
        yield DepthRow(
            "registry-wlan-profile",
            "무선 연결 이력(NetworkList)",
            view,
            {
                "ssid": name,
                "profile_guid": guid,
                "source_kind": "networklist-wireless",
                "source_kind_label": "NetworkList 무선 프로필",
                "first_connected_at": first,
                "last_connected_at": last,
                "connection_time_zone": "local-unknown",
                "gateway_mac": fields["gateway_mac"],
                "dns_suffix": fields["dns_suffix"],
                "category_label": fields["category_label"],
                "interface_guid": "",
                "profile_index": None,
            },
            timestamp=last or first,
            timestamp_label="last_connected" if last else ("first_connected" if first else ""),
            timestamp_timezone="local-unknown",
            preview=f"Wi-Fi {name} 마지막 연결 {last or '-'}",
        )


def channel_hints_ssid(raw: object) -> dict[str, str]:
    """SSID of ``MetaData\\Channel Hints`` (DWORD length + SSID bytes): text, guessed encoding and the bytes as hex.

    An SSID is up to 32 bytes without a declared encoding (IEEE 802.11). Korean routers can send CP949 names.
    """
    data = as_bytes(raw)
    length = int.from_bytes(data[:4], "little")
    ssid = data[4 : 4 + length] if 0 < length <= 32 and len(data) >= 4 + length else b""
    for encoding in ("utf-8", "cp949", "latin-1") if ssid else ():
        try:
            return {"ssid": ssid.decode(encoding), "ssid_encoding": encoding, "ssid_hex": ssid.hex()}
        except UnicodeDecodeError:
            continue
    return {"ssid": "", "ssid_encoding": "", "ssid_hex": ""}


def network_card_rows(source: KeySource) -> Iterable[DepthRow]:
    """``NetworkCards``: the cards Windows has set up, with the interface GUID that the TCP/IP settings of the SYSTEM hive use."""
    cards = source.key(r"Microsoft\Windows NT\CurrentVersion\NetworkCards")
    for card in source.subkeys(cards) if cards is not None else []:
        description = text(card.values.get("Description")).strip()
        guid = text(card.values.get("ServiceName")).strip()
        yield last_written_row(
            "registry-network-card",
            "네트워크 카드(NetworkCards)",
            card,
            {
                "card_description": description,
                "interface_guid": guid,
                "card_number": card.name,
                "evidence_note": "시각은 카드 키의 마지막 기록입니다. 카드를 설치하거나 다시 꽂을 때 바뀝니다.",
            },
            preview=f"{description} {guid}".strip(),
        )


def wlan_profile_rows(source: KeySource) -> Iterable[DepthRow]:
    interfaces = source.key(r"Microsoft\WlanSvc\Interfaces")
    for interface in source.subkeys(interfaces) if interfaces is not None else []:
        profiles = source.key(f"{interface.rel}\\Profiles")
        for profile in source.subkeys(profiles) if profiles is not None else []:
            metadata = source.key(f"{profile.rel}\\MetaData")
            meta = metadata.values if metadata is not None else {}
            hint = channel_hints_ssid(meta.get("Channel Hints"))
            ssid = hint["ssid"]
            yield last_written_row(
                "registry-wlan-profile",
                "무선 프로필(WlanSvc)",
                profile,
                {
                    **hint,
                    "ssid_source": "channel-hints" if ssid else "",
                    "profile_guid": profile.name,
                    "interface_guid": interface.name,
                    "profile_index": as_int(profile.values.get("ProfileIndex")),
                    "source_kind": "wlansvc-profile",
                    "source_kind_label": "WlanSvc 프로필 키",
                    "metadata_value_names": sorted(meta)[:20],
                    "first_connected_at": "",
                    "last_connected_at": "",
                },
                preview=f"Wi-Fi {ssid or profile.name}",
            )


def network_share_rows(source: KeySource) -> Iterable[DepthRow]:
    mount_points = source.key(f"{EXPLORER}\\MountPoints2")
    for entry in source.subkeys(mount_points) if mount_points is not None else []:
        name = entry.name
        if name.startswith("##"):
            kind, share = "network-share", "\\\\" + name[2:].replace("#", "\\")
        elif name.startswith("{"):
            kind, share = "volume-guid", name
        elif len(name) == 1 and name.isalpha():
            kind, share = "drive-letter", f"{name.upper()}:"
        else:
            kind, share = "other", name
        yield last_written_row(
            "registry-network-share",
            "네트워크 공유·마운트(MountPoints2)",
            entry,
            {
                "share_path": share,
                "share_server": unc_host(share),
                "share_kind": kind,
                "share_kind_label": SHARE_KIND_LABELS[kind],
                "is_network": kind == "network-share",
                "source_kind": "mountpoints2",
                "source_kind_label": SHARE_SOURCE_LABELS["mountpoints2"],
                "mount_label": text(entry.values.get("_LabelFromReg")) or text(entry.values.get("_LabelFromDesktopINI")),
                "drive_letter": share if kind == "drive-letter" else "",
                "mru_position": None,
            },
            preview=share,
        )
    mru = source.key(f"{EXPLORER}\\Map Network Drive MRU")
    if mru is not None:
        order = mru_order(mru.values)
        for name, value in sorted(mru.values.items()):
            if name in {"MRUList", "MRUListEx"} or not name:
                continue
            share = text(value).strip()
            position = order.get(name)
            head = position == 0
            yield DepthRow(
                "registry-network-share",
                "네트워크 드라이브 연결 MRU",
                mru,
                {
                    "share_path": share,
                    "share_server": unc_host(share),
                    "share_kind": "network-share",
                    "share_kind_label": SHARE_KIND_LABELS["network-share"],
                    "is_network": True,
                    "source_kind": "map-network-drive-mru",
                    "source_kind_label": SHARE_SOURCE_LABELS["map-network-drive-mru"],
                    "value_name": name,
                    "mru_position": position,
                    "drive_letter": "",
                    "timestamp_semantics": "키 최종 수정 시각은 MRU 최상위(0번) 항목에만 해당합니다.",
                },
                timestamp=mru.last_written if head else "",
                timestamp_label="last_written_mru_head" if head and mru.last_written else "",
                preview=share,
            )
    network = source.key("Network")
    for drive in source.subkeys(network) if network is not None else []:
        remote = text(drive.values.get("RemotePath"))
        yield last_written_row(
            "registry-network-share",
            "매핑 드라이브(Network)",
            drive,
            {
                "share_path": remote,
                "share_server": unc_host(remote),
                "share_kind": "network-share",
                "share_kind_label": SHARE_KIND_LABELS["network-share"],
                "is_network": True,
                "source_kind": "network-drive",
                "source_kind_label": SHARE_SOURCE_LABELS["network-drive"],
                "drive_letter": f"{drive.name.upper()}:",
                "username": text(drive.values.get("UserName")),
                "provider_name": text(drive.values.get("ProviderName")),
                "connection_type": as_int(drive.values.get("ConnectionType")),
                "mru_position": None,
            },
            preview=f"{drive.name.upper()}: → {remote}",
        )
