"""Saved Wi-Fi networks (``WifiConfigStore.xml``) and Bluetooth devices (``bt_config.conf``) of Android."""

from __future__ import annotations

import re
from collections.abc import Iterator
from xml.etree import ElementTree as ET

from ...core.models import ArtifactRecord
from .android_xml import android_xml
from .reader import SourceFile, UnknownSchemaError, filled
from .times import TimeCell, unix_time

ADDRESS = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", re.IGNORECASE)
BOND_KEYS = ("LinkKey", "LE_KEY_PENC", "LE_KEY_LENC", "LE_KEY_PID")


def android_wifi(source: SourceFile) -> Iterator[ArtifactRecord]:
    root = android_xml(source.read_bytes("android-xml"))
    if root.tag != "WifiConfigStoreData":
        raise UnknownSchemaError("WifiConfigStoreData")
    keys: set[str] = set()
    for index, network in enumerate(root.iter("Network")):
        values: dict[str, str] = {}
        for item in network.iter():
            if name := item.get("name"):
                values.setdefault(name, item.get("value") if item.get("value") is not None else item.text or "")
        keys.add(values.get("ConfigKey", ""))
        choice = unix_time(values.get("ConnectChoiceTimeStamp"))
        connected = values.get("HasEverConnected")
        yield source.row(
            "mobile-wifi",
            table="Network",
            row_id=index,
            event_type="wifi-network",
            relation="saved",
            ssid=_ssid(values.get("SSID", "")),
            bssid=values.get("BSSID", ""),
            security=_security(values.get("ConfigKey", "")),
            # WHY: evidence privacy: the password itself is a secret; the row says only that the phone keeps one.
            password_stored=values.get("PreSharedKey", "") not in ("", "null") or any(key.startswith("WEPKeys") and value for key, value in values.items()),
            has_ever_connected={"true": True, "false": False}.get(connected or ""),
            hidden_ssid=values.get("HiddenSSID") == "true",
            random_mac_address=values.get("RandomizedMacAddress") or None,
            created_time_text=values.get("CreationTime") or None,
            creator_app=values.get("CreatorName") or None,
            connect_choice_at=choice.iso or None,
            limitation_ko="마지막으로 접속한 시각은 이 파일에 없습니다."
            + (" CreationTime은 연도와 시간대가 없는 글이라 시각으로 바꾸지 않았습니다." if values.get("CreationTime") else ""),
        )


    yield from _wifi_traces(source, root, keys)


def _wifi_traces(source: SourceFile, root: ET.Element, saved: set[str]) -> Iterator[ArtifactRecord]:
    """Names that stay in the file without a saved network: the random-address map, and lists of dismissed notices."""
    for index, entry in enumerate(root.findall("MacAddressMap/map/string")):
        key = entry.get("name", "")
        if key in saved:
            continue
        yield _trace(
            source, "MacAddressMap", index, _ssid(key[: key.rfind('"') + 1] if '"' in key else key), "random-address-only",
            "저장된 네트워크 목록에는 없고, 이 네트워크에 쓴 임의 MAC 주소만 남아 있습니다. 저장했다가 지운 네트워크로 보이며, 접속했는지와 그 시각은 기록에 없습니다.",
            security=_security(key), random_mac_address=entry.text or None,
        )  # fmt: skip
    for section in root:
        if not section.tag.startswith("OpenNetworkNotifier"):
            continue
        for index, entry in enumerate(section.iter("string")):
            yield _trace(source, section.tag, index, _ssid(entry.text or ""), "seen", "열린 네트워크 알림을 다시 띄우지 않을 이름 목록입니다. 주변에서 신호를 받았다는 뜻이며 접속 기록이 아닙니다.")


def _trace(source: SourceFile, table: str, index: int, ssid: str, relation: str, meaning: str, **values: object) -> ArtifactRecord:
    return source.row("mobile-wifi", table=table, row_id=index, event_type="wifi-network", ssid=ssid, relation=relation, limitation_ko=meaning, **values)


def _ssid(value: str) -> str:
    """A quoted name is text; an unquoted one is the hexadecimal bytes of a name that is not UTF-8."""
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def _security(config_key: str) -> str:
    """The part after the name in ``ConfigKey`` (``"name"WPA_PSK``)."""
    return config_key.rpartition('"')[2].strip("-") if '"' in config_key else ""


def android_bluetooth(source: SourceFile) -> Iterator[ArtifactRecord]:
    text = source.read_bytes("bt-config").decode("utf-8", "replace")
    sections: list[tuple[int, str, dict[str, str]]] = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            sections.append((number, line[1:-1], {}))
        elif "=" in line and sections:
            key, _, value = line.partition("=")
            sections[-1][2].setdefault(key.strip(), value.strip())
    if not sections:
        raise UnknownSchemaError("bt_config 구역")
    for number, name, values in sections:
        is_device = ADDRESS.fullmatch(name) is not None
        if not is_device and name != "Adapter":
            continue
        # WHY: format: AOSP btif_storage: time() when the stack last saved the device; neither the pairing nor a connection.
        saved = unix_time(values.get("Timestamp"), "s") if is_device else TimeCell()
        bonded = any(key in values for key in BOND_KEYS)
        yield source.row(
            "mobile-bluetooth",
            table=f"[{name}]",
            row_id=number,
            time=saved,
            time_column="Timestamp",
            time_kind="recorded",
            event_type="bluetooth-device" if is_device else "bluetooth-adapter",
            device_name=values.get("Name", "") or values.get("Aliase", ""),
            address=name.upper() if is_device else values.get("Address", "").upper(),
            relation="paired" if bonded else "known" if is_device else "this-phone",
            relation_basis_ko="연결 키가 남아 있어 짝지은 기기입니다." if bonded else None,
            link_key_stored=bonded if is_device else None,
            limitation_ko="시각은 블루투스 기능이 이 기기를 마지막으로 저장한 때이며, 짝지은 때나 연결한 때가 아닐 수 있습니다." if saved.iso else None,
            raw_fields=filled({key: values.get(key) for key in ("DevClass", "DevType", "Manufacturer", "Aliase")}),
        )
