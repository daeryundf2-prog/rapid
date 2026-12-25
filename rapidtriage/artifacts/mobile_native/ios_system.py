"""Known Wi-Fi networks, Bluetooth devices, accounts and the app installation log of iOS."""

from __future__ import annotations

import datetime as dt
import plistlib
import re
from collections.abc import Iterator, Mapping

from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from ...core.models import ArtifactRecord
from .._shared import PLIST_READ_ERRORS
from .reader import Database, SourceFile, UnknownSchemaError, filled, integer, text_of
from .times import TimeCell, apple_time, plist_time, unix_time

_MONTHS = {name: number for number, name in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
_LOG_TIME = re.compile(r"\w{3} (\w{3}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (\d{4})\b")
_LOG_EVENTS = (
    ("app-installed", "installed", re.compile(r"Install [Ss]uccessful for \((?P<kind>[A-Za-z]+):(?P<app>[^)]*)\)")),
    ("app-uninstalled", "uninstalled", re.compile(r"Uninstalling identifier (?P<app>\S+)")),
    ("app-container-removed", "uninstalled", re.compile(r"Destroying container (?:with identifier )?(?P<app>\S+) (?:with persona \S+ )?at ")),
)


def _plist(source: SourceFile) -> Mapping[str, object]:
    try:
        value = plistlib.loads(source.read_bytes("plist"))
    except PLIST_READ_ERRORS as exc:
        if isinstance(exc, OSError):
            raise
        raise ValueError(f"plist: {exc}") from exc
    if not isinstance(value, Mapping):
        raise UnknownSchemaError("plist 사전")
    return value


def _address(value: object) -> str:
    text = text_of(value)
    return ":".join(part.zfill(2) for part in text.split(":")) if text.count(":") == 5 else text


def ios_wifi(source: SourceFile) -> Iterator[ArtifactRecord]:
    """``com.apple.wifi.known-networks.plist`` (iOS 14 and later) or the list in ``com.apple.wifi.plist``."""
    plist = _plist(source)
    listed = plist.get("List of known networks")
    if isinstance(listed, list):
        for index, network in enumerate(listed):
            if isinstance(network, Mapping):
                yield _network(
                    source, "List of known networks", index, network, name=network.get("SSID_STR") or network.get("SSID"),
                    joined=("lastJoined", "lastAutoJoined"), added="addedAt", updated="lastUpdated", points="networkKnownBSSListKey", roamed="lastRoamed",
                )  # fmt: skip
        return
    known = [(key, value) for key, value in plist.items() if key.startswith("wifi.network.") and isinstance(value, Mapping)]
    if not known and source.source.path.name.lower() == "com.apple.wifi.plist":
        return  # WHY: format: settings of an iPhone that keeps its networks in the newer file
    if not known and plist:
        raise UnknownSchemaError("wifi.network.*")
    for index, (key, network) in enumerate(known):
        yield _network(
            source, key, index, network, name=network.get("SSID") or key.removeprefix("wifi.network.ssid."),
            joined=("JoinedByUserAt", "JoinedBySystemAt"), added="AddedAt", updated="UpdatedAt", points="BSSList", roamed="LastAssociatedAt",
        )  # fmt: skip


def _network(
    source: SourceFile, table: str, index: int, network: Mapping[str, object], *, name: object, joined: tuple[str, str], added: str, updated: str,
    points: str, roamed: str,
) -> ArtifactRecord:  # fmt: skip
    by_user, by_system = (plist_time(network.get(key)) for key in joined)
    latest, column = max((by_user, joined[0]), (by_system, joined[1]), key=lambda item: item[0].iso)
    first, changed = plist_time(network.get(added)), plist_time(network.get(updated))
    kind = "last-connected"
    if not latest.iso:
        latest, column, kind = first, added, "added"
    stations = []
    for point in network.get(points) or () if isinstance(network.get(points), list) else ():
        if isinstance(point, Mapping):
            stations.append(
                filled({
                    "bssid": _address(point.get("BSSID")),
                    "last_associated_at": plist_time(point.get(roamed)).iso,
                    "latitude": point.get("LocationLatitude") or point.get("networkLocnLat"),
                    "longitude": point.get("LocationLongitude") or point.get("networkLocnLong"),
                })
            )  # fmt: skip
    return source.row(
        "mobile-wifi",
        table=table,
        row_id=index,
        time=latest,
        time_column=column,
        time_kind=kind,
        event_type="wifi-network",
        relation="saved",
        ssid=text_of(name),
        bssid=_address(network.get("BSSID")) or next((str(item["bssid"]) for item in stations if item.get("bssid")), ""),
        security=text_of(network.get("SupportedSecurityTypes") or network.get("SecurityMode")) or None,
        joined_by_user_at=by_user.iso or None,
        joined_by_system_at=by_system.iso or None,
        added_at=first.iso or None,
        updated_at=changed.iso or None,
        hidden_ssid=bool(network.get("Hidden") or network.get("HIDDEN_NETWORK")),
        access_points=stations or None,
        time_basis_ko=f"{joined[0]}·{joined[1]} 값입니다. 앞의 것은 사용자가, 뒤의 것은 휴대폰이 스스로 접속한 때로 이름 붙어 있으나 애플이 뜻을 공개하지 않았습니다.",
    )


def ios_bluetooth(source: SourceFile) -> Iterator[ArtifactRecord]:
    """``com.apple.MobileBluetooth.devices.plist``: classic devices this iPhone keeps."""
    devices = {key: value for key, value in _plist(source).items() if isinstance(value, Mapping)}
    for index, (address, device) in enumerate(devices.items()):
        # WHY: LastSeenTime is written from the local clock as if it were UTC (compared with knowledgeC in iLEAPP
        # bluetoothPairedReg.py), so it is a wall clock without a zone.
        seen = unix_time(device.get("LastSeenTime"), "s")
        record = source.row(
            "mobile-bluetooth",
            table="devices",
            row_id=address,
            time=seen._replace(iso=seen.iso.removesuffix("+00:00")) if seen.iso else seen,
            time_column="LastSeenTime",
            time_kind="last-seen",
            event_type="bluetooth-device",
            device_index=index,
            device_name=text_of(device.get("Name") or device.get("UserNameKey") or device.get("DefaultName")),
            default_name=text_of(device.get("DefaultName")) or None,
            address=address.upper(),
            relation="known",
            limitation_ko="목록에 있다는 것만으로 짝지었거나 연결했다고 단정할 수 없습니다. 마지막으로 본 시각은 휴대폰의 현지 시각으로 저장되며 시간대는 기록에 없습니다.",
            raw_fields=filled({key: device.get(key) for key in ("DeviceIdProduct", "DeviceIdVendor", "DeviceClass")}),
        )
        if seen.iso:
            record.details["timestamp_timezone"] = UNDECLARED_WALL_CLOCK_TIMEZONE
        yield record


def ios_bluetooth_le(db: Database) -> Iterator[ArtifactRecord]:
    table = "PairedDevices" if db.has("PairedDevices") else "OtherDevices"
    db.require(table)
    paired = table == "PairedDevices"
    for row in db.select(table, ("Uuid", "Name", "Address", "ResolvedAddress", "LastSeenTime", "LastConnectionTime")):
        kind, _, address = (text_of(row["ResolvedAddress"]) or text_of(row["Address"])).rpartition(" ")
        yield db.row(
            "mobile-bluetooth",
            table=table,
            row_id=row["rowid"],
            event_type="bluetooth-device",
            device_name=text_of(row["Name"]),
            address=address.upper(),
            address_type=kind or None,
            device_uuid=text_of(row["Uuid"]),
            relation="paired" if paired else "seen",
            limitation_ko=(None if paired else "주변에서 신호를 받은 기기이며 연결했다는 뜻이 아닙니다. ") or "시각 값의 단위가 공개돼 있지 않아 원본 숫자로만 남겼습니다.",
            raw_fields=filled({key: row[key] for key in ("LastSeenTime", "LastConnectionTime")}),
        )


def ios_accounts(db: Database) -> Iterator[ArtifactRecord]:
    db.require("ZACCOUNT")
    types = {row["Z_PK"]: row for row in db.select("ZACCOUNTTYPE", ("Z_PK", "ZACCOUNTTYPEDESCRIPTION", "ZIDENTIFIER"))}
    columns = ("Z_PK", "ZACCOUNTTYPE", "ZUSERNAME", "ZACCOUNTDESCRIPTION", "ZIDENTIFIER", "ZDATE", "ZOWNINGBUNDLEID", "ZACTIVE", "ZPARENTACCOUNT")
    for row in db.select("ZACCOUNT", columns, needed=("ZACCOUNTTYPE", "ZUSERNAME")):
        kind = types.get(row["ZACCOUNTTYPE"], {})
        name = text_of(row["ZUSERNAME"])
        yield db.row(
            "mobile-account",
            table="ZACCOUNT",
            row_id=row["Z_PK"] if row["Z_PK"] is not None else row["rowid"],
            time=apple_time(row["ZDATE"]),
            time_column="ZDATE",
            time_kind="recorded",
            event_type="account",
            service=text_of(kind.get("ZACCOUNTTYPEDESCRIPTION")) or text_of(kind.get("ZIDENTIFIER")),
            account_type=text_of(kind.get("ZIDENTIFIER")),
            account_name=name,
            account_identifier=text_of(row["ZIDENTIFIER"]),
            account_description=text_of(row["ZACCOUNTDESCRIPTION"]) or None,
            owning_app=text_of(row["ZOWNINGBUNDLEID"]) or None,
            parent_account_row_id=integer(row["ZPARENTACCOUNT"]),
            risk_flags=["mobile-account"],
            limitation_ko="시각(ZDATE)이 계정을 넣은 때인지 고친 때인지는 공개돼 있지 않습니다.",
        )


def ios_install_log(source: SourceFile) -> Iterator[ArtifactRecord]:
    """``mobile_installation.log``: installs and removals. The log writes the local clock and names no time zone."""
    text = source.read_bytes("mobile-installation-log").decode("utf-8", "replace")
    known = False
    for number, line in enumerate(text.splitlines(), 1):
        match = _LOG_TIME.match(line)
        if match is None:
            continue
        known = True
        for event, kind, pattern in _LOG_EVENTS:
            found = pattern.search(line)
            if found is None:
                continue
            when = _wall_clock(match)
            record = source.row(
                "mobile-app",
                table="log",
                row_id=number,
                time=when,
                time_column="줄 앞의 시각",
                time_kind=kind,
                event_type=event,
                package=found["app"],
                app_name="",
                install_kind=found.groupdict().get("kind"),
                installed_at=when.iso if event == "app-installed" else "",
                deleted_state=None if event == "app-installed" else "deleted",
                log_line=line[:500],
                limitation_ko="로그의 시각은 휴대폰의 현지 시각이며 시간대가 적혀 있지 않습니다."
                + (" 앱 폴더를 지웠다는 기록으로, 앱 삭제나 갱신 때 남습니다." if event == "app-container-removed" else ""),
            )
            if when.iso:
                record.details["timestamp_timezone"] = UNDECLARED_WALL_CLOCK_TIMEZONE
                if event == "app-installed":
                    record.details["installed_at_timezone"] = UNDECLARED_WALL_CLOCK_TIMEZONE
            yield record
            break
    if not known and text.strip():
        raise UnknownSchemaError("설치 로그의 시각")


def _wall_clock(match: re.Match[str]) -> TimeCell:
    month, day, hour, minute, second, year = match.groups()
    try:
        moment = dt.datetime(int(year), _MONTHS[month], int(day), int(hour), int(minute), int(second), tzinfo=dt.timezone.utc)
    except (KeyError, ValueError):
        return TimeCell(raw=match[0], status="unreadable")
    # WHY: format: The log names no zone, so the text has none; UTC above only lets the calendar check the parts.
    return TimeCell(moment.replace(tzinfo=None).isoformat(), "local-wall-clock", match[0])
