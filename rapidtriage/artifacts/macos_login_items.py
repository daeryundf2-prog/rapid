"""macOS login and background items.

Sources: libyal dtformats, "Mac OS background item bookmark data format" (schemas 2 to 8, bookmark data) and
"Mac OS login item alias data format"; ``sfltool dumpbtm`` for the names of the type and disposition bits.
"""

from __future__ import annotations

import datetime as dt
import plistlib
import struct
from collections.abc import Iterator, Mapping
from pathlib import Path
from xml.parsers.expat import ExpatError

from ..core.models import ArtifactRecord
from ._coverage import failed_source_record
from ._shared import hashed_source_or_refusal
from .nskeyedarchiver import ArchiveError, cocoa_time, decode_archive

ARTIFACT_TYPE = "macos-login-item"
PARSER_VERSION = "macos-login-items-v1"
SYSTEM_STORE = ("private", "var", "db", "com.apple.backgroundtaskmanagement")
USER_AGENT_STORE = ("Library", "Application Support", "com.apple.backgroundtaskmanagementagent", "backgrounditems.btm")
USER_LOGIN_ITEMS = ("Library", "Preferences", "com.apple.loginitems.plist")
LOCAL_USERS = ("private", "var", "db", "dslocal", "nodes", "Default", "users")
MAX_FILE_BYTES = 64 * 1024 * 1024
HFS_EPOCH = dt.datetime(1904, 1, 1, tzinfo=dt.timezone.utc)
# WHY: format rule (membership.h, mbr_uid_to_uuid): an account without its own UUID gets this prefix and its user number.
UID_UUID_PREFIX = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA"
TYPE_BITS = {
    0x1: "user-item",
    0x2: "app",
    0x4: "login-item",
    0x8: "agent",
    0x10: "daemon",
    0x20: "developer",
    0x40: "spotlight",
    0x800: "quicklook",
    0x10000: "legacy",
    0x80000: "curated",
}
DISPOSITION_BITS = {0x1: "enabled", 0x2: "allowed", 0x4: "hidden", 0x8: "notified"}
PARSE_ERRORS = (ValueError, LookupError, AttributeError, TypeError, RecursionError, ExpatError, struct.error)


def bit_names(value: object, names: Mapping[int, str]) -> list[str]:
    if not isinstance(value, int):
        return []
    rest = value & ~sum(names)
    return [name for bit, name in names.items() if value & bit] + ([f"unknown:0x{rest:x}"] if rest else [])


def collect_user_login_items(home: Path, provider: str, *, user: str) -> Iterator[ArtifactRecord]:
    yield from _file_records(home.joinpath(*USER_AGENT_STORE), provider, user, "backgrounditems", _agent_items)
    yield from _file_records(home.joinpath(*USER_LOGIN_ITEMS), provider, user, "loginitems-plist", _session_items)


def collect_background_items(root: Path, provider: str) -> Iterator[ArtifactRecord]:
    """macOS 13 and later: one store with the items of every user."""
    store = root.joinpath(*SYSTEM_STORE)
    if store.is_dir():
        accounts = local_accounts(root)
        for path in sorted(store.glob("BackgroundItems-v*.btm")):
            for record in _file_records(path, provider, "", "btm", _store_items):
                user_uuid = str(record.details.get("user_uuid") or "")
                if user_uuid:
                    name, uid = accounts.get(user_uuid.upper(), ("", ""))
                    if user_uuid.upper().startswith(UID_UUID_PREFIX):
                        uid = str(int(user_uuid[-8:], 16))
                    record.details.update(user=name, uid=uid)
                yield record


def local_accounts(root: Path) -> dict[str, tuple[str, str]]:
    """``generateduid`` -> account name and uid of the local directory service records."""
    folder = root.joinpath(*LOCAL_USERS)
    accounts: dict[str, tuple[str, str]] = {}
    for path in sorted(folder.glob("*.plist")) if folder.is_dir() else ():
        try:
            fields = plistlib.loads(path.read_bytes())
            accounts[str(fields["generateduid"][0]).upper()] = (str(fields["name"][0]), str(fields["uid"][0]))
        except (OSError, *PARSE_ERRORS):
            continue
    return accounts


def _file_records(path: Path, provider: str, user: str, source_format: str, read) -> Iterator[ArtifactRecord]:
    if not path.is_file():
        return
    source = hashed_source_or_refusal(provider, path, algorithms=("sha256",), retain=MAX_FILE_BYTES)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    location = str(path.resolve())
    try:
        items = list(read(plistlib.loads(source.read())))
    except PARSE_ERRORS as exc:
        yield failed_source_record(
            provider,
            path,
            f"로그인·백그라운드 항목({path.name})을 해석하지 못했습니다({type(exc).__name__}: {str(exc)[:200]}). 원본 파일을 직접 확인하세요.",
            reason="login-items-unreadable",
            source_hashes=source.hashes,
        )
        return
    for index, item in enumerate(items):
        yield ArtifactRecord(
            provider=provider,
            artifact_type=ARTIFACT_TYPE,
            path=location,
            supported=True,
            details={
                "parser": "macos-login-items",
                "parser_version": PARSER_VERSION,
                "coverage_status": "partial" if item.get("target_status") == "undecodable" else "parsed",
                "reportability": "triage",
                "source_path": location,
                "source_format": source_format,
                "source_hashes": source.hashes,
                "source_index": index,
                "user": user,
                **item,
            },
        )


def _store_items(document: object) -> Iterator[dict[str, object]]:
    """macOS 13 and later: ``store.itemsByUserIdentifier``."""
    archive = _archive(document)
    store = archive.get("store")
    by_user = store.get("itemsByUserIdentifier") if isinstance(store, Mapping) else None
    if not isinstance(by_user, Mapping):
        raise ArchiveError("store.itemsByUserIdentifier is missing")
    for user_uuid, items in by_user.items():
        for item in items or []:
            kinds = bit_names(item.get("type"), TYPE_BITS)
            states = bit_names(item.get("disposition"), DISPOSITION_BITS)
            yield {
                "user_uuid": user_uuid,
                "item_name": _text(item.get("name")),
                "item_identifier": _text(item.get("identifier")),
                "item_kinds": kinds,
                "item_states": states,
                "enabled": "enabled" in states,
                "allowed": "allowed" in states,
                "program": _text(item.get("executablePath")) or _file_path(item.get("url")),
                "url": _text(item.get("url")),
                "arguments": [_text(part) for part in item.get("programArguments") or []],
                "bundle_identifier": _text(item.get("bundleIdentifier")),
                "team_identifier": _text(item.get("teamIdentifier")),
                "developer_name": _text(item.get("developerName")),
                "container": _text(item.get("container")),
                "contained_items": [_text(part) for part in item.get("items") or []],
                "item_modified_at": _time(item.get("modificationDate")),
                "executable_modified_at": _time(item.get("executableModificationDate")),
                "schema_version": archive.get("version"),
                **_target(item.get("bookmark")),
            }


def _agent_items(document: object) -> Iterator[dict[str, object]]:
    """macOS 10.13 to 12: ``backgroundItems.allContainers``."""
    archive = _archive(document)
    containers = archive.get("backgroundItems")
    containers = containers.get("allContainers") if isinstance(containers, Mapping) else None
    if not isinstance(containers, list):
        raise ArchiveError("backgroundItems.allContainers is missing")
    for container in containers:
        inner = container.get("internalItems") or {}
        for item in inner if isinstance(inner, list) else [inner]:
            target = _target(item.get("bookmark") or container.get("bookmark"))
            yield {
                "item_name": target.pop("target_name", ""),
                "item_identifier": _text(container.get("identifier")),
                "item_kinds": ["login-item"],
                "item_states": ["hidden"] if item.get("hidden") else [],
                "program": target.get("target_path", ""),
                "schema_version": archive.get("version"),
                **target,
            }


def _session_items(document: object) -> Iterator[dict[str, object]]:
    """Mac OS X to macOS 10.12: ``SessionItems.CustomListItems`` with an alias record for each target."""
    session = document.get("SessionItems") if isinstance(document, Mapping) else None
    items = session.get("CustomListItems") if isinstance(session, Mapping) else None
    if items is None:
        raise ValueError("SessionItems.CustomListItems is missing")
    for item in items:
        alias = item.get("Alias")
        target = _alias_fields(alias) if isinstance(alias, bytes) else {}
        properties = item.get("CustomItemProperties") or {}
        yield {
            "item_name": _text(item.get("Name")),
            "item_kinds": ["login-item"],
            "item_states": ["hidden"] if properties.get("com.apple.LSSharedFileList.ItemIsHidden") else [],
            "program": target.get("target_path", ""),
            **target,
        }


def _archive(document: object) -> Mapping[str, object]:
    archive = decode_archive(document)
    root = archive.get("root")
    return root if isinstance(root, Mapping) else archive


def _text(value: object) -> str:
    return "" if value is None else str(value)


def _time(value: object) -> str:
    return value if isinstance(value, str) else cocoa_time(value)


def _file_path(url: object) -> str:
    text = _text(url)
    return text.removeprefix("file://") if text.startswith("file://") else ""


def _target(bookmark: object) -> dict[str, object]:
    data = bookmark.get("data") if isinstance(bookmark, Mapping) else bookmark
    if not isinstance(data, bytes) or not data:
        return {}
    try:
        return bookmark_fields(data)
    except PARSE_ERRORS:
        return {"target_status": "undecodable"}


def bookmark_fields(data: bytes) -> dict[str, object]:
    """Target path, name and times of CFURL bookmark data."""
    signature, size, _, area = struct.unpack_from("<4s3I", data)
    if signature not in (b"book", b"alis") or size > len(data):
        raise ValueError("bookmark header")
    toc = area + struct.unpack_from("<I", data, area)[0]

    def record(offset: int) -> object:
        length, kind = struct.unpack_from("<II", data, area + offset)
        value = data[area + offset + 8 : area + offset + 8 + length]
        if len(value) != length:
            raise ValueError("bookmark record")
        if kind in (0x101, 0x901):
            return value.decode("utf-8", "replace")
        if kind == 0x400:
            return cocoa_time(struct.unpack(">d", value)[0])
        if kind == 0x601:
            return [record(item) for (item,) in struct.iter_unpack("<I", value) if item != offset]
        return None

    tags: dict[int, object] = {}
    seen: set[int] = set()
    while toc not in seen and len(seen) < 16:
        seen.add(toc)
        _, following, count = struct.unpack_from("<3I", data, toc + 8)
        for tag, offset, _ in struct.iter_unpack("<3I", data[toc + 20 : toc + 20 + 12 * count]):
            if tag in (0x1004, 0x1040, 0x2002, 0x2010, 0x2013, 0xF017):
                tags.setdefault(tag, record(offset))
        if not following:
            break
        toc = area + following
    path = "/".join(_text(part) for part in tags.get(0x1004) or [])
    mount = _text(tags.get(0x2002)).rstrip("/")
    # WHY: format: bookmark tag 0x1004 holds the path components from the file system root, so a target on another
    # volume already begins with its mount point (Volumes/Tools/Agent.app beside 0x2002 /Volumes/Tools).
    target = f"/{path.lstrip('/')}" if path else ""
    if target and mount and target != mount and not target.startswith(f"{mount}/"):
        target = f"{mount}{target}"
    return _target_fields(target, tags.get(0x2010), tags.get(0x1040), tags.get(0x2013), tags.get(0xF017))


def _target_fields(target_path: str, volume: object, created: object, volume_created: object, name: object) -> dict[str, object]:
    return {
        "target_path": target_path,
        "target_name": _text(name),
        "target_created_at": _text(created),
        "volume_name": _text(volume),
        "volume_created_at": _text(volume_created),
        "target_status": "parsed",
    }


def _hfs_time(seconds: int) -> str:
    return (HFS_EPOCH + dt.timedelta(seconds=seconds)).isoformat() if seconds else ""


def _alias_fields(data: bytes) -> dict[str, object]:
    size, version = struct.unpack_from(">HH", data, 4)
    if version == 3:
        # WHY: format rule: version 3 stores both times in 65536ths of a second.
        volume_created, target_created, position = (int.from_bytes(data[10:18], "big") >> 16, int.from_bytes(data[32:40], "big") >> 16, 58)
    elif version == 2:
        volume_created, target_created, position = struct.unpack_from(">I", data, 38)[0], struct.unpack_from(">I", data, 118)[0], 150
    else:
        return {"target_status": "undecodable"}
    tags: dict[int, bytes] = {}
    while position + 4 <= min(size, len(data)):
        tag, length = struct.unpack_from(">HH", data, position)
        if tag == 0xFFFF:
            break
        tags.setdefault(tag, data[position + 4 : position + 4 + length])
        position += 4 + length + length % 2
    name, volume = ((tags.get(tag) or b"")[2:].decode("utf-16-be", "replace") for tag in (0x0E, 0x0F))
    path, mount = ((tags.get(tag) or b"").decode("utf-8", "replace") for tag in (0x12, 0x13))
    # WHY: format: alias tag 0x12 is the path relative to the volume, so the 0x13 mount point always goes in front.
    target = f"{mount.rstrip('/')}/{path.lstrip('/')}" if path else ""
    return _target_fields(target, volume, _hfs_time(target_created), _hfs_time(volume_created), name)
