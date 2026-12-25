"""Which evidence files are phone databases this collector reads, and the device each belongs to."""

from __future__ import annotations

import plistlib
import re
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from ...core.sqlite_snapshot import open_sqlite_snapshot
from .._shared import PLIST_READ_ERRORS, read_prefix

SQLITE_MAGIC = b"SQLite format 3\x00"

# WHY: evidence identity: (role, platform, pattern of the lower-case path with "/"). A role is read in this order, so the store an app copies
# from comes before the copy.
_RULES: tuple[tuple[str, str, str], ...] = (
    ("android-contacts", "android", r"(?:^|/)contacts2\.db$"),
    ("android-telephony", "android", r"(?:^|/)mmssms\.db$"),
    ("android-calls", "android", r"(?:^|/)calllog\.db$|/com\.android\.providers\.contacts/databases/calls\.db$"),
    ("android-google-messages", "android", r"(?:^|/)bugle_db$"),
    ("android-samsung-messages", "android", r"/com\.samsung\.android\.messaging/databases/message_content\.db$"),
    ("android-samsung-logs", "android", r"/com\.sec\.android\.provider\.logsprovider/databases/logs\.db$"),
    ("android-samsung-gallery", "android", r"/com\.sec\.android\.gallery3d/databases/local\.db$"),
    ("android-samsung-trash", "android", r"/com\.samsung\.android\.providers\.trash/databases/trash\.db$"),
    ("android-packages", "android", r"(?:^|/)system/packages\.xml$"),
    ("android-package-restrictions", "android", r"(?:^|/)system/users/\d+/package-restrictions\.xml$"),
    ("android-play-store", "android", r"(?:^|/)localappstate\.db$"),
    ("android-accounts", "android", r"(?:^|/)accounts_(?:ce|de)\.db$"),
    ("android-wifi", "android", r"(?:^|/)wificonfigstore\.xml$"),
    ("android-bluetooth", "android", r"(?:^|/)bt_config\.conf$"),
    ("android-chromium", "android", r"/app_[a-z0-9_]+/(?:default|profile[ _]\d+)/history$"),
    ("android-whatsapp-contacts", "android", r"/com\.whatsapp(?:\.w4b)?/databases/wa\.db$"),
    ("android-whatsapp", "android", r"(?:^|/)msgstore\.db$"),
    ("android-messenger", "android", r"(?:^|/)threads_db2$"),
    ("android-messenger-msys", "android", r"(?:^|/)msys_database_\d+$"),
    ("ios-contacts", "ios", r"(?:^|/)addressbook\.sqlitedb$"),
    ("ios-messages", "ios", r"(?:^|/)sms\.db$"),
    ("ios-calls", "ios", r"(?:^|/)callhistory\.storedata$"),
    ("ios-photos", "ios", r"(?:^|/)photos\.sqlite$"),
    ("ios-safari", "ios", r"(?:^|/)safari/history\.db$"),
    ("ios-chromium", "ios", r"/library/application support/google/chrome/(?:default|profile[ _]\d+)/history$"),
    ("ios-wifi", "ios", r"(?:^|/)com\.apple\.wifi(?:\.known-networks)?\.plist$"),
    ("ios-bluetooth", "ios", r"(?:^|/)com\.apple\.mobilebluetooth\.devices\.plist$"),
    ("ios-bluetooth-le", "ios", r"(?:^|/)com\.apple\.mobilebluetooth\.ledevices\.(?:paired|other)\.db$"),
    ("ios-accounts", "ios", r"(?:^|/)accounts3\.sqlite$"),
    ("ios-install-log", "ios", r"(?:^|/)mobile_installation\.log(?:\.\d+)?$"),
    ("ios-whatsapp", "ios", r"(?:^|/)chatstorage\.sqlite$"),
)
_COMPILED = tuple((role, platform, re.compile(pattern)) for role, platform, pattern in _RULES)
_ROLE_ORDER = {role: index for index, (role, _platform, _pattern) in enumerate(_RULES)}
_PLATFORMS = {role: platform for role, platform, _pattern in _RULES}
# WHY: evidence identity: macOS keeps files of the same names in the user's Library; the macOS collectors read those.
_MACOS_PATH = re.compile(r"(?:^|/)users/[^/]+/library/|\.photoslibrary/|^(?!.*(?:/|^)var/)(?!.*domain[^/]*/).*(?:^|/)library/preferences/")
# WHY: evidence identity: An Android app may name a database like one of iOS (Google Fi keeps its own ``sms.db``).
_ANDROID_APP_PATH = re.compile(r"/[a-z]\w*(?:\.\w+)+/databases/[^/]+$")
# WHY: evidence identity: Magisk mounts the data partition a second time below this folder, so an extraction holds every database twice.
_MIRROR = re.compile(r"(?:^|/)sbin/\.magisk/mirror/", re.IGNORECASE)
_ANDROID_ROOT = re.compile(r"(?:^|/)(?=(?:data/(?:data|user|user_de|system|system_ce|system_de|misc|misc_ce|misc_de)|apex)/)")
_IOS_ROOT = re.compile(r"(?:^|/)(?=(?:private/)?var/)")
_ANDROID_USER = re.compile(r"(?:^|/)(?:user|user_de|system_ce|system_de|misc_ce|misc_de|users)/(\d+)/")


@dataclass
class NativeSource:
    path: Path
    role: str
    platform: str
    device_root: Path
    root_kind: str
    logical_path: str
    wal_path: Path | None = None
    android_user: str = ""
    # WHY: evidence identity: The path of the file this one is a second view of, when the evidence holds both.
    mirror_of: Path | None = None
    # WHY: evidence identity: The device root and folder that sources of the same phone and app share, also when read through the mirror.
    shared_root: Path | None = None

    def __post_init__(self) -> None:
        self.shared_root = self.device_root

    @property
    def shared_folder(self) -> Path:
        return (self.mirror_of or self.path).parent


@dataclass
class SourceList:
    sources: list[NativeSource] = field(default_factory=list)
    encrypted_backups: list[Path] = field(default_factory=list)
    unreadable_backups: list[tuple[Path, str]] = field(default_factory=list)
    missing_backup_files: list[tuple[Path, str]] = field(default_factory=list)


def native_role(path: str) -> str:
    """The role of an evidence path (relative or absolute) this collector reads, or an empty string."""
    lowered = path.replace("\\", "/").lower()
    for role, platform, pattern in _COMPILED:
        if pattern.search(lowered):
            return "" if platform == "ios" and (_MACOS_PATH.search(lowered) or _ANDROID_APP_PATH.search(lowered)) else role
    return ""


def find_sources(root: Path, files: Iterable[Path]) -> SourceList:
    found = SourceList()
    for path in files:
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError:
            relative = path.name
        if relative in (".", ""):
            relative = path.name
        if path.name.lower() == "manifest.db" and _is_backup_folder(path.parent):
            _add_backup(found, path)
            continue
        role = native_role(relative)
        if role:
            found.sources.append(_file_source(root, path, relative, role))
    paths = {source.path.as_posix(): source for source in found.sources}
    for source in found.sources:
        original = paths.get(_MIRROR.sub("/", source.path.as_posix(), count=1))
        if original is not None and original is not source:
            source.mirror_of, source.shared_root = original.path, original.device_root
    found.sources.sort(key=lambda item: (item.root_kind == "ios-backup", item.mirror_of is not None, _ROLE_ORDER[item.role], str(item.path).lower()))
    return found


def _file_source(root: Path, path: Path, relative: str, role: str) -> NativeSource:
    platform = _PLATFORMS[role]
    match = (_ANDROID_ROOT if platform == "android" else _IOS_ROOT).search(relative.lower())
    base = root if root.is_dir() else root.parent
    if match is not None:
        prefix = relative[: match.end()].strip("/")
        device_root, logical = (base / prefix if prefix else base), relative[match.end() :]
        kind = "android-data-tree" if platform == "android" else "ios-file-system"
    else:
        device_root, logical, kind = path.parent, path.name, "loose-files"
    user = _ANDROID_USER.search(logical.lower()) if platform == "android" else None
    android_user = user[1] if user else ("0" if platform == "android" and logical.lower().startswith("data/data/") else "")
    return NativeSource(path, role, platform, device_root, kind, logical, android_user=android_user)


def _is_backup_folder(folder: Path) -> bool:
    return any((folder / name).is_file() for name in ("Info.plist", "Status.plist", "Manifest.plist"))


def _backup_is_encrypted(folder: Path) -> bool:
    try:
        manifest = plistlib.loads((folder / "Manifest.plist").read_bytes())
    except PLIST_READ_ERRORS:
        return False
    return isinstance(manifest, dict) and manifest.get("IsEncrypted") is True


def _add_backup(found: SourceList, manifest: Path) -> None:
    folder = manifest.parent
    if _backup_is_encrypted(folder) or read_prefix(manifest, 16) != SQLITE_MAGIC:
        found.encrypted_backups.append(manifest)
        return
    try:
        names = dict(_backup_files(manifest))
    except (sqlite3.Error, OSError) as exc:
        found.unreadable_backups.append((manifest, f"{type(exc).__name__}: {exc}"))
        return
    for logical, file_id in names.items():
        role = native_role(logical)
        if not role:
            continue
        path = _backup_file(folder, file_id)
        if path is None:
            found.missing_backup_files.append((manifest, logical))
            continue
        wal_id = names.get(logical + "-wal")
        wal = _backup_file(folder, wal_id) if wal_id else None
        found.sources.append(NativeSource(path, role, _PLATFORMS[role], folder, "ios-backup", logical, wal_path=wal))


def _backup_files(manifest: Path) -> Iterator[tuple[str, str]]:
    with open_sqlite_snapshot(manifest) as connection:
        for row in connection.execute("SELECT fileID, domain, relativePath FROM Files WHERE flags = 1"):
            yield f"{row[1]}/{row[2]}", str(row[0])


def _backup_file(folder: Path, file_id: str) -> Path | None:
    # WHY: a manifest row is evidence text; only the SHA-1 name the format uses may become a path.
    if not re.fullmatch(r"[0-9a-fA-F]{40}", file_id):
        return None
    return next((path for path in (folder / file_id[:2] / file_id, folder / file_id) if path.is_file()), None)
