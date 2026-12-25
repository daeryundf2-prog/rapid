"""The files of a phone that hold its messages, calls and apps, and what a run says about those nobody read."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePath

# WHY: format: names of the Android Open Source Project (packages/providers, Wi-Fi, Bluetooth), of iOS and of the apps themselves.
_LABELS = {
    "mmssms.db": "문자", "bugle_db": "구글 메시지", "calllog.db": "통화", "contacts2.db": "연락처", "packages.xml": "설치한 앱",
    "localappstate.db": "앱 설치 기록", "wificonfigstore.xml": "와이파이", "bt_config.conf": "블루투스",
    "accounts_ce.db": "계정", "accounts_de.db": "계정", "accounts.db": "계정", "msgstore.db": "WhatsApp", "wa.db": "WhatsApp 연락처",
    "threads_db2": "Facebook Messenger", "cache4.db": "Telegram", "kakaotalk.db": "카카오톡", "kakaotalk2.db": "카카오톡",
    "naver_line": "LINE", "naver_line.db": "LINE", "line.sqlite": "LINE", "signal.db": "Signal", "signal.sqlite": "Signal", "viber_messages": "Viber",
    "callhistory.storedata": "통화", "addressbook.sqlitedb": "연락처", "photos.sqlite": "사진 정보",
    "chatstorage.sqlite": "WhatsApp", "accounts3.sqlite": "계정", "com.apple.wifi.known-networks.plist": "와이파이", "com.apple.wifi.plist": "와이파이",
    "com.apple.mobilebluetooth.devices.plist": "블루투스", "com.apple.mobilebluetooth.ledevices.paired.db": "블루투스",
    "mobile_installation.log.0": "앱 설치 기록",
}  # fmt: skip
_PATH_LABELS = (
    (re.compile(r"/library/sms/sms\.db$"), "문자"),
    (re.compile(r"/safari/history\.db$"), "Safari 기록"),
    (re.compile(r"/com\.android\.chrome/.*/history$"), "Chrome 기록"),
    (re.compile(r"/com\.instagram\.android/databases/direct\.db$"), "Instagram"),
)
_IOS_BACKUP_FILES = (
    ("HomeDomain", "Library/SMS/sms.db"),
    ("HomeDomain", "Library/CallHistoryDB/CallHistory.storedata"),
    ("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb"),
    ("HomeDomain", "Library/Accounts/Accounts3.sqlite"),
    ("HomeDomain", "Library/Safari/History.db"),
    ("CameraRollDomain", "Media/PhotoData/Photos.sqlite"),
    ("AppDomainGroup-group.net.whatsapp.WhatsApp.shared", "ChatStorage.sqlite"),
)
# WHY: format of iTunes backups: a file is stored under the SHA-1 of "<domain>-<path>", in a folder of its first two digits.
_IOS_BACKUP_NAMES = {
    hashlib.sha1(f"{domain}-{path}".encode(), usedforsecurity=False).hexdigest(): path for domain, path in _IOS_BACKUP_FILES
}
_DATABASE_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3", ".sqlitedb", ".storedata"})
_SIDE_FILE_RE = re.compile(r"-(?:wal|shm|journal)$|\.(?:journal|lock)$")
_SQLITE_MAGIC = b"SQLite format 3\x00"
_LISTED = 12


def ios_backup_stores(backup_root: Path) -> list[Path]:
    """The message, call and other known stores of an iTunes backup, by the names it gives them."""
    return [path for name in _IOS_BACKUP_NAMES for path in (backup_root / name[:2] / name, backup_root / name) if path.is_file()]


def _known(path: str) -> tuple[str, str]:
    """What a known source holds and its own name; empty for any other file."""
    name = re.split(r"[\\/]", path)[-1]
    original = _IOS_BACKUP_NAMES.get(name.lower())
    if original:
        path, name = f"/{original}", original.rsplit("/", 1)[-1]
    lowered = path.replace("\\", "/").lower()
    label = _LABELS.get(name.lower()) or next((label for pattern, label in _PATH_LABELS if pattern.search(lowered)), "")
    return label, name


def is_phone_source(path: Path, relative: PurePath) -> bool:
    """Whether a file of the phone is a known source or an SQLite database of an app."""
    name = path.name.lower()
    if _SIDE_FILE_RE.search(name):
        return False
    if _known("/" + relative.as_posix())[0]:
        return True
    if path.suffix.lower() not in _DATABASE_SUFFIXES and path.parent.name.lower() != "databases":
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC
    except OSError:
        return True


def _strings(payloads: Mapping[str, Mapping[str, object]], key: str) -> list[str]:
    found: list[str] = []
    for payload in payloads.values():
        summary = payload.get("summary")
        values = summary.get(key) if isinstance(summary, Mapping) else None
        if isinstance(values, (list, tuple)):
            found.extend(map(str, values))
    return found


def unread_phone_messages(payloads: Mapping[str, Mapping[str, object]]) -> list[tuple[str, str]]:
    """``(check id, sentence)`` for what the collectors of a run found of a phone and did not read.

    The mobile collector lists what is there (``phone_sources``, ``unread_containers``); a collector that read the rows of a
    source to the end lists it under ``read_sources``.
    """
    sources = list(dict.fromkeys(_strings(payloads, "phone_sources")))
    read = set(_strings(payloads, "read_sources"))
    unread = [path for path in sources if path not in read]
    messages = [("phone-package-closed", sentence) for sentence in _strings(payloads, "unread_containers")]
    if unread:
        messages.insert(0, ("phone-sources-unread", _unread_sentence(unread, len(sources))))
    return messages


def _unread_sentence(unread: Sequence[str], total: int) -> str:
    counts = Counter(_known(path) for path in unread)
    others = sum(count for (label, _name), count in counts.items() if not label)
    order = {label: number for number, label in enumerate(dict.fromkeys([*_LABELS.values(), *(label for _pattern, label in _PATH_LABELS)]))}
    known = sorted((item for item in counts.items() if item[0][0]), key=lambda item: order[item[0][0]])
    names = [f"{label}({name}){f' {count}개' if count > 1 else ''}" for (label, name), count in known]
    if len(names) > _LISTED:
        names[_LISTED:] = [f"외 {len(names) - _LISTED}종"]
    if others:
        names.append(f"그 밖의 DB {others:,}개")
    return (
        f"휴대폰의 원본 DB와 설정 파일 {total:,}개 중 {len(unread):,}개는 내용을 읽지 못했습니다: {', '.join(names)}. "
        "여기에 있는 문자·통화·대화 등은 결과에 없으므로 기록이 없다고 판단하지 마세요."
    )
