"""The databases of phones and Macs that hold messages, calls or contacts and that no reader opens.

WHY: evidence: without this the run says that nothing was left unread while the texts lie in a file of a phone's own database.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

_SQLITE_MAGIC = b"SQLite format 3\x00"
_BY_NAME = {
    "mmssms.db": "Android 문자", "calllog.db": "Android 통화 기록", "contacts2.db": "Android 연락처", "msgstore.db": "WhatsApp 메시지",
    "wa.db": "WhatsApp 연락처", "sms.db": "iPhone 메시지", "callhistory.storedata": "통화 기록", "addressbook.sqlitedb": "iPhone 연락처",
    "chatstorage.sqlite": "WhatsApp 메시지", "kakaotalk.db": "카카오톡 메시지", "addressbook-v22.abcddb": "Mac 연락처",
    "call_history.db": "iPhone 통화 기록", "cache4.db": "Telegram 메시지",
}  # fmt: skip
# WHY: format: an iPhone backup names a file after the SHA-1 of its domain and path.
_BY_BACKUP_NAME = {
    "3d0d7e5fb2ce288813306e4d4636395e047a3d28": "iPhone 메시지",
    "5a4935c78a5255723f707230a451d79c540d2741": "iPhone 통화 기록",
    "31bb7ba8914766d4ba40d6dfb6113c8b614be442": "iPhone 연락처",
    "2b2b0084a1bc3a5ac8c27afdf14afb42c61a19ca": "iPhone 통화 기록",
    "7c7fba66680ef796b916b067077cc246adacf01d": "WhatsApp 메시지",
}


def _kind(path: Path) -> str:
    name = path.name.lower()
    if name == "logs.db":
        # WHY: format: Samsung keeps calls and texts in this file; other programs use the same name for their own logs.
        return "Android 통화·문자 기록" if "com.sec.android" in path.parent.as_posix().lower() else ""
    if name == "chat.db":
        return "Mac 메시지" if path.parent.name.lower() == "messages" else ""
    if re.fullmatch(r"(?:msgstore|wa)(?:[\w.-]*)?\.db\.crypt\d{1,2}", name):
        return "암호화된 WhatsApp 백업"
    return _BY_NAME.get(name) or _BY_BACKUP_NAME.get(name, "")


def unread_message_stores(root: Path, files: Iterable[Path]) -> list[str]:
    """``kind (path)`` of each such database below ``root``."""
    found = []
    for path in files:
        if not (kind := _kind(path)):
            continue
        try:
            with path.open("rb") as handle:
                readable = handle.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC or ".crypt" in path.suffix.lower()
        except OSError:
            # WHY: evidence that cannot be opened is told by the run itself.
            continue
        if readable:
            found.append(f"{kind} ({path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name})")
    return found
