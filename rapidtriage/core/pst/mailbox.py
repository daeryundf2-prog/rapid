"""How one item of a mailbox is named (``mail.pst::Inbox/0x200024``), found again and shown as a mail.

A mailbox inside a ZIP file is named ``mail.zip::mail.pst`` and is read in memory, within the limits of ZIP members.
"""

from __future__ import annotations

import io
import lzma
import re
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .. import collection_index
from ..archive_entry import open_source, resolve_archive_entry
from ..memory_file import MemoryFile
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR
from .errors import PstError
from .items import PstItem
from .store import ItemEntry, PstStore

MAILBOX_SUFFIXES = frozenset({".pst", ".ost"})
_ITEM_PATH = re.compile(rf"(.+?\.(?:pst|ost)){re.escape(ARCHIVED_SOURCE_SEPARATOR)}(.+)", re.IGNORECASE | re.DOTALL)
_NODE_NAME = re.compile(r"(?:.*/)?0x([0-9A-Fa-f]{1,8})(?:\.eml)?", re.DOTALL)
UNNAMED_FOLDER = "(폴더 없음)"
MAIL_KINDS = frozenset({"message", "meeting"})
# WHY: the message class format ([MS-OXCMSG] 2.2.1.3) extends a class after a dot, so its known start decides.
_KINDS = (
    ("IPM.SCHEDULE.MEETING", "meeting"),
    ("IPM.APPOINTMENT", "appointment"),
    ("IPM.CONTACT", "contact"),
    ("IPM.ABCHPERSON", "contact"),
    ("IPM.DISTLIST", "distribution-list"),
    ("IPM.TASK", "task"),
    ("IPM.STICKYNOTE", "note"),
    ("IPM.ACTIVITY", "journal"),
    ("IPM.DOCUMENT", "document"),
    ("IPM.NOTE", "message"),
    ("REPORT.", "message"),
    ("IPM.POST", "message"),
    ("IPM.MICROSOFT.SCHEDULEDATA", "freebusy"),
)


def item_kind(message_class: str) -> str:
    upper = message_class.upper()
    if upper in ("", "IPM"):
        return "message"
    return next((kind for start, kind in _KINDS if upper.startswith(start)), "item")


def folder_text(path: tuple[str, ...]) -> str:
    """Folder path as text; a ``/`` inside a folder name becomes ``\uff0f`` so the levels stay readable."""
    return "/".join(part.replace("/", "\uff0f") for part in path)


def entry_name(entry: ItemEntry) -> str:
    return f"{folder_text(entry.folder.path) or UNNAMED_FOLDER}/0x{entry.nid:X}"


def split_item_path(path: Path | str) -> tuple[Path | str, int] | None:
    """``(container, node id)`` of ``mail.pst::folder/0x200024``; ``None`` for any other path."""
    if isinstance(path, MemoryFile):
        return None
    match = _ITEM_PATH.fullmatch(str(path))
    node = _NODE_NAME.fullmatch(match[2].replace("\\", "/")) if match else None
    if not node:
        return None
    container = match[1]
    return (container if ARCHIVED_SOURCE_SEPARATOR in container else Path(container)), int(node[1], 16)


def split_mailbox_path(path: Path | str) -> tuple[str, str]:
    """``(file on disk, ZIP member)`` of a mailbox; the member is empty for a mailbox that is a file itself."""
    file, _separator, member = str(path).partition(ARCHIVED_SOURCE_SEPARATOR)
    return file, member


@contextmanager
def open_store(path: Path | str) -> Iterator[PstStore]:
    file, member = split_mailbox_path(path)
    if member:
        data = _member_bytes(Path(file), member)
        yield PstStore(io.BytesIO(data), len(data))
        return
    if isinstance(path, str):
        path = Path(path)
    with collection_index.open_content(path) as stream:
        size = stream.seek(0, 2)
        yield PstStore(stream, size)


def _member_bytes(archive: Path, member: str) -> bytes:
    try:
        with open_source(resolve_archive_entry(archive, member)) as handle:
            return handle.read()
    # WHY: a damaged member's stream raises its codec's zlib.error, LZMAError or OSError, not BadZipFile (ZIP APPNOTE 4.4.5).
    except (ValueError, zipfile.BadZipFile, EOFError, zlib.error, lzma.LZMAError, RuntimeError) as exc:
        raise PstError(f"ZIP 안의 메일함을 읽지 못함: {exc}") from exc


class MailboxItems:
    """Items by their path; the last container stays open, so reading one mailbox in order opens it once."""

    def __init__(self) -> None:
        self._path: Path | None = None
        self._context = None
        self._store: PstStore | None = None

    def close(self) -> None:
        context, self._context, self._path, self._store = self._context, None, None, None
        if context is not None:
            context.__exit__(None, None, None)

    def store(self, path: Path | str) -> PstStore:
        if self._store is None or self._path != path:
            self.close()
            context = open_store(path)
            self._store = context.__enter__()
            self._context, self._path = context, path
        return self._store

    def item(self, path: Path | str) -> PstItem:
        found = split_item_path(path)
        if found is None:
            raise PstError(f"메일함 항목의 경로가 아님: {path}")
        return self.store(found[0]).item(found[1])
