"""Outlook items for the file routes, shown as a mail built in memory: ``mail.pst::folder/0x200024`` and .msg files."""

from __future__ import annotations

import hashlib
import lzma
import zipfile
import zlib
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import quote

from fastapi import HTTPException

from ...core.archive_entry import ArchiveEntry, SourceFile, open_source
from ...core.memory_file import MemoryFile
from ...core.pst.errors import PROBLEM_LABELS, PstError
from ...core.pst.items import Attachment, StoredItem
from ...core.pst.mail import to_message
from ...core.pst.mailbox import MailboxItems, split_mailbox_path
from ...core.pst.msg import MSG_SUFFIXES, MsgFile
from ...core.zip_members import ARCHIVED_SOURCE_SEPARATOR
from .constants import EMAIL_ATTACHMENT_EXPORT_MAX_BYTES
from .email.enclosed import enclosed_files, stored_attachment

# WHY: the mail viewer parses the first 5 MB of a message, and base64 turns 3 attachment bytes into 4.
SHOWN_ATTACHMENT_BYTES = 1024 * 1024
_HASHED_ATTACHMENT_BYTES = 256 * 1024 * 1024
REBUILT_MSG_NOTE = "MSG 파일의 속성으로 다시 만든 메일입니다. 전송된 원본 바이트가 아니므로 해시는 MSG 파일과 첨부 기준으로 인용하세요."
REBUILT_NOTE = "Outlook 메일함의 속성으로 다시 만든 메일입니다. 전송된 원본 바이트가 아니므로 해시는 메일함 파일과 첨부 기준으로 인용하세요."


class MailboxItemFile(MemoryFile):
    """The rebuilt mail; ``stored`` holds the real size and hash of every attachment, in the order of the mail, and
    ``note`` says what the mail is built from."""

    container: Path
    note: str
    stored: list[dict[str, object]]


def mailbox_item_file(container: Path, name: str) -> MailboxItemFile:
    """The item ``name`` (``folder/0x200024``) of ``container``; refused with a Korean reason when it cannot be read."""
    items = MailboxItems()
    shown = name.replace("\\", "/").removesuffix(".eml")
    try:
        item = items.item(f"{container}{ARCHIVED_SOURCE_SEPARATOR}{shown}")
        return _rebuilt(item, f"{container}{ARCHIVED_SOURCE_SEPARATOR}{shown}.eml", container, REBUILT_NOTE)
    except (PstError, OSError) as exc:
        raise HTTPException(status_code=422, detail=f"메일함의 항목을 읽지 못했습니다: {exc}") from exc
    finally:
        items.close()


def is_msg_file(source: SourceFile) -> bool:
    return source.suffix.lower() in MSG_SUFFIXES


def msg_item_file(source: SourceFile) -> MailboxItemFile:
    """The item of a .msg file or ZIP member as a mail under the file's own path; raises :class:`PstError`."""
    try:
        with open_source(source) as handle:
            # WHY: a compressed ZIP member unpacks from its start on every seek back; the archive guards bound its size.
            opened = MsgFile(handle.read() if isinstance(source, ArchiveEntry) else handle)
            held = _rebuilt(opened.item, str(source), Path(str(source)), REBUILT_MSG_NOTE)
    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, RuntimeError) as exc:
        raise PstError(f"압축 파일 안의 항목을 풀지 못함: {exc}") from exc
    damage = ", ".join(f"{PROBLEM_LABELS[kind]} {count:,}" for kind, count in sorted(opened.problems.counts.items()))
    if damage:
        held.note += f" 손상된 부분은 빠져 있습니다({damage})."
    return held


def _rebuilt(item: StoredItem, path: str, container: Path, note: str) -> MailboxItemFile:
    held = MailboxItemFile.holding(path, to_message(item, attachment_limit=SHOWN_ATTACHMENT_BYTES).as_bytes())
    held.container, held.note = container, note
    held.stored = [_stored_facts(attachment, index) for index, attachment in enumerate(item.attachments, start=1)]
    return held


def _stored_facts(attachment: Attachment | PstError, index: int) -> dict[str, object]:
    if isinstance(attachment, PstError):
        return {"omitted": f"첨부를 읽지 못했습니다: {attachment}"}
    enclosed = enclosed_files(stored_attachment(attachment, SHOWN_ATTACHMENT_BYTES), index, message_limit=SHOWN_ATTACHMENT_BYTES)
    facts: dict[str, object] = {"enclosed_attachments": enclosed} if enclosed else {}
    if attachment.is_message:
        return {**facts, "hash_basis": "rebuilt-from-outlook-properties", "source_byte_offset": None}
    size = attachment.stored_size
    facts.update(size=size, hash_basis="stored-attachment-bytes")
    if size > _HASHED_ATTACHMENT_BYTES:
        return facts
    try:
        facts["sha256"] = _sha256(attachment.data())
    except PstError as exc:
        facts["omitted"] = f"첨부를 읽지 못했습니다: {exc}"
    return facts


def _sha256(data: bytes | Iterable[bytes]) -> str:
    digest = hashlib.sha256()
    for block in (data,) if isinstance(data, bytes) else data:
        digest.update(block)
    return digest.hexdigest()


def citable_attachment(source: MailboxItemFile, attachment_index: int) -> dict[str, object] | None:
    """Stored size and hash of an attachment the rebuilt mail holds only as an empty part; ``None`` when it holds the bytes.

    Refused when it cannot be read, or is too large to be hashed here.
    """
    facts = source.stored[attachment_index - 1] if attachment_index <= len(source.stored) else {}
    if facts.get("omitted"):
        raise HTTPException(status_code=422, detail=str(facts["omitted"]))
    size = facts.get("size")
    if not isinstance(size, int) or size <= SHOWN_ATTACHMENT_BYTES:
        return None
    if "sha256" not in facts:
        raise HTTPException(status_code=413, detail=f"첨부({size:,}바이트)가 커서 여기서 해시를 계산하지 않습니다. 저장하면 해시가 나옵니다")
    return facts


def describe_mailbox_item(payload: dict[str, object], source: MailboxItemFile) -> dict[str, object]:
    """:func:`describe_rebuilt_mail` with the mailbox the item is in."""
    file = split_mailbox_path(source.container)[0]
    payload["container_path"] = file
    payload["container_size"] = Path(file).stat().st_size
    payload["metadata_url"] = str(payload["metadata_url"]).partition("?")[0] + f"?path={quote(file)}&hash=true"
    return describe_rebuilt_mail(payload, source)


def describe_rebuilt_mail(payload: dict[str, object], source: MailboxItemFile) -> dict[str, object]:
    """The mail preview ``payload`` with the stored attachment facts and the "rebuilt" note."""
    payload["viewer_limitations"] = [source.note, *payload.get("viewer_limitations", [])]
    email_payload = payload.get("email")
    messages = email_payload.get("messages") if isinstance(email_payload, dict) else None
    for shown, facts in zip(messages[0]["attachments"] if messages else [], source.stored):
        shown.update({key: value for key, value in facts.items() if key != "omitted"})
        cut = bool(shown.get("truncated"))
        if cut and isinstance(facts.get("size"), int) and facts.get("sha256"):
            # WHY: the stored size and sha256 describe the whole attachment; only the parsed bytes were cut.
            del shown["truncated"]
        shown["exportable"] = not cut and int(str(shown.get("size") or 0)) <= EMAIL_ATTACHMENT_EXPORT_MAX_BYTES
        if facts.get("omitted"):
            shown.update(exportable=False, not_included_reason=facts["omitted"])
    return payload

