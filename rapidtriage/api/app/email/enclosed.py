"""The attachments of a mail in any stored form, and those of the mails attached to it."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from email.message import EmailMessage
from functools import partial
from pathlib import PurePath

from ....artifacts.email import attachment_payloads
from ....core.mail_decoding import (
    enclosed_mail_bytes,
    is_enclosed_message,
    parse_mail,
)
from ....core.pst.errors import PstError
from ....core.pst.items import Attachment, StoredItem
from ....core.pst.mail import to_message
from ....core.pst.msg import MAX_ATTACHED_MSG_BYTES, MSG_SUFFIXES, MsgFile

MAX_ENCLOSURE_DEPTH = 8
LISTED_ENCLOSED_FILES = 200
MESSAGE_TYPE = "message/rfc822"
_CHUNK_BYTES = 256 * 1024
Mail = bytes | StoredItem
"""The bytes of an RFC 5322 message, or an Outlook item."""


@dataclass(frozen=True)
class MailAttachment:
    """``size`` is ``None`` for an Outlook message without bytes of its own; ``mail`` for an attachment that is no mail."""

    name: str
    content_type: str
    size: int | None
    blocks: Callable[[], Iterable[bytes]]
    mail: Callable[[], Mail] | None = None


def mail_attachments(mail: Mail, *, message_limit: int) -> list[MailAttachment | PstError]:
    """In the numbering of the mail view. An embedded Outlook message is rebuilt with attachments up to ``message_limit``."""
    if isinstance(mail, StoredItem):
        return [found if isinstance(found, PstError) else stored_attachment(found, message_limit) for found in mail.attachments]
    message, start = parse_mail(mail)
    parts = attachment_payloads(message, raw=mail[start:], raw_offset=start)
    return [part_attachment(part, payload) for part, payload, _provenance in parts]


def part_attachment(part: EmailMessage, data: bytes) -> MailAttachment:
    name, content_type = part.get_filename() or "", part.get_content_type()
    opened: Callable[[], Mail] | None = None
    if is_enclosed_message(part) or content_type == MESSAGE_TYPE or _suffix(name) == ".eml":
        opened = partial(_enclosed_mail, part, data)
    elif _suffix(name) in MSG_SUFFIXES:
        opened = partial(_msg_item, data)
    return MailAttachment(name, content_type, len(data), lambda: chunks(data), opened)


def _enclosed_mail(part: EmailMessage, data: bytes) -> bytes:
    try:
        return enclosed_mail_bytes(part, data) if is_enclosed_message(part) else data
    except ValueError:
        return data


def stored_attachment(attachment: Attachment, message_limit: int) -> MailAttachment:
    name, suffix = attachment.name, _suffix(attachment.name)
    if attachment.is_message:
        return MailAttachment(
            name,
            MESSAGE_TYPE,
            None,
            lambda: chunks(to_message(attachment.message(), attachment_limit=message_limit).as_bytes()),
            attachment.message,
        )
    opened: Callable[[], Mail] | None = None
    if suffix == ".eml":
        opened = partial(attachment.read, message_limit)
    elif suffix in MSG_SUFFIXES:
        opened = partial(_stored_msg_item, attachment)
    return MailAttachment(name, attachment.content_type, attachment.stored_size, lambda: _stored_blocks(attachment), opened)


def _stored_blocks(attachment: Attachment) -> Iterable[bytes]:
    data = attachment.data()
    return chunks(data) if isinstance(data, bytes) else data


def _stored_msg_item(attachment: Attachment) -> StoredItem:
    return _msg_item(attachment.read(MAX_ATTACHED_MSG_BYTES))


def _msg_item(data: bytes) -> StoredItem:
    if len(data) > MAX_ATTACHED_MSG_BYTES:
        raise PstError(f"첨부된 MSG 파일이 읽기 한도 {MAX_ATTACHED_MSG_BYTES:,}바이트를 넘음")
    return MsgFile(data).item


def _suffix(name: str) -> str:
    return PurePath(name).suffix.lower()


def chunks(data: bytes) -> Iterator[bytes]:
    view = memoryview(data)
    return (bytes(view[start : start + _CHUNK_BYTES]) for start in range(0, len(view), _CHUNK_BYTES))


def enclosed_files(attached: MailAttachment, index: int, *, message_limit: int) -> list[dict[str, object]]:
    """The attachments of the attached mail with number ``index`` and of the mails below it, each with ``within``: the
    attachment numbers that lead to its mail. A mail that cannot be read lists nothing; its collector row has the reason."""
    found: list[dict[str, object]] = []
    pending: list[tuple[Callable[[], Mail], list[int], list[str]]] = [(attached.mail, [index], [])] if attached.mail else []
    while pending:
        opened, numbers, names = pending.pop(0)
        try:
            attachments = mail_attachments(opened(), message_limit=message_limit)
        except (PstError, OSError):
            continue
        for number, attachment in enumerate(attachments, start=1):
            if len(found) >= LISTED_ENCLOSED_FILES:
                return found
            if isinstance(attachment, PstError):
                continue
            found.append(
                {
                    "within": numbers,
                    "index": number,
                    "filename": attachment.name,
                    "content_type": attachment.content_type,
                    "size": attachment.size,
                    "enclosed_in": " > ".join(names),
                }
            )
            if attachment.mail is not None and len(numbers) < MAX_ENCLOSURE_DEPTH:
                pending.append((attachment.mail, [*numbers, number], [*names, attachment.name or f"첨부 {number}"]))
    return found
