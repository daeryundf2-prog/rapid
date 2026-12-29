"""Addresses, subject and times of a stored mail, its searchable text and its form as an RFC 5322 message."""

from __future__ import annotations

import datetime as dt
import mimetypes
import re
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.parser import HeaderParser
from email.utils import format_datetime, getaddresses

from ..filetime import filetime_to_datetime
from ..mail_decoding import MAIL_HEADER_FACTORY, MAIL_POLICY, parse_mail_date
from . import items as props
from .errors import PstError
from .items import Attachment, StoredItem
from .mailbox import MAIL_KINDS, item_kind

MAX_EML_DEPTH = 8


def header_text(headers: EmailMessage, name: str) -> str:
    """Decoded header value; a malformed header reads as empty instead of raising."""
    try:
        return str(headers.get(name) or "")
    except (ValueError, LookupError, IndexError, AttributeError):
        return ""


def _address(name: str, address: str) -> str:
    return props.display_address(name, address)


@dataclass(frozen=True)
class MailHeaders:
    """``sent_by`` is set when somebody else than ``sender`` handed the mail in ("on behalf of")."""

    raw: str
    parsed: EmailMessage
    sender: str
    sent_by: str
    sender_smtp: str
    sender_x500: str
    address_type: str
    to: str
    cc: str
    bcc: str
    subject: str
    submitted: dt.datetime | None
    delivered: dt.datetime | None
    message_id: str
    in_reply_to: str
    references: str

    @property
    def date(self) -> dt.datetime | None:
        written = parse_mail_date(header_text(self.parsed, "Date"))
        # WHY: a Date header without an offset is a wall clock; the stored submit time is an instant.
        return written if written is not None and written.tzinfo is not None else self.submitted or self.delivered or written


def mail_headers(item: StoredItem) -> MailHeaders:
    """The transport headers where the mail has them, else what Outlook stored in the item's own properties."""
    text = item.values.text
    raw = text(props.PR_TRANSPORT_HEADERS)
    parsed = HeaderParser(policy=MAIL_POLICY).parsestr(raw)
    sender_name, sender_address, sender_smtp = text(props.PR_SENDER_NAME), text(props.PR_SENDER_ADDRESS), text(props.PR_SENDER_SMTP)
    author_name, address = text(props.PR_REPRESENTING_NAME), text(props.PR_REPRESENTING_ADDRESS)
    address_type, smtp = text(props.PR_REPRESENTING_TYPE), text(props.PR_REPRESENTING_SMTP)
    if not address and not smtp and author_name in ("", sender_name):
        author_name, address, address_type = sender_name, sender_address, text(props.PR_SENDER_TYPE)
        smtp = sender_smtp
    elif not smtp and address and address.casefold() == sender_address.casefold():
        smtp = sender_smtp
    author = _address(author_name, smtp if "@" in smtp else address)
    handed_in = _address(sender_name, sender_smtp if "@" in sender_smtp else sender_address)
    from_header = header_text(parsed, "From")
    transport_sender = header_text(parsed, "Sender")
    written = [found for _name, found in getaddresses([from_header]) if "@" in found]
    agents = [found.casefold() for _name, found in getaddresses([transport_sender]) if "@" in found]
    authors = [found.casefold() for found in written]
    if written and smtp.casefold() not in authors:
        # WHY: A stored sender can differ from the author. Multiple authors leave the evidence ambiguous.
        if authors == [sender_smtp.casefold()]:
            address, address_type = sender_address, text(props.PR_SENDER_TYPE)
        elif smtp or "@" in address or (address == sender_address and agents and agents != authors):
            address = address_type = ""
        smtp = written[0] if len(written) == 1 else ""
    address_type = address_type.upper()
    x500 = address if address.upper().startswith("/O=") else ""
    if not address_type:
        address_type = "EX" if x500 else "SMTP" if "@" in (smtp or address) else ""
    author_mailbox = smtp if "@" in smtp else address
    agent_mailbox = sender_smtp if "@" in sender_smtp else sender_address
    if author_mailbox and author_mailbox.casefold() == agent_mailbox.casefold():
        handed_in = ""
    if written and transport_sender and agents == authors:
        transport_sender = handed_in = ""
    people: dict[str, list[str]] = {"to": [], "cc": [], "bcc": []}
    for recipient in item.recipients:
        people[recipient.kind].append(str(recipient))

    def addressed(kind: str, displayed: int) -> str:
        return header_text(parsed, kind.capitalize()) or ", ".join(people[kind]) or text(displayed)

    return MailHeaders(
        raw=raw,
        parsed=parsed,
        sender=from_header or author,
        sent_by=transport_sender or (handed_in if author and handed_in and handed_in != author else ""),
        sender_smtp=smtp if "@" in smtp else address if "@" in address else "",
        sender_x500=x500,
        address_type="SMTP" if from_header and address_type != "EX" else address_type,
        to=addressed("to", props.PR_DISPLAY_TO),
        cc=addressed("cc", props.PR_DISPLAY_CC),
        bcc=addressed("bcc", props.PR_DISPLAY_BCC),
        subject=item.subject or header_text(parsed, "Subject"),
        submitted=filetime_to_datetime(item.values.filetime(props.PR_CLIENT_SUBMIT_TIME)),
        delivered=filetime_to_datetime(item.values.filetime(props.PR_DELIVERY_TIME)),
        message_id=text(props.PR_MESSAGE_ID) or header_text(parsed, "Message-ID"),
        in_reply_to=text(props.PR_IN_REPLY_TO) or header_text(parsed, "In-Reply-To"),
        references=text(props.PR_REFERENCES) or header_text(parsed, "References"),
    )


def item_text(item: StoredItem, *, is_mail: bool) -> str:
    """Searchable text: the headers and body of a mail; every stored text of an appointment, contact, note or task."""
    body = item.body()[0]
    if not is_mail:
        return "\n".join(dict.fromkeys(value for value in (*item.values.all_texts(), body) if value.strip()))
    mail = mail_headers(item)
    fields = (
        ("From", mail.sender), ("Sender", mail.sent_by), ("To", mail.to), ("Cc", mail.cc), ("Bcc", mail.bcc),
        ("Subject", mail.subject), ("Date", mail.date.isoformat() if mail.date else ""), ("Message-ID", mail.message_id),
        ("In-Reply-To", mail.in_reply_to),
    )  # fmt: skip
    return "\n".join((*(f"{name}: {value}" for name, value in fields if value), body))


def _one_line(value: str) -> str:
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", value).split())


def to_message(item: StoredItem, *, attachment_limit: int, depth: int = 0) -> EmailMessage:
    """The item as a mail for the mail viewer: built from its properties, so it is no copy of the bytes once sent.

    An attachment that is over ``attachment_limit`` bytes, unreadable or not stored is an empty part whose
    ``X-Rapid-Not-Included`` header says why; its place in the list stays.
    """
    mail = mail_headers(item)
    message = EmailMessage(policy=policy.SMTP.clone(refold_source="none", raise_on_defect=False, header_factory=MAIL_HEADER_FACTORY))
    for name, value in (
        ("From", mail.sender), ("Sender", mail.sent_by), ("To", mail.to), ("Cc", mail.cc), ("Bcc", mail.bcc),
        ("Subject", mail.subject), ("Message-ID", mail.message_id), ("In-Reply-To", mail.in_reply_to), ("References", mail.references),
    ):  # fmt: skip
        if value:
            _set_header(message, name, _one_line(value))
    if mail.date is not None:
        # WHY: mail format: "-0000", which Python writes for a time without a zone, is Universal Time (RFC 5322 3.3).
        message["Date"] = format_datetime(mail.date).removesuffix(" -0000")
    is_mail = item_kind(item.message_class) in MAIL_KINDS
    message.set_content(item.body()[0] if is_mail else item_text(item, is_mail=False))
    for attachment in item.attachments:
        if isinstance(attachment, PstError):
            _add_missing(message, "", str(attachment))
            continue
        try:
            _add_attachment(message, attachment, attachment_limit, depth)
        except PstError as exc:
            _add_missing(message, attachment.name, str(exc))
    return message


def _set_header(message: EmailMessage, name: str, value: str) -> None:
    """``value`` under ``name``; text that is no valid address or id goes to a free-text ``X-Rapid-`` header."""
    for header, text in ((name, value), (f"X-Rapid-{name}", value), (f"X-Rapid-{name}", ascii(value))):
        try:
            message[header] = text
            message.policy.fold_binary(header, message[header])
            return
        except (ValueError, LookupError, AttributeError):
            del message[header]


def _add_attachment(message: EmailMessage, attachment: Attachment, limit: int, depth: int) -> None:
    if attachment.is_message:
        if depth >= MAX_EML_DEPTH:
            raise PstError("첨부 메일 중첩 한도 초과")
        message.add_attachment(
            to_message(attachment.message(), attachment_limit=limit, depth=depth + 1), filename=_one_line(attachment.name) or None
        )
        return
    data = attachment.read(limit)
    kind = attachment.content_type or mimetypes.guess_type(attachment.name)[0] or ""
    main, _slash, sub = kind.partition("/")
    if not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", kind) or main in ("multipart", "message"):
        main, sub = "application", "octet-stream"
    content_id = f"<{_one_line(attachment.content_id)}>" if attachment.content_id else None
    message.add_attachment(data, maintype=main, subtype=sub, filename=_one_line(attachment.name) or None, cid=content_id)


def _add_missing(message: EmailMessage, name: str, reason: str) -> None:
    message.add_attachment(b"", maintype="application", subtype="octet-stream", filename=_one_line(name) or None)
    message.get_payload()[-1]["X-Rapid-Not-Included"] = _one_line(reason).encode("ascii", errors="replace").decode("ascii")
