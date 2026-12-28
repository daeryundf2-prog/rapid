"""Mail that Windows Search indexed: a copy of the message properties that can outlive the mailbox item.

Outlook items reach the index through its MAPI handler (``mapi15://{SID}/account/0/Inbox/...``), mail files through
the file system. The rows are ``email-message`` / ``email-attachment`` like those of the mailbox readers, with
``recovery_method = search-index``: the index holds the properties and the beginning of the body, not the mail itself.
"""

from __future__ import annotations

import mimetypes
import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace

from ....core.models import ArtifactRecord
from ....core.pst.mailbox import MAIL_KINDS, item_kind
from ....core.triage_rules.email import folder_is_deleted
from ...email_pst.constants import BODY_PREVIEW_CHARS
from ...email_pst.records import attachment_record, message_records
from .constants import PROVIDER_NAME
from .property_store import IndexItem

RECOVERY_METHOD = "search-index"
STATE_INDEX_COPY = "index-copy"
INDEX_NOTE_KO = (
    "Windows 검색 색인에 남은 사본입니다. 메일함(PST/OST)에서는 이미 지워졌을 수 있으니 메일함과 대조하십시오. "
    "본문은 색인이 보관한 앞부분뿐이고 첨부 파일의 내용은 없습니다."
)
MAIL_PROPERTIES = frozenset(
    {
        "System_Communication_AccountName", "System_DateModified", "System_FileName", "System_IsDeleted",
        "System_ItemAuthors", "System_ItemFolderPathDisplay", "System_ItemName", "System_ItemPathDisplay",
        "System_ItemUrl", "System_Kind", "System_MIMEType", "System_Message_AttachmentNames",
        "System_Message_BccAddress", "System_Message_BccName", "System_Message_CcAddress", "System_Message_CcName",
        "System_Message_ConversationID", "System_Message_DateReceived", "System_Message_DateSent",
        "System_Message_Flags", "System_Message_FromAddress", "System_Message_FromName", "System_Message_MessageClass",
        "System_Message_SenderAddress", "System_Message_SenderName", "System_Message_ToAddress",
        "System_Message_ToName", "System_Search_AutoSummary", "System_Search_GatherTime", "System_Size",
        "System_Subject", "System_Title",
    }
)  # fmt: skip
_OUTLOOK_URL = re.compile(r"^(?:mapi|outlook)\w*:", re.IGNORECASE)
_ATTACHMENT_URL = re.compile(r"/at=[^/]*$")
_URL_SID = re.compile(r"\{(S-1-[\d-]+)\}")
# WHY: PidTagMessageFlags ([MS-OXCMSG] 2.2.1.6) is the format of System.Message.Flags.
_FLAG_READ, _FLAG_UNSENT = 0x1, 0x8


def _is_outlook_folder(item: IndexItem) -> bool:
    return "folder" in item.texts("System_Kind") or item.text("System_MIMEType").lower() == "mapi/ipm.folder"


def is_outlook_url(url: str) -> bool:
    return bool(_OUTLOOK_URL.match(url))


def is_mail_item(item: IndexItem) -> bool:
    if "email" in item.texts("System_Kind"):
        return True
    return is_outlook_url(item.text("System_ItemUrl")) and not _is_outlook_folder(item)


def _message_class(item: IndexItem) -> str:
    name = item.text("System_Message_MessageClass") or item.text("System_MIMEType")
    return name[5:] if name.upper().startswith("MAPI/") else name


def _non_mail_outlook_item(item: IndexItem) -> bool:
    message_class = _message_class(item)
    if message_class:
        return item_kind(message_class) not in MAIL_KINDS
    kinds = {kind.casefold() for kind in item.texts("System_Kind", keep_empty=True)}
    return "email" not in kinds and not {"contact", "calendar", "task", "note"}.isdisjoint(kinds)


def mail_index_rows(messages: Iterable[IndexItem], base: Mapping[str, object]) -> tuple[list[ArtifactRecord], dict[str, int]]:
    """``(mail rows, counts)`` of the items :func:`is_mail_item` accepted."""
    mails: list[tuple[tuple[str, str], IndexItem]] = []
    attachments: dict[tuple[str, str], list[IndexItem]] = {}
    other_items: set[tuple[str, str]] = set()
    other_rows = []
    for item in messages:
        url = item.text("System_ItemUrl")
        table = str(item.locator["table"])
        outlook = is_outlook_url(url)
        if outlook and _ATTACHMENT_URL.search(url):
            attachments.setdefault((table, _ATTACHMENT_URL.sub("", url)), []).append(item)
        elif outlook and _non_mail_outlook_item(item):
            other_items.add((table, url))
            other_rows.append(_outlook_entry(item, url, base))
        else:
            mails.append(((table, url), item))
    records = list(_rows(mails, attachments, other_items, base))
    attachment_count = len(records) - len(mails)
    records.extend(other_rows)
    return records, {
        "mail_rows": len(mails),
        "attachment_rows": attachment_count,
        "other_outlook_items": len(other_rows),
    }


def _outlook_entry(item: IndexItem, url: str, base: Mapping[str, object]) -> ArtifactRecord:
    """Keep indexed Outlook items and their locators even when they are not messages."""
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-search-index-entry",
        path=str(base["source_path"]),
        supported=True,
        details={
            **base,
            **_mail_item_fields(item, url),
            "url": url,
            "item_path": item.text("System_ItemPathDisplay"),
            "item_name": item.text("System_ItemName"),
            "item_kind": item.text("System_Kind"),
            "message_class": _message_class(item),
            "title": item.text("System_Subject") or item.text("System_Title") or item.text("System_ItemName"),
            "content_snippet": item.text("System_Search_AutoSummary"),
            "attachment_names": _attachment_names(item),
        },
    )


def _attachment_names(item: IndexItem) -> list[str]:
    return [name for name in item.texts("System_Message_AttachmentNames", keep_empty=True) if name]


def _rows(
    messages: list[tuple[tuple[str, str], IndexItem]], attachments: dict[tuple[str, str], list[IndexItem]],
    other_items: set[tuple[str, str]], base: Mapping[str, object]
) -> Iterator[ArtifactRecord]:
    parents: dict[tuple[str, str], list[IndexItem]] = {}
    for key, item in messages:
        if key in attachments:
            parents.setdefault(key, []).append(item)
    # WHY: Record format: an updated item leaves its deleted older version in the table; the one kept is the parent.
    parents = {key: [item for item in found if not item.record_deleted] or found for key, found in parents.items()}
    for key, item in messages:
        url = key[1]
        indexed = attachments.pop(key) if key in attachments and len(parents[key]) == 1 and parents[key][0] is item else []
        message = {**_message_fields(item), **_mail_item_fields(item, url)}
        own = [_attachment_fields(found) for found in indexed]
        stored = Counter(entry["filename"] for entry in own)
        named = []
        for name in _attachment_names(item):
            if stored[name]:
                stored[name] -= 1
            else:
                named.append(_named_attachment(name))
        message["attachments"] = [*own, *named]
        message["attachment_count"] = len(own) + len(named)
        first, *rest = message_records(message, base=base)
        yield replace(first, provider=PROVIDER_NAME)
        for index, record in enumerate(rest):
            yield _attachment_row(record, indexed[index] if index < len(indexed) else item, own_item=index < len(indexed))
    for parent, indexed in attachments.items():
        for found in indexed:
            candidates = parents.get(parent)
            record = attachment_record(_attachment_fields(found), {}, base=base)
            record.details["parent_message_missing"] = not candidates and parent not in other_items
            if candidates:
                record.details["parent_candidates"] = [candidate.locator for candidate in candidates]
            yield _attachment_row(record, found, own_item=True)


def _attachment_row(record: ArtifactRecord, item: IndexItem, *, own_item: bool) -> ArtifactRecord:
    details = record.details
    details.update(_mail_item_fields(item, item.text("System_ItemUrl")))
    details["not_stored"] = True
    if own_item:
        details["modified_at"] = item.time("System_DateModified")
        details["document_title"] = item.text("System_Title")
        fields = _message_fields(item)
        details["body_excerpt"] = fields["body_excerpt"]
        if "parent_message_missing" in details:
            details.update(folder=fields["folder"], deleted_state=fields["deleted_state"])
        for key in (
            "subject", "submit_time", "delivery_time", "from", "sender", "to", "cc", "bcc",
            "from_addresses", "sender_smtp_address", "sender_x500_address",
        ):
            if key in fields:
                details[f"attachment_{key}"] = fields[key]
    return replace(record, provider=PROVIDER_NAME)


def _mail_item_fields(item: IndexItem, url: str) -> dict[str, object]:
    sid = _URL_SID.search(url)
    return {
        "mail_client": "Windows 검색 색인",
        "account": item.text("System_Communication_AccountName") or _url_account(url),
        "user_sid": sid.group(1) if sid else "",
        "item_url": url,
        "index_item_path": item.text("System_ItemPathDisplay"),
        "index_item_id": item.item_id,
        "index_gathered_at": item.time("System_Search_GatherTime"),
        "index_marked_deleted": bool(item.integer("System_IsDeleted")) or item.record_deleted,
        "index_note_ko": INDEX_NOTE_KO,
        "source_offset": item.offset,
        "source_locator": dict(item.locator),
        **item.damage_fields(),
    }


def _url_account(url: str) -> str:
    """The store name of an Outlook item: ``mapi15://{SID}/alice@example.com($e966451d)/0/Inbox/...``."""
    parts = url.split("/")
    return re.sub(r"\(\$[0-9a-f]+\)$", "", parts[3]) if is_outlook_url(url) and len(parts) > 4 else ""


def _message_fields(item: IndexItem) -> dict[str, object]:
    sent, received = item.time("System_Message_DateSent"), item.time("System_Message_DateReceived")
    folder = item.text("System_ItemFolderPathDisplay")
    excerpt = item.text("System_Search_AutoSummary")
    author, addresses = _participants(item, "From")
    sender, sender_addresses = _participants(item, "Sender")
    has_sender = bool(sender or sender_addresses)
    address_fields = sender_addresses if has_sender else addresses
    flags = item.integer("System_Message_Flags")
    fields: dict[str, object] = {
        "from": author or (sender if not addresses else "") or item.text("System_ItemAuthors"),
        **({"sender": sender} if sender else {}),
        "to": _participants(item, "To")[0],
        "cc": _participants(item, "Cc")[0],
        "bcc": _participants(item, "Bcc")[0],
        "sender_smtp_address": next((address for address in address_fields if "@" in address), ""),
        "sender_x500_address": next((address for address in address_fields if "@" not in address), ""),
        **({"from_addresses": addresses} if addresses and has_sender else {}),
        "subject": item.text("System_Subject") or item.text("System_Title") or item.text("System_ItemName"),
        "date": sent or received,
        "sent_at": sent,
        "received_at": received,
        "submit_time": sent,
        "delivery_time": received,
        "folder": folder,
        "deleted_state": "deleted-folder" if folder_is_deleted(folder) else STATE_INDEX_COPY,
        "message_class": _message_class(item),
        "message_size": item.integer("System_Size"),
        "thread_id": item.text("System_Message_ConversationID"),
        "read_state": "" if flags is None else "읽음" if flags & _FLAG_READ else "읽지 않음",
        "body_preview": " ".join(excerpt.split())[:BODY_PREVIEW_CHARS],
        "body_excerpt": excerpt,
        "body_source": "index-summary" if excerpt else "",
    }
    if flags is not None and flags & _FLAG_UNSENT:
        fields["unsent_draft"] = True
    return fields


def _participants(item: IndexItem, role: str) -> tuple[str, list[str]]:
    """Match names and addresses before dropping blank or unreadable slots in either property."""
    names = item.texts(f"System_Message_{role}Name", keep_empty=True)
    addresses = item.texts(f"System_Message_{role}Address", keep_empty=True)
    while len(names) > len(addresses) and not names[-1]:
        names.pop()
    while len(addresses) > len(names) and not addresses[-1]:
        addresses.pop()
    return _format_people(names, addresses), [address for address in addresses if address]


def _format_people(names: list[str], addresses: list[str]) -> str:
    """``name <address>`` pairs; an Exchange directory name without ``@`` is no mail address and is left out."""
    if len(names) != len(addresses):
        return ", ".join(filter(None, dict.fromkeys([*names, *(address for address in addresses if "@" in address)])))
    return ", ".join(
        f"{name} <{address}>" if name and "@" in address and name != address else name or address
        for name, address in zip(names, addresses) if name or "@" in address
    )


def _attachment_fields(item: IndexItem) -> dict[str, object]:
    fields = _named_attachment(item.text("System_FileName") or item.text("System_ItemUrl").rsplit(":", 1)[-1])
    fields["size"] = item.integer("System_Size")
    fields["content_type"] = item.text("System_MIMEType") or fields["content_type"]
    return fields


def _named_attachment(name: str) -> dict[str, object]:
    return {"filename": name, "size": None, "sha256": "", "content_type": mimetypes.guess_type(name)[0] or ""}
