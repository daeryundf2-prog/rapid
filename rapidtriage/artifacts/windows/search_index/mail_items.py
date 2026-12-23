"""Mail that Windows Search indexed: a copy of the message properties that can outlive the mailbox item.

Outlook items reach the index through its MAPI handler (``mapi15://{SID}/account/0/Inbox/...``), mail files through
the file system. The rows are ``email-message`` / ``email-attachment`` like those of the mailbox readers, with
``recovery_method = search-index``: the index holds the properties and the beginning of the body, not the mail itself.
"""

from __future__ import annotations

import mimetypes
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.pst.mailbox import item_kind
from ....core.triage_rules.email import folder_is_deleted
from ...email_pst.constants import BODY_PREVIEW_CHARS, EXPORT_ITEM_LIMIT
from ...email_pst.records import attachment_record, base_details, message_records
from .constants import PROVIDER_NAME
from .property_store import IndexItem, IndexReadStatus, read_db_items, read_edb_items

MAIL_PARSER_VERSION = "windows-search-index-mail-v1"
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


def _is_mail_item(item: IndexItem) -> bool:
    if "email" in item.texts("System_Kind"):
        return True
    return bool(_OUTLOOK_URL.match(item.text("System_ItemUrl"))) and not _is_outlook_folder(item)


def _message_class(item: IndexItem) -> str:
    name = item.text("System_Message_MessageClass") or item.text("System_MIMEType")
    return name[5:] if name.upper().startswith("MAPI/") else name


def index_mail_records(path: Path, inventory_hashes: Mapping[str, object]) -> tuple[list[ArtifactRecord], dict[str, object]]:
    """``(mail rows, what was read)`` of one ``Windows.edb`` or ``Windows.db``."""
    status = IndexReadStatus()
    reader = read_db_items if path.suffix.lower() == ".db" else read_edb_items
    messages: list[IndexItem] = []
    attachments: dict[str, list[IndexItem]] = {}
    other_items: set[str] = set()
    accepted = 0
    for item in reader(path, MAIL_PROPERTIES, _is_mail_item, status):
        if accepted >= EXPORT_ITEM_LIMIT:
            status.limitations.append(f"메일 항목 상한 {EXPORT_ITEM_LIMIT:,}개까지만 행으로 만듦")
            break
        accepted += 1
        url = item.text("System_ItemUrl")
        outlook = bool(_OUTLOOK_URL.match(url))
        if outlook and _ATTACHMENT_URL.search(url):
            attachments.setdefault(_ATTACHMENT_URL.sub("", url), []).append(item)
        elif outlook and item_kind(_message_class(item)) not in ("message", "meeting"):
            other_items.add(url)
        else:
            messages.append(item)
    base = base_details(
        source_path=path.resolve(),
        source_sha256=str((status.hashes or inventory_hashes).get("sha256") or ""),
        source_format="windows-search-db" if reader is read_db_items else "windows-search-edb",
        recovery_method=RECOVERY_METHOD,
        parser_version=MAIL_PARSER_VERSION,
    )
    base.update(status.citation)
    records = list(_rows(messages, attachments, other_items, base))
    mail_rows = sum(record.artifact_type == "email-message" for record in records)
    return records, _read_summary(status, mail_rows, len(records) - mail_rows, len(other_items))


def _rows(
    messages: Iterable[IndexItem], attachments: dict[str, list[IndexItem]], other_items: set[str], base: Mapping[str, object]
) -> Iterator[ArtifactRecord]:
    for item in messages:
        url = item.text("System_ItemUrl")
        indexed = attachments.pop(url, [])
        message = {**_message_fields(item), **_mail_item_fields(item, url)}
        own = [_attachment_fields(found) for found in indexed]
        stored = {entry["filename"] for entry in own}
        named = [_named_attachment(name) for name in item.texts("System_Message_AttachmentNames") if name not in stored]
        message["attachments"] = [*own, *named]
        message["attachment_count"] = len(own) + len(named)
        first, *rest = message_records(message, base=base)
        yield replace(first, provider=PROVIDER_NAME)
        for index, record in enumerate(rest):
            yield _attachment_row(record, indexed[index] if index < len(indexed) else item, own_item=index < len(indexed))
    for parent, indexed in attachments.items():
        for found in indexed:
            record = attachment_record(_attachment_fields(found), _message_fields(found), base=base)
            record.details["parent_message_missing"] = parent not in other_items
            yield _attachment_row(record, found, own_item=True)


def _attachment_row(record: ArtifactRecord, item: IndexItem, *, own_item: bool) -> ArtifactRecord:
    details = record.details
    details.update(_mail_item_fields(item, item.text("System_ItemUrl")))
    details["not_stored"] = True
    if own_item:
        details["modified_at"] = item.time("System_DateModified")
        details["document_title"] = item.text("System_Title")
        details["body_excerpt"] = item.text("System_Search_AutoSummary")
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
    }


def _url_account(url: str) -> str:
    """The store name of an Outlook item: ``mapi15://{SID}/alice@example.com($e966451d)/0/Inbox/...``."""
    parts = url.split("/")
    return re.sub(r"\(\$[0-9a-f]+\)$", "", parts[3]) if _OUTLOOK_URL.match(url) and len(parts) > 4 else ""


def _message_fields(item: IndexItem) -> dict[str, object]:
    sent, received = item.time("System_Message_DateSent"), item.time("System_Message_DateReceived")
    folder = item.text("System_ItemFolderPathDisplay")
    excerpt = item.text("System_Search_AutoSummary")
    names = item.texts("System_Message_FromName") or item.texts("System_Message_SenderName")
    addresses = item.texts("System_Message_FromAddress") or item.texts("System_Message_SenderAddress")
    flags = item.integer("System_Message_Flags")
    fields: dict[str, object] = {
        "from": _people(names, addresses) or item.text("System_ItemAuthors"),
        "to": _people(item.texts("System_Message_ToName"), item.texts("System_Message_ToAddress")),
        "cc": _people(item.texts("System_Message_CcName"), item.texts("System_Message_CcAddress")),
        "bcc": _people(item.texts("System_Message_BccName"), item.texts("System_Message_BccAddress")),
        "sender_smtp_address": next((address for address in addresses if "@" in address), ""),
        "sender_x500_address": next((address for address in addresses if "@" not in address), ""),
        "subject": item.text("System_Subject") or item.text("System_Title") or item.text("System_ItemName"),
        "date": sent or received,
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


def _people(names: list[str], addresses: list[str]) -> str:
    """``name <address>`` pairs; an Exchange directory name without ``@`` is no mail address and is left out."""
    if len(names) != len(addresses):
        return ", ".join(dict.fromkeys([*names, *(address for address in addresses if "@" in address)]))
    pairs = zip(names, addresses)
    return ", ".join(f"{name} <{address}>" if "@" in address and name != address else name for name, address in pairs)


def _attachment_fields(item: IndexItem) -> dict[str, object]:
    fields = _named_attachment(item.text("System_FileName") or item.text("System_ItemUrl").rsplit(":", 1)[-1])
    fields["size"] = item.integer("System_Size")
    fields["content_type"] = item.text("System_MIMEType") or fields["content_type"]
    return fields


def _named_attachment(name: str) -> dict[str, object]:
    return {"filename": name, "size": None, "sha256": "", "content_type": mimetypes.guess_type(name)[0] or ""}


def _read_summary(status: IndexReadStatus, mail_rows: int, attachment_rows: int, other_items: int) -> dict[str, object]:
    return {
        "status": "error" if status.error else "partial" if _losses(status) else "read",
        "table": status.table,
        "indexed_items": status.items,
        "mail_rows": mail_rows,
        "attachment_rows": attachment_rows,
        "other_outlook_items": other_items,
        "unreadable_items": status.unreadable_items,
        "unreadable_pages": status.unreadable_pages,
        "unreadable_values": dict(status.unreadable_values),
        "limitations": status.limitations,
        "error": status.error,
        "parser_version": MAIL_PARSER_VERSION,
    }


def _losses(status: IndexReadStatus) -> bool:
    return bool(status.unreadable_items or status.unreadable_pages or status.unreadable_values or status.limitations)


def index_mail_notes(path: Path, summary: Mapping[str, object]) -> list[str]:
    """Korean notes for the run: mails found in the index, and what could not be read of it."""
    notes: list[str] = []
    if summary["mail_rows"]:
        notes.append(
            f"{path.name}: 검색 색인에서 메일 {summary['mail_rows']:,}건, 첨부 {summary['attachment_rows']:,}건을 읽음"
            "(본문은 앞부분만, 메일함에는 이미 없을 수 있음)"
        )
    if summary["other_outlook_items"]:
        notes.append(f"{path.name}: 일정·연락처 등 메일이 아닌 Outlook 항목 {summary['other_outlook_items']:,}건은 행으로 만들지 않음")
    lost = [
        (summary["unreadable_items"], "항목"),
        (summary["unreadable_pages"], "페이지"),
        (sum(summary["unreadable_values"].values()), "값"),
    ]
    if any(count for count, _noun in lost):
        notes.append(f"{path.name}: 읽지 못한 색인 " + ", ".join(f"{noun} {count:,}개" for count, noun in lost if count))
    if summary["limitations"]:
        notes.append(f"{path.name}: " + "; ".join(str(item) for item in summary["limitations"]))
    if summary["error"]:
        notes.append(f"{path.name}: 색인의 메일을 읽지 못함({summary['error']})")
    return notes
