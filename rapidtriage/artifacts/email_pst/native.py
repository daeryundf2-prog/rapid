"""Rows of a PST/OST or .msg read by Rapid itself (``core.pst``), in the shapes of the external tool rows."""

from __future__ import annotations

import hashlib
import mimetypes
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path

from ...core import collection_index
from ...core.filetime import filetime_to_datetime
from ...core.models import ArtifactRecord
from ...core.provider_progress import report_provider_progress
from ...core.pst import items as pst_items
from ...core.pst.errors import (
    ATTACHMENT_LIMIT,
    ATTACHMENT_UNREADABLE,
    ITEM_UNREADABLE,
    PstError,
)
from ...core.pst.items import Attachment, StoredItem
from ...core.pst.mail import header_text, mail_headers
from ...core.pst.mailbox import MAIL_KINDS, entry_name, folder_text, item_kind
from ...core.pst.msg import MAX_ATTACHED_MSG_BYTES, MSG_SUFFIXES, MsgFile
from ...core.pst.store import (
    STATE_ORPHAN,
    STATE_PARENT_CONFLICT,
    STATE_UNLISTED,
    ItemEntry,
    PstStore,
)
from ...core.triage_rules.email import folder_is_deleted
from ...core.zip_members import ARCHIVED_SOURCE_SEPARATOR
from .constants import ATTACHMENT_HASH_LIMIT, EXPORT_ITEM_LIMIT, PROVIDER_NAME
from .native_calendar import EXCEPTION_CLASS, contact_card, event_fields, task_fields
from .records import (
    attachment_counts,
    attachment_record,
    body_fields,
    calendar_record,
    contact_record,
    message_records,
)
from .values import conversation_fields, iso, sha256_text, thread_index_fields

MAX_ATTACHMENTS = 200
MAX_ENCLOSURE_DEPTH = 8
PROGRESS_EVERY = 200
_IMPORTANCE = {0: "low", 2: "high"}
_FLAG_READ, _FLAG_UNSENT = 0x1, 0x8


def time_text(ticks: int) -> str:
    moment = filetime_to_datetime(ticks)
    return iso(moment) if moment is not None else ""


class ItemRows:
    """The rows of stored items; ``counts`` says afterwards how many of what."""

    def __init__(self, base: Mapping[str, object]) -> None:
        self._base = base
        self.counts: Counter[str] = Counter()

    def item_records(self, item: StoredItem, folder: str = "", deleted_state: str = "") -> list[ArtifactRecord]:
        kind = item_kind(item.message_class)
        values = item.values
        about: dict[str, object] = {
            "item_kind": kind,
            "message_class": item.message_class,
            "creation_time": time_text(values.filetime(pst_items.PR_CREATION_TIME)),
            "modification_time": time_text(values.filetime(pst_items.PR_MODIFICATION_TIME)),
            "deleted_state": deleted_state,
        }
        if kind == "appointment":
            records = self._event_records(item, folder, deleted_state)
        elif kind in ("contact", "distribution-list"):
            attachments, nested = self._attachments(item)
            message = {"subject": item.subject, "folder": folder, "deleted_state": deleted_state}
            records = [contact_record(contact_card(item), base=self._base, folder=folder)]
            records += [attachment_record(found, message, base=self._base) for found in (*attachments, *nested)]
            self.counts["contacts"] += 1
            self.counts["attachments"] += len(records) - 1
        else:
            records = self._message_records(item, folder, deleted_state)
            if kind == "meeting":
                event = event_fields(item)
                about.update({f"meeting_{key}": event[key] for key in ("dtstart", "dtend", "location", "uid")})
            elif kind == "task":
                about.update(task_fields(item))
            self.counts["messages" if kind in MAIL_KINDS else "others"] += 1
        about.update(self._text_fields(item))
        for record in records:
            for key, value in about.items():
                record.details.setdefault(key, value)
        return records

    @staticmethod
    def _text_fields(item: StoredItem) -> dict[str, object]:
        """How 8-bit strings of the item were decoded; nothing for an item with Unicode strings only."""
        codecs = sorted(item.values.text_codecs)
        if not codecs:
            return {}
        page = item.values.code_page
        return {"text_codecs": codecs, "code_page": page.number, "code_page_source": page.source if page.number else "none"}

    def _message_records(self, item: StoredItem, folder: str, deleted: str) -> list[ArtifactRecord]:
        attachments, nested = self._attachments(item)
        message = {**message_fields(item, attachments), "folder": folder, "deleted_state": deleted}
        records = message_records(message, base=self._base)
        records += [attachment_record(found, message, base=self._base) for found in nested]
        self.counts["attachments"] += len(records) - 1
        return records

    def _event_records(self, item: StoredItem, folder: str, deleted_state: str) -> list[ArtifactRecord]:
        attachments, nested = self._attachments(item)
        event = event_fields(item)
        event["attachments"] = [found["filename"] for found in attachments]
        records = [calendar_record(event, base=self._base, folder=folder)]
        about = {"subject": event["summary"], "folder": folder, "date": event["dtstart"], "deleted_state": deleted_state}
        for found in (*attachments, *nested):
            if str(found.get("embedded_class") or "").startswith(EXCEPTION_CLASS):
                continue
            records.append(attachment_record(found, about, base=self._base))
            self.counts["attachments"] += 1
        for exception in self._exceptions(item):
            changed = event_fields(exception)
            changed["summary"] = changed["summary"] or event["summary"]
            changed["uid"] = event["uid"]
            records.append(calendar_record(changed, base=self._base, folder=folder))
        self.counts["events"] += 1
        return records

    @staticmethod
    def _exceptions(item: StoredItem) -> Iterator[StoredItem]:
        """Changed occurrences of a recurring appointment ([MS-OXOCAL] 2.2.10.1): messages embedded in the series."""
        for attachment in item.attachments:
            if isinstance(attachment, PstError) or not attachment.is_message:
                continue
            try:
                exception = attachment.message()
            except PstError:
                continue
            if exception.message_class.startswith(EXCEPTION_CLASS):
                yield exception

    def _attachments(self, item: StoredItem, *, parent: str = "", depth: int = 0) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        """``(attachments of the item, attachments of its embedded messages at any depth)``."""
        own: list[dict[str, object]] = []
        nested: list[dict[str, object]] = []
        for index, attachment in enumerate(item.attachments, start=1):
            if len(own) >= MAX_ATTACHMENTS:
                item.problems.note(ATTACHMENT_LIMIT, f"{item.where}: 첨부 {len(item.attachment_ids):,}개 중 {len(own)}개만 표시")
                break
            if isinstance(attachment, PstError):
                self.counts["attachment_errors"] += 1
                own.append({"index": index, "filename": "", "size": None, "sha256": "", "read_error": str(attachment)})
                continue
            entry = attachment_fields(attachment)
            entry["index"] = index
            if parent:
                entry["enclosed_in"] = parent
            own.append(entry)
            try:
                if attachment.is_message:
                    entry.update(content_type="message/rfc822", hash_basis="embedded-message-has-no-stored-file")
                    self.add_embedded(attachment.message(), entry, nested, parent, depth)
                elif attachment.has_data:
                    hash_attachment(attachment, entry)
                    if Path(attachment.name).suffix.lower() in MSG_SUFFIXES:
                        self._add_msg_file(attachment, item, entry, nested, parent, depth)
                else:
                    entry["not_stored"] = True
            except PstError as exc:
                self.counts["attachment_errors"] += 1
                entry["read_error"] = str(exc)
                item.problems.note(ATTACHMENT_UNREADABLE, f"{attachment.where}: {exc}")
        return own, nested

    def _add_msg_file(
        self,
        attachment: Attachment,
        item: StoredItem,
        entry: dict[str, object],
        nested: list[dict[str, object]],
        parent: str,
        depth: int,
    ) -> None:
        """An attached .msg file: hashed as the file it is, and read as the mail it holds."""
        try:
            opened = MsgFile(attachment.read(MAX_ATTACHED_MSG_BYTES), problems=item.problems, where=attachment.where)
            self.add_embedded(opened.item, entry, nested, parent, depth)
        except PstError as exc:
            entry["enclosed_message_error"] = str(exc)

    def add_embedded(
        self, embedded: StoredItem, entry: dict[str, object], nested: list[dict[str, object]], parent: str, depth: int
    ) -> None:
        label = f"{parent} > {entry['filename']}" if parent else str(entry["filename"])
        entry["embedded_class"] = embedded.message_class
        if depth >= MAX_ENCLOSURE_DEPTH:
            entry["enclosed_message_depth_limited"] = True
            return
        inner, deeper = self._attachments(embedded, parent=label, depth=depth + 1)
        fields = message_fields(embedded, inner)
        entry["enclosed_message"] = {
            key: fields[key]
            for key in ("message_id", "subject", "from", "to", "cc", "date", "body_preview", "body_sha256", "attachment_count", "attachments")
        }
        nested.extend((*inner, *deeper))


class NativeMailbox(ItemRows):
    """The rows of one container; ``counts`` and ``store.problems`` say afterwards what was and was not read."""

    def __init__(self, path: Path, base: Mapping[str, object]) -> None:
        super().__init__(base)
        self.path = path
        self.store: PstStore | None = None

    def rows(self) -> Iterator[ArtifactRecord]:
        with collection_index.open_content(self.path) as stream:
            size = stream.seek(0, 2)
            self.store = store = PstStore(stream, size)
            for entry in store.entries(with_rows=True):
                if self.counts["items"] >= EXPORT_ITEM_LIMIT:
                    self.counts["truncated"] = 1
                    return
                self.counts["items"] += 1
                if self.counts["items"] % PROGRESS_EVERY == 0:
                    report_provider_progress(f"{self.path.name} 메일 읽는 중 · 항목 {self.counts['items']:,}개")
                yield from self._entry_rows(store, entry)

    def _entry_rows(self, store: PstStore, entry: ItemEntry) -> Iterator[ArtifactRecord]:
        name = entry_name(entry)
        self.counts[entry.state] += 1
        with store.problems.item() as notes:
            try:
                folder = folder_text(entry.folder.path)
                deleted = STATE_ORPHAN if entry.state == STATE_ORPHAN else "deleted-folder" if folder_is_deleted(folder) else ""
                records = self.item_records(store.item(entry.nid), folder, deleted)
            except PstError as exc:
                self.counts["errors"] += 1
                store.problems.note(ITEM_UNREADABLE, f"{name}: {exc}")
                row = entry.row
                # WHY: the row stores PidTagLtpRowId itself; one that disagrees with the table index is not evidence of this item.
                if row is None or row.integer(0x67F2) & 0xFFFFFFFF != entry.nid:
                    return
                records = [ArtifactRecord(
                    provider=PROVIDER_NAME, artifact_type="outlook-contents-table-entry",
                    path=str(self.path), supported=True, details={
                        **self._base, "folder": folder, "deleted_state": deleted,
                        "message_class": row.text(pst_items.PR_MESSAGE_CLASS), "subject": row.text(pst_items.PR_SUBJECT),
                        "delivery_time": time_text(row.filetime(pst_items.PR_DELIVERY_TIME)),
                        "read_error": str(exc), "evidence_basis": "folder-contents-table-only",
                    },
                )]
        located = f"{self._base['source_path']}{ARCHIVED_SOURCE_SEPARATOR}{name}"
        citation: dict[str, object] = {
            "container_path": self._base["source_path"],
            "node_id": f"0x{entry.nid:X}",
            "folder_node_id": f"0x{entry.folder.nid:X}",
            "export_item": name,
        }
        if notes:
            citation["read_problems"] = list(notes)
        if entry.folder.hierarchy_name:
            citation["folder_name_source"] = "parent-hierarchy-table"
        if entry.state == STATE_UNLISTED:
            citation["folder_table_damaged"] = True
        if entry.state == STATE_PARENT_CONFLICT:
            citation["folder_parent_conflict"] = {
                "listed_in_node_id": f"0x{entry.listed_in:X}", "index_parent_node_id": f"0x{entry.index_parent:X}",
            }
        for record in records:
            record.details.update(citation)
            yield replace(record, path=located)


def attachment_fields(attachment: Attachment) -> dict[str, object]:
    name, content_type = attachment.name, attachment.content_type
    if attachment.is_message and not name:
        name = "(첨부 메일)"
    content_type = content_type or mimetypes.guess_type(name)[0] or ""
    inline = attachment.hidden or (bool(attachment.content_id) and content_type.startswith("image/"))
    fields: dict[str, object] = {
        "filename": name,
        "size": None,
        "sha256": "",
        "content_type": content_type,
        "content_id": attachment.content_id,
        "inline": inline,
        "attach_method": pst_items.ATTACH_METHOD_NAMES.get(attachment.method, str(attachment.method)),
        **attachment.location,
        **attachment.storage_facts(),
    }
    if attachment.reference:
        fields["reference_path"] = attachment.reference
    return fields


def hash_attachment(attachment: Attachment, entry: dict[str, object]) -> None:
    """Size and SHA-256 of the stored bytes, read block by block; over the limit only the size is given."""
    data = attachment.data()
    if isinstance(data, bytes):
        entry.update(size=len(data), sha256=hashlib.sha256(data).hexdigest())
        return
    if data.size is not None and data.size > ATTACHMENT_HASH_LIMIT:
        entry.update(size=data.size, hash_skipped_over_bytes=ATTACHMENT_HASH_LIMIT)
        return
    digest, size = hashlib.sha256(), 0
    for block in data:
        digest.update(block)
        size += len(block)
    if data.size is not None and data.size != size:
        raise PstError(f"{data.size:,}바이트 중 {size:,}바이트만 저장됨")
    entry.update(size=size, sha256=digest.hexdigest())


def message_fields(item: StoredItem, attachments: list[dict[str, object]]) -> dict[str, object]:
    """The details of an ``email-message`` row; the keys are those of the pffexport rows plus the stored times."""
    values = item.values
    mail = mail_headers(item)
    submitted, delivered = mail.submitted, mail.delivered
    flags = values.integer(pst_items.PR_MESSAGE_FLAGS)
    body, body_source = item.body()
    fields: dict[str, object] = {
        "from": mail.sender,
        "to": mail.to,
        "cc": mail.cc,
        "bcc": mail.bcc,
        "subject": mail.subject,
        "date": iso(mail.date) if mail.date else "",
        "submit_time": iso(submitted) if submitted else "",
        "delivery_time": iso(delivered) if delivered else "",
        "read_state": ("읽음" if flags & _FLAG_READ else "읽지 않음") if pst_items.PR_MESSAGE_FLAGS in values else "",
        **(conversation_fields(index) if (index := values.binary(pst_items.PR_CONVERSATION_INDEX))
           else thread_index_fields(header_text(mail.parsed, "Thread-Index"))),
        "conversation_topic": values.text(pst_items.PR_CONVERSATION_TOPIC),
        "message_id": mail.message_id,
        "in_reply_to": mail.in_reply_to,
        "references": mail.references,
        "reply_to": header_text(mail.parsed, "Reply-To"),
        "return_path": header_text(mail.parsed, "Return-Path"),
        "authentication_results": header_text(mail.parsed, "Authentication-Results"),
        "received": "\n".join(str(value) for value in mail.parsed.get_all("Received") or [])[:4000],
        "address_type": mail.address_type,
        "sender_smtp_address": mail.sender_smtp,
        "sender_x500_address": mail.sender_x500,
        "transport_headers_length": len(mail.raw),
        "transport_headers_sha256": sha256_text(mail.raw) if mail.raw else "",
        **({"message_size": values.integer(pst_items.PR_MESSAGE_SIZE)} if pst_items.PR_MESSAGE_SIZE in values else {}),
        "body_formats": item.body_formats,
        "body_source": body_source,
        **attachment_counts(attachments),
        "attachments": attachments,
        **body_fields(body, html=False),
    }
    if mail.sent_by:
        fields["sent_by"] = mail.sent_by
    if flags & _FLAG_UNSENT:
        fields["unsent_draft"] = True
    importance = _IMPORTANCE.get(values.integer(pst_items.PR_IMPORTANCE, 1))
    if importance:
        fields["importance"] = importance
    if len(item.attachment_ids) > len(attachments):
        fields.update(attachments_truncated=True, attachment_total=len(item.attachment_ids))
    return fields
