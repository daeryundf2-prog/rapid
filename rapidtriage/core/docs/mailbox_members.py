"""Items of Outlook mailboxes as documents, addressed as ``mail.pst::folder/0x200024``."""

from __future__ import annotations

import mimetypes
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path

from .. import collection_index
from ..collector_errors import failed_read_reason
from ..doc_text import DocumentText
from ..doc_text import finalize as finalize_document_text
from ..filetime import filetime_to_iso
from ..models import DocumentCandidate
from ..provider_progress import stage_cancelled
from ..pst.errors import PstError
from ..pst.items import (
    PR_DELIVERY_TIME,
    PR_DISPLAY_NAME,
    PR_MESSAGE_SIZE,
    PR_MODIFICATION_TIME,
    Attachment,
    StoredItem,
)
from ..pst.mail import item_text
from ..pst.mailbox import MAIL_KINDS, MailboxItems, entry_name, item_kind
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR
from .mail_text import attachment_heading

MAILBOX_ITEM_TIME_ORIGIN = "outlook-item-time"
MAX_MAILBOX_DOCUMENTS = 100_000
_UNREADABLE_LISTED = 20

ReadFile = Callable[[str, str, bytes], tuple[DocumentText, str, int, list[dict[str, object]]]]
"""``(name, suffix, bytes) -> (text and status, kind, size, nested attachment entries)`` of an attached file."""


@dataclass
class MailboxScan:
    """What the document scan found in the Outlook mailboxes it met, for the run report."""

    mailbox_count: int = 0
    item_count: int = 0
    unread_item_count: int = 0
    unreadable: list[dict[str, str]] = field(default_factory=list)
    unreadable_count: int = 0
    damaged: list[dict[str, object]] = field(default_factory=list)
    truncated: list[str] = field(default_factory=list)

    def candidates(self, path: Path | str, mailboxes: MailboxItems) -> Iterator[DocumentCandidate]:
        """One document per item of the mailbox ``path``; none, and an ``unreadable`` entry, when it cannot be opened."""
        self.mailbox_count += 1
        kind = Path(path).suffix.lower().lstrip(".")
        try:
            store = mailboxes.store(path)
            listed = 0
            for entry in store.entries(with_rows=True):
                if stage_cancelled():
                    return
                if listed >= MAX_MAILBOX_DOCUMENTS:
                    self.truncated.append(str(path))
                    break
                listed += 1
                self.item_count += 1
                row = entry.row
                modified = ""
                if row is not None:
                    modified = filetime_to_iso(row.filetime(PR_MODIFICATION_TIME)) or filetime_to_iso(row.filetime(PR_DELIVERY_TIME)) or ""
                size = row.integer(PR_MESSAGE_SIZE, -1) if row is not None else -1
                yield DocumentCandidate(
                    path=f"{path}{ARCHIVED_SOURCE_SEPARATOR}{entry_name(entry)}",
                    kind=kind,
                    size=size if size >= 0 else None,
                    modified_at=modified,
                    modified_at_origin=MAILBOX_ITEM_TIME_ORIGIN if modified else "",
                )
            if store.problems.counts:
                self.damaged.append({"path": str(path), "counts": dict(sorted(store.problems.counts.items()))})
        except (PstError, OSError) as exc:
            if isinstance(exc, collection_index.ChangedDuringCollectionError):
                collection_index.note_changed(path)
            self.unreadable_count += 1
            if len(self.unreadable) < _UNREADABLE_LISTED:
                self.unreadable.append({"path": str(path), "reason": failed_read_reason(path, exc) if isinstance(exc, OSError) else f"{exc}"})

    def summary(self) -> dict[str, object]:
        return {
            "mailbox_count": self.mailbox_count,
            "item_count": self.item_count,
            "unread_item_count": self.unread_item_count,
            "unreadable_count": self.unreadable_count,
            "unreadable": self.unreadable,
            "damaged": self.damaged[:_UNREADABLE_LISTED],
            "truncated": self.truncated[:_UNREADABLE_LISTED],
        }


def extract_item_text(item: StoredItem, read_file: ReadFile, *, max_bytes: int, max_depth: int) -> DocumentText:
    """The text of an item followed by the text of its attached documents and embedded messages."""
    texts, entries = _item_texts(item, read_file, max_bytes, max_depth)
    text = "\n\n".join(part for part in texts if part)
    title = " ".join((item.subject or item.values.text(PR_DISPLAY_NAME)).split())
    size = item.values.integer(PR_MESSAGE_SIZE, -1)
    return replace(
        finalize_document_text(text, method="outlook-item"), attachments=entries, title=title, item_kind=item_kind(item.message_class),
        item_size=size if size >= 0 else None,
        item_modified_at=filetime_to_iso(item.values.filetime(PR_MODIFICATION_TIME)) or "",
        item_delivered_at=filetime_to_iso(item.values.filetime(PR_DELIVERY_TIME)) or "",
    )


def _item_texts(item: StoredItem, read_file: ReadFile, max_bytes: int, depth: int) -> tuple[list[str], list[dict[str, object]]]:
    texts = [item_text(item, is_mail=item_kind(item.message_class) in MAIL_KINDS)]
    entries: list[dict[str, object]] = []
    for attachment in item.attachments:
        if isinstance(attachment, PstError):
            entries.append({"name": "", "kind": "", "size": 0, "status": "error", "reason": str(attachment)})
            continue
        name = attachment.name
        try:
            if attachment.is_message and depth:
                inner, nested = _item_texts(attachment.message(), read_file, max_bytes, depth - 1)
                result, kind, size = DocumentText("\n\n".join(part for part in inner if part)), "eml", 0
            elif attachment.is_message:
                result, kind, size, nested = DocumentText("", status="unsupported", reason="첨부 메일 중첩 한도 초과"), "eml", 0, []
            else:
                result, kind, size, nested = _file_text(attachment, read_file, max_bytes)
        except PstError as exc:
            result, kind, size, nested = DocumentText("", status="error", reason=str(exc)), "", 0, []
        entry: dict[str, object] = {"name": name, "kind": kind, "size": size, "status": result.status, "reason": result.reason}
        entries.extend((entry, *nested))
        if result.text:
            entry["has_text"] = True
            texts.append(f"{attachment_heading(name)}\n{result.text}")
    return texts, entries


def _file_text(
    attachment: Attachment, read_file: ReadFile, max_bytes: int
) -> tuple[DocumentText, str, int, list[dict[str, object]]]:
    suffix = Path(attachment.name).suffix.lower() or mimetypes.guess_extension(attachment.content_type) or ""
    if not attachment.has_data:
        reason = f"파일이 아니라 위치만 저장됨: {attachment.reference}" if attachment.reference else "첨부 내용이 저장되지 않음"
        return DocumentText("", status="empty", reason=reason), suffix.lstrip("."), 0, []
    size = attachment.stored_size
    if size > max_bytes:
        return DocumentText("", status="too-large", reason=f"첨부 {size:,}바이트"), suffix.lstrip("."), size, []
    return read_file(attachment.name, suffix, attachment.read(max_bytes))
