"""One mail attachment as a file: the whole stored bytes, streamed, with their SHA-256 and an audit record."""

from __future__ import annotations

import hashlib
import json
import logging
import lzma
import mimetypes
import re
import sqlite3
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote

from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from ....artifacts._mbox import mbox_separator
from ....core.archive_entry import ArchiveEntry, SourceFile, open_source
from ....core.case_db.database import CaseDatabase
from ....core.jobs import RunJob
from ....core.pst.errors import PstError
from ....core.pst.mailbox import MailboxItems
from ....core.pst.msg import MSG_SUFFIXES, MsgFile
from ....core.zip_members import ARCHIVED_SOURCE_SEPARATOR
from ..case_workspace import run_output_write_problem
from ..helpers import resolve_request_reviewer
from ..search_index_service import run_case, run_case_exists
from .enclosed import (
    MAX_ENCLOSURE_DEPTH,
    Mail,
    MailAttachment,
    mail_attachments,
)

LOGGER = logging.getLogger(__name__)
SAVED_ATTACHMENT_MAX_BYTES = 1024 * 1024 * 1024
SAVED_MESSAGE_MAX_BYTES = 256 * 1024 * 1024
ATTACHMENT_EXPORT_ACTION = "source.attachment.export"
# WHY: a damaged ZIP member raises its codec's own error as evidence is read (ZIP APPNOTE 4.4.5); PstError is a ValueError.
SOURCE_READ_ERRORS = (OSError, PstError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, RuntimeError)
_FILE_NAME_CHARS = 200


@dataclass(frozen=True)
class AttachmentFile:
    """``blocks`` starts a new read of the whole content on every call; ``close`` ends access to the container."""

    name: str
    blocks: Callable[[], Iterable[bytes]]
    close: Callable[[], None] = lambda: None


def file_attachment(source: SourceFile, message_index: int, attachment_index: int, within: Sequence[int] = ()) -> AttachmentFile:
    """Attachment ``attachment_index`` of an EML or MSG, or of message ``message_index`` of an MBOX (also as ZIP members).

    ``within``: the attachment numbers that lead from the message to the attached mail that holds it.
    """
    suffix = Path(source.name).suffix.lower()
    if suffix not in {".eml", ".mbox"} | MSG_SUFFIXES:
        raise HTTPException(status_code=400, detail="EML·MBOX·MSG 메일의 첨부만 저장할 수 있습니다")
    if suffix in MSG_SUFFIXES and message_index == 1:
        return _msg_attachment(source, attachment_index, within)
    try:
        with open_source(source) as handle:
            if suffix == ".mbox":
                raw = _mbox_message(handle, message_index)
            elif message_index == 1:
                raw = handle.read(SAVED_MESSAGE_MAX_BYTES + 1)
            else:
                raw = None
    except SOURCE_READ_ERRORS as exc:
        raise HTTPException(status_code=422, detail=f"메일을 읽지 못했습니다: {exc}") from exc
    if raw is None:
        raise HTTPException(status_code=404, detail="메일함에서 이 메시지를 찾을 수 없습니다")
    if len(raw) > SAVED_MESSAGE_MAX_BYTES:
        raise _too_large("메일", len(raw), SAVED_MESSAGE_MAX_BYTES)
    return _chosen(raw, attachment_index, within)


def _msg_attachment(source: SourceFile, attachment_index: int, within: Sequence[int]) -> AttachmentFile:
    context = open_source(source)

    def close() -> None:
        context.__exit__(None, None, None)

    try:
        handle = context.__enter__()
        try:
            # WHY: a compressed ZIP member unpacks from its start on every seek back; the archive guards bound its size.
            item = MsgFile(handle.read() if isinstance(source, ArchiveEntry) else handle).item
            return replace(_chosen(item, attachment_index, within), close=close)
        except BaseException:
            close()
            raise
    except SOURCE_READ_ERRORS as exc:
        raise HTTPException(status_code=422, detail=f"MSG 파일을 읽지 못했습니다: {exc}") from exc


def _chosen(mail: Mail, attachment_index: int, within: Sequence[int]) -> AttachmentFile:
    """The attachment as a file. Refused when it is not there, cannot be read or is over the limit."""
    if len(within) > MAX_ENCLOSURE_DEPTH:
        raise HTTPException(status_code=404, detail="첨부 메일 중첩 한도를 넘습니다")
    try:
        for number in within:
            attached = _numbered(mail, number).mail
            if attached is None:
                raise HTTPException(status_code=404, detail="메일이 아닌 첨부에는 첨부가 없습니다")
            mail = attached()
        found = _numbered(mail, attachment_index)
    except (PstError, OSError) as exc:
        raise HTTPException(status_code=422, detail=f"첨부를 읽지 못했습니다: {exc}") from exc
    if found.size is not None and found.size > SAVED_ATTACHMENT_MAX_BYTES:
        raise _too_large("첨부", found.size, SAVED_ATTACHMENT_MAX_BYTES)
    return AttachmentFile(saved_name(found.name, found.content_type, attachment_index), found.blocks)


def _numbered(mail: Mail, number: int) -> MailAttachment:
    attachments = mail_attachments(mail, message_limit=SAVED_MESSAGE_MAX_BYTES)
    if not 1 <= number <= len(attachments):
        raise HTTPException(status_code=404, detail="첨부를 찾을 수 없습니다")
    found = attachments[number - 1]
    if isinstance(found, PstError):
        raise found
    return found


def _mbox_message(handle: BinaryIO, wanted: int) -> bytes | None:
    """The bytes of message ``wanted``, numbered as the mail view numbers them (a separator starts with ``From ``)."""
    current, seen, kept = 0, False, bytearray()
    for line in handle:
        if mbox_separator(line):
            if current == wanted:
                break
            seen = False
            continue
        if not seen:
            if not line.strip():
                continue
            seen = True
            current += 1
        if current == wanted:
            kept += line
            if len(kept) > SAVED_MESSAGE_MAX_BYTES:
                break
    return bytes(kept) if current == wanted else None


def mailbox_attachment(container: Path, item_name: str, attachment_index: int, within: Sequence[int] = ()) -> AttachmentFile:
    """Attachment ``attachment_index`` of the Outlook item ``item_name`` (``folder/0x200024``) of ``container``."""
    items = MailboxItems()
    try:
        item = items.item(f"{container}{ARCHIVED_SOURCE_SEPARATOR}{item_name}")
        return replace(_chosen(item, attachment_index, within), close=items.close)
    except (PstError, OSError) as exc:
        items.close()
        raise HTTPException(status_code=422, detail=f"첨부를 읽지 못했습니다: {exc}") from exc
    except BaseException:
        items.close()
        raise


def _too_large(what: str, size: int, limit: int) -> HTTPException:
    return HTTPException(status_code=413, detail=f"{what} 크기({size:,}바이트)가 저장 한도({limit:,}바이트)를 넘습니다")


def saved_name(name: str, content_type: str, index: int) -> str:
    """The attachment's own name without folders, control or text-direction characters; ``첨부 n`` when it has none."""
    shown = "".join(char for char in re.split(r"[\\/]", name)[-1] if char.isprintable()).strip()
    if not shown.strip("."):
        return f"첨부 {index}{'.eml' if content_type == 'message/rfc822' else mimetypes.guess_extension(content_type) or ''}"
    stem, dot, suffix = shown.rpartition(".")
    if content_type == "message/rfc822" and suffix.lower() not in ("eml", "msg"):
        return f"{shown[:_FILE_NAME_CHARS]}.eml"
    return shown if len(shown) <= _FILE_NAME_CHARS else f"{stem[: _FILE_NAME_CHARS - len(suffix[:20])]}{dot}{suffix[:20]}"


def attachment_file_response(
    found: AttachmentFile, *, job: RunJob, run_id: str, path: str, message_index: int, attachment_index: int, within: Sequence[int] = ()
) -> StreamingResponse:
    """The bytes as a download. They are read once for the hash, recorded, then read again for the client."""
    digest, size = hashlib.sha256(), 0
    try:
        for block in found.blocks():
            digest.update(block)
            size += len(block)
    except (PstError, OSError) as exc:
        found.close()
        raise HTTPException(status_code=422, detail=f"첨부를 읽지 못했습니다: {exc}") from exc
    sha256 = digest.hexdigest()
    place = {"message_index": message_index, "attachment_index": attachment_index, **({"within": list(within)} if within else {})}
    recorded = _record_export(job, run_id, path, {**place, "filename": found.name, "size": size, "sha256": sha256})

    def body() -> Iterator[bytes]:
        try:
            yield from found.blocks()
        finally:
            found.close()

    return StreamingResponse(
        body(),
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(size),
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(found.name, safe='')}",
            "X-RapidTriage-SHA256": sha256,
            "X-RapidTriage-Recorded": "yes" if recorded else "no",
        },
    )


def _record_export(job: RunJob, run_id: str, path: str, params: dict[str, object]) -> bool:
    """An ``audit_event`` in the run's case database; ``False`` when the run has none or it cannot be written."""
    output_dir = job.output_dir()
    if output_dir is None or run_output_write_problem(output_dir) is not None:
        return False
    try:
        database, case_id = run_case(job, run_id)
        if not run_case_exists(database, case_id):
            return False
        CaseDatabase(database).add_audit_event(
            case_id=case_id,
            action=ATTACHMENT_EXPORT_ACTION,
            target_type="source_file",
            target_id=path,
            actor=resolve_request_reviewer(None) or "local-user",
            tool_name="rapidtriage-viewer",
            params_json=json.dumps(params, ensure_ascii=False, sort_keys=True),
        )
    except (sqlite3.Error, OSError) as exc:
        LOGGER.warning("attachment export not recorded for %s: %s", run_id, exc)
        return False
    return True
