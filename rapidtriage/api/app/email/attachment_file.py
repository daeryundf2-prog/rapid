"""One mail attachment as a file: the whole stored bytes, streamed, with their SHA-256 and an audit record."""

from __future__ import annotations

import email
import hashlib
import json
import logging
import mimetypes
import re
import sqlite3
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote

from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from ....artifacts.email import attachment_payloads
from ....core.archive_entry import SourceFile, open_source
from ....core.case_db.database import CaseDatabase
from ....core.jobs import RunJob
from ....core.mail_decoding import MAIL_POLICY
from ....core.pst.errors import PstError
from ....core.pst.items import Attachment
from ....core.pst.mail import to_message
from ....core.pst.mailbox import MailboxItems
from ..case_workspace import run_output_write_problem
from ..helpers import resolve_request_reviewer
from ..search_index_service import run_case, run_case_exists

LOGGER = logging.getLogger(__name__)
SAVED_ATTACHMENT_MAX_BYTES = 1024 * 1024 * 1024
SAVED_MESSAGE_MAX_BYTES = 256 * 1024 * 1024
ATTACHMENT_EXPORT_ACTION = "source.attachment.export"
_CHUNK_BYTES = 256 * 1024
_FILE_NAME_CHARS = 200


@dataclass(frozen=True)
class AttachmentFile:
    """``blocks`` starts a new read of the whole content on every call; ``close`` ends access to the container."""

    name: str
    blocks: Callable[[], Iterable[bytes]]
    close: Callable[[], None] = lambda: None


def file_attachment(source: SourceFile, message_index: int, attachment_index: int) -> AttachmentFile:
    """Attachment ``attachment_index`` of an EML or of message ``message_index`` of an MBOX (also as ZIP members)."""
    suffix = Path(source.name).suffix.lower()
    if suffix not in {".eml", ".mbox"}:
        raise HTTPException(status_code=400, detail="EML·MBOX 메일의 첨부만 저장할 수 있습니다")
    try:
        with open_source(source) as handle:
            if suffix == ".mbox":
                raw = _mbox_message(handle, message_index)
            elif message_index == 1:
                raw = handle.read(SAVED_MESSAGE_MAX_BYTES + 1)
            else:
                raw = None
    except (OSError, zipfile.BadZipFile, zlib.error, EOFError, RuntimeError) as exc:
        raise HTTPException(status_code=422, detail=f"메일을 읽지 못했습니다: {exc}") from exc
    if raw is None:
        raise HTTPException(status_code=404, detail="메일함에서 이 메시지를 찾을 수 없습니다")
    if len(raw) > SAVED_MESSAGE_MAX_BYTES:
        raise _too_large("메일", len(raw), SAVED_MESSAGE_MAX_BYTES)
    parts = attachment_payloads(email.message_from_bytes(raw, policy=MAIL_POLICY), raw=raw)
    if attachment_index > len(parts):
        raise HTTPException(status_code=404, detail="첨부를 찾을 수 없습니다")
    part, payload, _provenance = parts[attachment_index - 1]
    return AttachmentFile(saved_name(part.get_filename() or "", part.get_content_type(), attachment_index), lambda: _chunks(payload))


def _mbox_message(handle: BinaryIO, wanted: int) -> bytes | None:
    """The bytes of message ``wanted``, numbered as the mail view numbers them (a separator starts with ``From ``)."""
    current, seen, kept = 0, False, bytearray()
    for line in handle:
        if line.startswith(b"From "):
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


def mailbox_attachment(container: Path, item_path: str, attachment_index: int) -> AttachmentFile:
    """Attachment ``attachment_index`` of the Outlook item ``item_path`` (``mail.pst::folder/0x200024``) of ``container``."""
    items = MailboxItems()
    try:
        attachments = items.item(item_path).attachments
        if attachment_index > len(attachments):
            raise HTTPException(status_code=404, detail="첨부를 찾을 수 없습니다")
        attachment = attachments[attachment_index - 1]
        if isinstance(attachment, PstError):
            raise attachment
        if attachment.is_message:
            data = to_message(attachment.message(), attachment_limit=SAVED_MESSAGE_MAX_BYTES).as_bytes()
            return AttachmentFile(saved_name(attachment.name, "message/rfc822", attachment_index), lambda: _chunks(data), items.close)
        size = attachment.stored_size
        if size > SAVED_ATTACHMENT_MAX_BYTES:
            raise _too_large("첨부", size, SAVED_ATTACHMENT_MAX_BYTES)
        attachment.data()
        name = saved_name(attachment.name, attachment.content_type, attachment_index)
        return AttachmentFile(name, lambda: _stored_blocks(attachment), items.close)
    except (PstError, OSError) as exc:
        items.close()
        raise HTTPException(status_code=422, detail=f"첨부를 읽지 못했습니다: {exc}") from exc
    except BaseException:
        items.close()
        raise


def _stored_blocks(attachment: Attachment) -> Iterable[bytes]:
    data = attachment.data()
    return _chunks(data) if isinstance(data, bytes) else data


def _chunks(data: bytes) -> Iterator[bytes]:
    view = memoryview(data)
    return (bytes(view[start : start + _CHUNK_BYTES]) for start in range(0, len(view), _CHUNK_BYTES))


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
    found: AttachmentFile, *, job: RunJob, run_id: str, path: str, message_index: int, attachment_index: int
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
    recorded = _record_export(
        job, run_id, path,
        {"message_index": message_index, "attachment_index": attachment_index, "filename": found.name, "size": size, "sha256": sha256},
    )  # fmt: skip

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
