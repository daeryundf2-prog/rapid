"""``archive.zip::entry`` sources for the file routes: resolution under the run's allowlist and
the entry's bytes as a (ranged) streaming download."""

from __future__ import annotations

import mimetypes
import os
import re
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Query
from fastapi.responses import StreamingResponse

from ...core.archive_entry import (
    ArchiveEntry,
    ArchiveEntryError,
    SourceFile,
    open_source,
    resolve_archive_entry,
)
from ...core.evidence_text import plain_text
from ...core.evidence_text import quote_path as quote
from ...core.jobs import RunJobStore
from ...core.memory_file import MemoryFile
from ...core.pst.mailbox import split_item_path, split_mailbox_path
from ...core.zip_members import ARCHIVED_SOURCE_SEPARATOR
from .constants import EMAIL_PREVIEW_MAX_BYTES
from .evidence_response import EvidencePath
from .helpers import parse_source_preview_archive_request, resolve_allowed_source_file
from .mailbox_items import mailbox_item_file

ENTRY_STREAM_CHUNK_BYTES = 256 * 1024
_RANGE_PATTERN = re.compile(r"bytes=(\d*)-(\d*)")


class LiteralFilePath(str):
    """A file selected in the file grid, not an address inside a container."""


class MemberPath(str):
    """A member explicitly selected inside a container."""


def _viewer_path(
    path: Annotated[EvidencePath, Query(min_length=1)], source_kind: Literal["file", "member"] | None = None
) -> str:
    if source_kind == "file":
        return LiteralFilePath(path)
    return MemberPath(path) if source_kind == "member" else path


ViewerPath = Annotated[str, Depends(_viewer_path)]


def resolve_allowed_source_target(
    store: RunJobStore,
    run_id: str,
    raw_path: str,
    *,
    analysis_id: str | None = None,
    locator: str | None = None,
) -> SourceFile:
    """A run source file, one member of a ZIP or one item of an Outlook mailbox that is such a file or member.

    The container goes through the same allowlist as every file route; the member is then
    looked up by its exact name inside it and refused (Korean reason) when a guard trips.
    """
    if isinstance(raw_path, LiteralFilePath):
        return resolve_allowed_source_file(store, run_id, raw_path, analysis_id=analysis_id, locator=locator)
    item = resolve_mailbox_item(store, run_id, raw_path, analysis_id=analysis_id, locator=locator)
    if item is not None:
        return mailbox_item_file(*item)
    archive_request = parse_source_preview_archive_request(raw_path)
    if archive_request is None:
        return resolve_allowed_source_file(store, run_id, raw_path, analysis_id=analysis_id, locator=locator)
    archive_path = resolve_allowed_source_file(
        store, run_id, archive_request["archive_path"], analysis_id=analysis_id, locator=locator
    )
    entry = resolve_entry_or_raise(archive_path, archive_request["entry_name"])
    if not isinstance(raw_path, MemberPath) and os.name != "nt":
        try:
            resolve_allowed_source_file(store, run_id, raw_path, analysis_id=analysis_id, locator=locator)
        except HTTPException as exc:
            if exc.status_code not in {403, 404}:
                raise
        else:
            raise HTTPException(status_code=409, detail="같은 경로의 파일과 압축 항목이 있습니다. source_kind=file 또는 member를 지정하세요.")
    return entry


def resolve_mailbox_item(
    store: RunJobStore, run_id: str, raw_path: str, *, analysis_id: str | None = None, locator: str | None = None
) -> tuple[Path, str] | None:
    """``(mailbox, folder/0x200024)`` of an Outlook item path under the run's allowlist; ``None`` for any other path."""
    if isinstance(raw_path, LiteralFilePath):
        return None
    item = split_item_path(raw_path)
    if item is None:
        return None
    file, member = split_mailbox_path(item[0])
    container = resolve_allowed_source_file(store, run_id, file, analysis_id=analysis_id, locator=locator)
    mailbox = Path(f"{container}{ARCHIVED_SOURCE_SEPARATOR}{member}") if member else container
    return mailbox, raw_path[len(str(item[0])) + len(ARCHIVED_SOURCE_SEPARATOR) :]


def resolve_entry_or_raise(archive_path: Path, entry_name: str) -> ArchiveEntry:
    try:
        return resolve_archive_entry(archive_path, entry_name)
    except ArchiveEntryError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


def entry_in_memory(entry: ArchiveEntry) -> MemoryFile:
    """The member as a file-like path for the mail viewer; refused when it is larger than the viewer reads."""
    if entry.size > EMAIL_PREVIEW_MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"메일 크기({entry.size:,}바이트)가 미리보기 한도를 넘습니다. 원본을 내려받아 여세요")
    try:
        with open_source(entry) as handle:
            return MemoryFile.holding(str(entry), handle.read())
    except (ArchiveEntryError, zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError) as exc:
        raise HTTPException(status_code=422, detail=f"압축 파일 안의 메일을 읽지 못했습니다: {exc}") from exc


def parse_byte_range(header: str | None, size: int) -> tuple[int, int] | None:
    """The inclusive ``(start, end)`` of a single ``bytes=`` range, ``None`` for a whole-body answer."""
    if not header:
        return None
    match = _RANGE_PATTERN.fullmatch(header.strip())
    if match is None or match.groups() == ("", ""):
        return None
    first, last = match.groups()
    if first:
        start = int(first)
        end = min(int(last), size - 1) if last else size - 1
    else:
        start, end = max(size - int(last), 0), size - 1
    if start >= size or start > end:
        raise HTTPException(
            status_code=416, detail="요청한 바이트 범위가 항목 밖입니다", headers={"Content-Range": f"bytes */{size}"}
        )
    return start, end


def _iter_entry_bytes(entry: ArchiveEntry, start: int, length: int) -> Iterator[bytes]:
    with open_source(entry) as handle:
        if start:
            handle.seek(start)
        remaining = length
        while remaining > 0:
            chunk = handle.read(min(ENTRY_STREAM_CHUNK_BYTES, remaining))
            if not chunk:
                return
            remaining -= len(chunk)
            yield chunk


def archive_entry_response(entry: ArchiveEntry, range_header: str | None) -> StreamingResponse:
    """The entry's bytes, decompressed while streaming; one ``Range`` is honoured (206)."""
    byte_range = parse_byte_range(range_header, entry.size)
    start, end = byte_range if byte_range else (0, entry.size - 1)
    length = max(end - start + 1, 0)
    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(length),
        "Content-Disposition": f"attachment; filename*=utf-8''{quote(plain_text(entry.name))}",
    }
    if byte_range:
        headers["Content-Range"] = f"bytes {start}-{end}/{entry.size}"
    return StreamingResponse(
        _iter_entry_bytes(entry, start, length),
        status_code=206 if byte_range else 200,
        media_type=mimetypes.guess_type(entry.name)[0] or "application/octet-stream",
        headers=headers,
    )
